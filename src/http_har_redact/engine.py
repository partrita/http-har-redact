"""Single traversal engine shared by ``audit`` (apply=False) and ``redact`` (apply=True).

Both commands walk the HAR the same way, so the audit report is an exact preview of what
``redact`` would change. Findings never carry raw secret values — only entry index, phase,
sanitised host/path, location and kind/count.
"""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass
from urllib.parse import urlsplit

from .masker import (
    BodyOutcome,
    is_text_like_mime,
    mask_body_text,
    mask_body_text_base64,
    mask_header,
    mask_pii_text,
    mask_url,
    mask_value,
)
from .rules import Policy, host_matches, is_mask_marker, is_sensitive_key


@dataclass(frozen=True)
class Finding:
    entry: int  # 0-based index in the input HAR
    phase: str  # "request" | "response" | "entry"
    method: str
    host: str  # sanitised host label (emails/IPs masked, no userinfo)
    path: str  # sanitised path (no query, no fragment)
    location: str  # e.g. "headers[Cookie]", "url.query[api_key]", "postData.text.password"
    kind: str  # cookie | auth | api-key | csrf | session | header | query | url-password | body | email | ip
    count: int

    def to_dict(self) -> dict:
        return {
            "entry": self.entry,
            "phase": self.phase,
            "method": self.method,
            "host": self.host,
            "path": self.path,
            "location": self.location,
            "kind": self.kind,
            "count": self.count,
        }


@dataclass(frozen=True)
class DroppedEntry:
    entry: int
    method: str
    host: str
    path: str

    def to_dict(self) -> dict:
        return {"entry": self.entry, "method": self.method, "host": self.host, "path": self.path}


@dataclass
class ProcessResult:
    findings: list[Finding]
    entries_total: int
    entries_scanned: int
    entries_out: int
    dropped: list[DroppedEntry]
    stripped_bodies: int

    @property
    def total_findings(self) -> int:
        return sum(f.count for f in self.findings)

    @property
    def entries_affected(self) -> int:
        return len({f.entry for f in self.findings})

    def by_kind(self) -> dict[str, int]:
        totals: dict[str, int] = {}
        for finding in self.findings:
            totals[finding.kind] = totals.get(finding.kind, 0) + finding.count
        return totals


def _sanitise_label(text: str) -> str:
    """Always mask emails and IPv4 addresses in report labels so audit output can never echo them."""
    from .rules import EMAIL_PATTERN, IPV4_PATTERN

    text = EMAIL_PATTERN.sub("[REDACTED]", text)
    return IPV4_PATTERN.sub("[REDACTED]", text)


def url_label(url: str) -> tuple[str, str]:
    """Return sanitised (host[:port], path) for reports — no userinfo, no query, no fragment."""
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        try:
            port = parts.port
        except ValueError:
            port = None
    except ValueError:
        return "", ""
    host_label = _sanitise_label(host)
    if port:
        host_label = f"{host_label}:{port}"
    path = _sanitise_label(parts.path or "/")
    return host_label, path


def _raw_host(url: str) -> str:
    try:
        return urlsplit(url).hostname or ""
    except ValueError:
        return ""


def _pii_enabled(policy: Policy) -> bool:
    return policy.redact_emails or policy.redact_ips


class _Collector:
    """Ordered, de-duplicated finding accumulator for one entry."""

    def __init__(
        self,
        entry_index: int,
        method: str,
        host: str,
        path: str,
        sink: dict[tuple[int, str, str, str], Finding],
    ) -> None:
        self.entry = entry_index
        self.method = method
        self.host = host
        self.path = path
        self._sink = sink

    def add(self, phase: str, location: str, kind: str, count: int) -> None:
        if count <= 0:
            return
        key = (self.entry, phase, location, kind)
        existing = self._sink.get(key)
        if existing is not None:
            self._sink[key] = dataclasses.replace(existing, count=existing.count + count)
            return
        self._sink[key] = Finding(
            entry=self.entry,
            phase=phase,
            method=self.method,
            host=self.host,
            path=self.path,
            location=location,
            kind=kind,
            count=count,
        )


def _process_headers(
    headers: object, ctx: _Collector, phase: str, policy: Policy, apply: bool
) -> None:
    if not isinstance(headers, list):
        return
    for header in headers:
        if not isinstance(header, dict):
            continue
        name = header.get("name")
        value = header.get("value")
        if not isinstance(name, str) or not isinstance(value, str):
            continue
        outcome = mask_header(name, value, policy)
        if outcome is not None and outcome.count > 0:
            ctx.add(phase, f"headers[{name}]", outcome.kind, outcome.count)
            if apply:
                header["value"] = outcome.value
            continue
        if _pii_enabled(policy) and value:
            new_value, pii = mask_pii_text(value, policy)
            if pii:
                for kind, count in pii:
                    ctx.add(phase, f"headers[{name}]", kind, count)
                if apply:
                    header["value"] = new_value


def _process_cookies(cookies: object, ctx: _Collector, phase: str, policy: Policy, apply: bool) -> None:
    if not isinstance(cookies, list):
        return
    for cookie in cookies:
        if not isinstance(cookie, dict):
            continue
        value = cookie.get("value")
        name = cookie.get("name") if isinstance(cookie.get("name"), str) else ""
        if not isinstance(value, str) or value == "" or is_mask_marker(value):
            continue
        location = f"cookies[{name}]" if name else "cookies[]"
        ctx.add(phase, location, "cookie", 1)
        if apply:
            cookie["value"] = mask_value(value, "cookie", policy.mode)


def _process_params_list(
    items: object,
    ctx: _Collector,
    phase: str,
    prefix: str,
    kind: str,
    extra_keys: frozenset[str],
    policy: Policy,
    apply: bool,
) -> None:
    """Mask queryString / postData.params arrays: [{name, value}, ...]."""
    if not isinstance(items, list):
        return
    for item in items:
        if not isinstance(item, dict):
            continue
        name = item.get("name")
        value = item.get("value")
        if not isinstance(name, str):
            continue
        if is_sensitive_key(name, extra_keys):
            if not isinstance(value, str) or value == "" or is_mask_marker(value):
                continue
            ctx.add(phase, f"{prefix}[{name}]", kind, 1)
            if apply:
                item["value"] = mask_value(value, kind, policy.mode)
            continue
        if isinstance(value, str) and value and _pii_enabled(policy):
            new_value, pii = mask_pii_text(value, policy)
            if pii:
                for pii_kind, count in pii:
                    ctx.add(phase, f"{prefix}[{name}]", pii_kind, count)
                if apply:
                    item["value"] = new_value


def _join_location(base: str, path: str) -> str:
    if not path:
        return base
    return f"{base}{path}" if path.startswith("[") else f"{base}.{path}"


def _process_request(req: dict, ctx: _Collector, policy: Policy, apply: bool) -> None:
    url = req.get("url")
    if isinstance(url, str) and url:
        new_url, url_findings = mask_url(url, policy)
        for location, kind, count in url_findings:
            ctx.add("request", location, kind, count)
        if _pii_enabled(policy) and new_url:
            new_url_pii, pii = mask_pii_text(new_url, policy)
            if pii:
                for kind, count in pii:
                    ctx.add("request", "url", kind, count)
                new_url = new_url_pii
        if apply and new_url != url:
            req["url"] = new_url

    _process_headers(req.get("headers"), ctx, "request", policy, apply)
    _process_cookies(req.get("cookies"), ctx, "request", policy, apply)
    _process_params_list(
        req.get("queryString"),
        ctx,
        "request",
        "queryString",
        "query",
        policy.extra_query_keys,
        policy,
        apply,
    )

    post = req.get("postData")
    if isinstance(post, dict):
        _process_params_list(
            post.get("params"),
            ctx,
            "request",
            "postData.params",
            "body",
            policy.extra_body_keys,
            policy,
            apply,
        )
        text = post.get("text")
        if isinstance(text, str) and text:
            mime = post.get("mimeType") if isinstance(post.get("mimeType"), str) else ""
            outcome = mask_body_text(text, mime, policy)
            if outcome.findings:
                for body_finding in outcome.findings:
                    location = _join_location("postData.text", body_finding.path)
                    ctx.add("request", location, body_finding.kind, body_finding.count)
                if apply:
                    post["text"] = outcome.text


def _process_response(resp: dict, ctx: _Collector, policy: Policy, apply: bool) -> int:
    stripped = 0
    _process_headers(resp.get("headers"), ctx, "response", policy, apply)
    _process_cookies(resp.get("cookies"), ctx, "response", policy, apply)
    content = resp.get("content")
    if not isinstance(content, dict):
        return stripped
    text = content.get("text")
    if policy.strip_response_body and apply:
        if isinstance(text, str) and text != "":
            content.pop("text", None)
            content.pop("encoding", None)
            content["size"] = 0
            content["_stripped"] = True
            stripped += 1
        return stripped
    if isinstance(text, str) and text:
        mime = content.get("mimeType") if isinstance(content.get("mimeType"), str) else ""
        encoded = content.get("encoding") == "base64"
        outcome: BodyOutcome | None
        if encoded:
            outcome = mask_body_text_base64(text, mime, policy) if is_text_like_mime(mime) else None
        else:
            outcome = mask_body_text(text, mime, policy)
        if outcome is not None and outcome.findings:
            for body_finding in outcome.findings:
                location = _join_location("content.text", body_finding.path)
                ctx.add("response", location, body_finding.kind, body_finding.count)
            if apply:
                content["text"] = outcome.text
    return stripped


def process_har(har: dict, policy: Policy, *, apply: bool) -> ProcessResult:
    """Audit (``apply=False``, never mutates ``har``) or redact (``apply=True``, mutates in place)."""
    log = har["log"]
    entries: list = log["entries"]
    sink: dict[tuple[int, str, str, str], Finding] = {}
    out_entries: list = []
    dropped: list[DroppedEntry] = []
    stripped_bodies = 0

    for index, entry in enumerate(entries):
        request = entry.get("request") if isinstance(entry.get("request"), dict) else {}
        url = request.get("url") if isinstance(request.get("url"), str) else ""
        method = request.get("method") if isinstance(request.get("method"), str) else ""
        host, path = url_label(url)
        raw_host = _raw_host(url)

        if raw_host and any(host_matches(raw_host, pattern) for pattern in policy.drop_hosts):
            dropped.append(DroppedEntry(entry=index, method=method, host=host, path=path))
            continue

        if apply:
            out_entries.append(entry)

        ctx = _Collector(index, method, host, path, sink)

        if isinstance(entry.get("request"), dict):
            _process_request(entry["request"], ctx, policy, apply)

        if isinstance(entry.get("response"), dict):
            stripped_bodies += _process_response(entry["response"], ctx, policy, apply)

        server_ip = entry.get("serverIPAddress")
        if policy.redact_ips and isinstance(server_ip, str) and server_ip and not is_mask_marker(server_ip):
            ctx.add("entry", "serverIPAddress", "ip", 1)
            if apply:
                entry["serverIPAddress"] = mask_value(server_ip, "ip", policy.mode)

    if apply:
        log["entries"] = out_entries

    findings = list(sink.values())
    entries_total = len(entries)
    entries_scanned = entries_total - len(dropped)
    entries_out = len(out_entries) if apply else entries_scanned
    return ProcessResult(
        findings=findings,
        entries_total=entries_total,
        entries_scanned=entries_scanned,
        entries_out=entries_out,
        dropped=dropped,
        stripped_bodies=stripped_bodies,
    )
