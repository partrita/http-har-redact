"""Value masking primitives: placeholders, headers, cookies, URL query/fragment, JSON/form bodies and PII."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from dataclasses import dataclass
from urllib.parse import quote, unquote_plus

from .rules import (
    EMAIL_PATTERN,
    IPV4_PATTERN,
    Policy,
    header_kind,
    is_mask_marker,
    is_sensitive_key,
)

REDACTED = "[REDACTED]"

_FORM_PATTERN = re.compile(r"^[^=&\s]+=[^&\n]*(?:&[^=&\s]+=[^&\n]*)*$")


def mask_value(raw: str, kind: str, mode: str) -> str:
    """``redact`` mode returns ``[REDACTED]``; ``hash`` mode returns ``[REDACTED:<kind>#<hex6>]``.

    The hex suffix is the first 6 hex chars of SHA-256(raw value) — identical raw values always
    produce the same suffix, so correlations survive. It is a *correlation tag*, not a secret
    hash: low-entropy values (passwords, PINs) could be brute-forced from it.
    """
    if mode == "hash":
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:6]
        return f"[REDACTED:{kind}#{digest}]"
    return REDACTED


def mask_pii_text(text: str, policy: Policy) -> tuple[str, list[tuple[str, int]]]:
    """Mask emails and/or IPv4 addresses when enabled. Returns (new_text, [(kind, count), ...])."""
    counts: list[tuple[str, int]] = []
    out = text
    if policy.redact_emails:
        out, hits = EMAIL_PATTERN.subn(lambda m: mask_value(m.group(0), "email", policy.mode), out)
        if hits:
            counts.append(("email", hits))
    if policy.redact_ips:
        out, hits = IPV4_PATTERN.subn(lambda m: mask_value(m.group(0), "ip", policy.mode), out)
        if hits:
            counts.append(("ip", hits))
    return out, counts


# --------------------------------------------------------------------------- headers


def mask_cookie_header(value: str, kind: str, mode: str, *, set_cookie: bool) -> tuple[str, int]:
    """Mask cookie values in a Cookie header (all pairs) or Set-Cookie header (first pair only)."""
    parts = value.split(";")
    out: list[str] = []
    count = 0
    for index, part in enumerate(parts):
        if set_cookie and index > 0:
            out.append(part)  # Path, Domain, Expires, HttpOnly, Secure, SameSite, Max-Age ...
            continue
        name, sep, raw = part.partition("=")
        if not sep:
            stripped = part.strip()
            if stripped == "" or is_mask_marker(stripped):
                out.append(part)
                continue
            out.append(mask_value(part, kind, mode))
            count += 1
            continue
        stripped = raw.strip()
        if stripped == "" or is_mask_marker(stripped):
            out.append(part)
            continue
        out.append(f"{name}={mask_value(raw, kind, mode)}")
        count += 1
    return ";".join(out), count


@dataclass(frozen=True)
class MaskOutcome:
    value: str
    count: int
    kind: str


def mask_header(name: str, value: str, policy: Policy) -> MaskOutcome | None:
    """Mask one header value when the header name is sensitive. ``None`` = nothing to do."""
    kind = header_kind(name, policy)
    if kind is None or not isinstance(value, str) or value == "":
        return None
    lower = name.strip().lower()
    if kind == "cookie":
        new_value, count = mask_cookie_header(value, kind, policy.mode, set_cookie=(lower == "set-cookie"))
    elif kind == "auth":
        scheme, sep, rest = value.partition(" ")
        if sep and scheme.isalpha() and rest:
            if is_mask_marker(rest.strip()):
                return None
            new_value, count = f"{scheme} {mask_value(rest, kind, policy.mode)}", 1
        else:
            if is_mask_marker(value.strip()):
                return None
            new_value, count = mask_value(value, kind, policy.mode), 1
    else:
        if is_mask_marker(value.strip()):
            return None
        new_value, count = mask_value(value, kind, policy.mode), 1
    if count == 0:
        return None
    return MaskOutcome(value=new_value, count=count, kind=kind)


# --------------------------------------------------------------------------- URL


def _mask_url_param_string(
    param_string: str,
    policy: Policy,
    *,
    extra_keys: frozenset[str],
    kind: str,
    quote_safe: str,
) -> tuple[str, list[tuple[str, str, int]]]:
    parts = param_string.split("&")
    out: list[str] = []
    findings: list[tuple[str, str, int]] = []
    for part in parts:
        name_raw, eq, value_raw = part.partition("=")
        if not eq:
            out.append(part)
            continue
        name_decoded = unquote_plus(name_raw)
        if is_sensitive_key(name_decoded, extra_keys):
            raw_value = unquote_plus(value_raw)
            if raw_value == "" or is_mask_marker(raw_value):
                out.append(part)
                continue
            masked = mask_value(raw_value, kind, policy.mode)
            out.append(f"{name_raw}={quote(masked, safe=quote_safe)}")
            findings.append((name_decoded, kind, 1))
            continue
        out.append(part)
    return "&".join(out), findings


def mask_url(url: str, policy: Policy) -> tuple[str, list[tuple[str, str, int]]]:
    """Mask URL userinfo passwords and sensitive query/fragment parameters.

    Returns ``(masked_url, findings)`` where each finding is ``(location, kind, count)``.
    Untouched parameters keep their original encoding byte-for-byte.
    """
    if not isinstance(url, str) or url == "":
        return url, []
    findings: list[tuple[str, str, int]] = []
    base, hash_sep, fragment = url.partition("#")
    pre_query, query_sep, query = base.partition("?")

    scheme_index = pre_query.find("//")
    if scheme_index != -1:
        auth_start = scheme_index + 2
        slash = pre_query.find("/", auth_start)
        auth_end = slash if slash != -1 else len(pre_query)
        authority = pre_query[auth_start:auth_end]
        if "@" in authority:
            userinfo, _, hostport = authority.rpartition("@")
            user_part, colon, password = userinfo.partition(":")
            if colon and password and not is_mask_marker(password):
                masked = mask_value(password, "url-password", policy.mode)
                pre_query = (
                    pre_query[:auth_start] + f"{user_part}:{masked}@{hostport}" + pre_query[auth_end:]
                )
                findings.append(("url.userinfo", "url-password", 1))

    if query_sep:
        new_query, param_findings = _mask_url_param_string(
            query, policy, extra_keys=policy.extra_query_keys, kind="query", quote_safe="[]:"
        )
        findings.extend((f"url.query[{name}]", kind, count) for name, kind, count in param_findings)
        pre_query = f"{pre_query}?{new_query}"

    if hash_sep and "=" in fragment and not fragment.startswith(("!", "/")):
        new_fragment, param_findings = _mask_url_param_string(
            fragment, policy, extra_keys=policy.extra_query_keys, kind="query", quote_safe="[]:"
        )
        findings.extend((f"url.fragment[{name}]", kind, count) for name, kind, count in param_findings)
        fragment = new_fragment

    return f"{pre_query}{hash_sep}{fragment}", findings


# --------------------------------------------------------------------------- bodies


@dataclass(frozen=True)
class BodyFinding:
    path: str  # dotted key path inside the body ("" for plain text)
    kind: str
    count: int


@dataclass(frozen=True)
class BodyOutcome:
    text: str
    findings: tuple[BodyFinding, ...]
    parsed_as: str  # "json" | "form" | "text" | "empty"


def _mask_form_body(text: str, policy: Policy) -> tuple[str, list[BodyFinding]]:
    parts = text.split("&")
    out: list[str] = []
    findings: list[BodyFinding] = []
    pii_on = policy.redact_emails or policy.redact_ips
    for part in parts:
        name_raw, eq, value_raw = part.partition("=")
        if not eq:
            out.append(part)
            continue
        name_decoded = unquote_plus(name_raw)
        if is_sensitive_key(name_decoded, policy.extra_body_keys):
            raw_value = unquote_plus(value_raw)
            if raw_value == "" or is_mask_marker(raw_value):
                out.append(part)
                continue
            masked = mask_value(raw_value, "body", policy.mode)
            out.append(f"{name_raw}={quote(masked, safe='')}")
            findings.append(BodyFinding(name_decoded, "body", 1))
            continue
        if pii_on:
            decoded = unquote_plus(value_raw)
            new_value, pii = mask_pii_text(decoded, policy)
            if pii:
                out.append(f"{name_raw}={quote(new_value, safe='')}")
                findings.extend(BodyFinding(name_decoded, kind, count) for kind, count in pii)
                continue
        out.append(part)
    return "&".join(out), findings


def _mask_json_sensitive_value(value: object, policy: Policy) -> object | None:
    """Return the masked replacement for a sensitive key's value, or None to keep it as-is."""
    if value is None:
        return None
    if isinstance(value, str):
        if value == "" or is_mask_marker(value):
            return None
        return mask_value(value, "body", policy.mode)
    if isinstance(value, (int, float)):
        return mask_value(str(value), "body", policy.mode)
    if isinstance(value, dict):
        if not value:
            return None
        raw = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        return mask_value(raw, "body", policy.mode)
    if isinstance(value, list):
        if not value:
            return None
        raw = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        return mask_value(raw, "body", policy.mode)
    return None


def _mask_json_node(node: object, path: str, policy: Policy, findings: list[BodyFinding]) -> object:
    if isinstance(node, dict):
        out: dict = {}
        for key, value in node.items():
            child = f"{path}.{key}" if path else str(key)
            if is_sensitive_key(str(key), policy.extra_body_keys):
                masked = _mask_json_sensitive_value(value, policy)
                if masked is not None:
                    out[key] = masked
                    findings.append(BodyFinding(child, "body", 1))
                    continue
            out[key] = _mask_json_node(value, child, policy, findings)
        return out
    if isinstance(node, list):
        return [_mask_json_node(item, f"{path}[{i}]", policy, findings) for i, item in enumerate(node)]
    if isinstance(node, str):
        if policy.redact_emails or policy.redact_ips:
            new_text, pii = mask_pii_text(node, policy)
            if pii:
                findings.extend(BodyFinding(path, kind, count) for kind, count in pii)
                return new_text
        return node
    return node


def mask_body_text(text: str, mime: str, policy: Policy) -> BodyOutcome:
    """Mask sensitive JSON keys / form fields (and optional PII) inside a body string.

    JSON bodies are re-serialised compactly (or with 2-space indent when the original spanned
    lines). Form bodies keep their encoding except masked values, which are percent-encoded.
    Non-JSON/non-form bodies are only touched when ``--redact-emails`` / ``--redact-ips`` is on.
    """
    if not isinstance(text, str) or text == "":
        return BodyOutcome(text, (), "empty")
    mime_lower = (mime or "").lower()
    stripped = text.strip()

    looks_json = "json" in mime_lower or stripped.startswith("{") or stripped.startswith("[")
    if looks_json:
        try:
            data = json.loads(stripped)
        except (json.JSONDecodeError, ValueError):
            data = None
        if data is not None:
            findings: list[BodyFinding] = []
            masked_data = _mask_json_node(data, "", policy, findings)
            if "\n" in text:
                dumped = json.dumps(masked_data, ensure_ascii=False, indent=2)
            else:
                dumped = json.dumps(masked_data, ensure_ascii=False, separators=(",", ":"))
            if text.endswith("\n"):
                dumped += "\n"
            return BodyOutcome(dumped, tuple(findings), "json")

    if "x-www-form-urlencoded" in mime_lower or _FORM_PATTERN.match(stripped):
        new_text, findings = _mask_form_body(text, policy)
        return BodyOutcome(new_text, tuple(findings), "form")

    if policy.redact_emails or policy.redact_ips:
        new_text, pii = mask_pii_text(text, policy)
        if pii:
            return BodyOutcome(new_text, tuple(BodyFinding("", kind, count) for kind, count in pii), "text")
    return BodyOutcome(text, (), "text")


def is_text_like_mime(mime: str) -> bool:
    """True for body types worth decoding when a response body is stored base64-encoded."""
    lower = (mime or "").lower()
    if not lower:
        return True
    return (
        "json" in lower
        or "xml" in lower
        or "x-www-form-urlencoded" in lower
        or lower.startswith("text/")
        or lower.startswith("application/javascript")
    )


def mask_body_text_base64(encoded: str, mime: str, policy: Policy) -> BodyOutcome | None:
    """Decode a base64 HAR body, mask it, and re-encode. Returns None when not text / undecodable."""
    try:
        raw = base64.b64decode(encoded, validate=False)
    except (binascii.Error, ValueError):
        return None
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    outcome = mask_body_text(decoded, mime, policy)
    if not outcome.findings:
        return BodyOutcome(encoded, (), outcome.parsed_as)
    reencoded = base64.b64encode(outcome.text.encode("utf-8")).decode("ascii")
    return BodyOutcome(reencoded, outcome.findings, outcome.parsed_as)
