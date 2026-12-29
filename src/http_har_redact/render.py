"""Text, Markdown and JSON renderers for audit, redact and rules output."""

from __future__ import annotations

import json
from pathlib import Path

from .engine import Finding, ProcessResult
from .rules import (
    API_KEY_HEADERS,
    AUTH_HEADERS,
    COOKIE_HEADERS,
    CSRF_HEADERS,
    MODES,
    OTHER_SENSITIVE_HEADERS,
    SENSITIVE_KEY_EXACT,
    SENSITIVE_KEY_PREFIXES,
    SENSITIVE_KEY_SUFFIXES,
    SESSION_HEADERS,
    Policy,
)

TOOL = "http-har-redact"
FORMATS = ("text", "json", "markdown")
KINDS = ("cookie", "auth", "api-key", "csrf", "session", "header", "query", "url-password", "body", "email", "ip")


def infer_format(output: str | None) -> str:
    if not output:
        return "text"
    suffix = Path(output).suffix.lower()
    if suffix == ".json":
        return "json"
    if suffix in (".md", ".markdown"):
        return "markdown"
    return "text"


def resolve_format(explicit: str | None, output: str | None) -> str:
    return explicit if explicit else infer_format(output)


def _md(text: object) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def _by_kind_lines(result: ProcessResult) -> list[tuple[str, int]]:
    return sorted(result.by_kind().items(), key=lambda kv: (-kv[1], kv[0]))


def _findings_json(result: ProcessResult) -> list[dict]:
    return [finding.to_dict() for finding in result.findings]


def _findings_table(finding: Finding, index: int) -> tuple[str, str, str, str, str, str, str, str, str]:
    return (
        str(index),
        str(finding.entry),
        finding.phase,
        finding.method or "-",
        finding.host or "-",
        finding.path or "-",
        finding.location,
        finding.kind,
        str(finding.count),
    )


_FINDING_HEADERS = ("#", "ENTRY", "PART", "METHOD", "HOST", "PATH", "LOCATION", "KIND", "COUNT")


def _text_findings(result: ProcessResult) -> list[str]:
    rows = [_findings_table(f, i) for i, f in enumerate(result.findings, start=1)]
    if not rows:
        return []
    lower_headers = ("#", "entry", "part", "method", "host", "path", "location", "kind", "count")
    widths = [max(len(_FINDING_HEADERS[i]), *(len(r[i]) for r in rows)) for i in range(9)]
    out = ["  " + "  ".join(
        (_FINDING_HEADERS[i] if i in (0, 8) else lower_headers[i]).ljust(widths[i]) for i in range(9)
    ).rstrip()]
    for row in rows:
        out.append("  " + "  ".join(row[i].ljust(widths[i]) for i in range(9)).rstrip())
    return out


def render_audit(result: ProcessResult, input_path: str, policy: Policy, version: str, fmt: str) -> str:
    if fmt == "json":
        payload = {
            "tool": TOOL,
            "version": version,
            "command": "audit",
            "input": input_path,
            "entries_total": result.entries_total,
            "entries_scanned": result.entries_scanned,
            "entries_dropped": len(result.dropped),
            "entries_affected": result.entries_affected,
            "total_findings": result.total_findings,
            "by_kind": result.by_kind(),
            "dropped_entries": [d.to_dict() for d in result.dropped],
            "policy": policy.to_dict(),
            "findings": _findings_json(result),
        }
        return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    if fmt == "markdown":
        return _audit_markdown(result, input_path)
    return _audit_text(result, input_path, version)


def _audit_text(result: ProcessResult, input_path: str, version: str) -> str:
    out = [f"{TOOL} {version} — audit report"]
    out.append(f"Input   : {input_path}")
    out.append(
        f"Entries : {result.entries_total} total · {result.entries_scanned} scanned · "
        f"{len(result.dropped)} dropped · {result.entries_affected} affected"
    )
    out.append(f"Findings: {result.total_findings} sensitive item(s) — no secret values are shown")
    out.append("")
    if not result.dropped and not result.findings:
        out.append("No sensitive findings.")
        return "\n".join(out) + "\n"
    if result.dropped:
        out.append("Dropped entries (--drop-host)")
        for d in result.dropped:
            out.append(f"  #{d.entry}  {d.method or '-'}  {d.host or '-'}  {d.path or '-'}")
        out.append("")
    if result.findings:
        out.append("By kind")
        kinds = _by_kind_lines(result)
        width = max(len("KIND"), *(len(k) for k, _ in kinds))
        for kind, count in kinds:
            out.append(f"  {kind.ljust(width)}  {count}")
        out.append("")
        out.append("Findings")
        out.extend(_text_findings(result))
    else:
        out.append("No sensitive findings.")
    return "\n".join(out) + "\n"


def _audit_markdown(result: ProcessResult, input_path: str) -> str:
    out = ["# http-har-redact audit report", ""]
    out.append(f"**Input:** `{input_path}`")
    out.append(
        f"**Entries:** {result.entries_total} total · {result.entries_scanned} scanned · "
        f"{len(result.dropped)} dropped · {result.entries_affected} affected"
    )
    out.append(
        f"**Sensitive findings:** {result.total_findings} — locations only, no secret values are printed"
    )
    out.append("")
    if result.dropped:
        out.append("## Dropped entries")
        out.append("")
        out.append("| Entry | Method | Host | Path |")
        out.append("|---:|---|---|---|")
        for d in result.dropped:
            out.append(f"| {d.entry} | {_md(d.method or '-')} | {_md(d.host or '-')} | `{_md(d.path or '-')}` |")
        out.append("")
    if not result.findings:
        out.append("No sensitive findings.")
        return "\n".join(out) + "\n"
    out.append("## By kind")
    out.append("")
    out.append("| Kind | Count |")
    out.append("|---|---:|")
    for kind, count in _by_kind_lines(result):
        out.append(f"| {kind} | {count} |")
    out.append("")
    out.append("## Findings")
    out.append("")
    out.append("| # | Entry | Part | Method | Host | Path | Location | Kind | Count |")
    out.append("|---:|---:|---|---|---|---|---|---|---:|")
    for index, finding in enumerate(result.findings, start=1):
        row = _findings_table(finding, index)
        out.append(
            f"| {row[0]} | {row[1]} | {row[2]} | {_md(row[3])} | {_md(row[4])} | `{_md(row[5])}` | "
            f"`{_md(row[6])}` | {row[7]} | {row[8]} |"
        )
    return "\n".join(out) + "\n"


def render_redact(
    result: ProcessResult,
    input_path: str,
    output_path: str,
    policy: Policy,
    version: str,
    fmt: str,
) -> str:
    if fmt == "json":
        payload = {
            "tool": TOOL,
            "version": version,
            "command": "redact",
            "input": input_path,
            "output": output_path,
            "mode": policy.mode,
            "entries_total": result.entries_total,
            "entries_out": result.entries_out,
            "entries_dropped": len(result.dropped),
            "entries_affected": result.entries_affected,
            "total_findings": result.total_findings,
            "by_kind": result.by_kind(),
            "stripped_bodies": result.stripped_bodies,
            "dropped_entries": [d.to_dict() for d in result.dropped],
            "policy": policy.to_dict(),
            "findings": _findings_json(result),
        }
        return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    if fmt == "markdown":
        return _redact_markdown(result, input_path, output_path, policy)
    return _redact_text(result, input_path, output_path, policy, version)


def _redact_text(
    result: ProcessResult, input_path: str, output_path: str, policy: Policy, version: str
) -> str:
    out = [f"{TOOL} {version} — redact report"]
    out.append(f"Input   : {input_path}")
    out.append(f"Output  : {output_path}")
    out.append(f"Mode    : {policy.mode}")
    out.append(
        f"Entries : {result.entries_total} total · {result.entries_out} out · "
        f"{len(result.dropped)} dropped · {result.entries_affected} affected"
    )
    out.append(f"Redacted: {result.total_findings} sensitive item(s) in {result.entries_affected} entries")
    out.append(f"Stripped: {result.stripped_bodies} response body(ies)")
    out.append("Note    : this report lists locations only — no secret values are printed")
    out.append("")
    if result.dropped:
        out.append("Dropped entries (--drop-host)")
        for d in result.dropped:
            out.append(f"  #{d.entry}  {d.method or '-'}  {d.host or '-'}  {d.path or '-'}")
        out.append("")
    if not result.findings:
        out.append("No sensitive findings — the HAR was still re-serialised to the output path.")
        return "\n".join(out) + "\n"
    out.append("By kind")
    kinds = _by_kind_lines(result)
    width = max(len("KIND"), *(len(k) for k, _ in kinds))
    for kind, count in kinds:
        out.append(f"  {kind.ljust(width)}  {count}")
    out.append("")
    out.append("Findings")
    out.extend(_text_findings(result))
    return "\n".join(out) + "\n"


def _redact_markdown(
    result: ProcessResult, input_path: str, output_path: str, policy: Policy
) -> str:
    out = ["# http-har-redact redact report", ""]
    out.append(f"**Input:** `{input_path}` → **Output:** `{output_path}`")
    out.append(f"**Mode:** `{policy.mode}`")
    out.append(
        f"**Entries:** {result.entries_total} total · {result.entries_out} out · "
        f"{len(result.dropped)} dropped · {result.entries_affected} affected"
    )
    out.append(f"**Redacted:** {result.total_findings} sensitive item(s) · **Stripped bodies:** {result.stripped_bodies}")
    out.append("")
    out.append("> This report lists locations only — no secret values are printed.")
    out.append("")
    if result.dropped:
        out.append("## Dropped entries")
        out.append("")
        out.append("| Entry | Method | Host | Path |")
        out.append("|---:|---|---|---|")
        for d in result.dropped:
            out.append(f"| {d.entry} | {_md(d.method or '-')} | {_md(d.host or '-')} | `{_md(d.path or '-')}` |")
        out.append("")
    if not result.findings:
        out.append("No sensitive findings — the HAR was still re-serialised to the output path.")
        return "\n".join(out) + "\n"
    out.append("## By kind")
    out.append("")
    out.append("| Kind | Count |")
    out.append("|---|---:|")
    for kind, count in _by_kind_lines(result):
        out.append(f"| {kind} | {count} |")
    out.append("")
    out.append("## Findings")
    out.append("")
    out.append("| # | Entry | Part | Method | Host | Path | Location | Kind | Count |")
    out.append("|---:|---:|---|---|---|---|---|---|---:|")
    for index, finding in enumerate(result.findings, start=1):
        row = _findings_table(finding, index)
        out.append(
            f"| {row[0]} | {row[1]} | {row[2]} | {_md(row[3])} | {_md(row[4])} | `{_md(row[5])}` | "
            f"`{_md(row[6])}` | {row[7]} | {row[8]} |"
        )
    return "\n".join(out) + "\n"


def render_rules(version: str, fmt: str) -> str:
    header_groups = [
        ("cookie", sorted(COOKIE_HEADERS)),
        ("auth", sorted(AUTH_HEADERS)),
        ("api-key", sorted(API_KEY_HEADERS)),
        ("csrf", sorted(CSRF_HEADERS)),
        ("session", sorted(SESSION_HEADERS)),
        ("header", sorted(OTHER_SENSITIVE_HEADERS)),
    ]
    if fmt == "json":
        payload = {
            "tool": TOOL,
            "version": version,
            "kinds": list(KINDS),
            "sensitive_headers": {kind: names for kind, names in header_groups},
            "sensitive_keys": {
                "normalization": "lowercase, alphanumeric characters only",
                "exact": sorted(SENSITIVE_KEY_EXACT),
                "prefixes": list(SENSITIVE_KEY_PREFIXES),
                "suffixes": list(SENSITIVE_KEY_SUFFIXES),
            },
            "pii": {
                "email": "local@domain.tld (--redact-emails)",
                "ipv4": "dotted quad, octets 0-255 (--redact-ips)",
            },
            "modes": list(MODES),
            "placeholders": {
                "redact": "[REDACTED]",
                "hash": "[REDACTED:<kind>#<hex6>] — hex6 = first 6 hex chars of SHA-256(raw value)",
            },
        }
        return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    out = [f"{TOOL} {version} — sensitive-field catalog", ""]
    out.append("Sensitive headers (case-insensitive)")
    width = max(len(kind) for kind, _ in header_groups)
    for kind, names in header_groups:
        out.append(f"  {kind.ljust(width)}  {', '.join(names)}")
    out.append("")
    out.append("Sensitive query / body field names (normalized: lowercase, alphanumerics only)")
    out.append("  exact   : " + ", ".join(sorted(SENSITIVE_KEY_EXACT)))
    out.append("  prefix  : " + ", ".join(f"{p}*" for p in SENSITIVE_KEY_PREFIXES))
    out.append("  suffix  : " + ", ".join(f"*{s}" for s in SENSITIVE_KEY_SUFFIXES))
    out.append("")
    out.append("Optional PII (--redact-emails / --redact-ips)")
    out.append("  email : local@domain.tld")
    out.append("  ipv4  : dotted quad with octets 0-255")
    out.append("")
    out.append("Placeholders")
    out.append("  --mode redact : [REDACTED]")
    out.append("  --mode hash   : [REDACTED:<kind>#<hex6>] — hex6 = first 6 hex chars of SHA-256(raw value)")
    out.append("  kinds         : " + ", ".join(KINDS))
    return "\n".join(out) + "\n"
