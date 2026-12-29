import json

from fixtures import RAW_EMAILS, RAW_IPS, RAW_SECRETS, rich_har
from helpers import make_entry, make_har

from http_har_redact.engine import process_har
from http_har_redact.render import (
    infer_format,
    render_audit,
    render_redact,
    render_rules,
    resolve_format,
)
from http_har_redact.rules import Policy

VERSION = "0.1.0"


def _assert_no_secrets(text: str, *, pii: bool = True) -> None:
    for secret in RAW_SECRETS:
        assert secret not in text, f"leaked {secret}"
    if pii:
        for value in RAW_EMAILS + RAW_IPS:
            assert value not in text, f"leaked {value}"


def test_audit_text():
    result = process_har(rich_har(), Policy(), apply=False)
    text = render_audit(result, "examples/sample.har", Policy(), VERSION, "text")
    assert text.startswith("http-har-redact 0.1.0 — audit report")
    assert "Input   : examples/sample.har" in text
    assert "Entries : 6 total · 6 scanned · 0 dropped · 6 affected" in text
    assert "Findings: 27 sensitive item(s) — no secret values are shown" in text
    assert "By kind" in text and "Findings" in text
    assert "url.query[api_key]" in text and "api.example.com" in text and "/v1/users" in text
    assert "headers[Cookie]" in text
    assert text.endswith("\n")
    _assert_no_secrets(text)


def test_audit_text_empty():
    result = process_har(make_har(), Policy(), apply=False)
    text = render_audit(result, "empty.har", Policy(), VERSION, "text")
    assert "Findings: 0 sensitive item(s)" in text
    assert "No sensitive findings." in text
    assert "By kind" not in text


def test_audit_text_with_dropped_entries():
    policy = Policy(drop_hosts=("analytics.example.com",))
    result = process_har(rich_har(), policy, apply=False)
    text = render_audit(result, "in.har", policy, VERSION, "text")
    assert "Entries : 6 total · 5 scanned · 1 dropped · 5 affected" in text
    assert "Dropped entries (--drop-host)" in text
    assert "#4  GET  analytics.example.com  /collect" in text


def test_audit_json():
    result = process_har(rich_har(), Policy(redact_emails=True, redact_ips=True), apply=False)
    payload = json.loads(render_audit(result, "in.har", Policy(redact_emails=True, redact_ips=True), VERSION, "json"))
    assert payload["tool"] == "http-har-redact"
    assert payload["version"] == "0.1.0"
    assert payload["command"] == "audit"
    assert payload["input"] == "in.har"
    assert payload["entries_total"] == 6
    assert payload["entries_scanned"] == 6
    assert payload["entries_dropped"] == 0
    assert payload["entries_affected"] == 6
    assert payload["total_findings"] == sum(payload["by_kind"].values())
    assert payload["by_kind"]["email"] == 3
    assert payload["by_kind"]["ip"] == 4
    assert payload["dropped_entries"] == []
    assert payload["policy"]["redact_emails"] is True
    assert payload["findings"][0] == {
        "entry": 0,
        "phase": "request",
        "method": "GET",
        "host": "api.example.com",
        "path": "/v1/users",
        "location": "url.query[api_key]",
        "kind": "query",
        "count": 1,
    }
    serialized = json.dumps(payload)
    _assert_no_secrets(serialized)


def test_audit_json_empty_and_dropped():
    policy = Policy(drop_hosts=("analytics.example.com",))
    result = process_har(rich_har(), policy, apply=False)
    payload = json.loads(render_audit(result, "in.har", policy, VERSION, "json"))
    assert payload["entries_dropped"] == 1
    assert payload["dropped_entries"] == [{"entry": 4, "method": "GET", "host": "analytics.example.com", "path": "/collect"}]
    empty = json.loads(render_audit(process_har(make_har(), Policy(), apply=False), "e.har", Policy(), VERSION, "json"))
    assert empty["total_findings"] == 0
    assert empty["findings"] == []
    assert empty["by_kind"] == {}
    assert empty["entries_affected"] == 0


def test_audit_markdown():
    result = process_har(rich_har(), Policy(), apply=False)
    md = render_audit(result, "examples/sample.har", Policy(), VERSION, "markdown")
    assert md.startswith("# http-har-redact audit report")
    assert "**Input:** `examples/sample.har`" in md
    assert "**Entries:** 6 total · 6 scanned · 0 dropped · 6 affected" in md
    assert "**Sensitive findings:** 27 — locations only, no secret values are printed" in md
    assert "| Kind | Count |" in md
    assert "| cookie | 8 |" in md
    assert "| # | Entry | Part | Method | Host | Path | Location | Kind | Count |" in md
    assert "`url.query[api_key]`" in md
    assert md.endswith("\n")
    _assert_no_secrets(md)


def test_audit_markdown_empty_and_escapes_pipes():
    entry = make_entry("https://x.example.com/a|b?token=RAW_PIPE_SECRET")
    result = process_har(make_har(entry), Policy(), apply=False)
    md = render_audit(result, "in.har", Policy(), VERSION, "markdown")
    assert "`/a\\|b`" in md
    assert "RAW_PIPE_SECRET" not in md
    empty_md = render_audit(process_har(make_har(), Policy(), apply=False), "e.har", Policy(), VERSION, "markdown")
    assert "No sensitive findings." in empty_md


def test_redact_text():
    har = rich_har()
    policy = Policy()
    result = process_har(har, policy, apply=True)
    text = render_redact(result, "in.har", "out.har", policy, VERSION, "text")
    assert text.startswith("http-har-redact 0.1.0 — redact report")
    assert "Input   : in.har" in text
    assert "Output  : out.har" in text
    assert "Mode    : redact" in text
    assert "Entries : 6 total · 6 out · 0 dropped · 6 affected" in text
    assert "Redacted: 27 sensitive item(s) in 6 entries" in text
    assert "Stripped: 0 response body(ies)" in text
    assert "Findings" in text
    _assert_no_secrets(text, pii=False)


def test_redact_text_empty_and_dropped():
    policy = Policy(strip_response_body=True, drop_hosts=("analytics.example.com",))
    har = make_har(make_entry("https://x.example.com/?token=RAW_ONLY"))
    result = process_har(har, policy, apply=True)
    text = render_redact(result, "in.har", "out.har", policy, VERSION, "text")
    assert "Entries : 1 total · 1 out · 0 dropped · 1 affected" in text
    assert "Dropped entries" not in text
    assert "RAW_ONLY" not in text
    # zero findings variant
    empty = process_har(make_har(), Policy(), apply=True)
    empty_text = render_redact(empty, "in.har", "out.har", Policy(), VERSION, "text")
    assert "No sensitive findings — the HAR was still re-serialised to the output path." in empty_text
    dropped = process_har(rich_har(), Policy(drop_hosts=("analytics.example.com",)), apply=True)
    dropped_text = render_redact(dropped, "in.har", "out.har", Policy(drop_hosts=("analytics.example.com",)), VERSION, "text")
    assert "Dropped entries (--drop-host)" in dropped_text
    assert "#4  GET  analytics.example.com  /collect" in dropped_text


def test_redact_json():
    policy = Policy(mode="hash", strip_response_body=True, drop_hosts=("analytics.example.com",), redact_emails=True)
    har = rich_har()
    result = process_har(har, policy, apply=True)
    payload = json.loads(render_redact(result, "in.har", "out.har", policy, VERSION, "json"))
    assert payload["command"] == "redact"
    assert payload["input"] == "in.har" and payload["output"] == "out.har"
    assert payload["mode"] == "hash"
    assert payload["entries_total"] == 6
    assert payload["entries_out"] == 5
    assert payload["entries_dropped"] == 1
    assert payload["stripped_bodies"] == 4  # entries 0, 1, 2, 5 have non-empty bodies
    assert payload["total_findings"] == sum(payload["by_kind"].values())
    assert payload["policy"]["drop_hosts"] == ["analytics.example.com"]
    assert len(payload["findings"]) == len(result.findings)
    _assert_no_secrets(json.dumps(payload))


def test_redact_markdown():
    policy = Policy(strip_response_body=True)
    result = process_har(rich_har(), policy, apply=True)
    md = render_redact(result, "in.har", "out.har", policy, VERSION, "markdown")
    assert md.startswith("# http-har-redact redact report")
    assert "**Input:** `in.har` → **Output:** `out.har`" in md
    assert "**Mode:** `redact`" in md
    assert "**Entries:** 6 total · 6 out · 0 dropped · 6 affected" in md
    assert "**Redacted:** " in md and "**Stripped bodies:** 4" in md
    assert "This report lists locations only — no secret values are printed." in md
    assert "| Kind | Count |" in md
    _assert_no_secrets(md)


def test_redact_markdown_empty_and_dropped():
    empty_md = render_redact(process_har(make_har(), Policy(), apply=True), "in.har", "out.har", Policy(), VERSION, "markdown")
    assert "No sensitive findings — the HAR was still re-serialised to the output path." in empty_md
    policy = Policy(drop_hosts=("analytics.example.com",))
    md = render_redact(process_har(rich_har(), policy, apply=True), "in.har", "out.har", policy, VERSION, "markdown")
    assert "## Dropped entries" in md
    assert "| 4 | GET | analytics.example.com | `/collect` |" in md


def test_rules_text_and_json():
    text = render_rules(VERSION, "text")
    assert text.startswith("http-har-redact 0.1.0 — sensitive-field catalog")
    assert "Sensitive headers" in text and "authorization" in text and "x-api-key" in text
    assert "Sensitive query / body field names" in text and "password" in text and "password*" in text and "*token" in text
    assert "Optional PII" in text and "[REDACTED]" in text and "[REDACTED:<kind>#<hex6>]" in text
    payload = json.loads(render_rules(VERSION, "json"))
    assert payload["tool"] == "http-har-redact"
    assert payload["sensitive_headers"]["cookie"] == ["cookie", "set-cookie"]
    assert payload["sensitive_headers"]["auth"] == ["authorization", "proxy-authorization"]
    assert "token" in payload["sensitive_keys"]["exact"]
    assert "password" in payload["sensitive_keys"]["prefixes"]
    assert "token" in payload["sensitive_keys"]["suffixes"]
    assert payload["modes"] == ["redact", "hash"]
    assert "ip" in payload["kinds"]


def test_format_inference():
    assert infer_format(None) == "text"
    assert infer_format("report.txt") == "text"
    assert infer_format("report.json") == "json"
    assert infer_format("REPORT.MD") == "markdown"
    assert infer_format("report.markdown") == "markdown"
    assert resolve_format("json", "report.md") == "json"
    assert resolve_format(None, "report.json") == "json"
    assert resolve_format(None, None) == "text"
