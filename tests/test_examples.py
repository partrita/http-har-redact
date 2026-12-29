import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"
OUTPUTS = (
    "audit.txt",
    "audit.json",
    "audit-report.md",
    "audit_pii.txt",
    "redact-report.txt",
    "redact-report.md",
    "rules.txt",
    "sample.redacted.har",
    "sample.hashed.har",
)
TEXT_OUTPUTS = (
    "audit.txt",
    "audit.json",
    "audit-report.md",
    "audit_pii.txt",
    "redact-report.txt",
    "redact-report.md",
    "rules.txt",
)
DUMMY_SECRETS = [
    "DUMMY_API_KEY_0000",
    "DUMMY_BEARER_TOKEN_12345",
    "DUMMY_SESSION_ABC123",
    "DUMMY_BASIC_CREDENTIALS_9F8E7D",
    "DUMMY_CSRF_TOKEN_ABC",
    "DUMMY_PASSWORD_123",
    "DUMMY_CLIENT_SECRET_456",
    "DUMMY_REFRESH_COOKIE_321",
    "DUMMY_ACCESS_TOKEN_0001",
    "DUMMY_REFRESH_TOKEN_0002",
    "DUMMY_URL_PASSWORD",
    "DUMMY_X_API_KEY_9999",
    "DUMMY_PASSWORD_456",
    "DUMMY_CSRF_TOKEN_777",
    "DUMMY_ANALYTICS_SESSION_001",
    "DUMMY_ANALYTICS_AID",
    "DUMMY_FRAGMENT_TOKEN_888",
    "DUMMY_SESSION_TOKEN_555",
]
DUMMY_EMAILS = ["demo@example.com", "demo.user@example.com", "ops@example.com"]
DUMMY_IPS = ["203.0.113.7", "203.0.113.10", "203.0.113.20", "203.0.113.30"]


def _run_demo(tmp_path: Path) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["HTTP_HAR_REDACT_DEMO_OUT"] = str(tmp_path)
    env["HTTP_HAR_REDACT_BIN"] = f"{sys.executable} -m http_har_redact"
    env["PYTHON"] = sys.executable
    env["PYTHONPATH"] = str(ROOT / "src")
    return subprocess.run(
        ["bash", str(EXAMPLES / "run_demo.sh")],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_run_demo_reproduces_committed_examples(tmp_path):
    result = _run_demo(tmp_path)
    assert result.returncode == 0, result.stderr
    assert "examples regenerated" in result.stdout
    for name in OUTPUTS:
        fresh = (tmp_path / name).read_text(encoding="utf-8")
        committed = (EXAMPLES / name).read_text(encoding="utf-8")
        assert fresh == committed, f"{name} is stale — rerun examples/run_demo.sh"


def test_committed_outputs_do_not_leak_machine_paths():
    for name in OUTPUTS:
        text = (EXAMPLES / name).read_text(encoding="utf-8")
        assert "/tmp" not in text, f"{name} leaks a temp path"
        assert str(ROOT) not in text, f"{name} leaks the repository path"
        assert "/workspace" not in text, f"{name} leaks the workspace path"


def test_committed_reports_leak_no_secrets_or_pii():
    for name in TEXT_OUTPUTS:
        text = (EXAMPLES / name).read_text(encoding="utf-8")
        for secret in DUMMY_SECRETS + DUMMY_EMAILS + DUMMY_IPS:
            assert secret not in text, f"{name} leaks {secret}"


def test_committed_har_outputs_leak_no_secrets():
    redacted = (EXAMPLES / "sample.redacted.har").read_text(encoding="utf-8")
    hashed = (EXAMPLES / "sample.hashed.har").read_text(encoding="utf-8")
    for secret in DUMMY_SECRETS:
        assert secret not in redacted, f"sample.redacted.har leaks {secret}"
        assert secret not in hashed, f"sample.hashed.har leaks {secret}"
    for email in DUMMY_EMAILS:
        assert email not in hashed, f"sample.hashed.har leaks {email}"
    for ip in DUMMY_IPS:
        assert ip not in hashed, f"sample.hashed.har leaks {ip}"


def test_committed_audit_json():
    payload = json.loads((EXAMPLES / "audit.json").read_text(encoding="utf-8"))
    assert payload["tool"] == "http-har-redact"
    assert payload["version"] == "0.1.0"
    assert payload["input"] == "examples/sample.har"
    assert payload["entries_total"] == 6
    assert payload["entries_scanned"] == 6
    assert payload["entries_dropped"] == 0
    assert payload["entries_affected"] == 6
    assert payload["total_findings"] == 27
    assert payload["by_kind"] == {
        "query": 5,
        "auth": 2,
        "cookie": 8,
        "csrf": 1,
        "body": 8,
        "url-password": 1,
        "api-key": 1,
        "session": 1,
    }
    assert len(payload["findings"]) == 26
    assert payload["findings"][0]["location"] == "url.query[api_key]"
    assert payload["findings"][0]["host"] == "api.example.com"
    assert payload["findings"][0]["path"] == "/v1/users"
    assert payload["dropped_entries"] == []


def test_committed_audit_text_and_markdown():
    text = (EXAMPLES / "audit.txt").read_text(encoding="utf-8")
    assert "Findings: 27 sensitive item(s) — no secret values are shown" in text
    assert "url.query[api_key]" in text
    md = (EXAMPLES / "audit-report.md").read_text(encoding="utf-8")
    assert md.startswith("# http-har-redact audit report")
    assert "**Sensitive findings:** 27 — locations only, no secret values are printed" in md


def test_committed_audit_pii():
    text = (EXAMPLES / "audit_pii.txt").read_text(encoding="utf-8")
    assert "Findings: 34 sensitive item(s)" in text
    assert "email" in text and "ip" in text
    assert "X-Forwarded-For" in text and "serverIPAddress" in text


def test_committed_redacted_har():
    har = json.loads((EXAMPLES / "sample.redacted.har").read_text(encoding="utf-8"))
    entries = har["log"]["entries"]
    assert len(entries) == 6
    e0 = entries[0]
    assert e0["request"]["url"] == "https://api.example.com/v1/users?api_key=[REDACTED]&page=2"
    assert e0["request"]["headers"][1]["value"] == "Bearer [REDACTED]"
    assert e0["request"]["headers"][2]["value"] == "session=[REDACTED]; theme=[REDACTED]"
    assert e0["request"]["cookies"][0]["value"] == "[REDACTED]"
    assert e0["request"]["queryString"][0]["value"] == "[REDACTED]"
    assert e0["response"]["headers"][1]["value"] == "session=[REDACTED]; Path=/; HttpOnly; Secure"
    assert e0["response"]["content"]["text"] == '[{"id":1,"name":"Demo User","email":"demo.user@example.com"}]'
    e1 = entries[1]
    assert json.loads(e1["request"]["postData"]["text"]) == {
        "grant_type": "password",
        "username": "demo@example.com",
        "password": "[REDACTED]",
        "client_secret": "[REDACTED]",
    }
    assert json.loads(e1["response"]["content"]["text"]) == {
        "access_token": "[REDACTED]",
        "refresh_token": "[REDACTED]",
        "token_type": "Bearer",
        "expires_in": 3600,
    }
    assert entries[2]["request"]["url"] == "https://demo:[REDACTED]@internal.example.com/status?debug=1"
    assert entries[2]["request"]["headers"][1]["value"] == "[REDACTED]"
    assert entries[3]["request"]["postData"]["text"] == "name=Demo+User&password=%5BREDACTED%5D&csrf_token=%5BREDACTED%5D"
    assert entries[3]["request"]["postData"]["params"][1]["value"] == "[REDACTED]"
    assert entries[4]["request"]["url"] == "https://analytics.example.com/collect?uid=42&session_id=[REDACTED]"
    assert entries[5]["request"]["url"] == "https://app.example.com/callback#access_token=[REDACTED]&token_type=Bearer&expires_in=3600"


def test_committed_hashed_har():
    har = json.loads((EXAMPLES / "sample.hashed.har").read_text(encoding="utf-8"))
    entries = har["log"]["entries"]
    assert len(entries) == 5  # analytics.example.com entry dropped
    assert all("analytics.example.com" not in e["request"]["url"] for e in entries)
    e0 = entries[0]
    url_tag = re.search(r"api_key=(\[REDACTED:query%23([0-9a-f]{6})\])", e0["request"]["url"])
    assert url_tag is not None
    assert e0["request"]["queryString"][0]["value"] == f"[REDACTED:query#{url_tag.group(2)}]"
    assert e0["request"]["headers"][1]["value"].startswith("Bearer [REDACTED:auth#")
    session_tag = re.search(r"session=(\[REDACTED:cookie#([0-9a-f]{6})\])", e0["request"]["headers"][2]["value"])
    assert session_tag is not None
    assert e0["request"]["cookies"][0]["value"] == f"[REDACTED:cookie#{session_tag.group(2)}]"
    assert e0["response"]["headers"][1]["value"] == f"session=[REDACTED:cookie#{session_tag.group(2)}]; Path=/; HttpOnly; Secure"
    assert e0["response"]["cookies"][0]["value"] == f"[REDACTED:cookie#{session_tag.group(2)}]"
    assert e0["serverIPAddress"].startswith("[REDACTED:ip#")
    assert e0["response"]["content"] == {"size": 0, "mimeType": "application/json", "_stripped": True}
    e1 = entries[1]
    body = json.loads(e1["request"]["postData"]["text"])
    assert body["username"].startswith("[REDACTED:email#")
    assert body["password"].startswith("[REDACTED:body#")
    assert body["client_secret"].startswith("[REDACTED:body#")
    assert e1["response"]["content"]["_stripped"] is True
    e2 = entries[2]
    assert e2["request"]["headers"][2]["value"].startswith("[REDACTED:ip#")
    e3 = entries[3]
    pass_tag = re.search(r"password=%5BREDACTED%3Abody%23([0-9a-f]{6})%5D", e3["request"]["postData"]["text"])
    assert pass_tag is not None
    assert e3["request"]["postData"]["params"][1]["value"] == f"[REDACTED:body#{pass_tag.group(1)}]"
    # every <=64-char body placeholder uses the tag shape
    for entry in entries:
        for header in entry["request"]["headers"]:
            assert "DUMMY_" not in header["value"]


def test_committed_redact_reports():
    text = (EXAMPLES / "redact-report.txt").read_text(encoding="utf-8")
    assert "Redacted: 27 sensitive item(s) in 6 entries" in text
    assert "Stripped: 0 response body(ies)" in text
    md = (EXAMPLES / "redact-report.md").read_text(encoding="utf-8")
    assert "**Mode:** `hash`" in md
    assert "**Entries:** 6 total · 5 out · 1 dropped · 5 affected" in md
    assert "**Stripped bodies:** 4" in md
    assert "## Dropped entries" in md
    assert "| 4 | GET | analytics.example.com | `/collect` |" in md


def test_committed_rules():
    text = (EXAMPLES / "rules.txt").read_text(encoding="utf-8")
    assert "sensitive-field catalog" in text
    assert "authorization" in text and "x-api-key" in text and "[REDACTED:<kind>#<hex6>]" in text
