import base64
import copy
import hashlib
import json
import re

from fixtures import RAW_EMAILS, RAW_IPS, RAW_SECRETS, rich_har
from helpers import find_entry, hdrs, make_entry, make_har

from http_har_redact.engine import process_har, url_label
from http_har_redact.rules import Policy

TAG_RE = re.compile(r"^\[REDACTED:[a-z0-9-]+#[0-9a-f]{6}\]$")


def test_audit_findings_for_rich_har():
    har = rich_har()
    result = process_har(har, Policy(), apply=False)
    assert result.entries_total == 6
    assert result.entries_scanned == 6
    assert len(result.dropped) == 0
    assert len(result.findings) == 26
    assert result.total_findings == 27
    assert result.entries_affected == 6
    assert result.by_kind() == {
        "query": 5,
        "auth": 2,
        "cookie": 8,
        "csrf": 1,
        "body": 8,
        "url-password": 1,
        "api-key": 1,
        "session": 1,
    }
    locs = [(f.entry, f.phase, f.location, f.kind, f.count) for f in result.findings]
    assert locs[0] == (0, "request", "url.query[api_key]", "query", 1)
    assert (0, "request", "headers[Cookie]", "cookie", 2) in locs
    assert (0, "response", "headers[Set-Cookie]", "cookie", 1) in locs
    assert (1, "request", "postData.text.password", "body", 1) in locs
    assert (1, "response", "content.text.access_token", "body", 1) in locs
    assert (1, "response", "content.text.refresh_token", "body", 1) in locs
    assert (2, "request", "url.userinfo", "url-password", 1) in locs
    assert (3, "request", "postData.params[password]", "body", 1) in locs
    assert (3, "request", "postData.text.password", "body", 1) in locs
    assert (4, "request", "url.query[session_id]", "query", 1) in locs
    assert (5, "request", "url.fragment[access_token]", "query", 1) in locs
    assert (5, "request", "headers[X-Session-Token]", "session", 1) in locs
    # token_type and non-sensitive fields are never findings
    assert all("token_type" not in f.location for f in result.findings)
    assert all("username" not in f.location for f in result.findings)


def test_audit_does_not_mutate_har():
    har = rich_har()
    before = copy.deepcopy(har)
    process_har(har, Policy(), apply=False)
    assert har == before
    process_har(har, Policy(redact_emails=True, redact_ips=True, strip_response_body=True), apply=False)
    assert har == before


def test_audit_findings_carry_no_raw_values():
    result = process_har(rich_har(), Policy(redact_emails=True, redact_ips=True), apply=False)
    blob = json.dumps([f.to_dict() for f in result.findings]) + "".join(repr(f) for f in result.findings)
    for secret in RAW_SECRETS + RAW_EMAILS + RAW_IPS:
        assert secret not in blob
    # dropped/host labels never include userinfo or query
    labels = {f.host for f in result.findings} | {f.path for f in result.findings}
    for label in labels:
        assert "RAW_" not in label
        assert "@" not in label
        assert "?" not in label


def test_redact_removes_every_secret_and_keeps_structure():
    har = rich_har()
    result = process_har(har, Policy(), apply=True)
    assert result.total_findings == 27
    assert result.entries_out == 6
    assert len(har["log"]["entries"]) == 6
    assert har["log"]["version"] == "1.2"
    blob = json.dumps(har, ensure_ascii=False)
    for secret in RAW_SECRETS:
        assert secret not in blob, f"leaked {secret}"
    e0 = find_entry(har, 0)
    assert e0["request"]["url"] == "https://api.example.com/v1/users?api_key=[REDACTED]&page=2"
    assert e0["request"]["headers"][1]["value"] == "Bearer [REDACTED]"
    assert e0["request"]["headers"][2]["value"] == "session=[REDACTED]; theme=[REDACTED]"
    assert e0["request"]["cookies"] == [{"name": "session", "value": "[REDACTED]"}, {"name": "theme", "value": "[REDACTED]"}]
    assert e0["request"]["queryString"][0]["value"] == "[REDACTED]"
    assert e0["request"]["queryString"][1]["value"] == "2"
    assert e0["response"]["headers"][1]["value"] == "session=[REDACTED]; Path=/; HttpOnly"
    # JSON bodies: token_type & expires_in preserved
    e1 = find_entry(har, 1)
    body = json.loads(e1["response"]["content"]["text"])
    assert body == {
        "access_token": "[REDACTED]",
        "refresh_token": "[REDACTED]",
        "token_type": "Bearer",
        "expires_in": 3600,
    }
    req_body = json.loads(e1["request"]["postData"]["text"])
    assert req_body["password"] == "[REDACTED]"
    assert req_body["client_secret"] == "[REDACTED]"
    assert req_body["username"] == "login@example.com"  # PII off by default
    assert req_body["grant_type"] if "grant_type" in req_body else True
    e2 = find_entry(har, 2)
    assert e2["request"]["url"] == "https://demo:[REDACTED]@internal.example.com/status?debug=1"
    assert e2["request"]["headers"][1]["value"] == "[REDACTED]"
    e3 = find_entry(har, 3)
    assert e3["request"]["postData"]["params"][1]["value"] == "[REDACTED]"
    assert e3["request"]["postData"]["text"] == "name=Demo+User&password=%5BREDACTED%5D&csrf_token=%5BREDACTED%5D"
    e5 = find_entry(har, 5)
    assert e5["request"]["url"] == "https://app.example.com/cb#access_token=[REDACTED]&token_type=Bearer"


def test_redact_is_idempotent_and_second_audit_is_clean():
    har = rich_har()
    first = process_har(har, Policy(), apply=True)
    snapshot = copy.deepcopy(har)
    second = process_har(har, Policy(), apply=True)
    assert first.total_findings == 27
    assert second.total_findings == 0
    assert second.findings == []
    assert har == snapshot
    audit = process_har(har, Policy(), apply=False)
    assert audit.total_findings == 0


def test_hash_mode_correlation_across_locations():
    har = rich_har()
    policy = Policy(mode="hash")
    result = process_har(har, policy, apply=True)
    assert result.total_findings == 27
    e0 = find_entry(har, 0)
    hex_session = hashlib.sha256(b"RAW_SESSION_1").hexdigest()[:6]
    assert e0["request"]["headers"][2]["value"] == f"session=[REDACTED:cookie#{hex_session}]; theme=[REDACTED:cookie#{hashlib.sha256(b'dark').hexdigest()[:6]}]"
    assert e0["request"]["cookies"][0]["value"] == f"[REDACTED:cookie#{hex_session}]"
    assert e0["response"]["headers"][1]["value"] == f"session=[REDACTED:cookie#{hex_session}]; Path=/; HttpOnly"
    assert e0["response"]["cookies"][0]["value"] == f"[REDACTED:cookie#{hex_session}]"

    hex_api_key = hashlib.sha256(b"RAW_API_KEY_1").hexdigest()[:6]
    assert e0["request"]["url"].endswith(f"?api_key=[REDACTED:query%23{hex_api_key}]&page=2")
    assert e0["request"]["queryString"][0]["value"] == f"[REDACTED:query#{hex_api_key}]"

    e3 = find_entry(har, 3)
    hex_form_pass = hashlib.sha256(b"RAW_FORM_PASS_1").hexdigest()[:6]
    assert e3["request"]["postData"]["params"][1]["value"] == f"[REDACTED:body#{hex_form_pass}]"
    assert e3["request"]["postData"]["text"] == (
        f"name=Demo+User&password=%5BREDACTED%3Abody%23{hex_form_pass}%5D&csrf_token="
        f"%5BREDACTED%3Abody%23{hashlib.sha256(b'RAW_FORM_CSRF_1').hexdigest()[:6]}%5D"
    )
    e5 = find_entry(har, 5)
    assert e5["request"]["url"].endswith(f"#access_token=[REDACTED:query%23{hashlib.sha256(b'RAW_FRAGMENT_1').hexdigest()[:6]}]&token_type=Bearer")
    # every placeholder looks like a tag
    for entry in har["log"]["entries"]:
        value = entry["request"]["headers"][0]
        assert isinstance(value["value"], str)
    tag_values = [
        find_entry(har, 0)["request"]["headers"][1]["value"].split(" ")[1],
        find_entry(har, 0)["request"]["headers"][2]["value"].split("; ")[0].split("=")[1],
    ]
    assert all(TAG_RE.match(v) for v in tag_values)


def test_keep_header_exempts_header_but_not_cookies_array():
    har = rich_har()
    policy = Policy(keep_headers=frozenset({"cookie"}))
    result = process_har(har, policy, apply=True)
    e0 = find_entry(har, 0)
    assert e0["request"]["headers"][2]["value"] == "session=RAW_SESSION_1; theme=dark"
    assert e0["request"]["cookies"][0]["value"] == "[REDACTED]"
    assert not any(f.location == "headers[Cookie]" for f in result.findings)
    # e4's analytics Cookie header is kept too -> its secret remains
    assert find_entry(har, 4)["request"]["headers"][0]["value"] == "aid=RAW_ANALYTICS_AID"
    assert result.total_findings == 27 - 3


def test_keep_header_wins_over_redact_header():
    har = make_har(make_entry("https://x.example.com/", req_headers=hdrs(("X-Custom", "value"))))
    keep = Policy(keep_headers=frozenset({"x-custom"}), extra_headers=frozenset({"x-custom"}))
    assert process_har(har, keep, apply=False).total_findings == 0
    har2 = make_har(make_entry("https://x.example.com/", req_headers=hdrs(("X-Custom", "value"))))
    custom = Policy(extra_headers=frozenset({"x-custom"}))
    result = process_har(har2, custom, apply=True)
    assert result.total_findings == 1
    assert result.findings[0].kind == "header"
    assert find_entry(har2, 0)["request"]["headers"][0]["value"] == "[REDACTED]"


def test_custom_query_and_body_keys():
    har = make_har(
        make_entry(
            "https://x.example.com/?coupon=SAVE50&page=1",
            method="POST",
            post={"mimeType": "application/json", "text": '{"pin":"1234","name":"Demo"}'},
        )
    )
    policy = Policy(extra_query_keys=frozenset({"coupon"}), extra_body_keys=frozenset({"pin"}))
    result = process_har(har, policy, apply=True)
    assert [(f.location, f.kind) for f in result.findings] == [("url.query[coupon]", "query"), ("postData.text.pin", "body")]
    e = find_entry(har, 0)
    assert e["request"]["url"] == "https://x.example.com/?coupon=[REDACTED]&page=1"
    assert json.loads(e["request"]["postData"]["text"]) == {"pin": "[REDACTED]", "name": "Demo"}


def test_strip_response_body():
    har = rich_har()
    result = process_har(har, Policy(strip_response_body=True), apply=True)
    assert result.stripped_bodies == 4  # entries 0, 1, 2, 5 have non-empty bodies
    for index in (0, 1, 2, 5):
        content = find_entry(har, index)["response"]["content"]
        assert "text" not in content
        assert "encoding" not in content
        assert content["size"] == 0
        assert content["_stripped"] is True
        assert content["mimeType"]  # other fields kept
    for index in (3, 4):
        assert "text" in find_entry(har, index)["response"]["content"]
    assert RAW_EMAILS[0] not in json.dumps(har)
    assert "content.text.access_token" not in {f.location for f in result.findings}
    # audit with the same policy still reports response-body findings
    audit_har = rich_har()
    audit = process_har(audit_har, Policy(strip_response_body=True), apply=False)
    assert "content.text.access_token" in {f.location for f in audit.findings}
    assert audit.stripped_bodies == 0


def test_drop_host():
    har = rich_har()
    result = process_har(har, Policy(drop_hosts=("analytics.example.com",)), apply=True)
    assert [d.entry for d in result.dropped] == [4]
    assert result.entries_total == 6
    assert result.entries_scanned == 5
    assert result.entries_out == 5
    assert len(har["log"]["entries"]) == 5
    blob = json.dumps(har)
    assert "RAW_ANALYTICS" not in blob
    assert "analytics.example.com" not in blob
    assert not any(f.entry == 4 for f in result.findings)
    # findings keep the original input indices (entry 5 is still #5)
    assert any(f.entry == 5 for f in result.findings)

    # subdomain and glob patterns
    har2 = rich_har()
    r2 = process_har(har2, Policy(drop_hosts=("internal.example.com", "*.example.com")), apply=True)
    # *.example.com matches api / auth / forms / analytics / app but not the apex; internal matches e2
    assert [d.entry for d in r2.dropped] == [0, 1, 2, 3, 4, 5]
    assert har2["log"]["entries"] == [] and r2.entries_out == 0

    har3 = rich_har()
    r3 = process_har(har3, Policy(drop_hosts=("example.com",)), apply=False)
    assert len(r3.dropped) == 6 and r3.total_findings == 0
    assert len(har3["log"]["entries"]) == 6  # audit never removes entries


def test_drop_host_audit_reports_dropped_entries():
    har = rich_har()
    result = process_har(har, Policy(drop_hosts=("analytics.example.com",)), apply=False)
    assert [(d.entry, d.method, d.host, d.path) for d in result.dropped] == [(4, "GET", "analytics.example.com", "/collect")]
    assert all(f.entry != 4 for f in result.findings)


def test_response_cookies_and_base64_body():
    payload = json.dumps({"password": "RAW_B64_PASS", "keep": 1})
    encoded = base64.b64encode(payload.encode("utf-8")).decode("ascii")
    entry = make_entry(
        "https://x.example.com/login",
        method="POST",
        req_cookies=[{"name": "sid", "value": "RAW_SID"}],
        res_cookies=[{"name": "sid2", "value": "RAW_SID2"}],
        res_headers=hdrs(("Set-Cookie", "sid3=RAW_SID3; Path=/; Secure; HttpOnly")),
        content={"size": len(payload), "mimeType": "application/json", "encoding": "base64", "text": encoded},
    )
    har = make_har(entry)
    result = process_har(har, Policy(), apply=True)
    assert result.total_findings == 4
    e = find_entry(har, 0)
    assert e["request"]["cookies"][0]["value"] == "[REDACTED]"
    assert e["response"]["cookies"][0]["value"] == "[REDACTED]"
    assert e["response"]["headers"][0]["value"] == "sid3=[REDACTED]; Path=/; Secure; HttpOnly"
    decoded = json.loads(base64.b64decode(e["response"]["content"]["text"]).decode("utf-8"))
    assert decoded == {"password": "[REDACTED]", "keep": 1}
    assert e["response"]["content"]["encoding"] == "base64"
    assert "content.text.password" in {f.location for f in result.findings}


def test_non_text_base64_body_untouched():
    encoded = base64.b64encode(b"\x89PNG token=RAW_PNG token").decode("ascii")
    entry = make_entry(
        "https://x.example.com/logo.png",
        content={"size": 24, "mimeType": "image/png", "encoding": "base64", "text": encoded},
    )
    har = make_har(entry)
    result = process_har(har, Policy(), apply=True)
    assert result.findings == []
    assert find_entry(har, 0)["response"]["content"]["text"] == encoded


def test_redact_ips_masks_server_ip_and_headers_and_urls():
    har = rich_har()
    policy = Policy(redact_ips=True)
    result = process_har(har, policy, apply=True)
    ip_findings = [f for f in result.findings if f.kind == "ip"]
    assert {(f.entry, f.phase, f.location) for f in ip_findings} == {
        (0, "entry", "serverIPAddress"),
        (1, "entry", "serverIPAddress"),
        (4, "entry", "serverIPAddress"),
        (2, "request", "headers[X-Forwarded-For]"),
    }
    blob = json.dumps(har)
    for ip in RAW_IPS:
        assert ip not in blob
    assert find_entry(har, 0)["serverIPAddress"] == "[REDACTED]"
    assert find_entry(har, 2)["request"]["headers"][2]["value"] == "[REDACTED]"
    # entry without serverIPAddress is untouched
    assert "serverIPAddress" not in find_entry(har, 2)


def test_redact_emails_masks_headers_urls_bodies():
    entry = make_entry(
        "https://x.example.com/users/demo@example.com?contact=ops@example.com",
        req_headers=hdrs(("X-Contact", "help@example.com"), ("Accept", "application/json")),
        method="POST",
        post={"mimeType": "application/json", "text": '{"email":"login@example.com","keep":"ok"}'},
        content={"size": 35, "mimeType": "text/plain", "text": "mail support@example.com now"},
    )
    har = make_har(entry)
    result = process_har(har, Policy(redact_emails=True), apply=True)
    e = find_entry(har, 0)
    assert e["request"]["url"] == "https://x.example.com/users/[REDACTED]?contact=[REDACTED]"
    assert e["request"]["headers"][0]["value"] == "[REDACTED]"
    assert json.loads(e["request"]["postData"]["text"]) == {"email": "[REDACTED]", "keep": "ok"}
    assert e["response"]["content"]["text"] == "mail [REDACTED] now"
    assert result.by_kind() == {"email": 5}
    assert {(f.phase, f.location) for f in result.findings} == {
        ("request", "url"),
        ("request", "headers[X-Contact]"),
        ("request", "postData.text.email"),
        ("response", "content.text"),
    }


def test_pii_disabled_leaves_emails_and_ips():
    har = rich_har()
    result = process_har(har, Policy(), apply=True)
    blob = json.dumps(har)
    assert RAW_EMAILS[0] in blob  # response JSON email untouched
    assert "198.51.100.10" in blob  # serverIPAddress untouched
    assert all(f.kind not in ("email", "ip") for f in result.findings)


def test_kept_header_still_gets_pii_masking():
    entry = make_entry(
        "https://x.example.com/",
        req_headers=hdrs(("X-Contact", "help@example.com")),
    )
    har = make_har(entry)
    policy = Policy(extra_headers=frozenset({"x-contact"}), keep_headers=frozenset({"x-contact"}), redact_emails=True)
    result = process_har(har, policy, apply=True)
    assert find_entry(har, 0)["request"]["headers"][0]["value"] == "[REDACTED]"
    assert [(f.location, f.kind) for f in result.findings] == [("headers[X-Contact]", "email")]


def test_findings_aggregate_duplicate_locations():
    entry = make_entry(
        "https://x.example.com/?token=A&token=B",
        query=[{"name": "token", "value": "A"}, {"name": "token", "value": "B"}],
    )
    har = make_har(entry)
    result = process_har(har, Policy(), apply=False)
    # url.query[token] occurs twice in the URL string, queryString[token] twice in the array
    by_loc = {(f.location, f.kind): f.count for f in result.findings}
    assert by_loc == {("url.query[token]", "query"): 2, ("queryString[token]", "query"): 2}


def test_json_array_root_pii_location():
    entry = make_entry(
        "https://api.example.com/users",
        content={"size": 42, "mimeType": "application/json", "text": '[{"id":1,"email":"user@example.com"}]'},
    )
    har = make_har(entry)
    result = process_har(har, Policy(redact_emails=True), apply=True)
    assert [(f.location, f.kind) for f in result.findings] == [("content.text[0].email", "email")]
    assert json.loads(find_entry(har, 0)["response"]["content"]["text"]) == [{"id": 1, "email": "[REDACTED]"}]


def test_malformed_entries_do_not_crash():
    bad_entry = {
        "startedDateTime": "2026-12-30T09:00:00.000Z",
        "time": 1,
        "request": {
            "method": 123,
            "url": 456,
            "headers": "not-a-list",
            "cookies": {"a": 1},
            "queryString": [{"name": None, "value": "x"}, "str", {"name": "token", "value": 5}],
            "postData": {"text": 5, "params": "nope", "mimeType": 5},
        },
        "response": {"headers": [None, {"name": 5, "value": "x"}, {"name": "Set-Cookie", "value": 7}], "cookies": 5, "content": "bad"},
        "serverIPAddress": 123,
    }
    entry2 = {"request": {"method": "GET", "url": "http://[::1/path?token=RAW_BAD_URL"}}
    entry3 = make_entry(
        "https://x.example.com/",
        req_headers=[{"name": "Cookie", "value": 5}, {"value": "no-name"}, {"name": "Cookie"}],
        content={"mimeType": "application/json", "text": "not json at all"},
        post={"mimeType": "application/json", "text": "{broken"},
    )
    har = make_har(bad_entry, entry2, entry3)
    for policy in (Policy(), Policy(redact_emails=True, redact_ips=True, strip_response_body=True)):
        copy_har = copy.deepcopy(har)
        result = process_har(copy_har, policy, apply=True)
        assert result.entries_total == 3
    result = process_har(copy.deepcopy(har), Policy(), apply=False)
    # only entry2's URL token is discoverable
    assert [(f.entry, f.location) for f in result.findings] == [(1, "url.query[token]")]


def test_url_label_sanitises():
    assert url_label("https://api.example.com/v1/users?token=x#frag") == ("api.example.com", "/v1/users")
    assert url_label("https://demo:pass@internal.example.com:8443/status") == ("internal.example.com:8443", "/status")
    assert url_label("https://203.0.113.7/health") == ("[REDACTED]", "/health")
    assert url_label("https://x.example.com/users/demo@example.com") == ("x.example.com", "/users/[REDACTED]")
    assert url_label("http://[::1/broken") == ("", "")
    assert url_label("https://x.example.com") == ("x.example.com", "/")


def test_entries_without_response_and_empty_har():
    entry = {"request": {"method": "GET", "url": "https://x.example.com/?token=ABC", "headers": []}}
    har = {"log": {"version": "1.2", "entries": [entry]}}
    result = process_har(har, Policy(), apply=True)
    assert result.total_findings == 1
    assert har["log"]["entries"][0]["request"]["url"] == "https://x.example.com/?token=[REDACTED]"
    empty = process_har({"log": {"entries": []}}, Policy(), apply=True)
    assert empty.findings == [] and empty.entries_total == 0 and empty.entries_out == 0


def test_redact_with_pii_and_hash_is_idempotent():
    har = rich_har()
    policy = Policy(mode="hash", strip_response_body=True, drop_hosts=("analytics.example.com",), redact_emails=True, redact_ips=True)
    first = process_har(har, policy, apply=True)
    assert first.total_findings > 0
    snapshot = copy.deepcopy(har)
    second = process_har(har, policy, apply=True)
    assert second.total_findings == 0
    assert har == snapshot
    assert process_har(har, policy, apply=False).total_findings == 0
    blob = json.dumps(har)
    for secret in RAW_SECRETS + RAW_EMAILS + RAW_IPS:
        assert secret not in blob
