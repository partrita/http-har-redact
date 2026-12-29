import base64
import hashlib
import json
import re

from http_har_redact.masker import (
    REDACTED,
    is_text_like_mime,
    mask_body_text,
    mask_body_text_base64,
    mask_cookie_header,
    mask_header,
    mask_pii_text,
    mask_url,
    mask_value,
)
from http_har_redact.rules import Policy

HASH_TAG = re.compile(r"^\[REDACTED:[a-z0-9-]+#[0-9a-f]{6}\]$")


def test_mask_value_redact():
    assert mask_value("anything", "query", "redact") == REDACTED


def test_mask_value_hash_is_deterministic_and_value_based():
    tag = mask_value("DUMMY_SECRET", "query", "hash")
    assert HASH_TAG.match(tag)
    expected = hashlib.sha256(b"DUMMY_SECRET").hexdigest()[:6]
    assert tag == f"[REDACTED:query#{expected}]"
    assert mask_value("DUMMY_SECRET", "query", "hash") == tag
    # the hex suffix depends on the raw value only; the kind prefix differs by context
    other_kind = mask_value("DUMMY_SECRET", "body", "hash")
    assert other_kind == f"[REDACTED:body#{expected}]"
    assert mask_value("DUMMY_SECRET", "query", "hash") != mask_value("OTHER", "query", "hash")


def test_cookie_header_all_pairs_masked():
    value, count = mask_cookie_header("session=ABC; theme=dark", "cookie", "redact", set_cookie=False)
    assert value == "session=[REDACTED]; theme=[REDACTED]"
    assert count == 2


def test_set_cookie_only_first_pair_masked():
    value, count = mask_cookie_header(
        "session=ABC; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=3600", "cookie", "redact", set_cookie=True
    )
    assert value == "session=[REDACTED]; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=3600"
    assert count == 1


def test_cookie_header_edge_cases():
    assert mask_cookie_header("a=1; b=2; c=3", "cookie", "redact", set_cookie=False)[1] == 3
    assert mask_cookie_header("lonely", "cookie", "redact", set_cookie=False) == ("[REDACTED]", 1)
    assert mask_cookie_header("empty=", "cookie", "redact", set_cookie=False) == ("empty=", 0)
    assert mask_cookie_header("a=[REDACTED]; b=2", "cookie", "redact", set_cookie=False) == ("a=[REDACTED]; b=[REDACTED]", 1)
    assert mask_cookie_header("a=[REDACTED:query#abcdef]", "cookie", "redact", set_cookie=False)[1] == 0
    assert mask_cookie_header("a=1;   b=2", "cookie", "redact", set_cookie=False)[0] == "a=[REDACTED];   b=[REDACTED]"
    value, count = mask_cookie_header("s=ABC", "cookie", "hash", set_cookie=False)
    assert value == f"s=[REDACTED:cookie#{hashlib.sha256(b'ABC').hexdigest()[:6]}]"
    assert count == 1


def test_mask_header_authorization_preserves_scheme():
    out = mask_header("Authorization", "Bearer DUMMY_TOKEN", Policy())
    assert out is not None and out.value == "Bearer [REDACTED]" and out.kind == "auth" and out.count == 1
    out = mask_header("authorization", "Basic DUMMY_CREDS", Policy())
    assert out is not None and out.value == "Basic [REDACTED]"
    out = mask_header("Proxy-Authorization", "Digest username=demo, response=abc", Policy())
    assert out is not None and out.value == "Digest [REDACTED]"
    out = mask_header("Authorization", "bearer lower", Policy())
    assert out is not None and out.value == "bearer [REDACTED]"
    out = mask_header("Authorization", "DUMMY_RAW_TOKEN", Policy())
    assert out is not None and out.value == "[REDACTED]"


def test_mask_header_other_kinds():
    out = mask_header("Cookie", "a=1; b=2", Policy())
    assert out is not None and out.value == "a=[REDACTED]; b=[REDACTED]" and out.kind == "cookie" and out.count == 2
    out = mask_header("Set-Cookie", "s=1; Path=/", Policy())
    assert out is not None and out.value == "s=[REDACTED]; Path=/" and out.count == 1
    out = mask_header("X-API-Key", "DUMMY_KEY", Policy())
    assert out is not None and out.value == "[REDACTED]" and out.kind == "api-key"
    out = mask_header("X-CSRF-Token", "DUMMY_CSRF", Policy())
    assert out is not None and out.kind == "csrf"
    out = mask_header("X-Session-Token", "DUMMY_SESS", Policy())
    assert out is not None and out.kind == "session"
    out = mask_header("X-Hub-Signature-256", "sha256=abc", Policy())
    assert out is not None and out.kind == "header"


def test_mask_header_noop_cases():
    assert mask_header("Accept", "application/json", Policy()) is None
    assert mask_header("Authorization", "", Policy()) is None
    assert mask_header("Authorization", "Bearer [REDACTED]", Policy()) is None
    assert mask_header("Authorization", "Bearer [REDACTED:auth#abcdef]", Policy()) is None
    assert mask_header("X-API-Key", "[REDACTED]", Policy()) is None
    assert mask_header("Cookie", "a=[REDACTED]", Policy()) is None
    assert mask_header("Cookie", 123, Policy()) is None  # type: ignore[arg-type]
    assert mask_header("Cookie", "a=1", Policy(keep_headers=frozenset({"cookie"}))) is None
    out = mask_header("X-Custom", "secret-value", Policy(extra_headers=frozenset({"x-custom"})))
    assert out is not None and out.value == "[REDACTED]" and out.kind == "header"


def test_mask_url_query():
    url, findings = mask_url("https://api.example.com/v1/users?api_key=DUMMY_KEY&page=2", Policy())
    assert url == "https://api.example.com/v1/users?api_key=[REDACTED]&page=2"
    assert findings == [("url.query[api_key]", "query", 1)]


def test_mask_url_preserves_untouched_encoding_and_orders():
    url, findings = mask_url("https://x.example.com/s?q=a%20b&token=ABC&next=https%3A%2F%2Fy.example.com&empty=&flag", Policy())
    assert url == "https://x.example.com/s?q=a%20b&token=[REDACTED]&next=https%3A%2F%2Fy.example.com&empty=&flag"
    assert findings == [("url.query[token]", "query", 1)]


def test_mask_url_multiple_sensitive_and_encoded_names():
    url, findings = mask_url("https://x.example.com/?%61pi_key=A&API_KEY=B&password=C&page=1", Policy())
    assert url == "https://x.example.com/?%61pi_key=[REDACTED]&API_KEY=[REDACTED]&password=[REDACTED]&page=1"
    assert [f[0] for f in findings] == ["url.query[api_key]", "url.query[API_KEY]", "url.query[password]"]


def test_mask_url_fragment_oauth_params():
    url, findings = mask_url(
        "https://app.example.com/callback#access_token=DUMMY_FRAG&token_type=Bearer&expires_in=3600", Policy()
    )
    assert url == "https://app.example.com/callback#access_token=[REDACTED]&token_type=Bearer&expires_in=3600"
    assert findings == [("url.fragment[access_token]", "query", 1)]


def test_mask_url_fragment_not_params_untouched():
    for fragment in ("#section", "#!/route?a=b", "#/path?token=ABC"):
        url, findings = mask_url(f"https://app.example.com/{fragment}", Policy())
        assert url == f"https://app.example.com/{fragment}"
        assert findings == []


def test_mask_url_userinfo_password():
    url, findings = mask_url("https://demo:DUMMY_PASS@internal.example.com/status?debug=1", Policy())
    assert url == "https://demo:[REDACTED]@internal.example.com/status?debug=1"
    assert findings == [("url.userinfo", "url-password", 1)]
    # user without password, or already masked, is untouched
    assert mask_url("https://demo@internal.example.com/status", Policy()) == ("https://demo@internal.example.com/status", [])
    assert mask_url("https://demo:[REDACTED]@internal.example.com/status", Policy())[1] == []
    assert mask_url("https://demo:[REDACTED:url-password#abcdef]@h/p", Policy())[1] == []


def test_mask_url_hash_mode_encodes_hash_in_query():
    policy = Policy(mode="hash")
    url, findings = mask_url("https://x.example.com/?token=ABC", policy)
    hex6 = hashlib.sha256(b"ABC").hexdigest()[:6]
    assert url == f"https://x.example.com/?token=[REDACTED:query%23{hex6}]"
    assert findings == [("url.query[token]", "query", 1)]
    userinfo_url, _ = mask_url("https://u:PASS@h/p", policy)
    assert userinfo_url == f"https://u:[REDACTED:url-password#{hashlib.sha256(b'PASS').hexdigest()[:6]}]@h/p"


def test_mask_url_custom_query_key_and_no_params():
    policy = Policy(extra_query_keys=frozenset({"coupon"}))
    url, findings = mask_url("https://x.example.com/?coupon=SAVE50&page=1", policy)
    assert url == "https://x.example.com/?coupon=[REDACTED]&page=1"
    assert findings == [("url.query[coupon]", "query", 1)]
    assert mask_url("https://x.example.com/path", policy) == ("https://x.example.com/path", [])
    assert mask_url("", policy) == ("", [])
    assert mask_url("mailto:demo@example.com", policy) == ("mailto:demo@example.com", [])


def test_mask_url_already_masked_and_empty():
    url, findings = mask_url("https://x.example.com/?token=[REDACTED]&key=&page=1", Policy())
    assert url == "https://x.example.com/?token=[REDACTED]&key=&page=1"
    assert findings == []
    url, findings = mask_url("https://x.example.com/?token=[REDACTED:query%23abcdef]", Policy())
    assert url == "https://x.example.com/?token=[REDACTED:query%23abcdef]"
    assert findings == []


def test_mask_url_no_value_part():
    url, findings = mask_url("https://x.example.com/?token&page=1", Policy())
    assert url == "https://x.example.com/?token&page=1"
    assert findings == []


def test_form_body_masking():
    policy = Policy()
    outcome = mask_body_text("name=Demo+User&password=DUMMY_PASS&csrf_token=DUMMY_CSRF&tag=a%20b", "application/x-www-form-urlencoded", policy)
    assert outcome.parsed_as == "form"
    assert outcome.text == "name=Demo+User&password=%5BREDACTED%5D&csrf_token=%5BREDACTED%5D&tag=a%20b"
    assert [(f.path, f.kind, f.count) for f in outcome.findings] == [("password", "body", 1), ("csrf_token", "body", 1)]


def test_form_body_hash_uses_decoded_raw_value():
    policy = Policy(mode="hash")
    outcome = mask_body_text("a=x&secret=a%20b&token=a+b", "application/x-www-form-urlencoded", policy)
    hex_space = hashlib.sha256(b"a b").hexdigest()[:6]
    assert f"%5BREDACTED%3Abody%23{hex_space}%5D" in outcome.text
    # a%20b and a+b decode to the same raw value -> same tag
    assert outcome.text.count(f"body%23{hex_space}") == 2


def test_form_body_skips_masked_empty_and_malformed():
    outcome = mask_body_text("password=[REDACTED]&token=&lonely", "application/x-www-form-urlencoded", Policy())
    assert outcome.text == "password=[REDACTED]&token=&lonely"
    assert outcome.findings == ()


def test_form_detected_without_mime():
    outcome = mask_body_text("user=demo&token=ABC", "", Policy())
    assert outcome.parsed_as == "form"
    assert outcome.text == "user=demo&token=%5BREDACTED%5D"
    text_outcome = mask_body_text("hello = world", "", Policy())
    assert text_outcome.parsed_as == "text"
    assert text_outcome.text == "hello = world"


def test_json_body_masking_compact():
    raw = json.dumps(
        {"grant_type": "password", "username": "demo@example.com", "password": "P", "nested": {"access_token": "T", "token_type": "Bearer"}}
    )
    outcome = mask_body_text(raw, "application/json", Policy())
    assert outcome.parsed_as == "json"
    parsed = json.loads(outcome.text)
    assert parsed["grant_type"] == "password"
    assert parsed["username"] == "demo@example.com"
    assert parsed["password"] == "[REDACTED]"
    assert parsed["nested"]["access_token"] == "[REDACTED]"
    assert parsed["nested"]["token_type"] == "Bearer"
    assert [(f.path, f.kind) for f in outcome.findings] == [("password", "body"), ("nested.access_token", "body")]
    assert "\n" not in outcome.text


def test_json_body_arrays_and_scalars():
    raw = json.dumps({"users": [{"name": "a", "password": "P1"}, {"name": "b", "secret": 12345}], "ok": True})
    outcome = mask_body_text(raw, "application/json", Policy())
    parsed = json.loads(outcome.text)
    assert parsed["users"][0]["password"] == "[REDACTED]"
    assert parsed["users"][1]["secret"] == "[REDACTED]"
    assert parsed["ok"] is True
    assert [f.path for f in outcome.findings] == ["users[0].password", "users[1].secret"]


def test_json_body_sensitive_container_masked_whole():
    raw = json.dumps({"credentials": {"user": "a", "pass": "b"}, "empty_secret": {}, "null_token": None, "blank_password": ""})
    outcome = mask_body_text(raw, "application/json", Policy())
    parsed = json.loads(outcome.text)
    assert parsed["credentials"] == "[REDACTED]"
    assert parsed["empty_secret"] == {}
    assert parsed["null_token"] is None
    assert parsed["blank_password"] == ""
    assert [f.path for f in outcome.findings] == ["credentials"]
    hash_outcome = mask_body_text(json.dumps({"credentials": {"b": 1, "a": 2}}), "application/json", Policy(mode="hash"))
    expected_raw = json.dumps({"b": 1, "a": 2}, sort_keys=True, separators=(",", ":"))
    assert json.loads(hash_outcome.text)["credentials"] == f"[REDACTED:body#{hashlib.sha256(expected_raw.encode()).hexdigest()[:6]}]"


def test_json_body_already_masked_skipped():
    raw = json.dumps({"password": "[REDACTED]", "token": "[REDACTED:body#abcdef]"})
    outcome = mask_body_text(raw, "application/json", Policy())
    assert outcome.findings == ()
    assert json.loads(outcome.text) == json.loads(raw)


def test_json_body_pretty_printed_keeps_indent_and_newline():
    raw = json.dumps({"password": "P", "keep": 1}, indent=2) + "\n"
    outcome = mask_body_text(raw, "application/json", Policy())
    assert outcome.text.endswith("\n")
    assert "\n  \"password\": \"[REDACTED]\"," in outcome.text
    assert json.loads(outcome.text)["keep"] == 1


def test_json_body_detected_from_text_without_json_mime():
    outcome = mask_body_text('{"token": "T"}', "", Policy())
    assert outcome.parsed_as == "json"
    assert json.loads(outcome.text)["token"] == "[REDACTED]"


def test_json_body_custom_body_key():
    policy = Policy(extra_body_keys=frozenset({"pin"}))
    outcome = mask_body_text('{"pin":"1234","other":"x"}', "application/json", policy)
    assert json.loads(outcome.text) == {"pin": "[REDACTED]", "other": "x"}
    assert [f.path for f in outcome.findings] == ["pin"]


def test_json_body_pii_email_and_ip():
    policy = Policy(redact_emails=True, redact_ips=True)
    raw = json.dumps({"email": "demo@example.com", "owner": {"contact": "ops@example.com"}, "ip": "203.0.113.7", "version": "1.2.3.4"})
    outcome = mask_body_text(raw, "application/json", policy)
    parsed = json.loads(outcome.text)
    assert parsed["email"] == "[REDACTED]"
    assert parsed["owner"]["contact"] == "[REDACTED]"
    assert parsed["ip"] == "[REDACTED]"
    assert parsed["version"] == "[REDACTED]"
    assert {(f.path, f.kind) for f in outcome.findings} == {("email", "email"), ("owner.contact", "email"), ("ip", "ip"), ("version", "ip")}


def test_pii_off_by_default():
    raw = json.dumps({"email": "demo@example.com", "ip": "203.0.113.7"})
    outcome = mask_body_text(raw, "application/json", Policy())
    assert outcome.findings == ()
    assert json.loads(outcome.text) == {"email": "demo@example.com", "ip": "203.0.113.7"}


def test_form_body_pii_applied_after_key_masking():
    policy = Policy(redact_emails=True)
    outcome = mask_body_text("email=demo%40example.com&token=ABC", "application/x-www-form-urlencoded", policy)
    assert "token=%5BREDACTED%5D" in outcome.text
    assert "demo%40example.com" not in outcome.text
    assert [(f.path, f.kind) for f in outcome.findings] == [("email", "email"), ("token", "body")]


def test_mask_pii_text_emails_and_ips():
    policy = Policy(redact_emails=True, redact_ips=True)
    text, counts = mask_pii_text("mail demo@example.com ip 203.0.113.7 bad 999.1.1.1 long 1.2.3.4.5 v1.2.3.4", policy)
    assert counts == [("email", 1), ("ip", 1)]
    assert "demo@example.com" not in text and "203.0.113.7" not in text
    assert "999.1.1.1" in text and "1.2.3.4.5" in text and "v1.2.3.4" in text
    unchanged, none = mask_pii_text("demo@example.com 203.0.113.7", Policy())
    assert unchanged == "demo@example.com 203.0.113.7" and none == []


def test_mask_pii_hash_mode_tags():
    policy = Policy(mode="hash", redact_emails=True, redact_ips=True)
    text, counts = mask_pii_text("demo@example.com 203.0.113.7", policy)
    assert counts == [("email", 1), ("ip", 1)]
    hex_email = hashlib.sha256(b"demo@example.com").hexdigest()[:6]
    hex_ip = hashlib.sha256(b"203.0.113.7").hexdigest()[:6]
    assert text == f"[REDACTED:email#{hex_email}] [REDACTED:ip#{hex_ip}]"


def test_plain_text_body_pii():
    policy = Policy(redact_ips=True)
    outcome = mask_body_text("client 203.0.113.7 connected", "text/plain", policy)
    assert outcome.text == "client [REDACTED] connected"
    assert outcome.parsed_as == "text"
    assert [(f.path, f.kind, f.count) for f in outcome.findings] == [("", "ip", 1)]


def test_empty_body():
    outcome = mask_body_text("", "application/json", Policy())
    assert outcome.parsed_as == "empty"
    assert outcome.text == ""
    assert outcome.findings == ()


def test_is_text_like_mime():
    for mime in ("application/json", "application/vnd.api+json", "text/html", "text/plain", "application/xml", "application/x-www-form-urlencoded", ""):
        assert is_text_like_mime(mime) is True
    for mime in ("image/png", "application/octet-stream", "application/pdf", "video/mp4"):
        assert is_text_like_mime(mime) is False


def test_mask_body_text_base64_roundtrip():
    original = json.dumps({"password": "P", "keep": 1})
    encoded = base64.b64encode(original.encode("utf-8")).decode("ascii")
    outcome = mask_body_text_base64(encoded, "application/json", Policy())
    assert outcome is not None
    assert [(f.path, f.kind) for f in outcome.findings] == [("password", "body")]
    decoded = json.loads(base64.b64decode(outcome.text).decode("utf-8"))
    assert decoded == {"password": "[REDACTED]", "keep": 1}


def test_mask_body_text_base64_no_findings_returns_original():
    encoded = base64.b64encode(b'{"keep":1}').decode("ascii")
    outcome = mask_body_text_base64(encoded, "application/json", Policy())
    assert outcome is not None
    assert outcome.text == encoded
    assert outcome.findings == ()


def test_mask_body_text_base64_undecodable():
    binary = base64.b64encode(bytes([0xFF, 0xFE, 0x00, 0x80])).decode("ascii")
    assert mask_body_text_base64(binary, "application/json", Policy()) is None
    assert mask_body_text_base64("!!!not base64!!!", "application/json", Policy()) is None
