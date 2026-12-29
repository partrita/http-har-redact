import pytest

from http_har_redact.rules import (
    MODES,
    SENSITIVE_HEADERS,
    Policy,
    header_kind,
    host_matches,
    is_mask_marker,
    is_sensitive_key,
    normalize_key,
)


def test_modes_values():
    assert MODES == ("redact", "hash")


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("access_token", "accesstoken"),
        ("Access-Token", "accesstoken"),
        ("X-API-Key", "xapikey"),
        ("password_confirmation", "passwordconfirmation"),
        ("", ""),
        ("---", ""),
    ],
)
def test_normalize_key(raw, expected):
    assert normalize_key(raw) == expected


@pytest.mark.parametrize(
    "name",
    [
        "password",
        "passwd",
        "pwd",
        "password_confirmation",
        "newPassword",
        "access_token",
        "refreshToken",
        "id_token",
        "api_key",
        "apiKey",
        "x-api-key",
        "client_secret",
        "secret",
        "authorization",
        "cookie",
        "set-cookie",
        "session",
        "session_id",
        "sid",
        "csrf_token",
        "xsrf-token",
        "jwt",
        "signature",
        "private_key",
        "credentials",
        "key",
        "auth_code",
    ],
)
def test_is_sensitive_key_true(name):
    assert is_sensitive_key(name) is True


@pytest.mark.parametrize(
    "name",
    ["token_type", "expires_in", "page", "username", "email", "name", "count", "", None, 123, ["password"], "tokenizer", "keyboard"],
)
def test_is_sensitive_key_false(name):
    assert is_sensitive_key(name) is False


def test_is_sensitive_key_extra_is_normalized():
    extra = frozenset({normalize_key("X-Coupon-Code")})
    assert is_sensitive_key("x_coupon_code", extra) is True
    assert is_sensitive_key("coupon", extra) is False
    assert is_sensitive_key("x_coupon_code") is False


@pytest.mark.parametrize(
    "value",
    ["[REDACTED]", "[REDACTED:auth#a1b2c3]", "[REDACTED:url-password#000000]", "[REDACTED:api-key#ffffff]"],
)
def test_is_mask_marker_true(value):
    assert is_mask_marker(value) is True


@pytest.mark.parametrize(
    "value",
    [
        "[REDACTED:auth#A1B2C3]",
        "[REDACTED:auth#xyz]",
        "[REDACTED:auth]",
        "[REDACTED:Auth#a1b2c3]",
        " [REDACTED]",
        "[redacted]",
        "[REDACTED] extra",
        "",
        None,
        5,
        {"a": 1},
    ],
)
def test_is_mask_marker_false(value):
    assert is_mask_marker(value) is False


def test_sensitive_headers_catalog():
    for name in ("cookie", "set-cookie", "authorization", "proxy-authorization", "x-api-key", "x-csrf-token", "x-session-token"):
        assert name in SENSITIVE_HEADERS


@pytest.mark.parametrize(
    ("name", "kind"),
    [
        ("Cookie", "cookie"),
        ("set-cookie", "cookie"),
        ("Authorization", "auth"),
        ("Proxy-Authorization", "auth"),
        ("X-API-Key", "api-key"),
        ("Api-Key", "api-key"),
        ("X-Goog-Api-Key", "api-key"),
        ("X-CSRF-Token", "csrf"),
        ("X-XSRF-Token", "csrf"),
        ("X-Session-Token", "session"),
        ("X-Session-Id", "session"),
        ("X-Auth-Token", "session"),
        ("X-Hub-Signature-256", "header"),
        ("  COOKIE  ", "cookie"),
    ],
)
def test_header_kind_builtin(name, kind):
    assert header_kind(name, Policy()) == kind


@pytest.mark.parametrize("name", ["Accept", "Content-Type", "X-Request-Id", "", "   ", "User-Agent"])
def test_header_kind_not_sensitive(name):
    assert header_kind(name, Policy()) is None


def test_header_kind_custom_and_keep():
    policy = Policy(keep_headers=frozenset({"cookie", "x-trace"}), extra_headers=frozenset({"x-trace", "x-custom"}))
    assert header_kind("Cookie", policy) is None  # keep wins over builtin
    assert header_kind("X-Trace", policy) is None  # keep wins over redact-header
    assert header_kind("X-Custom", policy) == "header"
    policy2 = Policy(extra_headers=frozenset({"x-custom"}))
    assert header_kind("x-custom", policy2) == "header"


@pytest.mark.parametrize(
    ("host", "pattern", "expected"),
    [
        ("example.com", "example.com", True),
        ("EXAMPLE.com.", "Example.COM", True),
        ("api.example.com", "example.com", True),
        ("a.b.example.com", "example.com", True),
        ("api.example.com", "*.example.com", True),
        ("example.com", "*.example.com", False),
        ("notexample.com", "example.com", False),
        ("example.com.evil.com", "example.com", False),
        ("analytics.example.org", "analytics.example.com", False),
        ("", "example.com", False),
        ("example.com", "", False),
    ],
)
def test_host_matches(host, pattern, expected):
    assert host_matches(host, pattern) is expected


def test_policy_to_dict():
    policy = Policy(
        mode="hash",
        keep_headers=frozenset({"b", "a"}),
        extra_headers=frozenset({"x-custom"}),
        extra_query_keys=frozenset({"coupon"}),
        extra_body_keys=frozenset({"pin"}),
        strip_response_body=True,
        drop_hosts=("analytics.example.com",),
        redact_emails=True,
        redact_ips=True,
    )
    data = policy.to_dict()
    assert data == {
        "mode": "hash",
        "keep_headers": ["a", "b"],
        "redact_headers": ["x-custom"],
        "redact_queries": ["coupon"],
        "redact_body_keys": ["pin"],
        "strip_response_body": True,
        "drop_hosts": ["analytics.example.com"],
        "redact_emails": True,
        "redact_ips": True,
    }
