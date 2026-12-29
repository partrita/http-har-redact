"""Shared rich HAR fixture (all values are obvious dummies)."""

from __future__ import annotations

from helpers import hdrs, make_entry, make_har

RAW_SECRETS = [
    "RAW_API_KEY_1",
    "RAW_BEARER_1",
    "RAW_SESSION_1",
    "RAW_BASIC_1",
    "RAW_CSRF_1",
    "RAW_PASSWORD_1",
    "RAW_CLIENT_SECRET_1",
    "RAW_ACCESS_1",
    "RAW_REFRESH_1",
    "RAW_URL_PASS_1",
    "RAW_X_API_KEY_1",
    "RAW_FORM_PASS_1",
    "RAW_FORM_CSRF_1",
    "RAW_ANALYTICS_SESSION_1",
    "RAW_ANALYTICS_AID",
    "RAW_FRAGMENT_1",
    "RAW_SESSION_TOKEN_1",
]
RAW_EMAILS = ["user@example.com", "login@example.com", "ops@example.com"]
RAW_IPS = ["198.51.100.10", "198.51.100.20", "198.51.100.7", "198.51.100.30"]


def rich_har() -> dict:
    e0 = make_entry(
        "https://api.example.com/v1/users?api_key=RAW_API_KEY_1&page=2",
        req_headers=hdrs(
            ("Accept", "application/json"),
            ("Authorization", "Bearer RAW_BEARER_1"),
            ("Cookie", "session=RAW_SESSION_1; theme=dark"),
        ),
        req_cookies=[{"name": "session", "value": "RAW_SESSION_1"}, {"name": "theme", "value": "dark"}],
        query=[{"name": "api_key", "value": "RAW_API_KEY_1"}, {"name": "page", "value": "2"}],
        res_headers=hdrs(
            ("Content-Type", "application/json"),
            ("Set-Cookie", "session=RAW_SESSION_1; Path=/; HttpOnly"),
        ),
        res_cookies=[{"name": "session", "value": "RAW_SESSION_1"}],
        content={
            "size": 42,
            "mimeType": "application/json",
            "text": '[{"id":1,"email":"user@example.com"}]',
        },
        server_ip="198.51.100.10",
    )
    e1 = make_entry(
        "https://auth.example.com/token",
        method="POST",
        req_headers=hdrs(
            ("Content-Type", "application/json"),
            ("Authorization", "Basic RAW_BASIC_1"),
            ("X-CSRF-Token", "RAW_CSRF_1"),
        ),
        post={
            "mimeType": "application/json",
            "text": '{"username":"login@example.com","password":"RAW_PASSWORD_1","client_secret":"RAW_CLIENT_SECRET_1"}',
        },
        res_headers=hdrs(
            ("Content-Type", "application/json"),
            ("Set-Cookie", "refresh=RAW_REFRESH_COOKIE_1; Path=/"),
        ),
        content={
            "size": 90,
            "mimeType": "application/json",
            "text": '{"access_token":"RAW_ACCESS_1","refresh_token":"RAW_REFRESH_1","token_type":"Bearer","expires_in":3600}',
        },
        server_ip="198.51.100.20",
    )
    e2 = make_entry(
        "https://demo:RAW_URL_PASS_1@internal.example.com/status?debug=1",
        req_headers=hdrs(
            ("Accept", "application/json"),
            ("X-API-Key", "RAW_X_API_KEY_1"),
            ("X-Forwarded-For", "198.51.100.7"),
        ),
        content={"size": 39, "mimeType": "application/json", "text": '{"status":"ok","owner":"ops@example.com"}'},
    )
    e3 = make_entry(
        "https://forms.example.com/submit",
        method="POST",
        req_headers=hdrs(("Content-Type", "application/x-www-form-urlencoded")),
        post={
            "mimeType": "application/x-www-form-urlencoded",
            "params": [
                {"name": "name", "value": "Demo User"},
                {"name": "password", "value": "RAW_FORM_PASS_1"},
                {"name": "csrf_token", "value": "RAW_FORM_CSRF_1"},
            ],
            "text": "name=Demo+User&password=RAW_FORM_PASS_1&csrf_token=RAW_FORM_CSRF_1",
        },
        content={"size": 0, "mimeType": "text/plain", "text": ""},
    )
    e4 = make_entry(
        "https://analytics.example.com/collect?uid=42&session_id=RAW_ANALYTICS_SESSION_1",
        req_headers=hdrs(("Cookie", "aid=RAW_ANALYTICS_AID")),
        query=[{"name": "uid", "value": "42"}, {"name": "session_id", "value": "RAW_ANALYTICS_SESSION_1"}],
        content={"size": 0, "mimeType": "text/plain", "text": ""},
        server_ip="198.51.100.30",
    )
    e5 = make_entry(
        "https://app.example.com/cb#access_token=RAW_FRAGMENT_1&token_type=Bearer",
        req_headers=hdrs(("Accept", "text/html"), ("X-Session-Token", "RAW_SESSION_TOKEN_1")),
        content={"size": 11, "mimeType": "application/json", "text": '{"ok":true}'},
    )
    return make_har(e0, e1, e2, e3, e4, e5)


# RAW_REFRESH_COOKIE_1 only appears in a Set-Cookie header; include it for leak checks too.
RAW_SECRETS.append("RAW_REFRESH_COOKIE_1")
