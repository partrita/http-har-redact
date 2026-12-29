"""Sensitive-field catalog, policy object and host matching."""

from __future__ import annotations

import re
from dataclasses import dataclass
from fnmatch import fnmatchcase

MODES = ("redact", "hash")

COOKIE_HEADERS = frozenset({"cookie", "set-cookie"})
AUTH_HEADERS = frozenset({"authorization", "proxy-authorization"})
API_KEY_HEADERS = frozenset({"x-api-key", "api-key", "apikey", "x-goog-api-key", "x-amz-security-token"})
CSRF_HEADERS = frozenset({"x-csrf-token", "x-xsrf-token", "csrf-token"})
SESSION_HEADERS = frozenset(
    {"x-session-token", "x-session-id", "x-auth-token", "x-access-token", "x-firebase-token", "x-supabase-auth"}
)
OTHER_SENSITIVE_HEADERS = frozenset({"x-hub-signature", "x-hub-signature-256"})
SENSITIVE_HEADERS = frozenset(
    COOKIE_HEADERS | AUTH_HEADERS | API_KEY_HEADERS | CSRF_HEADERS | SESSION_HEADERS | OTHER_SENSITIVE_HEADERS
)

# Normalized (lowercase, alphanumeric only) field names treated as sensitive in
# URL query/fragment parameters, JSON body keys, form fields and postData.params.
SENSITIVE_KEY_EXACT = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "passcode",
        "token",
        "jwt",
        "bearer",
        "secret",
        "apikey",
        "key",
        "authorization",
        "auth",
        "authcode",
        "authorizationcode",
        "cookie",
        "setcookie",
        "session",
        "sessionid",
        "sid",
        "phpsessid",
        "csrf",
        "csrftoken",
        "xsrf",
        "xsrftoken",
        "signature",
        "sig",
        "xamzsignature",
        "xamzcredential",
        "xamzsecuritytoken",
        "xgoogsignature",
        "privatekey",
        "credential",
        "credentials",
    }
)
SENSITIVE_KEY_PREFIXES = ("password",)
SENSITIVE_KEY_SUFFIXES = (
    "password",
    "passwd",
    "secret",
    "token",
    "apikey",
    "authorization",
    "sessionid",
    "csrftoken",
    "xsrftoken",
    "privatekey",
    "credential",
    "credentials",
)

# A value that is already a redaction placeholder (makes redact idempotent and lets
# audit on a redacted file report zero findings).
MASK_PATTERN = re.compile(r"^\[REDACTED(?::[a-z0-9-]+#[0-9a-f]{6})?\]$")

EMAIL_PATTERN = re.compile(r"[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}")
IPV4_PATTERN = re.compile(
    r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\w.])"
)


def normalize_key(name: str) -> str:
    """Lowercase and keep only ASCII alphanumerics: ``access-token`` -> ``accesstoken``."""
    return "".join(ch for ch in name.lower() if ch.isalnum())


def is_sensitive_key(name: object, extra: frozenset[str] = frozenset()) -> bool:
    """True when a field/parameter name looks like it carries a secret."""
    if not isinstance(name, str):
        return False
    normalized = normalize_key(name)
    if not normalized:
        return False
    if normalized in extra:
        return True
    if normalized in SENSITIVE_KEY_EXACT:
        return True
    if normalized.startswith(SENSITIVE_KEY_PREFIXES):
        return True
    return normalized.endswith(SENSITIVE_KEY_SUFFIXES)


def is_mask_marker(value: object) -> bool:
    """True when ``value`` is exactly a ``[REDACTED]`` / ``[REDACTED:<kind>#<hex6>]`` placeholder."""
    return isinstance(value, str) and MASK_PATTERN.match(value) is not None


@dataclass(frozen=True)
class Policy:
    """Everything that controls what gets redacted/audited."""

    mode: str = "redact"
    keep_headers: frozenset[str] = frozenset()  # lowercase header names exempt from header rules
    extra_headers: frozenset[str] = frozenset()  # lowercase custom sensitive header names
    extra_query_keys: frozenset[str] = frozenset()  # normalized custom query/body key names
    extra_body_keys: frozenset[str] = frozenset()  # normalized custom body key names
    strip_response_body: bool = False
    drop_hosts: tuple[str, ...] = ()
    redact_emails: bool = False
    redact_ips: bool = False

    def to_dict(self) -> dict:
        return {
            "mode": self.mode,
            "keep_headers": sorted(self.keep_headers),
            "redact_headers": sorted(self.extra_headers),
            "redact_queries": sorted(self.extra_query_keys),
            "redact_body_keys": sorted(self.extra_body_keys),
            "strip_response_body": self.strip_response_body,
            "drop_hosts": list(self.drop_hosts),
            "redact_emails": self.redact_emails,
            "redact_ips": self.redact_ips,
        }


def header_kind(name: str, policy: Policy) -> str | None:
    """Return the finding kind for a sensitive header name, or ``None`` when it is not sensitive.

    ``--keep-header`` always wins (even over ``--redact-header`` and the built-in list).
    """
    lower = name.strip().lower()
    if not lower:
        return None
    if lower in policy.keep_headers:
        return None
    if lower in policy.extra_headers:
        return "header"
    if lower in COOKIE_HEADERS:
        return "cookie"
    if lower in AUTH_HEADERS:
        return "auth"
    if lower in CSRF_HEADERS:
        return "csrf"
    if lower in SESSION_HEADERS:
        return "session"
    if lower in API_KEY_HEADERS:
        return "api-key"
    if lower in OTHER_SENSITIVE_HEADERS:
        return "header"
    return None


def host_matches(host: str, pattern: str) -> bool:
    """``--drop-host`` matching: exact host, subdomain of a plain pattern, or an fnmatch glob."""
    host = (host or "").rstrip(".").lower()
    pattern = (pattern or "").strip().rstrip(".").lower()
    if not host or not pattern:
        return False
    return host == pattern or fnmatchcase(host, pattern) or host.endswith("." + pattern)
