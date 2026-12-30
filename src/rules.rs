//! Sensitive-field catalog, policy object and host matching.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use regex::Regex;

use crate::glob::fnmatchcase;
use crate::json::JsonValue;

pub const MODES: [&str; 2] = ["redact", "hash"];
pub const KINDS: [&str; 11] = [
    "cookie",
    "auth",
    "api-key",
    "csrf",
    "session",
    "header",
    "query",
    "url-password",
    "body",
    "email",
    "ip",
];

/// Sorted (alphabetical) header catalogs, grouped by finding kind.
pub const COOKIE_HEADERS: [&str; 2] = ["cookie", "set-cookie"];
pub const AUTH_HEADERS: [&str; 2] = ["authorization", "proxy-authorization"];
pub const API_KEY_HEADERS: [&str; 5] = [
    "api-key",
    "apikey",
    "x-amz-security-token",
    "x-api-key",
    "x-goog-api-key",
];
pub const CSRF_HEADERS: [&str; 3] = ["csrf-token", "x-csrf-token", "x-xsrf-token"];
pub const SESSION_HEADERS: [&str; 6] = [
    "x-access-token",
    "x-auth-token",
    "x-firebase-token",
    "x-session-id",
    "x-session-token",
    "x-supabase-auth",
];
pub const OTHER_SENSITIVE_HEADERS: [&str; 2] = ["x-hub-signature", "x-hub-signature-256"];

/// Normalized (lowercase, alphanumerics only) field names treated as sensitive in
/// URL query/fragment parameters, JSON body keys, form fields and postData.params.
pub const SENSITIVE_KEY_EXACT: [&str; 34] = [
    "apikey",
    "auth",
    "authcode",
    "authorization",
    "authorizationcode",
    "bearer",
    "cookie",
    "credential",
    "credentials",
    "csrf",
    "csrftoken",
    "jwt",
    "key",
    "passcode",
    "passphrase",
    "passwd",
    "password",
    "phpsessid",
    "privatekey",
    "pwd",
    "secret",
    "session",
    "sessionid",
    "setcookie",
    "sid",
    "sig",
    "signature",
    "token",
    "xamzcredential",
    "xamzsecuritytoken",
    "xamzsignature",
    "xgoogsignature",
    "xsrf",
    "xsrftoken",
    // keep sorted order: "xamz..." < "xgoog..." < "xsrf" < "xsrftoken"
];

pub const SENSITIVE_KEY_PREFIXES: [&str; 1] = ["password"];
pub const SENSITIVE_KEY_SUFFIXES: [&str; 12] = [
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
];

fn mask_pattern() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\[REDACTED(?::[a-z0-9-]+#[0-9a-f]{6})?\]$").unwrap())
}

fn email_pattern() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}").unwrap())
}

fn ipv4_pattern() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)",
        )
        .unwrap()
    })
}

pub fn email_regex() -> &'static Regex {
    email_pattern()
}

pub fn ipv4_regex() -> &'static Regex {
    ipv4_pattern()
}

/// Lowercase and keep only alphanumerics: `access-token` -> `accesstoken`.
pub fn normalize_key(name: &str) -> String {
    name.chars()
        .flat_map(|c| c.to_lowercase())
        .filter(|c| c.is_alphanumeric())
        .collect()
}

fn in_header_catalog(lower: &str) -> Option<&'static str> {
    if COOKIE_HEADERS.contains(&lower) {
        return Some("cookie");
    }
    if AUTH_HEADERS.contains(&lower) {
        return Some("auth");
    }
    if CSRF_HEADERS.contains(&lower) {
        return Some("csrf");
    }
    if SESSION_HEADERS.contains(&lower) {
        return Some("session");
    }
    if API_KEY_HEADERS.contains(&lower) {
        return Some("api-key");
    }
    if OTHER_SENSITIVE_HEADERS.contains(&lower) {
        return Some("header");
    }
    None
}

fn exact_key(normalized: &str) -> bool {
    SENSITIVE_KEY_EXACT.contains(&normalized)
}

/// True when a field/parameter name looks like it carries a secret.
pub fn is_sensitive_key(name: &str, extra: &BTreeSet<String>) -> bool {
    let normalized = normalize_key(name);
    if normalized.is_empty() {
        return false;
    }
    if extra.contains(&normalized) {
        return true;
    }
    if exact_key(&normalized) {
        return true;
    }
    if SENSITIVE_KEY_PREFIXES
        .iter()
        .any(|p| normalized.starts_with(p))
    {
        return true;
    }
    SENSITIVE_KEY_SUFFIXES
        .iter()
        .any(|s| normalized.ends_with(s))
}

/// True when `value` is exactly a `[REDACTED]` / `[REDACTED:<kind>#<hex6>]` placeholder.
///
/// Python's `re.match(r"^...$", value)` also accepts one trailing newline, so the same
/// check is made on the value with a single trailing `\n` removed.
pub fn is_mask_marker(value: &str) -> bool {
    if mask_pattern().is_match(value) {
        return true;
    }
    match value.strip_suffix('\n') {
        Some(trimmed) => mask_pattern().is_match(trimmed),
        None => false,
    }
}

/// Everything that controls what gets redacted/audited.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    pub mode: String,
    pub keep_headers: BTreeSet<String>,
    pub extra_headers: BTreeSet<String>,
    pub extra_query_keys: BTreeSet<String>,
    pub extra_body_keys: BTreeSet<String>,
    pub strip_response_body: bool,
    pub drop_hosts: Vec<String>,
    pub redact_emails: bool,
    pub redact_ips: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            mode: "redact".to_string(),
            keep_headers: BTreeSet::new(),
            extra_headers: BTreeSet::new(),
            extra_query_keys: BTreeSet::new(),
            extra_body_keys: BTreeSet::new(),
            strip_response_body: false,
            drop_hosts: Vec::new(),
            redact_emails: false,
            redact_ips: false,
        }
    }
}

impl Policy {
    pub fn pii_enabled(&self) -> bool {
        self.redact_emails || self.redact_ips
    }

    pub fn to_json(&self) -> JsonValue {
        let strings = |set: &BTreeSet<String>| {
            JsonValue::Array(set.iter().cloned().map(JsonValue::Str).collect())
        };
        JsonValue::Object(vec![
            ("mode".to_string(), JsonValue::Str(self.mode.clone())),
            ("keep_headers".to_string(), strings(&self.keep_headers)),
            ("redact_headers".to_string(), strings(&self.extra_headers)),
            (
                "redact_queries".to_string(),
                strings(&self.extra_query_keys),
            ),
            (
                "redact_body_keys".to_string(),
                strings(&self.extra_body_keys),
            ),
            (
                "strip_response_body".to_string(),
                JsonValue::Bool(self.strip_response_body),
            ),
            (
                "drop_hosts".to_string(),
                JsonValue::Array(
                    self.drop_hosts
                        .iter()
                        .cloned()
                        .map(JsonValue::Str)
                        .collect(),
                ),
            ),
            (
                "redact_emails".to_string(),
                JsonValue::Bool(self.redact_emails),
            ),
            ("redact_ips".to_string(), JsonValue::Bool(self.redact_ips)),
        ])
    }
}

/// Return the finding kind for a sensitive header name, or `None` when it is not sensitive.
///
/// `--keep-header` always wins (even over `--redact-header` and the built-in list).
pub fn header_kind(name: &str, policy: &Policy) -> Option<&'static str> {
    let lower = name.trim().to_lowercase();
    if lower.is_empty() {
        return None;
    }
    if policy.keep_headers.contains(&lower) {
        return None;
    }
    if policy.extra_headers.contains(&lower) {
        return Some("header");
    }
    in_header_catalog(&lower)
}

/// `--drop-host` matching: exact host, subdomain of a plain pattern, or an fnmatch glob.
pub fn host_matches(host: &str, pattern: &str) -> bool {
    let host = host.trim_end_matches('.').to_lowercase();
    let pattern = pattern.trim().trim_end_matches('.').to_lowercase();
    if host.is_empty() || pattern.is_empty() {
        return false;
    }
    host == pattern || fnmatchcase(&host, &pattern) || host.ends_with(&format!(".{}", pattern))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::field_reassign_with_default)]
    use super::*;

    #[test]
    fn normalize_key_cases() {
        assert_eq!(normalize_key("access_token"), "accesstoken");
        assert_eq!(normalize_key("Access-Token"), "accesstoken");
        assert_eq!(normalize_key("X-API-Key"), "xapikey");
        assert_eq!(
            normalize_key("password_confirmation"),
            "passwordconfirmation"
        );
        assert_eq!(normalize_key(""), "");
        assert_eq!(normalize_key("---"), "");
    }

    #[test]
    fn sensitive_keys_true() {
        for name in [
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
        ] {
            assert!(
                is_sensitive_key(name, &BTreeSet::new()),
                "{name} should be sensitive"
            );
        }
    }

    #[test]
    fn sensitive_keys_false() {
        for name in [
            "token_type",
            "expires_in",
            "page",
            "username",
            "email",
            "name",
            "count",
            "",
            "tokenizer",
            "keyboard",
        ] {
            assert!(
                !is_sensitive_key(name, &BTreeSet::new()),
                "{name} should not be sensitive"
            );
        }
    }

    #[test]
    fn extra_keys_are_normalized() {
        let mut extra = BTreeSet::new();
        extra.insert(normalize_key("X-Coupon-Code"));
        assert!(is_sensitive_key("x_coupon_code", &extra));
        assert!(!is_sensitive_key("coupon", &extra));
        assert!(!is_sensitive_key("x_coupon_code", &BTreeSet::new()));
    }

    #[test]
    fn mask_marker_true_cases() {
        for value in [
            "[REDACTED]",
            "[REDACTED:auth#a1b2c3]",
            "[REDACTED:url-password#000000]",
            "[REDACTED:api-key#ffffff]",
        ] {
            assert!(is_mask_marker(value), "{value} should be a marker");
        }
        // Python `$` also matches before a single trailing newline.
        assert!(is_mask_marker("[REDACTED]\n"));
        assert!(!is_mask_marker("[REDACTED]\n\n"));
    }

    #[test]
    fn mask_marker_false_cases() {
        for value in [
            "[REDACTED:auth#A1B2C3]",
            "[REDACTED:auth#xyz]",
            "[REDACTED:auth]",
            "[REDACTED:Auth#a1b2c3]",
            " [REDACTED]",
            "[redacted]",
            "[REDACTED] extra",
            "",
        ] {
            assert!(!is_mask_marker(value), "{value} should not be a marker");
        }
    }

    #[test]
    fn header_kind_builtin_cases() {
        let policy = Policy::default();
        for (name, kind) in [
            ("Cookie", "cookie"),
            ("set-cookie", "cookie"),
            ("Authorization", "auth"),
            ("Proxy-Authorization", "auth"),
            ("X-API-Key", "api-key"),
            ("Api-Key", "api-key"),
            ("X-Goog-Api-Key", "api-key"),
            ("X-CSRF-Token", "csrf"),
            ("X-XSRF-Token", "csrf"),
            ("Csrf-Token", "csrf"),
            ("X-Session-Token", "session"),
            ("X-Session-Id", "session"),
            ("X-Auth-Token", "session"),
            ("X-Access-Token", "session"),
            ("X-Firebase-Token", "session"),
            ("X-Supabase-Auth", "session"),
            ("X-Amz-Security-Token", "api-key"),
            ("X-Hub-Signature", "header"),
            ("X-Hub-Signature-256", "header"),
            ("  COOKIE  ", "cookie"),
        ] {
            assert_eq!(header_kind(name, &policy), Some(kind), "{name}");
        }
        for name in [
            "Accept",
            "Content-Type",
            "X-Request-Id",
            "",
            "   ",
            "User-Agent",
        ] {
            assert_eq!(header_kind(name, &policy), None, "{name}");
        }
    }

    #[test]
    fn header_kind_custom_and_keep() {
        let mut policy = Policy::default();
        policy.keep_headers.insert("cookie".to_string());
        policy.keep_headers.insert("x-trace".to_string());
        policy.extra_headers.insert("x-trace".to_string());
        policy.extra_headers.insert("x-custom".to_string());
        assert_eq!(header_kind("Cookie", &policy), None);
        assert_eq!(header_kind("X-Trace", &policy), None);
        assert_eq!(header_kind("X-Custom", &policy), Some("header"));
        let mut policy2 = Policy::default();
        policy2.extra_headers.insert("x-custom".to_string());
        assert_eq!(header_kind("x-custom", &policy2), Some("header"));
    }

    #[test]
    fn host_matching_cases() {
        for (host, pattern, expected) in [
            ("example.com", "example.com", true),
            ("EXAMPLE.com.", "Example.COM", true),
            ("api.example.com", "example.com", true),
            ("a.b.example.com", "example.com", true),
            ("api.example.com", "*.example.com", true),
            ("example.com", "*.example.com", false),
            ("notexample.com", "example.com", false),
            ("example.com.evil.com", "example.com", false),
            ("analytics.example.org", "analytics.example.com", false),
            ("", "example.com", false),
            ("example.com", "", false),
        ] {
            assert_eq!(host_matches(host, pattern), expected, "{host} vs {pattern}");
        }
    }

    #[test]
    fn policy_to_json_key_order_and_sorted_sets() {
        let mut policy = Policy::default();
        policy.mode = "hash".to_string();
        policy.keep_headers.insert("b".to_string());
        policy.keep_headers.insert("a".to_string());
        policy.extra_headers.insert("x-custom".to_string());
        policy.extra_query_keys.insert("coupon".to_string());
        policy.extra_body_keys.insert("pin".to_string());
        policy.strip_response_body = true;
        policy.drop_hosts.push("analytics.example.com".to_string());
        policy.redact_emails = true;
        policy.redact_ips = true;
        assert_eq!(
            crate::json::dump_tight(&policy.to_json()),
            r#"{"mode":"hash","keep_headers":["a","b"],"redact_headers":["x-custom"],"redact_queries":["coupon"],"redact_body_keys":["pin"],"strip_response_body":true,"drop_hosts":["analytics.example.com"],"redact_emails":true,"redact_ips":true}"#
        );
    }

    #[test]
    fn catalogs_are_sorted() {
        for list in [
            &COOKIE_HEADERS[..],
            &AUTH_HEADERS[..],
            &API_KEY_HEADERS[..],
            &CSRF_HEADERS[..],
            &SESSION_HEADERS[..],
            &OTHER_SENSITIVE_HEADERS[..],
            &SENSITIVE_KEY_EXACT[..],
        ] {
            let mut sorted = list.to_vec();
            sorted.sort_unstable();
            assert_eq!(list, sorted.as_slice());
        }
    }
}
