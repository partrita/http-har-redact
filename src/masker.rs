//! Value masking primitives: placeholders, headers, cookies, URL query/fragment,
//! JSON/form bodies and optional PII.

use std::sync::OnceLock;

use regex::Regex;

use crate::json::{self, JsonValue};
use crate::rules::{
    email_regex, header_kind, ipv4_regex, is_mask_marker, is_sensitive_key, Policy,
};
use crate::sha256::short_digest;
use crate::urlparse::{b64decode_lenient, b64encode, quote, unquote_plus};

pub const REDACTED: &str = "[REDACTED]";

fn form_pattern() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[^=&\s]+=[^&\n]*(?:&[^=&\s]+=[^&\n]*)*$").unwrap())
}

/// `redact` mode returns `[REDACTED]`; `hash` mode returns `[REDACTED:<kind>#<hex6>]`.
///
/// The hex suffix is the first 6 hex chars of SHA-256(raw value) — a correlation tag,
/// not a secret hash: low-entropy values could be brute-forced from it.
pub fn mask_value(raw: &str, kind: &str, mode: &str) -> String {
    if mode == "hash" {
        format!("[REDACTED:{}#{}]", kind, short_digest(raw))
    } else {
        REDACTED.to_string()
    }
}

fn is_word_or_dot(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '.'
}

fn ipv4_replace(text: &str, mode: &str) -> (String, usize) {
    ipv4_replace_with(text, |m| mask_value(m, "ip", mode))
}

/// Substitute IPv4-looking dotted quads (with Python's `(?<![\w.]) ... (?![\w.])`
/// boundaries) using `make_replacement`.
pub fn ipv4_replace_with<F: Fn(&str) -> String>(
    text: &str,
    make_replacement: F,
) -> (String, usize) {
    let re = ipv4_regex();
    let mut out = String::with_capacity(text.len());
    let mut last = 0usize;
    let mut count = 0usize;
    for m in re.find_iter(text) {
        let start = m.start();
        let end = m.end();
        let prev_ok = text[..start]
            .chars()
            .next_back()
            .map(|c| !is_word_or_dot(c))
            .unwrap_or(true);
        let next_ok = text[end..]
            .chars()
            .next()
            .map(|c| !is_word_or_dot(c))
            .unwrap_or(true);
        if prev_ok && next_ok {
            out.push_str(&text[last..start]);
            out.push_str(&make_replacement(&text[start..end]));
            last = end;
            count += 1;
        }
    }
    out.push_str(&text[last..]);
    (out, count)
}

/// Mask emails and/or IPv4 addresses when enabled. Returns (new_text, [(kind, count), ...]).
pub fn mask_pii_text(text: &str, policy: &Policy) -> (String, Vec<(String, usize)>) {
    let mut counts: Vec<(String, usize)> = Vec::new();
    let mut out = text.to_string();
    if policy.redact_emails {
        let re = email_regex();
        let mut hits = 0usize;
        let replaced = re.replace_all(&out, |caps: &regex::Captures| {
            hits += 1;
            mask_value(&caps[0], "email", &policy.mode)
        });
        if hits > 0 {
            out = replaced.into_owned();
            counts.push(("email".to_string(), hits));
        }
    }
    if policy.redact_ips {
        let (new_text, hits) = ipv4_replace(&out, &policy.mode);
        if hits > 0 {
            out = new_text;
            counts.push(("ip".to_string(), hits));
        }
    }
    (out, counts)
}

// --------------------------------------------------------------------------- headers

/// Mask cookie values in a Cookie header (all pairs) or Set-Cookie header (first pair only).
pub fn mask_cookie_header(
    value: &str,
    kind: &str,
    mode: &str,
    set_cookie: bool,
) -> (String, usize) {
    let mut out: Vec<String> = Vec::new();
    let mut count = 0usize;
    for (index, part) in value.split(';').enumerate() {
        if set_cookie && index > 0 {
            out.push(part.to_string()); // Path, Domain, Expires, HttpOnly, Secure, SameSite, Max-Age ...
            continue;
        }
        match part.find('=') {
            None => {
                let stripped = part.trim();
                if stripped.is_empty() || is_mask_marker(stripped) {
                    out.push(part.to_string());
                    continue;
                }
                out.push(mask_value(part, kind, mode));
                count += 1;
            }
            Some(pos) => {
                let name = &part[..pos];
                let raw = &part[pos + 1..];
                let stripped = raw.trim();
                if stripped.is_empty() || is_mask_marker(stripped) {
                    out.push(part.to_string());
                    continue;
                }
                out.push(format!("{}={}", name, mask_value(raw, kind, mode)));
                count += 1;
            }
        }
    }
    (out.join(";"), count)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaskOutcome {
    pub value: String,
    pub count: usize,
    pub kind: String,
}

/// Mask one header value when the header name is sensitive. `None` = nothing to do.
pub fn mask_header(name: &str, value: &str, policy: &Policy) -> Option<MaskOutcome> {
    let kind = header_kind(name, policy)?;
    if value.is_empty() {
        return None;
    }
    let lower = name.trim().to_lowercase();
    let (new_value, count) = if kind == "cookie" {
        mask_cookie_header(value, kind, &policy.mode, lower == "set-cookie")
    } else if kind == "auth" {
        match value.find(' ') {
            Some(pos) => {
                let scheme = &value[..pos];
                let rest = &value[pos + 1..];
                if !scheme.is_empty()
                    && scheme.chars().all(|c| c.is_alphabetic())
                    && !rest.is_empty()
                {
                    if is_mask_marker(rest.trim()) {
                        return None;
                    }
                    (
                        format!("{} {}", scheme, mask_value(rest, kind, &policy.mode)),
                        1,
                    )
                } else {
                    if is_mask_marker(value.trim()) {
                        return None;
                    }
                    (mask_value(value, kind, &policy.mode), 1)
                }
            }
            None => {
                if is_mask_marker(value.trim()) {
                    return None;
                }
                (mask_value(value, kind, &policy.mode), 1)
            }
        }
    } else {
        if is_mask_marker(value.trim()) {
            return None;
        }
        (mask_value(value, kind, &policy.mode), 1)
    };
    if count == 0 {
        return None;
    }
    Some(MaskOutcome {
        value: new_value,
        count,
        kind: kind.to_string(),
    })
}

// --------------------------------------------------------------------------- URL

type UrlFinding = (String, String, usize);

fn mask_url_param_string(
    param_string: &str,
    policy: &Policy,
    extra_keys: &std::collections::BTreeSet<String>,
    kind: &str,
    quote_safe: &str,
) -> (String, Vec<UrlFinding>) {
    let mut out: Vec<String> = Vec::new();
    let mut findings: Vec<UrlFinding> = Vec::new();
    for part in param_string.split('&') {
        let Some(eq) = part.find('=') else {
            out.push(part.to_string());
            continue;
        };
        let name_raw = &part[..eq];
        let value_raw = &part[eq + 1..];
        let name_decoded = unquote_plus(name_raw);
        if is_sensitive_key(&name_decoded, extra_keys) {
            let raw_value = unquote_plus(value_raw);
            if raw_value.is_empty() || is_mask_marker(&raw_value) {
                out.push(part.to_string());
                continue;
            }
            let masked = mask_value(&raw_value, kind, &policy.mode);
            out.push(format!("{}={}", name_raw, quote(&masked, quote_safe)));
            findings.push((name_decoded, kind.to_string(), 1));
            continue;
        }
        out.push(part.to_string());
    }
    (out.join("&"), findings)
}

/// Mask URL userinfo passwords and sensitive query/fragment parameters.
///
/// Returns `(masked_url, findings)` where each finding is `(location, kind, count)`.
/// Untouched parameters keep their original encoding byte-for-byte.
pub fn mask_url(url: &str, policy: &Policy) -> (String, Vec<UrlFinding>) {
    if url.is_empty() {
        return (url.to_string(), Vec::new());
    }
    let mut findings: Vec<UrlFinding> = Vec::new();
    let (base, hash_sep, fragment) = match url.find('#') {
        Some(pos) => (&url[..pos], "#", &url[pos + 1..]),
        None => (url, "", ""),
    };
    let (pre_query_orig, query_sep, query) = match base.find('?') {
        Some(pos) => (&base[..pos], "?", &base[pos + 1..]),
        None => (base, "", ""),
    };
    let mut pre_query = pre_query_orig.to_string();
    let mut fragment = fragment.to_string();

    if let Some(scheme_index) = pre_query_orig.find("//") {
        let auth_start = scheme_index + 2;
        let slash = pre_query_orig[auth_start..].find('/');
        let auth_end = match slash {
            Some(pos) => auth_start + pos,
            None => pre_query_orig.len(),
        };
        let authority = &pre_query_orig[auth_start..auth_end];
        if let Some(at) = authority.rfind('@') {
            let userinfo = &authority[..at];
            let hostport = &authority[at + 1..];
            let (user_part, password) = match userinfo.find(':') {
                Some(pos) => (&userinfo[..pos], &userinfo[pos + 1..]),
                None => (userinfo, ""),
            };
            let has_colon = userinfo.contains(':');
            if has_colon && !password.is_empty() && !is_mask_marker(password) {
                let masked = mask_value(password, "url-password", &policy.mode);
                pre_query = format!(
                    "{}{}:{}@{}{}",
                    &pre_query_orig[..auth_start],
                    user_part,
                    masked,
                    hostport,
                    &pre_query_orig[auth_end..]
                );
                findings.push(("url.userinfo".to_string(), "url-password".to_string(), 1));
            }
        }
    }

    if !query_sep.is_empty() {
        let (new_query, param_findings) =
            mask_url_param_string(query, policy, &policy.extra_query_keys, "query", "[]:");
        for (name, kind, count) in param_findings {
            findings.push((format!("url.query[{}]", name), kind, count));
        }
        pre_query = format!("{}?{}", pre_query, new_query);
    }

    if !hash_sep.is_empty()
        && fragment.contains('=')
        && !(fragment.starts_with('!') || fragment.starts_with('/'))
    {
        let (new_fragment, param_findings) =
            mask_url_param_string(&fragment, policy, &policy.extra_query_keys, "query", "[]:");
        for (name, kind, count) in param_findings {
            findings.push((format!("url.fragment[{}]", name), kind, count));
        }
        fragment = new_fragment;
    }

    (format!("{}{}{}", pre_query, hash_sep, fragment), findings)
}

// --------------------------------------------------------------------------- bodies

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BodyFinding {
    /// Dotted key path inside the body ("" for plain text).
    pub path: String,
    pub kind: String,
    pub count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BodyOutcome {
    pub text: String,
    pub findings: Vec<BodyFinding>,
    /// "json" | "form" | "text" | "empty"
    pub parsed_as: String,
}

fn mask_form_body(text: &str, policy: &Policy) -> (String, Vec<BodyFinding>) {
    let mut out: Vec<String> = Vec::new();
    let mut findings: Vec<BodyFinding> = Vec::new();
    let pii_on = policy.pii_enabled();
    for part in text.split('&') {
        let Some(eq) = part.find('=') else {
            out.push(part.to_string());
            continue;
        };
        let name_raw = &part[..eq];
        let value_raw = &part[eq + 1..];
        let name_decoded = unquote_plus(name_raw);
        if is_sensitive_key(&name_decoded, &policy.extra_body_keys) {
            let raw_value = unquote_plus(value_raw);
            if raw_value.is_empty() || is_mask_marker(&raw_value) {
                out.push(part.to_string());
                continue;
            }
            let masked = mask_value(&raw_value, "body", &policy.mode);
            out.push(format!("{}={}", name_raw, quote(&masked, "")));
            findings.push(BodyFinding {
                path: name_decoded,
                kind: "body".to_string(),
                count: 1,
            });
            continue;
        }
        if pii_on {
            let decoded = unquote_plus(value_raw);
            let (new_value, pii) = mask_pii_text(&decoded, policy);
            if !pii.is_empty() {
                out.push(format!("{}={}", name_raw, quote(&new_value, "")));
                for (kind, count) in pii {
                    findings.push(BodyFinding {
                        path: name_decoded.clone(),
                        kind,
                        count,
                    });
                }
                continue;
            }
        }
        out.push(part.to_string());
    }
    (out.join("&"), findings)
}

/// Python `str(value)` for JSON scalars (bool is an int subclass in Python).
fn py_scalar_str(value: &JsonValue) -> Option<String> {
    match value {
        JsonValue::Bool(b) => Some(if *b { "True" } else { "False" }.to_string()),
        JsonValue::Int(v) => Some(v.to_string()),
        JsonValue::BigInt(digits) => Some(digits.clone()),
        JsonValue::Float(v) => Some(json::py_float_repr(*v)),
        _ => None,
    }
}

/// Return the masked replacement for a sensitive key's value, or None to keep it as-is.
fn mask_json_sensitive_value(value: &JsonValue, policy: &Policy) -> Option<JsonValue> {
    match value {
        JsonValue::Null => None,
        JsonValue::Str(s) => {
            if s.is_empty() || is_mask_marker(s) {
                None
            } else {
                Some(JsonValue::Str(mask_value(s, "body", &policy.mode)))
            }
        }
        JsonValue::Bool(_) | JsonValue::Int(_) | JsonValue::BigInt(_) | JsonValue::Float(_) => {
            let raw = py_scalar_str(value)?;
            Some(JsonValue::Str(mask_value(&raw, "body", &policy.mode)))
        }
        JsonValue::Object(entries) => {
            if entries.is_empty() {
                None
            } else {
                let raw = json::dump_tight_sorted(value);
                Some(JsonValue::Str(mask_value(&raw, "body", &policy.mode)))
            }
        }
        JsonValue::Array(items) => {
            if items.is_empty() {
                None
            } else {
                let raw = json::dump_tight_sorted(value);
                Some(JsonValue::Str(mask_value(&raw, "body", &policy.mode)))
            }
        }
    }
}

fn mask_json_node(
    node: &JsonValue,
    path: &str,
    policy: &Policy,
    findings: &mut Vec<BodyFinding>,
) -> JsonValue {
    match node {
        JsonValue::Object(entries) => {
            let mut out: Vec<(String, JsonValue)> = Vec::with_capacity(entries.len());
            for (key, value) in entries {
                let child = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{}.{}", path, key)
                };
                if is_sensitive_key(key, &policy.extra_body_keys) {
                    if let Some(masked) = mask_json_sensitive_value(value, policy) {
                        out.push((key.clone(), masked));
                        findings.push(BodyFinding {
                            path: child,
                            kind: "body".to_string(),
                            count: 1,
                        });
                        continue;
                    }
                }
                out.push((key.clone(), mask_json_node(value, &child, policy, findings)));
            }
            JsonValue::Object(out)
        }
        JsonValue::Array(items) => JsonValue::Array(
            items
                .iter()
                .enumerate()
                .map(|(i, item)| {
                    mask_json_node(item, &format!("{}[{}]", path, i), policy, findings)
                })
                .collect(),
        ),
        JsonValue::Str(s) => {
            if policy.pii_enabled() {
                let (new_text, pii) = mask_pii_text(s, policy);
                if !pii.is_empty() {
                    for (kind, count) in pii {
                        findings.push(BodyFinding {
                            path: path.to_string(),
                            kind,
                            count,
                        });
                    }
                    return JsonValue::Str(new_text);
                }
            }
            JsonValue::Str(s.clone())
        }
        other => other.clone(),
    }
}

/// Mask sensitive JSON keys / form fields (and optional PII) inside a body string.
pub fn mask_body_text(text: &str, mime: &str, policy: &Policy) -> BodyOutcome {
    if text.is_empty() {
        return BodyOutcome {
            text: String::new(),
            findings: Vec::new(),
            parsed_as: "empty".to_string(),
        };
    }
    let mime_lower = mime.to_lowercase();
    let stripped = text.trim();

    let looks_json =
        mime_lower.contains("json") || stripped.starts_with('{') || stripped.starts_with('[');
    if looks_json {
        if let Ok(data) = json::parse(stripped) {
            if !data.is_null() {
                let mut findings: Vec<BodyFinding> = Vec::new();
                let masked_data = mask_json_node(&data, "", policy, &mut findings);
                let mut dumped = if text.contains('\n') {
                    json::dump_pretty(&masked_data)
                } else {
                    json::dump_tight(&masked_data)
                };
                if text.ends_with('\n') {
                    dumped.push('\n');
                }
                return BodyOutcome {
                    text: dumped,
                    findings,
                    parsed_as: "json".to_string(),
                };
            }
        }
    }

    if mime_lower.contains("x-www-form-urlencoded") || form_pattern().is_match(stripped) {
        let (new_text, findings) = mask_form_body(text, policy);
        return BodyOutcome {
            text: new_text,
            findings,
            parsed_as: "form".to_string(),
        };
    }

    if policy.pii_enabled() {
        let (new_text, pii) = mask_pii_text(text, policy);
        if !pii.is_empty() {
            let findings = pii
                .into_iter()
                .map(|(kind, count)| BodyFinding {
                    path: String::new(),
                    kind,
                    count,
                })
                .collect();
            return BodyOutcome {
                text: new_text,
                findings,
                parsed_as: "text".to_string(),
            };
        }
    }
    BodyOutcome {
        text: text.to_string(),
        findings: Vec::new(),
        parsed_as: "text".to_string(),
    }
}

/// True for body types worth decoding when a response body is stored base64-encoded.
pub fn is_text_like_mime(mime: &str) -> bool {
    let lower = mime.to_lowercase();
    if lower.is_empty() {
        return true;
    }
    lower.contains("json")
        || lower.contains("xml")
        || lower.contains("x-www-form-urlencoded")
        || lower.starts_with("text/")
        || lower.starts_with("application/javascript")
}

/// Decode a base64 HAR body, mask it, and re-encode. Returns None when not text / undecodable.
pub fn mask_body_text_base64(encoded: &str, mime: &str, policy: &Policy) -> Option<BodyOutcome> {
    let raw = b64decode_lenient(encoded)?;
    let decoded = String::from_utf8(raw).ok()?;
    let outcome = mask_body_text(&decoded, mime, policy);
    if outcome.findings.is_empty() {
        return Some(BodyOutcome {
            text: encoded.to_string(),
            findings: Vec::new(),
            parsed_as: outcome.parsed_as,
        });
    }
    let reencoded = b64encode(outcome.text.as_bytes());
    Some(BodyOutcome {
        text: reencoded,
        findings: outcome.findings,
        parsed_as: outcome.parsed_as,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::field_reassign_with_default)]
    use super::*;
    use crate::sha256::{hex, sha256};
    use std::collections::BTreeSet;

    fn p() -> Policy {
        Policy::default()
    }

    fn hash_mode() -> Policy {
        let mut policy = Policy::default();
        policy.mode = "hash".to_string();
        policy
    }

    fn expect_hex(value: &str) -> String {
        hex(&sha256(value.as_bytes()))[..6].to_string()
    }

    #[test]
    fn mask_value_redact_and_hash() {
        assert_eq!(mask_value("anything", "query", "redact"), REDACTED);
        let tag = mask_value("DUMMY_SECRET", "query", "hash");
        let expected = expect_hex("DUMMY_SECRET");
        assert_eq!(tag, format!("[REDACTED:query#{}]", expected));
        assert_eq!(mask_value("DUMMY_SECRET", "query", "hash"), tag);
        assert_eq!(
            mask_value("DUMMY_SECRET", "body", "hash"),
            format!("[REDACTED:body#{}]", expected)
        );
        assert_ne!(
            mask_value("DUMMY_SECRET", "query", "hash"),
            mask_value("OTHER", "query", "hash")
        );
        assert!(is_mask_marker(&tag));
    }

    #[test]
    fn cookie_header_all_pairs_masked() {
        let (value, count) =
            mask_cookie_header("session=ABC; theme=dark", "cookie", "redact", false);
        assert_eq!(value, "session=[REDACTED]; theme=[REDACTED]");
        assert_eq!(count, 2);
    }

    #[test]
    fn set_cookie_only_first_pair_masked() {
        let (value, count) = mask_cookie_header(
            "session=ABC; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=3600",
            "cookie",
            "redact",
            true,
        );
        assert_eq!(
            value,
            "session=[REDACTED]; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=3600"
        );
        assert_eq!(count, 1);
    }

    #[test]
    fn cookie_header_edge_cases() {
        assert_eq!(
            mask_cookie_header("a=1; b=2; c=3", "cookie", "redact", false).1,
            3
        );
        assert_eq!(
            mask_cookie_header("lonely", "cookie", "redact", false),
            ("[REDACTED]".to_string(), 1)
        );
        assert_eq!(
            mask_cookie_header("empty=", "cookie", "redact", false),
            ("empty=".to_string(), 0)
        );
        assert_eq!(
            mask_cookie_header("a=[REDACTED]; b=2", "cookie", "redact", false),
            ("a=[REDACTED]; b=[REDACTED]".to_string(), 1)
        );
        assert_eq!(
            mask_cookie_header("a=[REDACTED:query#abcdef]", "cookie", "redact", false).1,
            0
        );
        assert_eq!(
            mask_cookie_header("a=1;   b=2", "cookie", "redact", false).0,
            "a=[REDACTED];   b=[REDACTED]"
        );
        let (value, count) = mask_cookie_header("s=ABC", "cookie", "hash", false);
        assert_eq!(value, format!("s=[REDACTED:cookie#{}]", expect_hex("ABC")));
        assert_eq!(count, 1);
    }

    #[test]
    fn authorization_header_preserves_scheme() {
        let out = mask_header("Authorization", "Bearer DUMMY_TOKEN", &p()).unwrap();
        assert_eq!(out.value, "Bearer [REDACTED]");
        assert_eq!(out.kind, "auth");
        assert_eq!(out.count, 1);
        assert_eq!(
            mask_header("authorization", "Basic DUMMY_CREDS", &p())
                .unwrap()
                .value,
            "Basic [REDACTED]"
        );
        assert_eq!(
            mask_header(
                "Proxy-Authorization",
                "Digest username=demo, response=abc",
                &p()
            )
            .unwrap()
            .value,
            "Digest [REDACTED]"
        );
        assert_eq!(
            mask_header("Authorization", "bearer lower", &p())
                .unwrap()
                .value,
            "bearer [REDACTED]"
        );
        assert_eq!(
            mask_header("Authorization", "DUMMY_RAW_TOKEN", &p())
                .unwrap()
                .value,
            "[REDACTED]"
        );
    }

    #[test]
    fn header_other_kinds() {
        let out = mask_header("Cookie", "a=1; b=2", &p()).unwrap();
        assert_eq!(out.value, "a=[REDACTED]; b=[REDACTED]");
        assert_eq!(out.kind, "cookie");
        assert_eq!(out.count, 2);
        let out = mask_header("Set-Cookie", "s=1; Path=/", &p()).unwrap();
        assert_eq!(out.value, "s=[REDACTED]; Path=/");
        assert_eq!(out.count, 1);
        assert_eq!(
            mask_header("X-API-Key", "DUMMY_KEY", &p()).unwrap().kind,
            "api-key"
        );
        assert_eq!(
            mask_header("X-CSRF-Token", "DUMMY_CSRF", &p())
                .unwrap()
                .kind,
            "csrf"
        );
        assert_eq!(
            mask_header("X-Session-Token", "DUMMY_SESS", &p())
                .unwrap()
                .kind,
            "session"
        );
        assert_eq!(
            mask_header("X-Hub-Signature-256", "sha256=abc", &p())
                .unwrap()
                .kind,
            "header"
        );
    }

    #[test]
    fn header_noop_cases() {
        assert!(mask_header("Accept", "application/json", &p()).is_none());
        assert!(mask_header("Authorization", "", &p()).is_none());
        assert!(mask_header("Authorization", "Bearer [REDACTED]", &p()).is_none());
        assert!(mask_header("Authorization", "Bearer [REDACTED:auth#abcdef]", &p()).is_none());
        assert!(mask_header("X-API-Key", "[REDACTED]", &p()).is_none());
        assert!(mask_header("Cookie", "a=[REDACTED]", &p()).is_none());
        let mut keep = Policy::default();
        keep.keep_headers.insert("cookie".to_string());
        assert!(mask_header("Cookie", "a=1", &keep).is_none());
        let mut extra = Policy::default();
        extra.extra_headers.insert("x-custom".to_string());
        let out = mask_header("X-Custom", "secret-value", &extra).unwrap();
        assert_eq!(out.value, "[REDACTED]");
        assert_eq!(out.kind, "header");
    }

    #[test]
    fn url_query_masking() {
        let (url, findings) = mask_url(
            "https://api.example.com/v1/users?api_key=DUMMY_KEY&page=2",
            &p(),
        );
        assert_eq!(
            url,
            "https://api.example.com/v1/users?api_key=[REDACTED]&page=2"
        );
        assert_eq!(
            findings,
            vec![("url.query[api_key]".to_string(), "query".to_string(), 1)]
        );
    }

    #[test]
    fn url_preserves_untouched_encoding_and_orders() {
        let (url, findings) = mask_url(
            "https://x.example.com/s?q=a%20b&token=ABC&next=https%3A%2F%2Fy.example.com&empty=&flag",
            &p(),
        );
        assert_eq!(
            url,
            "https://x.example.com/s?q=a%20b&token=[REDACTED]&next=https%3A%2F%2Fy.example.com&empty=&flag"
        );
        assert_eq!(
            findings,
            vec![("url.query[token]".to_string(), "query".to_string(), 1)]
        );
    }

    #[test]
    fn url_multiple_sensitive_and_encoded_names() {
        let (url, findings) = mask_url(
            "https://x.example.com/?%61pi_key=A&API_KEY=B&password=C&page=1",
            &p(),
        );
        assert_eq!(
            url,
            "https://x.example.com/?%61pi_key=[REDACTED]&API_KEY=[REDACTED]&password=[REDACTED]&page=1"
        );
        let locs: Vec<&str> = findings.iter().map(|f| f.0.as_str()).collect();
        assert_eq!(
            locs,
            vec![
                "url.query[api_key]",
                "url.query[API_KEY]",
                "url.query[password]"
            ]
        );
    }

    #[test]
    fn url_fragment_oauth_params() {
        let (url, findings) = mask_url(
            "https://app.example.com/callback#access_token=DUMMY_FRAG&token_type=Bearer&expires_in=3600",
            &p(),
        );
        assert_eq!(
            url,
            "https://app.example.com/callback#access_token=[REDACTED]&token_type=Bearer&expires_in=3600"
        );
        assert_eq!(
            findings,
            vec![(
                "url.fragment[access_token]".to_string(),
                "query".to_string(),
                1
            )]
        );
    }

    #[test]
    fn url_fragment_not_params_untouched() {
        for fragment in ["#section", "#!/route?a=b", "#/path?token=ABC"] {
            let (url, findings) = mask_url(&format!("https://app.example.com/{}", fragment), &p());
            assert_eq!(url, format!("https://app.example.com/{}", fragment));
            assert!(findings.is_empty());
        }
    }

    #[test]
    fn url_userinfo_password() {
        let (url, findings) = mask_url(
            "https://demo:DUMMY_PASS@internal.example.com/status?debug=1",
            &p(),
        );
        assert_eq!(
            url,
            "https://demo:[REDACTED]@internal.example.com/status?debug=1"
        );
        assert_eq!(
            findings,
            vec![("url.userinfo".to_string(), "url-password".to_string(), 1)]
        );
        assert_eq!(
            mask_url("https://demo@internal.example.com/status", &p()),
            (
                "https://demo@internal.example.com/status".to_string(),
                vec![]
            )
        );
        assert!(
            mask_url("https://demo:[REDACTED]@internal.example.com/status", &p())
                .1
                .is_empty()
        );
        assert!(
            mask_url("https://demo:[REDACTED:url-password#abcdef]@h/p", &p())
                .1
                .is_empty()
        );
    }

    #[test]
    fn url_hash_mode_encodes_hash_in_query() {
        let policy = hash_mode();
        let (url, _) = mask_url("https://x.example.com/?token=ABC", &policy);
        assert_eq!(
            url,
            format!(
                "https://x.example.com/?token=[REDACTED:query%23{}]",
                expect_hex("ABC")
            )
        );
        let (userinfo_url, _) = mask_url("https://u:PASS@h/p", &policy);
        assert_eq!(
            userinfo_url,
            format!(
                "https://u:[REDACTED:url-password#{}]@h/p",
                expect_hex("PASS")
            )
        );
    }

    #[test]
    fn url_custom_query_key_and_no_params() {
        let mut policy = Policy::default();
        policy.extra_query_keys.insert("coupon".to_string());
        let (url, findings) = mask_url("https://x.example.com/?coupon=SAVE50&page=1", &policy);
        assert_eq!(url, "https://x.example.com/?coupon=[REDACTED]&page=1");
        assert_eq!(
            findings,
            vec![("url.query[coupon]".to_string(), "query".to_string(), 1)]
        );
        assert_eq!(
            mask_url("https://x.example.com/path", &policy),
            ("https://x.example.com/path".to_string(), vec![])
        );
        assert_eq!(mask_url("", &policy), (String::new(), vec![]));
        assert_eq!(
            mask_url("mailto:demo@example.com", &policy),
            ("mailto:demo@example.com".to_string(), vec![])
        );
    }

    #[test]
    fn url_already_masked_and_empty_values() {
        let (url, findings) = mask_url("https://x.example.com/?token=[REDACTED]&key=&page=1", &p());
        assert_eq!(url, "https://x.example.com/?token=[REDACTED]&key=&page=1");
        assert!(findings.is_empty());
        let (url, findings) = mask_url(
            "https://x.example.com/?token=[REDACTED:query%23abcdef]",
            &p(),
        );
        assert_eq!(
            url,
            "https://x.example.com/?token=[REDACTED:query%23abcdef]"
        );
        assert!(findings.is_empty());
        let (url, findings) = mask_url("https://x.example.com/?token&page=1", &p());
        assert_eq!(url, "https://x.example.com/?token&page=1");
        assert!(findings.is_empty());
    }

    #[test]
    fn form_body_masking() {
        let outcome = mask_body_text(
            "name=Demo+User&password=DUMMY_PASS&csrf_token=DUMMY_CSRF&tag=a%20b",
            "application/x-www-form-urlencoded",
            &p(),
        );
        assert_eq!(outcome.parsed_as, "form");
        assert_eq!(
            outcome.text,
            "name=Demo+User&password=%5BREDACTED%5D&csrf_token=%5BREDACTED%5D&tag=a%20b"
        );
        let got: Vec<(&str, &str, usize)> = outcome
            .findings
            .iter()
            .map(|f| (f.path.as_str(), f.kind.as_str(), f.count))
            .collect();
        assert_eq!(
            got,
            vec![("password", "body", 1), ("csrf_token", "body", 1)]
        );
    }

    #[test]
    fn form_body_hash_uses_decoded_raw_value() {
        let policy = hash_mode();
        let outcome = mask_body_text(
            "a=x&secret=a%20b&token=a+b",
            "application/x-www-form-urlencoded",
            &policy,
        );
        let hex_space = expect_hex("a b");
        assert!(outcome
            .text
            .contains(&format!("%5BREDACTED%3Abody%23{}%5D", hex_space)));
        assert_eq!(
            outcome
                .text
                .matches(&format!("body%23{}", hex_space))
                .count(),
            2
        );
    }

    #[test]
    fn form_body_skips_masked_empty_and_malformed() {
        let outcome = mask_body_text(
            "password=[REDACTED]&token=&lonely",
            "application/x-www-form-urlencoded",
            &p(),
        );
        assert_eq!(outcome.text, "password=[REDACTED]&token=&lonely");
        assert!(outcome.findings.is_empty());
    }

    #[test]
    fn form_detected_without_mime() {
        let outcome = mask_body_text("user=demo&token=ABC", "", &p());
        assert_eq!(outcome.parsed_as, "form");
        assert_eq!(outcome.text, "user=demo&token=%5BREDACTED%5D");
        let text_outcome = mask_body_text("hello = world", "", &p());
        assert_eq!(text_outcome.parsed_as, "text");
        assert_eq!(text_outcome.text, "hello = world");
    }

    #[test]
    fn json_body_masking_compact() {
        let raw = r#"{"grant_type": "password", "username": "demo@example.com", "password": "P", "nested": {"access_token": "T", "token_type": "Bearer"}}"#;
        let outcome = mask_body_text(raw, "application/json", &p());
        assert_eq!(outcome.parsed_as, "json");
        let parsed = json::parse(&outcome.text).unwrap();
        assert_eq!(
            parsed.get("grant_type"),
            Some(&JsonValue::Str("password".to_string()))
        );
        assert_eq!(
            parsed.get("username"),
            Some(&JsonValue::Str("demo@example.com".to_string()))
        );
        assert_eq!(
            parsed.get("password"),
            Some(&JsonValue::Str("[REDACTED]".to_string()))
        );
        assert_eq!(
            parsed.get("nested").unwrap().get("access_token"),
            Some(&JsonValue::Str("[REDACTED]".to_string()))
        );
        assert_eq!(
            parsed.get("nested").unwrap().get("token_type"),
            Some(&JsonValue::Str("Bearer".to_string()))
        );
        let got: Vec<(&str, &str)> = outcome
            .findings
            .iter()
            .map(|f| (f.path.as_str(), f.kind.as_str()))
            .collect();
        assert_eq!(
            got,
            vec![("password", "body"), ("nested.access_token", "body")]
        );
        assert!(!outcome.text.contains('\n'));
    }

    #[test]
    fn json_body_arrays_and_scalars() {
        let raw = r#"{"users": [{"name": "a", "password": "P1"}, {"name": "b", "secret": 12345}], "ok": true}"#;
        let outcome = mask_body_text(raw, "application/json", &p());
        let parsed = json::parse(&outcome.text).unwrap();
        let users = parsed.get("users").unwrap().as_array().unwrap();
        assert_eq!(
            users[0].get("password"),
            Some(&JsonValue::Str("[REDACTED]".to_string()))
        );
        assert_eq!(
            users[1].get("secret"),
            Some(&JsonValue::Str("[REDACTED]".to_string()))
        );
        assert_eq!(parsed.get("ok"), Some(&JsonValue::Bool(true)));
        let paths: Vec<&str> = outcome.findings.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(paths, vec!["users[0].password", "users[1].secret"]);
    }

    #[test]
    fn json_body_sensitive_container_masked_whole() {
        let raw = r#"{"credentials": {"user": "a", "pass": "b"}, "empty_secret": {}, "null_token": null, "blank_password": ""}"#;
        let outcome = mask_body_text(raw, "application/json", &p());
        let parsed = json::parse(&outcome.text).unwrap();
        assert_eq!(
            parsed.get("credentials"),
            Some(&JsonValue::Str("[REDACTED]".to_string()))
        );
        assert_eq!(parsed.get("empty_secret"), Some(&JsonValue::Object(vec![])));
        assert_eq!(parsed.get("null_token"), Some(&JsonValue::Null));
        assert_eq!(
            parsed.get("blank_password"),
            Some(&JsonValue::Str(String::new()))
        );
        assert_eq!(outcome.findings.len(), 1);
        assert_eq!(outcome.findings[0].path, "credentials");

        let hash_outcome = mask_body_text(
            r#"{"credentials": {"b": 1, "a": 2}}"#,
            "application/json",
            &hash_mode(),
        );
        let expected_raw = r#"{"a":2,"b":1}"#;
        assert_eq!(
            json::parse(&hash_outcome.text).unwrap().get("credentials"),
            Some(&JsonValue::Str(format!(
                "[REDACTED:body#{}]",
                expect_hex(expected_raw)
            )))
        );
    }

    #[test]
    fn json_body_already_masked_skipped() {
        let raw = r#"{"password": "[REDACTED]", "token": "[REDACTED:body#abcdef]"}"#;
        let outcome = mask_body_text(raw, "application/json", &p());
        assert!(outcome.findings.is_empty());
        assert_eq!(
            json::parse(&outcome.text).unwrap(),
            json::parse(raw).unwrap()
        );
    }

    #[test]
    fn json_body_pretty_printed_keeps_indent_and_newline() {
        let raw = "{\n  \"password\": \"P\",\n  \"keep\": 1\n}\n";
        let outcome = mask_body_text(raw, "application/json", &p());
        assert!(outcome.text.ends_with('\n'));
        assert!(outcome.text.contains("\n  \"password\": \"[REDACTED]\",\n"));
        assert_eq!(
            json::parse(&outcome.text).unwrap().get("keep"),
            Some(&JsonValue::Int(1))
        );
    }

    #[test]
    fn json_body_detected_from_text_without_json_mime() {
        let outcome = mask_body_text("{\"token\": \"T\"}", "", &p());
        assert_eq!(outcome.parsed_as, "json");
        assert_eq!(
            json::parse(&outcome.text).unwrap().get("token"),
            Some(&JsonValue::Str("[REDACTED]".to_string()))
        );
    }

    #[test]
    fn json_body_custom_body_key() {
        let mut policy = Policy::default();
        policy.extra_body_keys.insert("pin".to_string());
        let outcome = mask_body_text(
            "{\"pin\":\"1234\",\"other\":\"x\"}",
            "application/json",
            &policy,
        );
        assert_eq!(
            json::parse(&outcome.text).unwrap(),
            JsonValue::Object(vec![
                ("pin".to_string(), JsonValue::Str("[REDACTED]".to_string())),
                ("other".to_string(), JsonValue::Str("x".to_string())),
            ])
        );
        assert_eq!(outcome.findings.len(), 1);
        assert_eq!(outcome.findings[0].path, "pin");
    }

    #[test]
    fn json_body_pii_email_and_ip() {
        let mut policy = Policy::default();
        policy.redact_emails = true;
        policy.redact_ips = true;
        let raw = r#"{"email": "demo@example.com", "owner": {"contact": "ops@example.com"}, "ip": "203.0.113.7", "version": "1.2.3.4"}"#;
        let outcome = mask_body_text(raw, "application/json", &policy);
        let parsed = json::parse(&outcome.text).unwrap();
        assert_eq!(
            parsed.get("email"),
            Some(&JsonValue::Str("[REDACTED]".to_string()))
        );
        assert_eq!(
            parsed.get("owner").unwrap().get("contact"),
            Some(&JsonValue::Str("[REDACTED]".to_string()))
        );
        assert_eq!(
            parsed.get("ip"),
            Some(&JsonValue::Str("[REDACTED]".to_string()))
        );
        assert_eq!(
            parsed.get("version"),
            Some(&JsonValue::Str("[REDACTED]".to_string()))
        );
        let mut pairs: Vec<(String, String)> = outcome
            .findings
            .iter()
            .map(|f| (f.path.clone(), f.kind.clone()))
            .collect();
        pairs.sort();
        let mut expected: Vec<(String, String)> = vec![
            ("email".into(), "email".into()),
            ("owner.contact".into(), "email".into()),
            ("ip".into(), "ip".into()),
            ("version".into(), "ip".into()),
        ];
        expected.sort();
        assert_eq!(pairs, expected);
    }

    #[test]
    fn pii_off_by_default() {
        let raw = r#"{"email": "demo@example.com", "ip": "203.0.113.7"}"#;
        let outcome = mask_body_text(raw, "application/json", &p());
        assert!(outcome.findings.is_empty());
        assert_eq!(
            json::parse(&outcome.text).unwrap(),
            json::parse(raw).unwrap()
        );
    }

    #[test]
    fn form_body_pii_applied_after_key_masking() {
        let mut policy = Policy::default();
        policy.redact_emails = true;
        let outcome = mask_body_text(
            "email=demo%40example.com&token=ABC",
            "application/x-www-form-urlencoded",
            &policy,
        );
        assert!(outcome.text.contains("token=%5BREDACTED%5D"));
        assert!(!outcome.text.contains("demo%40example.com"));
        let got: Vec<(&str, &str)> = outcome
            .findings
            .iter()
            .map(|f| (f.path.as_str(), f.kind.as_str()))
            .collect();
        assert_eq!(got, vec![("email", "email"), ("token", "body")]);
    }

    #[test]
    fn pii_text_emails_and_ips() {
        let mut policy = Policy::default();
        policy.redact_emails = true;
        policy.redact_ips = true;
        let (text, counts) = mask_pii_text(
            "mail demo@example.com ip 203.0.113.7 bad 999.1.1.1 long 1.2.3.4.5 v1.2.3.4",
            &policy,
        );
        assert_eq!(
            counts,
            vec![("email".to_string(), 1), ("ip".to_string(), 1)]
        );
        assert!(!text.contains("demo@example.com"));
        assert!(!text.contains("203.0.113.7"));
        assert!(text.contains("999.1.1.1"));
        assert!(text.contains("1.2.3.4.5"));
        assert!(text.contains("v1.2.3.4"));
        let (unchanged, none) = mask_pii_text("demo@example.com 203.0.113.7", &p());
        assert_eq!(unchanged, "demo@example.com 203.0.113.7");
        assert!(none.is_empty());
    }

    #[test]
    fn pii_hash_mode_tags() {
        let mut policy = Policy::default();
        policy.mode = "hash".to_string();
        policy.redact_emails = true;
        policy.redact_ips = true;
        let (text, counts) = mask_pii_text("demo@example.com 203.0.113.7", &policy);
        assert_eq!(
            counts,
            vec![("email".to_string(), 1), ("ip".to_string(), 1)]
        );
        assert_eq!(
            text,
            format!(
                "[REDACTED:email#{}] [REDACTED:ip#{}]",
                expect_hex("demo@example.com"),
                expect_hex("203.0.113.7")
            )
        );
    }

    #[test]
    fn plain_text_body_pii() {
        let mut policy = Policy::default();
        policy.redact_ips = true;
        let outcome = mask_body_text("client 203.0.113.7 connected", "text/plain", &policy);
        assert_eq!(outcome.text, "client [REDACTED] connected");
        assert_eq!(outcome.parsed_as, "text");
        assert_eq!(outcome.findings.len(), 1);
        assert_eq!(outcome.findings[0].path, "");
        assert_eq!(outcome.findings[0].kind, "ip");
        assert_eq!(outcome.findings[0].count, 1);
    }

    #[test]
    fn empty_body() {
        let outcome = mask_body_text("", "application/json", &p());
        assert_eq!(outcome.parsed_as, "empty");
        assert_eq!(outcome.text, "");
        assert!(outcome.findings.is_empty());
    }

    #[test]
    fn text_like_mimes() {
        for mime in [
            "application/json",
            "application/vnd.api+json",
            "text/html",
            "text/plain",
            "application/xml",
            "application/x-www-form-urlencoded",
            "",
        ] {
            assert!(is_text_like_mime(mime), "{mime}");
        }
        for mime in [
            "image/png",
            "application/octet-stream",
            "application/pdf",
            "video/mp4",
        ] {
            assert!(!is_text_like_mime(mime), "{mime}");
        }
    }

    #[test]
    fn base64_body_roundtrip() {
        let original = "{\"password\": \"P\", \"keep\": 1}";
        let encoded = b64encode(original.as_bytes());
        let outcome = mask_body_text_base64(&encoded, "application/json", &p()).unwrap();
        assert_eq!(outcome.findings.len(), 1);
        assert_eq!(outcome.findings[0].path, "password");
        assert_eq!(outcome.findings[0].kind, "body");
        let decoded = b64decode_lenient(&outcome.text).unwrap();
        let text = String::from_utf8(decoded).unwrap();
        assert_eq!(
            json::parse(&text).unwrap(),
            JsonValue::Object(vec![
                (
                    "password".to_string(),
                    JsonValue::Str("[REDACTED]".to_string())
                ),
                ("keep".to_string(), JsonValue::Int(1)),
            ])
        );
    }

    #[test]
    fn base64_no_findings_returns_original() {
        let encoded = b64encode(b"{\"keep\":1}");
        let outcome = mask_body_text_base64(&encoded, "application/json", &p()).unwrap();
        assert_eq!(outcome.text, encoded);
        assert!(outcome.findings.is_empty());
    }

    #[test]
    fn base64_undecodable_returns_none() {
        let binary = b64encode(&[0xFF, 0xFE, 0x00, 0x80]);
        assert!(mask_body_text_base64(&binary, "application/json", &p()).is_none());
        assert!(mask_body_text_base64("!!!not base64!!!", "application/json", &p()).is_none());
    }

    #[test]
    fn json_pretty_printer_roundtrip_and_multi_line_hash_dump() {
        let policy = hash_mode();
        let raw = "{\n  \"token\": \"T\",\n  \"a\": [1, 2]\n}\n";
        let outcome = mask_body_text(raw, "application/json", &policy);
        let expected = format!("[REDACTED:body#{}]", expect_hex("T"));
        assert!(outcome
            .text
            .contains(&format!("\n  \"token\": \"{}\",\n", expected)));
        assert!(outcome.text.contains("[\n    1,\n    2\n  ]\n"));
    }

    #[test]
    fn extra_query_key_set_used_for_fragment_too() {
        let mut policy = Policy::default();
        policy.extra_query_keys.insert("coupon".to_string());
        let (url, findings) = mask_url("https://x.example.com/#coupon=SAVE", &policy);
        assert_eq!(url, "https://x.example.com/#coupon=[REDACTED]");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].0, "url.fragment[coupon]");
    }

    #[test]
    fn json_boolean_sensitive_value_hashes_like_python_str() {
        // Python isinstance(True, int) is True, so str(True) == "True"
        let outcome = mask_body_text(
            "{\"remember_token\": true}",
            "application/json",
            &hash_mode(),
        );
        let expected = format!("[REDACTED:body#{}]", expect_hex("True"));
        assert_eq!(
            json::parse(&outcome.text).unwrap().get("remember_token"),
            Some(&JsonValue::Str(expected))
        );
    }

    #[test]
    fn form_key_with_no_value_and_pii_keys_untouched() {
        let mut extra = BTreeSet::new();
        extra.insert("mykey".to_string());
        let mut policy = Policy::default();
        policy.extra_body_keys = extra;
        let outcome = mask_body_text(
            "mykey=secret&other=1",
            "application/x-www-form-urlencoded",
            &policy,
        );
        assert_eq!(outcome.text, "mykey=%5BREDACTED%5D&other=1");
    }
}
