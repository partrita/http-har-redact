//! Bundled demo checks: committed examples/ outputs must reproduce byte-for-byte with the
//! Rust binary, must not leak machine paths, and must never contain the dummy secrets/PII.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use http_har_redact::json::{self, JsonValue};

const BIN: &str = env!("CARGO_BIN_EXE_http-har-redact");

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn examples() -> PathBuf {
    root().join("examples")
}

fn outputs() -> Vec<&'static str> {
    vec![
        "audit.txt",
        "audit.json",
        "audit-report.md",
        "audit_pii.txt",
        "redact-report.txt",
        "redact-report.md",
        "rules.txt",
        "sample.redacted.har",
        "sample.hashed.har",
    ]
}

fn text_outputs() -> Vec<&'static str> {
    vec![
        "audit.txt",
        "audit.json",
        "audit-report.md",
        "audit_pii.txt",
        "redact-report.txt",
        "redact-report.md",
        "rules.txt",
    ]
}

const DUMMY_SECRETS: [&str; 18] = [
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
];
const DUMMY_EMAILS: [&str; 3] = [
    "demo@example.com",
    "demo.user@example.com",
    "ops@example.com",
];
const DUMMY_IPS: [&str; 4] = [
    "203.0.113.7",
    "203.0.113.10",
    "203.0.113.20",
    "203.0.113.30",
];

fn fresh_demo_dir() -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("hrr_demo_{}_{}", std::process::id(), n));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn run_demo_reproduces_committed_examples() {
    let out_dir = fresh_demo_dir();
    let output = Command::new("bash")
        .arg(root().join("examples").join("run_demo.sh"))
        .env("HTTP_HAR_REDACT_DEMO_OUT", &out_dir)
        .env("HTTP_HAR_REDACT_BIN", BIN)
        .output()
        .expect("bash available");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "demo failed: {stdout}\n{stderr}");
    assert!(stdout.contains("examples regenerated"));
    for name in outputs() {
        let fresh = fs::read_to_string(out_dir.join(name)).unwrap();
        let committed = fs::read_to_string(examples().join(name)).unwrap();
        assert_eq!(
            fresh, committed,
            "{name} is stale — rerun examples/run_demo.sh"
        );
    }
    let _ = fs::remove_dir_all(&out_dir);
}

#[test]
fn committed_outputs_do_not_leak_machine_paths() {
    let repo = root().to_string_lossy().to_string();
    for name in outputs() {
        let text = fs::read_to_string(examples().join(name)).unwrap();
        assert!(!text.contains("/tmp"), "{name} leaks a temp path");
        assert!(!text.contains(&repo), "{name} leaks the repository path");
        assert!(
            !text.contains("/workspace"),
            "{name} leaks the workspace path"
        );
    }
}

#[test]
fn committed_reports_leak_no_secrets_or_pii() {
    for name in text_outputs() {
        let text = fs::read_to_string(examples().join(name)).unwrap();
        for secret in DUMMY_SECRETS {
            assert!(!text.contains(secret), "{name} leaks {secret}");
        }
        for email in DUMMY_EMAILS {
            assert!(!text.contains(email), "{name} leaks {email}");
        }
        for ip in DUMMY_IPS {
            assert!(!text.contains(ip), "{name} leaks {ip}");
        }
    }
}

#[test]
fn committed_har_outputs_leak_no_secrets() {
    let redacted = fs::read_to_string(examples().join("sample.redacted.har")).unwrap();
    let hashed = fs::read_to_string(examples().join("sample.hashed.har")).unwrap();
    for secret in DUMMY_SECRETS {
        assert!(
            !redacted.contains(secret),
            "sample.redacted.har leaks {secret}"
        );
        assert!(!hashed.contains(secret), "sample.hashed.har leaks {secret}");
    }
    for email in DUMMY_EMAILS {
        assert!(!hashed.contains(email), "sample.hashed.har leaks {email}");
    }
    for ip in DUMMY_IPS {
        assert!(!hashed.contains(ip), "sample.hashed.har leaks {ip}");
    }
}

#[test]
fn committed_audit_json() {
    let payload = json::parse(&fs::read_to_string(examples().join("audit.json")).unwrap()).unwrap();
    assert_eq!(
        payload.get("tool"),
        Some(&JsonValue::Str("http-har-redact".to_string()))
    );
    assert_eq!(
        payload.get("version"),
        Some(&JsonValue::Str("0.2.0".to_string()))
    );
    assert_eq!(
        payload.get("input"),
        Some(&JsonValue::Str("examples/sample.har".to_string()))
    );
    assert_eq!(payload.get("entries_total"), Some(&JsonValue::Int(6)));
    assert_eq!(payload.get("entries_scanned"), Some(&JsonValue::Int(6)));
    assert_eq!(payload.get("entries_dropped"), Some(&JsonValue::Int(0)));
    assert_eq!(payload.get("entries_affected"), Some(&JsonValue::Int(6)));
    assert_eq!(payload.get("total_findings"), Some(&JsonValue::Int(27)));
    assert_eq!(
        payload.get("by_kind"),
        Some(
            &json::parse(
                r#"{"query": 5, "auth": 2, "cookie": 8, "csrf": 1, "body": 8, "url-password": 1, "api-key": 1, "session": 1}"#
            )
            .unwrap()
        )
    );
    let findings = payload.get("findings").unwrap().as_array().unwrap();
    assert_eq!(findings.len(), 26);
    assert_eq!(
        findings[0].get("location"),
        Some(&JsonValue::Str("url.query[api_key]".to_string()))
    );
    assert_eq!(
        findings[0].get("host"),
        Some(&JsonValue::Str("api.example.com".to_string()))
    );
    assert_eq!(
        findings[0].get("path"),
        Some(&JsonValue::Str("/v1/users".to_string()))
    );
    assert_eq!(
        payload.get("dropped_entries"),
        Some(&JsonValue::Array(vec![]))
    );
}

#[test]
fn committed_audit_text_and_markdown() {
    let text = fs::read_to_string(examples().join("audit.txt")).unwrap();
    assert!(text.contains("Findings: 27 sensitive item(s) — no secret values are shown"));
    assert!(text.contains("url.query[api_key]"));
    let md = fs::read_to_string(examples().join("audit-report.md")).unwrap();
    assert!(md.starts_with("# http-har-redact audit report"));
    assert!(
        md.contains("**Sensitive findings:** 27 — locations only, no secret values are printed")
    );
}

#[test]
fn committed_audit_pii() {
    let text = fs::read_to_string(examples().join("audit_pii.txt")).unwrap();
    assert!(text.contains("Findings: 34 sensitive item(s)"));
    assert!(text.contains("email") && text.contains("ip"));
    assert!(text.contains("X-Forwarded-For") && text.contains("serverIPAddress"));
}

fn header_value<'a>(entry: &'a JsonValue, phase: &str, name: &str) -> &'a str {
    entry
        .get(phase)
        .unwrap()
        .get("headers")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .find(|h| h.get("name").and_then(|v| v.as_str()) == Some(name))
        .and_then(|h| h.get("value").and_then(|v| v.as_str()))
        .unwrap()
}

#[test]
fn committed_redacted_har() {
    let har =
        json::parse(&fs::read_to_string(examples().join("sample.redacted.har")).unwrap()).unwrap();
    let entries = har
        .get("log")
        .unwrap()
        .get("entries")
        .unwrap()
        .as_array()
        .unwrap();
    assert_eq!(entries.len(), 6);
    let e0 = &entries[0];
    assert_eq!(
        e0.get("request").unwrap().get("url"),
        Some(&JsonValue::Str(
            "https://api.example.com/v1/users?api_key=[REDACTED]&page=2".to_string()
        ))
    );
    assert_eq!(
        header_value(e0, "request", "Authorization"),
        "Bearer [REDACTED]"
    );
    assert_eq!(
        header_value(e0, "request", "Cookie"),
        "session=[REDACTED]; theme=[REDACTED]"
    );
    assert_eq!(
        e0.get("request")
            .unwrap()
            .get("cookies")
            .unwrap()
            .as_array()
            .unwrap()[0]
            .get("value"),
        Some(&JsonValue::Str("[REDACTED]".to_string()))
    );
    assert_eq!(
        e0.get("request")
            .unwrap()
            .get("queryString")
            .unwrap()
            .as_array()
            .unwrap()[0]
            .get("value"),
        Some(&JsonValue::Str("[REDACTED]".to_string()))
    );
    assert_eq!(
        header_value(e0, "response", "Set-Cookie"),
        "session=[REDACTED]; Path=/; HttpOnly; Secure"
    );
    assert_eq!(
        e0.get("response")
            .unwrap()
            .get("content")
            .unwrap()
            .get("text"),
        Some(&JsonValue::Str(
            "[{\"id\":1,\"name\":\"Demo User\",\"email\":\"demo.user@example.com\"}]".to_string()
        ))
    );
    let e1 = &entries[1];
    let post = e1
        .get("request")
        .unwrap()
        .get("postData")
        .unwrap()
        .get("text")
        .unwrap()
        .as_str()
        .unwrap();
    assert_eq!(
        json::parse(post).unwrap(),
        json::parse(r#"{"grant_type": "password", "username": "demo@example.com", "password": "[REDACTED]", "client_secret": "[REDACTED]"}"#).unwrap()
    );
    let resp = e1
        .get("response")
        .unwrap()
        .get("content")
        .unwrap()
        .get("text")
        .unwrap()
        .as_str()
        .unwrap();
    assert_eq!(
        json::parse(resp).unwrap(),
        json::parse(r#"{"access_token": "[REDACTED]", "refresh_token": "[REDACTED]", "token_type": "Bearer", "expires_in": 3600}"#).unwrap()
    );
    assert_eq!(
        entries[2].get("request").unwrap().get("url"),
        Some(&JsonValue::Str(
            "https://demo:[REDACTED]@internal.example.com/status?debug=1".to_string()
        ))
    );
    assert_eq!(
        header_value(&entries[2], "request", "X-API-Key"),
        "[REDACTED]"
    );
    assert_eq!(
        entries[3]
            .get("request")
            .unwrap()
            .get("postData")
            .unwrap()
            .get("text"),
        Some(&JsonValue::Str(
            "name=Demo+User&password=%5BREDACTED%5D&csrf_token=%5BREDACTED%5D".to_string()
        ))
    );
    assert_eq!(
        entries[3]
            .get("request")
            .unwrap()
            .get("postData")
            .unwrap()
            .get("params")
            .unwrap()
            .as_array()
            .unwrap()[1]
            .get("value"),
        Some(&JsonValue::Str("[REDACTED]".to_string()))
    );
    assert_eq!(
        entries[4].get("request").unwrap().get("url"),
        Some(&JsonValue::Str(
            "https://analytics.example.com/collect?uid=42&session_id=[REDACTED]".to_string()
        ))
    );
    assert_eq!(
        entries[5].get("request").unwrap().get("url"),
        Some(&JsonValue::Str(
            "https://app.example.com/callback#access_token=[REDACTED]&token_type=Bearer&expires_in=3600".to_string()
        ))
    );
}

fn extract_hex6(text: &str, prefix: &str, suffix: &str) -> String {
    let start = text
        .find(prefix)
        .unwrap_or_else(|| panic!("missing {prefix} in {text}"))
        + prefix.len();
    let rest = &text[start..];
    let end = rest.find(suffix).unwrap_or(rest.len());
    rest[..end].to_string()
}

#[test]
fn committed_hashed_har() {
    let har =
        json::parse(&fs::read_to_string(examples().join("sample.hashed.har")).unwrap()).unwrap();
    let entries = har
        .get("log")
        .unwrap()
        .get("entries")
        .unwrap()
        .as_array()
        .unwrap();
    assert_eq!(entries.len(), 5); // analytics.example.com entry dropped
    assert!(entries.iter().all(|e| !e
        .get("request")
        .unwrap()
        .get("url")
        .unwrap()
        .as_str()
        .unwrap()
        .contains("analytics.example.com")));
    let e0 = &entries[0];
    let url = e0
        .get("request")
        .unwrap()
        .get("url")
        .unwrap()
        .as_str()
        .unwrap();
    let url_block = &url[url.find("api_key=").unwrap()..];
    assert!(url_block.starts_with("api_key=[REDACTED:query%23"));
    let query_hex = extract_hex6(url_block, "api_key=[REDACTED:query%23", "]");
    assert_eq!(query_hex.len(), 6);
    assert_eq!(
        e0.get("request")
            .unwrap()
            .get("queryString")
            .unwrap()
            .as_array()
            .unwrap()[0]
            .get("value"),
        Some(&JsonValue::Str(format!("[REDACTED:query#{}]", query_hex)))
    );
    assert!(header_value(e0, "request", "Authorization").starts_with("Bearer [REDACTED:auth#"));
    let cookie_header = header_value(e0, "request", "Cookie");
    let session_hex = extract_hex6(cookie_header, "session=[REDACTED:cookie#", "]");
    assert_eq!(
        e0.get("request")
            .unwrap()
            .get("cookies")
            .unwrap()
            .as_array()
            .unwrap()[0]
            .get("value"),
        Some(&JsonValue::Str(format!(
            "[REDACTED:cookie#{}]",
            session_hex
        )))
    );
    assert_eq!(
        header_value(e0, "response", "Set-Cookie"),
        format!(
            "session=[REDACTED:cookie#{}]; Path=/; HttpOnly; Secure",
            session_hex
        )
    );
    assert_eq!(
        e0.get("response")
            .unwrap()
            .get("cookies")
            .unwrap()
            .as_array()
            .unwrap()[0]
            .get("value"),
        Some(&JsonValue::Str(format!(
            "[REDACTED:cookie#{}]",
            session_hex
        )))
    );
    assert!(e0
        .get("serverIPAddress")
        .unwrap()
        .as_str()
        .unwrap()
        .starts_with("[REDACTED:ip#"));
    assert_eq!(
        e0.get("response").unwrap().get("content"),
        Some(
            &json::parse(r#"{"size": 0, "mimeType": "application/json", "_stripped": true}"#)
                .unwrap()
        )
    );
    let e1 = &entries[1];
    let body = json::parse(
        e1.get("request")
            .unwrap()
            .get("postData")
            .unwrap()
            .get("text")
            .unwrap()
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert!(body
        .get("username")
        .unwrap()
        .as_str()
        .unwrap()
        .starts_with("[REDACTED:email#"));
    assert!(body
        .get("password")
        .unwrap()
        .as_str()
        .unwrap()
        .starts_with("[REDACTED:body#"));
    assert!(body
        .get("client_secret")
        .unwrap()
        .as_str()
        .unwrap()
        .starts_with("[REDACTED:body#"));
    assert_eq!(
        e1.get("response")
            .unwrap()
            .get("content")
            .unwrap()
            .get("_stripped"),
        Some(&JsonValue::Bool(true))
    );
    let e2 = &entries[2];
    let xff = e2
        .get("request")
        .unwrap()
        .get("headers")
        .unwrap()
        .as_array()
        .unwrap()[2]
        .get("value")
        .unwrap()
        .as_str()
        .unwrap();
    assert!(xff.starts_with("[REDACTED:ip#"));
    let e3 = &entries[3];
    let form_text = e3
        .get("request")
        .unwrap()
        .get("postData")
        .unwrap()
        .get("text")
        .unwrap()
        .as_str()
        .unwrap();
    let pass_hex = extract_hex6(form_text, "password=%5BREDACTED%3Abody%23", "%5D");
    assert_eq!(pass_hex.len(), 6);
    assert_eq!(
        e3.get("request")
            .unwrap()
            .get("postData")
            .unwrap()
            .get("params")
            .unwrap()
            .as_array()
            .unwrap()[1]
            .get("value"),
        Some(&JsonValue::Str(format!("[REDACTED:body#{}]", pass_hex)))
    );
    for entry in entries {
        for header in entry
            .get("request")
            .unwrap()
            .get("headers")
            .unwrap()
            .as_array()
            .unwrap()
        {
            let value = header.get("value").unwrap().as_str().unwrap();
            assert!(!value.contains("DUMMY_"));
        }
    }
}

#[test]
fn committed_redact_reports() {
    let text = fs::read_to_string(examples().join("redact-report.txt")).unwrap();
    assert!(text.contains("Redacted: 27 sensitive item(s) in 6 entries"));
    assert!(text.contains("Stripped: 0 response body(ies)"));
    let md = fs::read_to_string(examples().join("redact-report.md")).unwrap();
    assert!(md.contains("**Mode:** `hash`"));
    assert!(md.contains("**Entries:** 6 total · 5 out · 1 dropped · 5 affected"));
    assert!(md.contains("**Stripped bodies:** 4"));
    assert!(md.contains("## Dropped entries"));
    assert!(md.contains("| 4 | GET | analytics.example.com | `/collect` |"));
}

#[test]
fn committed_rules() {
    let text = fs::read_to_string(examples().join("rules.txt")).unwrap();
    assert!(text.contains("sensitive-field catalog"));
    assert!(text.contains("authorization") && text.contains("x-api-key"));
    assert!(text.contains("[REDACTED:<kind>#<hex6>]"));
}

// Keep Path import used across platforms.
#[allow(dead_code)]
fn _path_helper(p: &Path) -> bool {
    p.exists()
}
