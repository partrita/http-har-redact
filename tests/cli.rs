//! End-to-end CLI tests against the compiled binary (stdout, stderr, exit codes, files).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use http_har_redact::json::{self, JsonValue};

const BIN: &str = env!("CARGO_BIN_EXE_http-har-redact");

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> TempDir {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path =
            std::env::temp_dir().join(format!("hrr_cli_{}_{}_{}", std::process::id(), tag, n));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        TempDir { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run(args: &[&str], cwd: &Path) -> Output {
    Command::new(BIN)
        .args(args)
        .current_dir(cwd)
        .output()
        .expect("binary runs")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).to_string()
}

fn code(out: &Output) -> i32 {
    out.status.code().unwrap_or(-1)
}

fn hdrs(pairs: &[(&str, &str)]) -> Vec<JsonValue> {
    pairs
        .iter()
        .map(|(n, v)| {
            JsonValue::Object(vec![
                ("name".to_string(), JsonValue::Str(n.to_string())),
                ("value".to_string(), JsonValue::Str(v.to_string())),
            ])
        })
        .collect()
}

fn make_entry(
    url: &str,
    method: &str,
    req_headers: Vec<JsonValue>,
    req_cookies: Vec<JsonValue>,
) -> JsonValue {
    JsonValue::Object(vec![
        (
            "request".to_string(),
            JsonValue::Object(vec![
                ("method".to_string(), JsonValue::Str(method.to_string())),
                ("url".to_string(), JsonValue::Str(url.to_string())),
                ("headers".to_string(), JsonValue::Array(req_headers)),
                ("cookies".to_string(), JsonValue::Array(req_cookies)),
            ]),
        ),
        (
            "response".to_string(),
            JsonValue::Object(vec![
                ("headers".to_string(), JsonValue::Array(vec![])),
                ("cookies".to_string(), JsonValue::Array(vec![])),
                (
                    "content".to_string(),
                    JsonValue::Object(vec![
                        ("size".to_string(), JsonValue::Int(0)),
                        (
                            "mimeType".to_string(),
                            JsonValue::Str("text/plain".to_string()),
                        ),
                        ("text".to_string(), JsonValue::Str(String::new())),
                    ]),
                ),
            ]),
        ),
    ])
}

fn make_har(entries: Vec<JsonValue>) -> String {
    let har = JsonValue::Object(vec![(
        "log".to_string(),
        JsonValue::Object(vec![
            ("version".to_string(), JsonValue::Str("1.2".to_string())),
            ("entries".to_string(), JsonValue::Array(entries)),
        ]),
    )]);
    format!("{}\n", json::dump_pretty(&har))
}

fn write_har(dir: &TempDir, name: &str, entries: Vec<JsonValue>) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, make_har(entries)).unwrap();
    path
}

fn sample_entries() -> Vec<JsonValue> {
    let mut e0 = make_entry(
        "https://api.example.com/v1/users?api_key=RAW_KEY&page=2",
        "GET",
        hdrs(&[
            ("Authorization", "Bearer RAW_TOKEN"),
            ("Cookie", "sid=RAW_SID"),
            ("X-Trace", "t-1"),
        ]),
        vec![JsonValue::Object(vec![
            ("name".to_string(), JsonValue::Str("sid".to_string())),
            ("value".to_string(), JsonValue::Str("RAW_SID".to_string())),
        ])],
    );
    let obj = e0.as_object_mut().unwrap();
    let request = obj
        .iter_mut()
        .find(|(k, _)| k == "request")
        .unwrap()
        .1
        .as_object_mut()
        .unwrap();
    request.push((
        "queryString".to_string(),
        JsonValue::Array(vec![
            JsonValue::Object(vec![
                ("name".to_string(), JsonValue::Str("api_key".to_string())),
                ("value".to_string(), JsonValue::Str("RAW_KEY".to_string())),
            ]),
            JsonValue::Object(vec![
                ("name".to_string(), JsonValue::Str("page".to_string())),
                ("value".to_string(), JsonValue::Str("2".to_string())),
            ]),
        ]),
    ));
    let response = obj
        .iter_mut()
        .find(|(k, _)| k == "response")
        .unwrap()
        .1
        .as_object_mut()
        .unwrap();
    response[0].1 = JsonValue::Array(hdrs(&[("Set-Cookie", "sid=RAW_SID; Path=/; HttpOnly")]));
    let content = response
        .iter_mut()
        .find(|(k, _)| k == "content")
        .unwrap()
        .1
        .as_object_mut()
        .unwrap();
    for (k, v) in content.iter_mut() {
        match k.as_str() {
            "size" => *v = JsonValue::Int(42),
            "mimeType" => *v = JsonValue::Str("application/json".to_string()),
            "text" => {
                *v = JsonValue::Str("{\"access_token\":\"RAW_ACCESS\",\"ok\":true}".to_string())
            }
            _ => {}
        }
    }
    obj.push((
        "serverIPAddress".to_string(),
        JsonValue::Str("198.51.100.10".to_string()),
    ));

    let mut e1 = make_entry(
        "https://analytics.example.com/collect?session_id=RAW_ANALYTICS",
        "GET",
        hdrs(&[("Cookie", "aid=RAW_AID")]),
        vec![],
    );
    let request = e1
        .as_object_mut()
        .unwrap()
        .iter_mut()
        .find(|(k, _)| k == "request")
        .unwrap()
        .1
        .as_object_mut()
        .unwrap();
    request.push((
        "postData".to_string(),
        JsonValue::Object(vec![
            (
                "mimeType".to_string(),
                JsonValue::Str("application/json".to_string()),
            ),
            (
                "text".to_string(),
                JsonValue::Str("{\"password\":\"RAW_PASS\"}".to_string()),
            ),
        ]),
    ));
    e1.as_object_mut().unwrap().push((
        "serverIPAddress".to_string(),
        JsonValue::Str("198.51.100.30".to_string()),
    ));
    vec![e0, e1]
}

#[test]
fn audit_exit_1_when_findings_and_text_output() {
    let dir = TempDir::new("audit_text");
    let inp = write_har(&dir, "in.har", sample_entries());
    let out = run(&["audit", "in.har"], dir.path());
    assert_eq!(code(&out), 1);
    let text = stdout(&out);
    assert!(text.contains("audit report"));
    assert!(text.contains("http-har-redact 0.2.0 — audit report"));
    assert!(!text.contains("RAW_"));
    assert!(!text.contains("198.51.100.10"));
    let _ = inp;
}

#[test]
fn audit_exit_0_when_clean() {
    let dir = TempDir::new("audit_clean");
    write_har(
        &dir,
        "clean.har",
        vec![make_entry(
            "https://example.com/",
            "GET",
            hdrs(&[("Accept", "text/html")]),
            vec![],
        )],
    );
    let out = run(&["audit", "clean.har"], dir.path());
    assert_eq!(code(&out), 0);
    assert!(stdout(&out).contains("No sensitive findings."));
}

#[test]
fn audit_output_file_and_format_inference() {
    let dir = TempDir::new("audit_out");
    write_har(&dir, "in.har", sample_entries());

    let out = run(&["audit", "in.har", "--output", "audit.json"], dir.path());
    assert_eq!(code(&out), 1);
    assert!(stdout(&out).is_empty());
    assert!(stderr(&out).contains("wrote audit.json"));
    let payload = json::parse(&fs::read_to_string(dir.join("audit.json")).unwrap()).unwrap();
    assert_eq!(
        payload.get("command"),
        Some(&JsonValue::Str("audit".to_string()))
    );
    assert_eq!(
        payload.get("version"),
        Some(&JsonValue::Str("0.2.0".to_string()))
    );

    let out = run(&["audit", "in.har", "--output", "audit.md"], dir.path());
    assert_eq!(code(&out), 1);
    assert!(fs::read_to_string(dir.join("audit.md"))
        .unwrap()
        .starts_with("# http-har-redact audit report"));

    let out = run(
        &[
            "audit",
            "in.har",
            "--format",
            "json",
            "--output",
            "audit.txt",
        ],
        dir.path(),
    );
    assert_eq!(code(&out), 1);
    let payload = json::parse(&fs::read_to_string(dir.join("audit.txt")).unwrap()).unwrap();
    assert_eq!(
        payload.get("tool"),
        Some(&JsonValue::Str("http-har-redact".to_string()))
    );
}

#[test]
fn audit_unwritable_output() {
    let dir = TempDir::new("audit_unwritable");
    write_har(&dir, "in.har", sample_entries());
    let out = run(
        &["audit", "in.har", "--output", "missing/r.json"],
        dir.path(),
    );
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains("cannot write"));
}

#[test]
fn audit_missing_and_invalid_input() {
    let dir = TempDir::new("audit_invalid");
    let out = run(&["audit", "nope.har"], dir.path());
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains("file not found"));

    fs::write(dir.join("bad.har"), "{oops").unwrap();
    let out = run(&["audit", "bad.har"], dir.path());
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains("not valid JSON"));

    fs::write(dir.join("not.har"), "{\"log\": {}}").unwrap();
    let out = run(&["audit", "not.har"], dir.path());
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains("entries"));
}

#[test]
fn redact_writes_output_and_report() {
    let dir = TempDir::new("redact_basic");
    write_har(&dir, "in.har", sample_entries());
    let out = run(&["redact", "in.har", "-o", "out.har"], dir.path());
    assert_eq!(code(&out), 0);
    let report = stdout(&out);
    assert!(report.contains("redact report"));
    assert!(!report.contains("RAW_"));
    let redacted = fs::read_to_string(dir.join("out.har")).unwrap();
    for secret in [
        "RAW_KEY",
        "RAW_TOKEN",
        "RAW_SID",
        "RAW_ACCESS",
        "RAW_ANALYTICS",
        "RAW_AID",
        "RAW_PASS",
    ] {
        assert!(!redacted.contains(secret), "leaked {secret}");
    }
    assert!(redacted.contains("198.51.100.10")); // IPs untouched without --redact-ips
    let parsed = json::parse(&redacted).unwrap();
    let e0 = &parsed
        .get("log")
        .unwrap()
        .get("entries")
        .unwrap()
        .as_array()
        .unwrap()[0];
    let headers = e0
        .get("request")
        .unwrap()
        .get("headers")
        .unwrap()
        .as_array()
        .unwrap();
    assert_eq!(
        headers[0].get("value"),
        Some(&JsonValue::Str("Bearer [REDACTED]".to_string()))
    );
    let body = e0
        .get("response")
        .unwrap()
        .get("content")
        .unwrap()
        .get("text")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        json::parse(&body).unwrap(),
        json::parse("{\"access_token\": \"[REDACTED]\", \"ok\": true}").unwrap()
    );
}

#[test]
fn redact_report_file_and_format_inference() {
    let dir = TempDir::new("redact_report");
    write_har(&dir, "in.har", sample_entries());
    let out = run(
        &["redact", "in.har", "-o", "out.har", "--report", "report.md"],
        dir.path(),
    );
    assert_eq!(code(&out), 0);
    assert!(stdout(&out).is_empty());
    assert!(stderr(&out).contains("wrote report.md"));
    let text = fs::read_to_string(dir.join("report.md")).unwrap();
    assert!(text.starts_with("# http-har-redact redact report"));
    assert!(!text.contains("RAW_"));
}

#[test]
fn redact_output_path_guards() {
    let dir = TempDir::new("redact_guards");
    write_har(&dir, "in.har", sample_entries());
    let before = fs::read_to_string(dir.join("in.har")).unwrap();

    let out = run(&["redact", "in.har", "-o", "in.har"], dir.path());
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains("must differ"));
    assert_eq!(fs::read_to_string(dir.join("in.har")).unwrap(), before);

    let out = run(
        &["redact", "in.har", "-o", "out.har", "--report", "in.har"],
        dir.path(),
    );
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains("report path must differ"));
    assert!(!dir.join("out.har").exists());

    let out = run(
        &["redact", "in.har", "-o", "out.har", "--report", "out.har"],
        dir.path(),
    );
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains("report path must differ"));
    assert!(!dir.join("out.har").exists());

    let out = run(&["redact", "in.har", "-o", "missing/out.har"], dir.path());
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains("cannot write"));
}

#[test]
fn redact_fail_on_findings() {
    let dir = TempDir::new("redact_fail");
    write_har(&dir, "in.har", sample_entries());
    let out = run(
        &["redact", "in.har", "-o", "out.har", "--fail-on-findings"],
        dir.path(),
    );
    assert_eq!(code(&out), 1);
    assert!(stderr(&out).contains("sensitive item(s) were redacted"));
    assert!(dir.join("out.har").exists());
    assert!(!fs::read_to_string(dir.join("out.har"))
        .unwrap()
        .contains("RAW_KEY"));

    write_har(
        &dir,
        "clean.har",
        vec![make_entry("https://example.com/", "GET", vec![], vec![])],
    );
    let out = run(
        &[
            "redact",
            "clean.har",
            "-o",
            "clean.out.har",
            "--fail-on-findings",
        ],
        dir.path(),
    );
    assert_eq!(code(&out), 0);
}

#[test]
fn policy_flags_reach_the_engine() {
    let dir = TempDir::new("policy_flags");
    let mut entry = make_entry(
        "https://api.example.com/x?coupon=SAVE50&token=RAW_TOK",
        "GET",
        hdrs(&[
            ("Cookie", "sid=RAW_SID"),
            ("X-Custom", "secret"),
            ("Authorization", "Bearer RAW_AUTH"),
        ]),
        vec![],
    );
    let obj = entry.as_object_mut().unwrap();
    let request = obj
        .iter_mut()
        .find(|(k, _)| k == "request")
        .unwrap()
        .1
        .as_object_mut()
        .unwrap();
    request.push((
        "postData".to_string(),
        JsonValue::Object(vec![
            (
                "mimeType".to_string(),
                JsonValue::Str("application/json".to_string()),
            ),
            (
                "text".to_string(),
                JsonValue::Str("{\"pin\":\"1234\",\"password\":\"RAW_P\"}".to_string()),
            ),
        ]),
    ));
    let response = obj
        .iter_mut()
        .find(|(k, _)| k == "response")
        .unwrap()
        .1
        .as_object_mut()
        .unwrap();
    let content = response
        .iter_mut()
        .find(|(k, _)| k == "content")
        .unwrap()
        .1
        .as_object_mut()
        .unwrap();
    for (k, v) in content.iter_mut() {
        match k.as_str() {
            "size" => *v = JsonValue::Int(28),
            "mimeType" => *v = JsonValue::Str("application/json".to_string()),
            "text" => {
                *v = JsonValue::Str(
                    "{\"token\":\"RAW_RESP_TOK\",\"ip\":\"198.51.100.9\"}".to_string(),
                )
            }
            _ => {}
        }
    }
    obj.push((
        "serverIPAddress".to_string(),
        JsonValue::Str("198.51.100.8".to_string()),
    ));
    write_har(&dir, "in.har", vec![entry]);

    let out = run(
        &[
            "redact",
            "in.har",
            "-o",
            "out.har",
            "--mode",
            "hash",
            "--keep-header",
            "cookie",
            "--redact-header",
            "x-custom",
            "--redact-query",
            "coupon",
            "--redact-body-key",
            "pin",
            "--strip-response-body",
            "--redact-ips",
            "--redact-emails",
            "--report",
            "r.json",
        ],
        dir.path(),
    );
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let redacted = json::parse(&fs::read_to_string(dir.join("out.har")).unwrap()).unwrap();
    let e = &redacted
        .get("log")
        .unwrap()
        .get("entries")
        .unwrap()
        .as_array()
        .unwrap()[0];
    let headers = e
        .get("request")
        .unwrap()
        .get("headers")
        .unwrap()
        .as_array()
        .unwrap();
    assert_eq!(
        headers[0].get("value"),
        Some(&JsonValue::Str("sid=RAW_SID".to_string()))
    ); // kept
    assert!(headers[1]
        .get("value")
        .unwrap()
        .as_str()
        .unwrap()
        .starts_with("[REDACTED:header#"));
    assert!(headers[2]
        .get("value")
        .unwrap()
        .as_str()
        .unwrap()
        .starts_with("Bearer [REDACTED:auth#"));
    assert!(e
        .get("request")
        .unwrap()
        .get("url")
        .unwrap()
        .as_str()
        .unwrap()
        .contains("coupon=[REDACTED:query"));
    let post_text = e
        .get("request")
        .unwrap()
        .get("postData")
        .unwrap()
        .get("text")
        .unwrap()
        .as_str()
        .unwrap();
    assert!(post_text.starts_with("{\"pin\":\"[REDACTED:body#"));
    let parsed_post = json::parse(post_text).unwrap();
    assert!(parsed_post.get("password").is_some());
    assert_ne!(
        parsed_post.get("password"),
        Some(&JsonValue::Str("RAW_P".to_string()))
    );
    let content = e.get("response").unwrap().get("content").unwrap();
    assert!(content.get("text").is_none());
    assert_eq!(content.get("_stripped"), Some(&JsonValue::Bool(true)));
    assert!(e
        .get("serverIPAddress")
        .unwrap()
        .as_str()
        .unwrap()
        .starts_with("[REDACTED:ip#"));

    let report = json::parse(&fs::read_to_string(dir.join("r.json")).unwrap()).unwrap();
    assert_eq!(
        report.get("mode"),
        Some(&JsonValue::Str("hash".to_string()))
    );
    assert_eq!(report.get("stripped_bodies"), Some(&JsonValue::Int(1)));
    let policy = report.get("policy").unwrap();
    assert_eq!(
        policy.get("keep_headers"),
        Some(&JsonValue::Array(vec![JsonValue::Str(
            "cookie".to_string()
        )]))
    );
    assert_eq!(
        policy.get("redact_headers"),
        Some(&JsonValue::Array(vec![JsonValue::Str(
            "x-custom".to_string()
        )]))
    );
    assert_eq!(
        policy.get("redact_queries"),
        Some(&JsonValue::Array(vec![JsonValue::Str(
            "coupon".to_string()
        )]))
    );
    assert_eq!(
        policy.get("redact_body_keys"),
        Some(&JsonValue::Array(vec![JsonValue::Str("pin".to_string())]))
    );
    assert_eq!(policy.get("drop_hosts"), Some(&JsonValue::Array(vec![])));
    assert_eq!(policy.get("redact_ips"), Some(&JsonValue::Bool(true)));
}

#[test]
fn audit_policy_flags_and_drop_host() {
    let dir = TempDir::new("audit_drop");
    write_har(&dir, "in.har", sample_entries());
    let out = run(
        &[
            "audit",
            "in.har",
            "--drop-host",
            "analytics.example.com",
            "--redact-ips",
            "--format",
            "json",
        ],
        dir.path(),
    );
    assert_eq!(code(&out), 1);
    let payload = json::parse(&stdout(&out)).unwrap();
    assert_eq!(payload.get("entries_dropped"), Some(&JsonValue::Int(1)));
    let dropped = payload.get("dropped_entries").unwrap().as_array().unwrap();
    assert_eq!(
        dropped[0].get("host"),
        Some(&JsonValue::Str("analytics.example.com".to_string()))
    );
    assert_eq!(
        payload.get("policy").unwrap().get("drop_hosts"),
        Some(&JsonValue::Array(vec![JsonValue::Str(
            "analytics.example.com".to_string()
        )]))
    );
    assert_eq!(
        payload.get("policy").unwrap().get("redact_ips"),
        Some(&JsonValue::Bool(true))
    );
    assert_eq!(
        payload.get("by_kind").unwrap().get("ip"),
        Some(&JsonValue::Int(1))
    );
    assert!(!stdout(&out).contains("198.51.100.10"));
}

#[test]
fn rules_version_and_help() {
    let dir = TempDir::new("misc");
    let out = run(&["rules"], dir.path());
    assert_eq!(code(&out), 0);
    assert!(stdout(&out).starts_with("http-har-redact 0.2.0 — sensitive-field catalog"));

    let out = run(&["rules", "--format", "json"], dir.path());
    assert_eq!(code(&out), 0);
    let payload = json::parse(&stdout(&out)).unwrap();
    assert_eq!(
        payload.get("tool"),
        Some(&JsonValue::Str("http-har-redact".to_string()))
    );
    assert_eq!(
        payload.get("modes"),
        Some(&json::parse("[\"redact\", \"hash\"]").unwrap())
    );

    let out = run(&["version"], dir.path());
    assert_eq!(code(&out), 0);
    assert_eq!(stdout(&out).trim(), "http-har-redact 0.2.0");

    let out = run(&["--help"], dir.path());
    assert_eq!(code(&out), 0);
    assert!(stdout(&out)
        .starts_with("usage: http-har-redact [-h] [--version] {audit,redact,rules,version} ..."));

    let out = run(&["--version"], dir.path());
    assert_eq!(code(&out), 0);
    assert_eq!(stdout(&out).trim(), "http-har-redact 0.2.0");
}

#[test]
fn invalid_options_exit_2() {
    let dir = TempDir::new("invalid_opts");
    write_har(&dir, "in.har", sample_entries());
    for args in [
        vec!["audit", "in.har", "--format", "xml"],
        vec!["redact", "in.har", "-o", "o.har", "--mode", "nope"],
        vec!["redact", "in.har"],
        vec!["bogus"],
        vec![],
    ] {
        let out = run(&args, dir.path());
        assert_eq!(code(&out), 2, "{args:?}: {}", stderr(&out));
    }
}

#[test]
fn base64_body_via_cli() {
    let dir = TempDir::new("b64");
    let payload = "{\"password\": \"RAW_B64\", \"keep\": 1}";
    let encoded = http_har_redact::urlparse::b64encode(payload.as_bytes());
    let mut entry = make_entry("https://x.example.com/", "GET", vec![], vec![]);
    let obj = entry.as_object_mut().unwrap();
    let content = obj
        .iter_mut()
        .find(|(k, _)| k == "response")
        .unwrap()
        .1
        .as_object_mut()
        .unwrap()
        .iter_mut()
        .find(|(k, _)| k == "content")
        .unwrap()
        .1
        .as_object_mut()
        .unwrap();
    *content = vec![
        ("size".to_string(), JsonValue::Int(payload.len() as i64)),
        (
            "mimeType".to_string(),
            JsonValue::Str("application/json".to_string()),
        ),
        ("encoding".to_string(), JsonValue::Str("base64".to_string())),
        ("text".to_string(), JsonValue::Str(encoded)),
    ];
    write_har(&dir, "in.har", vec![entry]);
    let out = run(&["redact", "in.har", "-o", "out.har"], dir.path());
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let redacted = json::parse(&fs::read_to_string(dir.join("out.har")).unwrap()).unwrap();
    let text = redacted
        .get("log")
        .unwrap()
        .get("entries")
        .unwrap()
        .as_array()
        .unwrap()[0]
        .get("response")
        .unwrap()
        .get("content")
        .unwrap()
        .get("text")
        .unwrap()
        .as_str()
        .unwrap();
    let decoded =
        String::from_utf8(http_har_redact::urlparse::b64decode_lenient(text).unwrap()).unwrap();
    assert_eq!(
        json::parse(&decoded).unwrap(),
        json::parse("{\"password\": \"[REDACTED]\", \"keep\": 1}").unwrap()
    );
}

#[test]
fn round_trip_audit_after_redact_is_clean() {
    let dir = TempDir::new("roundtrip");
    write_har(&dir, "in.har", sample_entries());
    let out = run(&["redact", "in.har", "-o", "out.har"], dir.path());
    assert_eq!(code(&out), 0);
    let out = run(&["audit", "out.har"], dir.path());
    assert_eq!(code(&out), 0);
    assert!(stdout(&out).contains("No sensitive findings."));
}
