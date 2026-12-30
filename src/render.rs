//! Text, Markdown and JSON renderers for audit, redact and rules output.

use crate::engine::{by_kind_json, Finding, ProcessResult};
use crate::json::{self, JsonValue};
use crate::rules::{
    Policy, API_KEY_HEADERS, AUTH_HEADERS, COOKIE_HEADERS, CSRF_HEADERS, KINDS, MODES,
    OTHER_SENSITIVE_HEADERS, SENSITIVE_KEY_EXACT, SENSITIVE_KEY_PREFIXES, SENSITIVE_KEY_SUFFIXES,
    SESSION_HEADERS,
};
use crate::TOOL_NAME;

pub const FORMATS: [&str; 3] = ["text", "json", "markdown"];

fn ljust(text: &str, width: usize) -> String {
    let len = text.chars().count();
    if len >= width {
        text.to_string()
    } else {
        let mut out = text.to_string();
        out.push_str(&" ".repeat(width - len));
        out
    }
}

fn rjust(text: &str, width: usize) -> String {
    let len = text.chars().count();
    if len >= width {
        text.to_string()
    } else {
        let mut out = " ".repeat(width - len);
        out.push_str(text);
        out
    }
}

/// Python `PurePosixPath(output).suffix` (lowercased).
fn suffix_lower(output: &str) -> String {
    let name = output.rsplit('/').next().unwrap_or(output);
    match name.rfind('.') {
        Some(idx) if idx > 0 && idx + 1 < name.len() => name[idx..].to_lowercase(),
        _ => String::new(),
    }
}

pub fn infer_format(output: Option<&str>) -> String {
    let Some(output) = output else {
        return "text".to_string();
    };
    if output.is_empty() {
        return "text".to_string();
    }
    let suffix = suffix_lower(output);
    if suffix == ".json" {
        return "json".to_string();
    }
    if suffix == ".md" || suffix == ".markdown" {
        return "markdown".to_string();
    }
    "text".to_string()
}

pub fn resolve_format(explicit: Option<&str>, output: Option<&str>) -> String {
    match explicit {
        Some(fmt) if !fmt.is_empty() => fmt.to_string(),
        _ => infer_format(output),
    }
}

fn md_escape(text: &str) -> String {
    text.replace('|', "\\|").replace('\n', " ")
}

/// Kind totals sorted by (-count, kind).
fn by_kind_lines(result: &ProcessResult) -> Vec<(String, usize)> {
    let mut pairs = result.by_kind();
    pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    pairs
}

fn findings_json(result: &ProcessResult) -> JsonValue {
    JsonValue::Array(result.findings.iter().map(|f| f.to_json()).collect())
}

const FINDING_HEADERS: [&str; 9] = [
    "#", "ENTRY", "PART", "METHOD", "HOST", "PATH", "LOCATION", "KIND", "COUNT",
];

fn findings_table(finding: &Finding, index: usize) -> [String; 9] {
    [
        index.to_string(),
        finding.entry.to_string(),
        finding.phase.clone(),
        if finding.method.is_empty() {
            "-".to_string()
        } else {
            finding.method.clone()
        },
        if finding.host.is_empty() {
            "-".to_string()
        } else {
            finding.host.clone()
        },
        if finding.path.is_empty() {
            "-".to_string()
        } else {
            finding.path.clone()
        },
        finding.location.clone(),
        finding.kind.clone(),
        finding.count.to_string(),
    ]
}

fn text_findings(result: &ProcessResult) -> Vec<String> {
    let rows: Vec<[String; 9]> = result
        .findings
        .iter()
        .enumerate()
        .map(|(i, f)| findings_table(f, i + 1))
        .collect();
    if rows.is_empty() {
        return Vec::new();
    }
    let lower_headers = [
        "#", "entry", "part", "method", "host", "path", "location", "kind", "count",
    ];
    let mut widths = [0usize; 9];
    for (i, width) in widths.iter_mut().enumerate() {
        let mut w = FINDING_HEADERS[i].chars().count();
        for row in &rows {
            w = w.max(row[i].chars().count());
        }
        *width = w;
    }
    let mut out: Vec<String> = Vec::new();
    let header_cells: Vec<String> = (0..9)
        .map(|i| {
            let label = if i == 0 || i == 8 {
                FINDING_HEADERS[i]
            } else {
                lower_headers[i]
            };
            ljust(label, widths[i])
        })
        .collect();
    out.push(
        format!("  {}", header_cells.join("  "))
            .trim_end()
            .to_string(),
    );
    for row in &rows {
        let cells: Vec<String> = (0..9).map(|i| ljust(&row[i], widths[i])).collect();
        out.push(format!("  {}", cells.join("  ")).trim_end().to_string());
    }
    out
}

pub fn render_audit(
    result: &ProcessResult,
    input_path: &str,
    policy: &Policy,
    version: &str,
    fmt: &str,
) -> String {
    if fmt == "json" {
        let payload = JsonValue::Object(vec![
            ("tool".to_string(), JsonValue::Str(TOOL_NAME.to_string())),
            ("version".to_string(), JsonValue::Str(version.to_string())),
            ("command".to_string(), JsonValue::Str("audit".to_string())),
            ("input".to_string(), JsonValue::Str(input_path.to_string())),
            (
                "entries_total".to_string(),
                JsonValue::Int(result.entries_total as i64),
            ),
            (
                "entries_scanned".to_string(),
                JsonValue::Int(result.entries_scanned as i64),
            ),
            (
                "entries_dropped".to_string(),
                JsonValue::Int(result.dropped.len() as i64),
            ),
            (
                "entries_affected".to_string(),
                JsonValue::Int(result.entries_affected() as i64),
            ),
            (
                "total_findings".to_string(),
                JsonValue::Int(result.total_findings() as i64),
            ),
            ("by_kind".to_string(), by_kind_json(&result.by_kind())),
            (
                "dropped_entries".to_string(),
                JsonValue::Array(result.dropped.iter().map(|d| d.to_json()).collect()),
            ),
            ("policy".to_string(), policy.to_json()),
            ("findings".to_string(), findings_json(result)),
        ]);
        let mut out = json::dump_pretty(&payload);
        out.push('\n');
        return out;
    }
    if fmt == "markdown" {
        return audit_markdown(result, input_path);
    }
    audit_text(result, input_path, version)
}

fn audit_text(result: &ProcessResult, input_path: &str, version: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    out.push(format!("{} {} — audit report", TOOL_NAME, version));
    out.push(format!("Input   : {}", input_path));
    out.push(format!(
        "Entries : {} total · {} scanned · {} dropped · {} affected",
        result.entries_total,
        result.entries_scanned,
        result.dropped.len(),
        result.entries_affected()
    ));
    out.push(format!(
        "Findings: {} sensitive item(s) — no secret values are shown",
        result.total_findings()
    ));
    out.push(String::new());
    if result.dropped.is_empty() && result.findings.is_empty() {
        out.push("No sensitive findings.".to_string());
        return format!("{}\n", out.join("\n"));
    }
    if !result.dropped.is_empty() {
        out.push("Dropped entries (--drop-host)".to_string());
        for d in &result.dropped {
            out.push(format!(
                "  #{}  {}  {}  {}",
                d.entry,
                dash(&d.method),
                dash(&d.host),
                dash(&d.path)
            ));
        }
        out.push(String::new());
    }
    if !result.findings.is_empty() {
        out.push("By kind".to_string());
        let kinds = by_kind_lines(result);
        let mut width = "KIND".len();
        for (kind, _) in &kinds {
            width = width.max(kind.chars().count());
        }
        for (kind, count) in &kinds {
            out.push(format!("  {}  {}", ljust(kind, width), count));
        }
        out.push(String::new());
        out.push("Findings".to_string());
        out.extend(text_findings(result));
    } else {
        out.push("No sensitive findings.".to_string());
    }
    format!("{}\n", out.join("\n"))
}

fn dash(text: &str) -> &str {
    if text.is_empty() {
        "-"
    } else {
        text
    }
}

fn audit_markdown(result: &ProcessResult, input_path: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    out.push("# http-har-redact audit report".to_string());
    out.push(String::new());
    out.push(format!("**Input:** `{}`", input_path));
    out.push(format!(
        "**Entries:** {} total · {} scanned · {} dropped · {} affected",
        result.entries_total,
        result.entries_scanned,
        result.dropped.len(),
        result.entries_affected()
    ));
    out.push(format!(
        "**Sensitive findings:** {} — locations only, no secret values are printed",
        result.total_findings()
    ));
    out.push(String::new());
    if !result.dropped.is_empty() {
        out.push("## Dropped entries".to_string());
        out.push(String::new());
        out.push("| Entry | Method | Host | Path |".to_string());
        out.push("|---:|---|---|---|".to_string());
        for d in &result.dropped {
            out.push(format!(
                "| {} | {} | {} | `{}` |",
                d.entry,
                md_escape(dash(&d.method)),
                md_escape(dash(&d.host)),
                md_escape(dash(&d.path))
            ));
        }
        out.push(String::new());
    }
    if result.findings.is_empty() {
        out.push("No sensitive findings.".to_string());
        return format!("{}\n", out.join("\n"));
    }
    out.push("## By kind".to_string());
    out.push(String::new());
    out.push("| Kind | Count |".to_string());
    out.push("|---|---:|".to_string());
    for (kind, count) in &by_kind_lines(result) {
        out.push(format!("| {} | {} |", kind, count));
    }
    out.push(String::new());
    out.push("## Findings".to_string());
    out.push(String::new());
    out.push("| # | Entry | Part | Method | Host | Path | Location | Kind | Count |".to_string());
    out.push("|---:|---:|---|---|---|---|---|---|---:|".to_string());
    for (i, finding) in result.findings.iter().enumerate() {
        let row = findings_table(finding, i + 1);
        out.push(format!(
            "| {} | {} | {} | {} | {} | `{}` | `{}` | {} | {} |",
            row[0],
            row[1],
            row[2],
            md_escape(&row[3]),
            md_escape(&row[4]),
            md_escape(&row[5]),
            md_escape(&row[6]),
            row[7],
            row[8]
        ));
    }
    format!("{}\n", out.join("\n"))
}

pub fn render_redact(
    result: &ProcessResult,
    input_path: &str,
    output_path: &str,
    policy: &Policy,
    version: &str,
    fmt: &str,
) -> String {
    if fmt == "json" {
        let payload = JsonValue::Object(vec![
            ("tool".to_string(), JsonValue::Str(TOOL_NAME.to_string())),
            ("version".to_string(), JsonValue::Str(version.to_string())),
            ("command".to_string(), JsonValue::Str("redact".to_string())),
            ("input".to_string(), JsonValue::Str(input_path.to_string())),
            (
                "output".to_string(),
                JsonValue::Str(output_path.to_string()),
            ),
            ("mode".to_string(), JsonValue::Str(policy.mode.clone())),
            (
                "entries_total".to_string(),
                JsonValue::Int(result.entries_total as i64),
            ),
            (
                "entries_out".to_string(),
                JsonValue::Int(result.entries_out as i64),
            ),
            (
                "entries_dropped".to_string(),
                JsonValue::Int(result.dropped.len() as i64),
            ),
            (
                "entries_affected".to_string(),
                JsonValue::Int(result.entries_affected() as i64),
            ),
            (
                "total_findings".to_string(),
                JsonValue::Int(result.total_findings() as i64),
            ),
            ("by_kind".to_string(), by_kind_json(&result.by_kind())),
            (
                "stripped_bodies".to_string(),
                JsonValue::Int(result.stripped_bodies as i64),
            ),
            (
                "dropped_entries".to_string(),
                JsonValue::Array(result.dropped.iter().map(|d| d.to_json()).collect()),
            ),
            ("policy".to_string(), policy.to_json()),
            ("findings".to_string(), findings_json(result)),
        ]);
        let mut out = json::dump_pretty(&payload);
        out.push('\n');
        return out;
    }
    if fmt == "markdown" {
        return redact_markdown(result, input_path, output_path, policy);
    }
    redact_text(result, input_path, output_path, policy, version)
}

fn redact_text(
    result: &ProcessResult,
    input_path: &str,
    output_path: &str,
    policy: &Policy,
    version: &str,
) -> String {
    let mut out: Vec<String> = Vec::new();
    out.push(format!("{} {} — redact report", TOOL_NAME, version));
    out.push(format!("Input   : {}", input_path));
    out.push(format!("Output  : {}", output_path));
    out.push(format!("Mode    : {}", policy.mode));
    out.push(format!(
        "Entries : {} total · {} out · {} dropped · {} affected",
        result.entries_total,
        result.entries_out,
        result.dropped.len(),
        result.entries_affected()
    ));
    out.push(format!(
        "Redacted: {} sensitive item(s) in {} entries",
        result.total_findings(),
        result.entries_affected()
    ));
    out.push(format!(
        "Stripped: {} response body(ies)",
        result.stripped_bodies
    ));
    out.push(
        "Note    : this report lists locations only — no secret values are printed".to_string(),
    );
    out.push(String::new());
    if !result.dropped.is_empty() {
        out.push("Dropped entries (--drop-host)".to_string());
        for d in &result.dropped {
            out.push(format!(
                "  #{}  {}  {}  {}",
                d.entry,
                dash(&d.method),
                dash(&d.host),
                dash(&d.path)
            ));
        }
        out.push(String::new());
    }
    if result.findings.is_empty() {
        out.push(
            "No sensitive findings — the HAR was still re-serialised to the output path."
                .to_string(),
        );
        return format!("{}\n", out.join("\n"));
    }
    out.push("By kind".to_string());
    let kinds = by_kind_lines(result);
    let mut width = "KIND".len();
    for (kind, _) in &kinds {
        width = width.max(kind.chars().count());
    }
    for (kind, count) in &kinds {
        out.push(format!("  {}  {}", ljust(kind, width), count));
    }
    out.push(String::new());
    out.push("Findings".to_string());
    out.extend(text_findings(result));
    format!("{}\n", out.join("\n"))
}

fn redact_markdown(
    result: &ProcessResult,
    input_path: &str,
    output_path: &str,
    policy: &Policy,
) -> String {
    let mut out: Vec<String> = Vec::new();
    out.push("# http-har-redact redact report".to_string());
    out.push(String::new());
    out.push(format!(
        "**Input:** `{}` → **Output:** `{}`",
        input_path, output_path
    ));
    out.push(format!("**Mode:** `{}`", policy.mode));
    out.push(format!(
        "**Entries:** {} total · {} out · {} dropped · {} affected",
        result.entries_total,
        result.entries_out,
        result.dropped.len(),
        result.entries_affected()
    ));
    out.push(format!(
        "**Redacted:** {} sensitive item(s) · **Stripped bodies:** {}",
        result.total_findings(),
        result.stripped_bodies
    ));
    out.push(String::new());
    out.push("> This report lists locations only — no secret values are printed.".to_string());
    out.push(String::new());
    if !result.dropped.is_empty() {
        out.push("## Dropped entries".to_string());
        out.push(String::new());
        out.push("| Entry | Method | Host | Path |".to_string());
        out.push("|---:|---|---|---|".to_string());
        for d in &result.dropped {
            out.push(format!(
                "| {} | {} | {} | `{}` |",
                d.entry,
                md_escape(dash(&d.method)),
                md_escape(dash(&d.host)),
                md_escape(dash(&d.path))
            ));
        }
        out.push(String::new());
    }
    if result.findings.is_empty() {
        out.push(
            "No sensitive findings — the HAR was still re-serialised to the output path."
                .to_string(),
        );
        return format!("{}\n", out.join("\n"));
    }
    out.push("## By kind".to_string());
    out.push(String::new());
    out.push("| Kind | Count |".to_string());
    out.push("|---|---:|".to_string());
    for (kind, count) in &by_kind_lines(result) {
        out.push(format!("| {} | {} |", kind, count));
    }
    out.push(String::new());
    out.push("## Findings".to_string());
    out.push(String::new());
    out.push("| # | Entry | Part | Method | Host | Path | Location | Kind | Count |".to_string());
    out.push("|---:|---:|---|---|---|---|---|---|---:|".to_string());
    for (i, finding) in result.findings.iter().enumerate() {
        let row = findings_table(finding, i + 1);
        out.push(format!(
            "| {} | {} | {} | {} | {} | `{}` | `{}` | {} | {} |",
            row[0],
            row[1],
            row[2],
            md_escape(&row[3]),
            md_escape(&row[4]),
            md_escape(&row[5]),
            md_escape(&row[6]),
            row[7],
            row[8]
        ));
    }
    format!("{}\n", out.join("\n"))
}

fn str_array(items: &[&str]) -> JsonValue {
    JsonValue::Array(
        items
            .iter()
            .map(|s| JsonValue::Str(s.to_string()))
            .collect(),
    )
}

pub fn render_rules(version: &str, fmt: &str) -> String {
    let header_groups: [(&str, &[&str]); 6] = [
        ("cookie", &COOKIE_HEADERS),
        ("auth", &AUTH_HEADERS),
        ("api-key", &API_KEY_HEADERS),
        ("csrf", &CSRF_HEADERS),
        ("session", &SESSION_HEADERS),
        ("header", &OTHER_SENSITIVE_HEADERS),
    ];
    if fmt == "json" {
        let headers = JsonValue::Object(
            header_groups
                .iter()
                .map(|(kind, names)| (kind.to_string(), str_array(names)))
                .collect(),
        );
        let payload = JsonValue::Object(vec![
            ("tool".to_string(), JsonValue::Str(TOOL_NAME.to_string())),
            ("version".to_string(), JsonValue::Str(version.to_string())),
            ("kinds".to_string(), str_array(&KINDS)),
            ("sensitive_headers".to_string(), headers),
            (
                "sensitive_keys".to_string(),
                JsonValue::Object(vec![
                    (
                        "normalization".to_string(),
                        JsonValue::Str("lowercase, alphanumeric characters only".to_string()),
                    ),
                    ("exact".to_string(), str_array(&SENSITIVE_KEY_EXACT)),
                    ("prefixes".to_string(), str_array(&SENSITIVE_KEY_PREFIXES)),
                    ("suffixes".to_string(), str_array(&SENSITIVE_KEY_SUFFIXES)),
                ]),
            ),
            (
                "pii".to_string(),
                JsonValue::Object(vec![
                    (
                        "email".to_string(),
                        JsonValue::Str("local@domain.tld (--redact-emails)".to_string()),
                    ),
                    (
                        "ipv4".to_string(),
                        JsonValue::Str("dotted quad, octets 0-255 (--redact-ips)".to_string()),
                    ),
                ]),
            ),
            ("modes".to_string(), str_array(&MODES)),
            (
                "placeholders".to_string(),
                JsonValue::Object(vec![
                    ("redact".to_string(), JsonValue::Str("[REDACTED]".to_string())),
                    (
                        "hash".to_string(),
                        JsonValue::Str(
                            "[REDACTED:<kind>#<hex6>] — hex6 = first 6 hex chars of SHA-256(raw value)"
                                .to_string(),
                        ),
                    ),
                ]),
            ),
        ]);
        let mut out = json::dump_pretty(&payload);
        out.push('\n');
        return out;
    }
    let mut out: Vec<String> = Vec::new();
    out.push(format!(
        "{} {} — sensitive-field catalog",
        TOOL_NAME, version
    ));
    out.push(String::new());
    out.push("Sensitive headers (case-insensitive)".to_string());
    let width = header_groups
        .iter()
        .map(|(kind, _)| kind.len())
        .max()
        .unwrap_or(0);
    for (kind, names) in header_groups {
        out.push(format!("  {}  {}", ljust(kind, width), names.join(", ")));
    }
    out.push(String::new());
    out.push(
        "Sensitive query / body field names (normalized: lowercase, alphanumerics only)"
            .to_string(),
    );
    out.push(format!("  exact   : {}", SENSITIVE_KEY_EXACT.join(", ")));
    out.push(format!(
        "  prefix  : {}",
        SENSITIVE_KEY_PREFIXES
            .iter()
            .map(|p| format!("{}*", p))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    out.push(format!(
        "  suffix  : {}",
        SENSITIVE_KEY_SUFFIXES
            .iter()
            .map(|s| format!("*{}", s))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    out.push(String::new());
    out.push("Optional PII (--redact-emails / --redact-ips)".to_string());
    out.push("  email : local@domain.tld".to_string());
    out.push("  ipv4  : dotted quad with octets 0-255".to_string());
    out.push(String::new());
    out.push("Placeholders".to_string());
    out.push("  --mode redact : [REDACTED]".to_string());
    out.push("  --mode hash   : [REDACTED:<kind>#<hex6>] — hex6 = first 6 hex chars of SHA-256(raw value)".to_string());
    out.push(format!("  kinds         : {}", KINDS.join(", ")));
    format!("{}\n", out.join("\n"))
}

// Keep the `rjust` helper available for future table renderers and tests.
#[allow(dead_code)]
fn _unused_rjust(text: &str, width: usize) -> String {
    rjust(text, width)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::field_reassign_with_default)]
    use super::*;
    use crate::engine::process_har;
    use crate::json;

    const VERSION: &str = "0.2.0";

    fn rich_har() -> JsonValue {
        let text = r#"{
          "log": {
            "version": "1.2",
            "entries": [
              {
                "request": {
                  "method": "GET",
                  "url": "https://api.example.com/v1/users?api_key=RAW_API_KEY_1&page=2",
                  "headers": [{"name": "Accept", "value": "application/json"}, {"name": "Authorization", "value": "Bearer RAW_BEARER_1"}, {"name": "Cookie", "value": "session=RAW_SESSION_1; theme=dark"}],
                  "cookies": [{"name": "session", "value": "RAW_SESSION_1"}, {"name": "theme", "value": "dark"}],
                  "queryString": [{"name": "api_key", "value": "RAW_API_KEY_1"}, {"name": "page", "value": "2"}]
                },
                "response": {
                  "headers": [{"name": "Content-Type", "value": "application/json"}, {"name": "Set-Cookie", "value": "session=RAW_SESSION_1; Path=/; HttpOnly"}],
                  "cookies": [{"name": "session", "value": "RAW_SESSION_1"}],
                  "content": {"size": 42, "mimeType": "application/json", "text": "[{\"id\":1,\"email\":\"user@example.com\"}]"}
                },
                "serverIPAddress": "198.51.100.10"
              },
              {
                "request": {
                  "method": "POST",
                  "url": "https://auth.example.com/token",
                  "headers": [{"name": "Content-Type", "value": "application/json"}, {"name": "Authorization", "value": "Basic RAW_BASIC_1"}, {"name": "X-CSRF-Token", "value": "RAW_CSRF_1"}],
                  "postData": {"mimeType": "application/json", "text": "{\"username\":\"login@example.com\",\"password\":\"RAW_PASSWORD_1\",\"client_secret\":\"RAW_CLIENT_SECRET_1\"}"}
                },
                "response": {
                  "headers": [{"name": "Content-Type", "value": "application/json"}, {"name": "Set-Cookie", "value": "refresh=RAW_REFRESH_COOKIE_1; Path=/"}],
                  "content": {"size": 90, "mimeType": "application/json", "text": "{\"access_token\":\"RAW_ACCESS_1\",\"refresh_token\":\"RAW_REFRESH_1\",\"token_type\":\"Bearer\",\"expires_in\":3600}"}
                },
                "serverIPAddress": "198.51.100.20"
              },
              {
                "request": {
                  "method": "GET",
                  "url": "https://demo:RAW_URL_PASS_1@internal.example.com/status?debug=1",
                  "headers": [{"name": "Accept", "value": "application/json"}, {"name": "X-API-Key", "value": "RAW_X_API_KEY_1"}, {"name": "X-Forwarded-For", "value": "198.51.100.7"}]
                },
                "response": {"content": {"size": 39, "mimeType": "application/json", "text": "{\"status\":\"ok\",\"owner\":\"ops@example.com\"}"}}
              },
              {
                "request": {
                  "method": "POST",
                  "url": "https://forms.example.com/submit",
                  "headers": [{"name": "Content-Type", "value": "application/x-www-form-urlencoded"}],
                  "postData": {
                    "mimeType": "application/x-www-form-urlencoded",
                    "params": [{"name": "name", "value": "Demo User"}, {"name": "password", "value": "RAW_FORM_PASS_1"}, {"name": "csrf_token", "value": "RAW_FORM_CSRF_1"}],
                    "text": "name=Demo+User&password=RAW_FORM_PASS_1&csrf_token=RAW_FORM_CSRF_1"
                  }
                },
                "response": {"content": {"size": 0, "mimeType": "text/plain", "text": ""}}
              },
              {
                "request": {
                  "method": "GET",
                  "url": "https://analytics.example.com/collect?uid=42&session_id=RAW_ANALYTICS_SESSION_1",
                  "headers": [{"name": "Cookie", "value": "aid=RAW_ANALYTICS_AID"}],
                  "queryString": [{"name": "uid", "value": "42"}, {"name": "session_id", "value": "RAW_ANALYTICS_SESSION_1"}]
                },
                "response": {"content": {"size": 0, "mimeType": "text/plain", "text": ""}},
                "serverIPAddress": "198.51.100.30"
              },
              {
                "request": {
                  "method": "GET",
                  "url": "https://app.example.com/cb#access_token=RAW_FRAGMENT_1&token_type=Bearer",
                  "headers": [{"name": "Accept", "value": "text/html"}, {"name": "X-Session-Token", "value": "RAW_SESSION_TOKEN_1"}]
                },
                "response": {"content": {"size": 11, "mimeType": "application/json", "text": "{\"ok\":true}"}}
              }
            ]
          }
        }"#;
        json::parse(text).unwrap()
    }

    fn empty_har() -> JsonValue {
        json::parse(r#"{"log": {"entries": []}}"#).unwrap()
    }

    fn assert_no_secrets(text: &str, pii: bool) {
        let secrets = [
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
            "RAW_REFRESH_COOKIE_1",
        ];
        for secret in secrets {
            assert!(!text.contains(secret), "leaked {secret}");
        }
        if pii {
            for value in [
                "user@example.com",
                "login@example.com",
                "ops@example.com",
                "198.51.100.10",
            ] {
                assert!(!text.contains(value), "leaked {value}");
            }
        }
    }

    #[test]
    fn audit_text_report() {
        let mut har = rich_har();
        let result = process_har(&mut har, &Policy::default(), false);
        let text = render_audit(
            &result,
            "examples/sample.har",
            &Policy::default(),
            VERSION,
            "text",
        );
        assert!(text.starts_with("http-har-redact 0.2.0 — audit report"));
        assert!(text.contains("Input   : examples/sample.har"));
        assert!(text.contains("Entries : 6 total · 6 scanned · 0 dropped · 6 affected"));
        assert!(text.contains("Findings: 27 sensitive item(s) — no secret values are shown"));
        assert!(text.contains("By kind") && text.contains("Findings"));
        assert!(
            text.contains("url.query[api_key]")
                && text.contains("api.example.com")
                && text.contains("/v1/users")
        );
        assert!(text.contains("headers[Cookie]"));
        assert!(text.ends_with('\n'));
        assert_no_secrets(&text, true);
    }

    #[test]
    fn audit_text_empty() {
        let mut har = empty_har();
        let result = process_har(&mut har, &Policy::default(), false);
        let text = render_audit(&result, "empty.har", &Policy::default(), VERSION, "text");
        assert!(text.contains("Findings: 0 sensitive item(s)"));
        assert!(text.contains("No sensitive findings."));
        assert!(!text.contains("By kind"));
    }

    #[test]
    fn audit_text_with_dropped_entries() {
        let mut har = rich_har();
        let mut policy = Policy::default();
        policy.drop_hosts.push("analytics.example.com".to_string());
        let result = process_har(&mut har, &policy, false);
        let text = render_audit(&result, "in.har", &policy, VERSION, "text");
        assert!(text.contains("Entries : 6 total · 5 scanned · 1 dropped · 5 affected"));
        assert!(text.contains("Dropped entries (--drop-host)"));
        assert!(text.contains("#4  GET  analytics.example.com  /collect"));
    }

    #[test]
    fn audit_json_report() {
        let mut har = rich_har();
        let mut policy = Policy::default();
        policy.redact_emails = true;
        policy.redact_ips = true;
        let result = process_har(&mut har, &policy, false);
        let text = render_audit(&result, "in.har", &policy, VERSION, "json");
        let payload = json::parse(&text).unwrap();
        assert_eq!(
            payload.get("tool"),
            Some(&JsonValue::Str("http-har-redact".to_string()))
        );
        assert_eq!(
            payload.get("version"),
            Some(&JsonValue::Str("0.2.0".to_string()))
        );
        assert_eq!(
            payload.get("command"),
            Some(&JsonValue::Str("audit".to_string()))
        );
        assert_eq!(
            payload.get("input"),
            Some(&JsonValue::Str("in.har".to_string()))
        );
        assert_eq!(payload.get("entries_total"), Some(&JsonValue::Int(6)));
        assert_eq!(payload.get("entries_scanned"), Some(&JsonValue::Int(6)));
        assert_eq!(payload.get("entries_dropped"), Some(&JsonValue::Int(0)));
        assert_eq!(payload.get("entries_affected"), Some(&JsonValue::Int(6)));
        let by_kind = payload.get("by_kind").unwrap();
        assert_eq!(by_kind.get("email"), Some(&JsonValue::Int(3)));
        assert_eq!(by_kind.get("ip"), Some(&JsonValue::Int(4)));
        let total: i64 = by_kind
            .as_object()
            .unwrap()
            .iter()
            .map(|(_, v)| match v {
                JsonValue::Int(n) => *n,
                _ => 0,
            })
            .sum();
        assert_eq!(payload.get("total_findings"), Some(&JsonValue::Int(total)));
        assert_eq!(
            payload.get("dropped_entries"),
            Some(&JsonValue::Array(vec![]))
        );
        assert_eq!(
            payload.get("policy").unwrap().get("redact_emails"),
            Some(&JsonValue::Bool(true))
        );
        let findings = payload.get("findings").unwrap().as_array().unwrap();
        assert_eq!(
            findings[0],
            json::parse(r#"{"entry": 0, "phase": "request", "method": "GET", "host": "api.example.com", "path": "/v1/users", "location": "url.query[api_key]", "kind": "query", "count": 1}"#).unwrap()
        );
        assert_no_secrets(&text, true);
    }

    #[test]
    fn audit_json_empty_and_dropped() {
        let mut har = rich_har();
        let mut policy = Policy::default();
        policy.drop_hosts.push("analytics.example.com".to_string());
        let result = process_har(&mut har, &policy, false);
        let text = render_audit(&result, "in.har", &policy, VERSION, "json");
        let payload = json::parse(&text).unwrap();
        assert_eq!(payload.get("entries_dropped"), Some(&JsonValue::Int(1)));
        assert_eq!(
            payload.get("dropped_entries"),
            Some(&json::parse(r#"[{"entry": 4, "method": "GET", "host": "analytics.example.com", "path": "/collect"}]"#).unwrap())
        );
        let mut empty = empty_har();
        let empty_result = process_har(&mut empty, &Policy::default(), false);
        let empty_text = render_audit(&empty_result, "e.har", &Policy::default(), VERSION, "json");
        let empty_payload = json::parse(&empty_text).unwrap();
        assert_eq!(
            empty_payload.get("total_findings"),
            Some(&JsonValue::Int(0))
        );
        assert_eq!(
            empty_payload.get("findings"),
            Some(&JsonValue::Array(vec![]))
        );
        assert_eq!(
            empty_payload.get("by_kind"),
            Some(&JsonValue::Object(vec![]))
        );
        assert_eq!(
            empty_payload.get("entries_affected"),
            Some(&JsonValue::Int(0))
        );
    }

    #[test]
    fn audit_markdown_report() {
        let mut har = rich_har();
        let result = process_har(&mut har, &Policy::default(), false);
        let md = render_audit(
            &result,
            "examples/sample.har",
            &Policy::default(),
            VERSION,
            "markdown",
        );
        assert!(md.starts_with("# http-har-redact audit report"));
        assert!(md.contains("**Input:** `examples/sample.har`"));
        assert!(md.contains("**Entries:** 6 total · 6 scanned · 0 dropped · 6 affected"));
        assert!(md
            .contains("**Sensitive findings:** 27 — locations only, no secret values are printed"));
        assert!(md.contains("| Kind | Count |"));
        assert!(md.contains("| cookie | 8 |"));
        assert!(
            md.contains("| # | Entry | Part | Method | Host | Path | Location | Kind | Count |")
        );
        assert!(md.contains("`url.query[api_key]`"));
        assert!(md.ends_with('\n'));
        assert_no_secrets(&md, true);
    }

    #[test]
    fn audit_markdown_escapes_pipes_and_empty() {
        let mut har = json::parse(
            r#"{"log": {"entries": [{"request": {"method": "GET", "url": "https://x.example.com/a|b?token=RAW_PIPE_SECRET"}}]}}"#,
        )
        .unwrap();
        let result = process_har(&mut har, &Policy::default(), false);
        let md = render_audit(&result, "in.har", &Policy::default(), VERSION, "markdown");
        assert!(md.contains("`/a\\|b`"));
        assert!(!md.contains("RAW_PIPE_SECRET"));
        let mut empty = empty_har();
        let empty_result = process_har(&mut empty, &Policy::default(), false);
        let empty_md = render_audit(
            &empty_result,
            "e.har",
            &Policy::default(),
            VERSION,
            "markdown",
        );
        assert!(empty_md.contains("No sensitive findings."));
    }

    #[test]
    fn redact_text_report() {
        let mut har = rich_har();
        let policy = Policy::default();
        let result = process_har(&mut har, &policy, true);
        let text = render_redact(&result, "in.har", "out.har", &policy, VERSION, "text");
        assert!(text.starts_with("http-har-redact 0.2.0 — redact report"));
        assert!(text.contains("Input   : in.har"));
        assert!(text.contains("Output  : out.har"));
        assert!(text.contains("Mode    : redact"));
        assert!(text.contains("Entries : 6 total · 6 out · 0 dropped · 6 affected"));
        assert!(text.contains("Redacted: 27 sensitive item(s) in 6 entries"));
        assert!(text.contains("Stripped: 0 response body(ies)"));
        assert!(text.contains("Findings"));
        assert_no_secrets(&text, false);
    }

    #[test]
    fn redact_text_empty_and_dropped() {
        let mut har = json::parse(
            r#"{"log": {"entries": [{"request": {"method": "GET", "url": "https://x.example.com/?token=RAW_ONLY"}}]}}"#,
        )
        .unwrap();
        let mut policy = Policy::default();
        policy.strip_response_body = true;
        policy.drop_hosts.push("analytics.example.com".to_string());
        let result = process_har(&mut har, &policy, true);
        let text = render_redact(&result, "in.har", "out.har", &policy, VERSION, "text");
        assert!(text.contains("Entries : 1 total · 1 out · 0 dropped · 1 affected"));
        assert!(!text.contains("Dropped entries"));
        assert!(!text.contains("RAW_ONLY"));

        let mut empty = empty_har();
        let empty_result = process_har(&mut empty, &Policy::default(), true);
        let empty_text = render_redact(
            &empty_result,
            "in.har",
            "out.har",
            &Policy::default(),
            VERSION,
            "text",
        );
        assert!(empty_text.contains(
            "No sensitive findings — the HAR was still re-serialised to the output path."
        ));

        let mut rich = rich_har();
        let dpolicy = {
            let mut p = Policy::default();
            p.drop_hosts.push("analytics.example.com".to_string());
            p
        };
        let dropped = process_har(&mut rich, &dpolicy, true);
        let dropped_text = render_redact(&dropped, "in.har", "out.har", &dpolicy, VERSION, "text");
        assert!(dropped_text.contains("Dropped entries (--drop-host)"));
        assert!(dropped_text.contains("#4  GET  analytics.example.com  /collect"));
    }

    #[test]
    fn redact_json_report() {
        let policy = {
            let mut p = Policy::default();
            p.mode = "hash".to_string();
            p.strip_response_body = true;
            p.drop_hosts.push("analytics.example.com".to_string());
            p.redact_emails = true;
            p
        };
        let mut har = rich_har();
        let result = process_har(&mut har, &policy, true);
        let text = render_redact(&result, "in.har", "out.har", &policy, VERSION, "json");
        let payload = json::parse(&text).unwrap();
        assert_eq!(
            payload.get("command"),
            Some(&JsonValue::Str("redact".to_string()))
        );
        assert_eq!(
            payload.get("input"),
            Some(&JsonValue::Str("in.har".to_string()))
        );
        assert_eq!(
            payload.get("output"),
            Some(&JsonValue::Str("out.har".to_string()))
        );
        assert_eq!(
            payload.get("mode"),
            Some(&JsonValue::Str("hash".to_string()))
        );
        assert_eq!(payload.get("entries_total"), Some(&JsonValue::Int(6)));
        assert_eq!(payload.get("entries_out"), Some(&JsonValue::Int(5)));
        assert_eq!(payload.get("entries_dropped"), Some(&JsonValue::Int(1)));
        assert_eq!(payload.get("stripped_bodies"), Some(&JsonValue::Int(4)));
        assert_eq!(
            payload.get("policy").unwrap().get("drop_hosts"),
            Some(&JsonValue::Array(vec![JsonValue::Str(
                "analytics.example.com".to_string()
            )]))
        );
        let by_kind = payload.get("by_kind").unwrap();
        let total: i64 = by_kind
            .as_object()
            .unwrap()
            .iter()
            .map(|(_, v)| match v {
                JsonValue::Int(n) => *n,
                _ => 0,
            })
            .sum();
        assert_eq!(payload.get("total_findings"), Some(&JsonValue::Int(total)));
        assert_eq!(
            payload.get("findings").unwrap().as_array().unwrap().len(),
            result.findings.len()
        );
        assert_no_secrets(&text, true);
    }

    #[test]
    fn redact_markdown_report() {
        let policy = {
            let mut p = Policy::default();
            p.strip_response_body = true;
            p
        };
        let mut har = rich_har();
        let result = process_har(&mut har, &policy, true);
        let md = render_redact(&result, "in.har", "out.har", &policy, VERSION, "markdown");
        assert!(md.starts_with("# http-har-redact redact report"));
        assert!(md.contains("**Input:** `in.har` → **Output:** `out.har`"));
        assert!(md.contains("**Mode:** `redact`"));
        assert!(md.contains("**Entries:** 6 total · 6 out · 0 dropped · 6 affected"));
        assert!(md.contains("**Redacted:** "));
        assert!(md.contains("**Stripped bodies:** 4"));
        assert!(md.contains("This report lists locations only — no secret values are printed."));
        assert!(md.contains("| Kind | Count |"));
        assert_no_secrets(&md, true);
    }

    #[test]
    fn redact_markdown_empty_and_dropped() {
        let mut empty = empty_har();
        let empty_result = process_har(&mut empty, &Policy::default(), true);
        let empty_md = render_redact(
            &empty_result,
            "in.har",
            "out.har",
            &Policy::default(),
            VERSION,
            "markdown",
        );
        assert!(empty_md.contains(
            "No sensitive findings — the HAR was still re-serialised to the output path."
        ));

        let mut policy = Policy::default();
        policy.drop_hosts.push("analytics.example.com".to_string());
        let mut rich = rich_har();
        let result = process_har(&mut rich, &policy, true);
        let md = render_redact(&result, "in.har", "out.har", &policy, VERSION, "markdown");
        assert!(md.contains("## Dropped entries"));
        assert!(md.contains("| 4 | GET | analytics.example.com | `/collect` |"));
    }

    #[test]
    fn rules_text_and_json() {
        let text = render_rules(VERSION, "text");
        assert!(text.starts_with("http-har-redact 0.2.0 — sensitive-field catalog"));
        assert!(
            text.contains("Sensitive headers")
                && text.contains("authorization")
                && text.contains("x-api-key")
        );
        assert!(text.contains("Sensitive query / body field names"));
        assert!(text.contains("password") && text.contains("password*") && text.contains("*token"));
        assert!(
            text.contains("Optional PII")
                && text.contains("[REDACTED]")
                && text.contains("[REDACTED:<kind>#<hex6>]")
        );
        let payload = json::parse(&render_rules(VERSION, "json")).unwrap();
        assert_eq!(
            payload.get("tool"),
            Some(&JsonValue::Str("http-har-redact".to_string()))
        );
        assert_eq!(
            payload.get("sensitive_headers").unwrap().get("cookie"),
            Some(&JsonValue::Array(vec![
                JsonValue::Str("cookie".to_string()),
                JsonValue::Str("set-cookie".to_string())
            ]))
        );
        assert_eq!(
            payload.get("sensitive_headers").unwrap().get("auth"),
            Some(&JsonValue::Array(vec![
                JsonValue::Str("authorization".to_string()),
                JsonValue::Str("proxy-authorization".to_string())
            ]))
        );
        let keys = payload.get("sensitive_keys").unwrap();
        assert!(keys
            .get("exact")
            .unwrap()
            .as_array()
            .unwrap()
            .contains(&JsonValue::Str("token".to_string())));
        assert_eq!(
            keys.get("prefixes"),
            Some(&JsonValue::Array(vec![JsonValue::Str(
                "password".to_string()
            )]))
        );
        assert!(keys
            .get("suffixes")
            .unwrap()
            .as_array()
            .unwrap()
            .contains(&JsonValue::Str("token".to_string())));
        assert_eq!(
            payload.get("modes"),
            Some(&JsonValue::Array(vec![
                JsonValue::Str("redact".to_string()),
                JsonValue::Str("hash".to_string())
            ]))
        );
        assert!(payload
            .get("kinds")
            .unwrap()
            .as_array()
            .unwrap()
            .contains(&JsonValue::Str("ip".to_string())));
    }

    #[test]
    fn format_inference_and_resolution() {
        assert_eq!(infer_format(None), "text");
        assert_eq!(infer_format(Some("report.txt")), "text");
        assert_eq!(infer_format(Some("report.json")), "json");
        assert_eq!(infer_format(Some("REPORT.MD")), "markdown");
        assert_eq!(infer_format(Some("report.markdown")), "markdown");
        assert_eq!(infer_format(Some("report.")), "text");
        assert_eq!(infer_format(Some(".json")), "text");
        assert_eq!(resolve_format(Some("json"), Some("report.md")), "json");
        assert_eq!(resolve_format(None, Some("report.json")), "json");
        assert_eq!(resolve_format(None, None), "text");
    }

    #[test]
    fn text_table_columns_and_widths() {
        let mut har = rich_har();
        let result = process_har(&mut har, &Policy::default(), false);
        let lines = text_findings(&result);
        assert!(lines[0].starts_with("  #   entry  part      method"));
        assert!(lines[0].ends_with("COUNT"));
        assert!(lines[1].contains("url.query[api_key]"));
        assert!(lines.len() == 27); // header + 26 findings
    }
}
