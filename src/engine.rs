//! Single traversal engine shared by `audit` (apply=False) and `redact` (apply=True).
//!
//! Both commands walk the HAR the same way, so the audit report is an exact preview of what
//! `redact` would change. Findings never carry raw secret values — only entry index, phase,
//! sanitised host/path, location and kind/count.

use std::collections::HashMap;

use crate::json::{self, obj_remove, obj_set, JsonValue};
use crate::masker::{
    ipv4_replace_with, is_text_like_mime, mask_body_text, mask_body_text_base64, mask_header,
    mask_pii_text, mask_url, mask_value,
};
use crate::rules::{host_matches, is_mask_marker, is_sensitive_key, Policy};
use crate::urlparse::{raw_host as urlparse_raw_host, urlsplit};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub entry: usize,
    pub phase: String,
    pub method: String,
    /// Sanitised host label (emails/IPs masked, no userinfo).
    pub host: String,
    /// Sanitised path (no query, no fragment).
    pub path: String,
    /// e.g. "headers[Cookie]", "url.query[api_key]", "postData.text.password".
    pub location: String,
    /// cookie | auth | api-key | csrf | session | header | query | url-password | body | email | ip.
    pub kind: String,
    pub count: usize,
}

impl Finding {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::Object(vec![
            ("entry".to_string(), JsonValue::Int(self.entry as i64)),
            ("phase".to_string(), JsonValue::Str(self.phase.clone())),
            ("method".to_string(), JsonValue::Str(self.method.clone())),
            ("host".to_string(), JsonValue::Str(self.host.clone())),
            ("path".to_string(), JsonValue::Str(self.path.clone())),
            (
                "location".to_string(),
                JsonValue::Str(self.location.clone()),
            ),
            ("kind".to_string(), JsonValue::Str(self.kind.clone())),
            ("count".to_string(), JsonValue::Int(self.count as i64)),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DroppedEntry {
    pub entry: usize,
    pub method: String,
    pub host: String,
    pub path: String,
}

impl DroppedEntry {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::Object(vec![
            ("entry".to_string(), JsonValue::Int(self.entry as i64)),
            ("method".to_string(), JsonValue::Str(self.method.clone())),
            ("host".to_string(), JsonValue::Str(self.host.clone())),
            ("path".to_string(), JsonValue::Str(self.path.clone())),
        ])
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcessResult {
    pub findings: Vec<Finding>,
    pub entries_total: usize,
    pub entries_scanned: usize,
    pub entries_out: usize,
    pub dropped: Vec<DroppedEntry>,
    pub stripped_bodies: usize,
}

impl ProcessResult {
    pub fn total_findings(&self) -> usize {
        self.findings.iter().map(|f| f.count).sum()
    }

    pub fn entries_affected(&self) -> usize {
        let mut entries: Vec<usize> = self.findings.iter().map(|f| f.entry).collect();
        entries.sort_unstable();
        entries.dedup();
        entries.len()
    }

    /// Kind totals in first-seen order (like a Python dict built while iterating findings).
    pub fn by_kind(&self) -> Vec<(String, usize)> {
        let mut totals: Vec<(String, usize)> = Vec::new();
        for finding in &self.findings {
            match totals.iter_mut().find(|(kind, _)| *kind == finding.kind) {
                Some((_, count)) => *count += finding.count,
                None => totals.push((finding.kind.clone(), finding.count)),
            }
        }
        totals
    }
}

/// Always mask emails and IPv4 addresses in report labels so audit output can never echo them.
pub fn sanitise_label(text: &str) -> String {
    let replaced = crate::rules::email_regex().replace_all(text, "[REDACTED]");
    let (out, _) = ipv4_replace_with(&replaced, |_| "[REDACTED]".to_string());
    out
}

/// Return sanitised (host[:port], path) for reports — no userinfo, no query, no fragment.
pub fn url_label(url: &str) -> (String, String) {
    match urlsplit(url) {
        Err(_) => (String::new(), String::new()),
        Ok(parts) => {
            let mut host_label = sanitise_label(&parts.hostname);
            if let Some(port) = parts.port {
                if port != 0 {
                    host_label = format!("{}:{}", host_label, port);
                }
            }
            let path_raw = if parts.path.is_empty() {
                "/"
            } else {
                parts.path.as_str()
            };
            let path = sanitise_label(path_raw);
            (host_label, path)
        }
    }
}

/// Raw host used for `--drop-host` matching (no sanitisation, empty when invalid).
pub fn raw_host(url: &str) -> String {
    urlparse_raw_host(url)
}

type SinkKey = (usize, String, String, String);

struct Collector<'a> {
    entry: usize,
    method: String,
    host: String,
    path: String,
    sink: &'a mut Vec<Finding>,
    index: &'a mut HashMap<SinkKey, usize>,
}

impl<'a> Collector<'a> {
    fn new(
        entry: usize,
        method: String,
        host: String,
        path: String,
        sink: &'a mut Vec<Finding>,
        index: &'a mut HashMap<SinkKey, usize>,
    ) -> Self {
        Collector {
            entry,
            method,
            host,
            path,
            sink,
            index,
        }
    }

    fn add(&mut self, phase: &str, location: &str, kind: &str, count: usize) {
        if count == 0 {
            return;
        }
        let key = (
            self.entry,
            phase.to_string(),
            location.to_string(),
            kind.to_string(),
        );
        if let Some(&idx) = self.index.get(&key) {
            self.sink[idx].count += count;
            return;
        }
        let idx = self.sink.len();
        self.sink.push(Finding {
            entry: self.entry,
            phase: phase.to_string(),
            method: self.method.clone(),
            host: self.host.clone(),
            path: self.path.clone(),
            location: location.to_string(),
            kind: kind.to_string(),
            count,
        });
        self.index.insert(key, idx);
    }
}

fn str_field<'v>(obj: &'v JsonValue, key: &str) -> Option<&'v str> {
    obj.get(key).and_then(|v| v.as_str())
}

fn process_headers(
    headers: Option<&mut JsonValue>,
    ctx: &mut Collector,
    phase: &str,
    policy: &Policy,
    apply: bool,
) {
    let Some(JsonValue::Array(items)) = headers else {
        return;
    };
    for header in items.iter_mut() {
        if !header.is_object() {
            continue;
        }
        let (Some(name), Some(value)) = (
            str_field(header, "name").map(|s| s.to_string()),
            str_field(header, "value").map(|s| s.to_string()),
        ) else {
            continue;
        };
        if let Some(outcome) = mask_header(&name, &value, policy) {
            if outcome.count > 0 {
                ctx.add(
                    phase,
                    &format!("headers[{}]", name),
                    &outcome.kind,
                    outcome.count,
                );
                if apply {
                    obj_set(
                        header.as_object_mut().unwrap(),
                        "value",
                        JsonValue::Str(outcome.value),
                    );
                }
                continue;
            }
        }
        if policy.pii_enabled() && !value.is_empty() {
            let (new_value, pii) = mask_pii_text(&value, policy);
            if !pii.is_empty() {
                for (kind, count) in &pii {
                    ctx.add(phase, &format!("headers[{}]", name), kind, *count);
                }
                if apply {
                    obj_set(
                        header.as_object_mut().unwrap(),
                        "value",
                        JsonValue::Str(new_value),
                    );
                }
            }
        }
    }
}

fn process_cookies(
    cookies: Option<&mut JsonValue>,
    ctx: &mut Collector,
    phase: &str,
    policy: &Policy,
    apply: bool,
) {
    let Some(JsonValue::Array(items)) = cookies else {
        return;
    };
    for cookie in items.iter_mut() {
        if !cookie.is_object() {
            continue;
        }
        let value = match str_field(cookie, "value") {
            Some(v) => v.to_string(),
            None => continue,
        };
        let name = str_field(cookie, "name").unwrap_or("").to_string();
        if value.is_empty() || is_mask_marker(&value) {
            continue;
        }
        let location = if name.is_empty() {
            "cookies[]".to_string()
        } else {
            format!("cookies[{}]", name)
        };
        ctx.add(phase, &location, "cookie", 1);
        if apply {
            obj_set(
                cookie.as_object_mut().unwrap(),
                "value",
                JsonValue::Str(mask_value(&value, "cookie", &policy.mode)),
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn process_params_list(
    items: Option<&mut JsonValue>,
    ctx: &mut Collector,
    phase: &str,
    prefix: &str,
    kind: &str,
    extra_keys: &std::collections::BTreeSet<String>,
    policy: &Policy,
    apply: bool,
) {
    let Some(JsonValue::Array(list)) = items else {
        return;
    };
    for item in list.iter_mut() {
        if !item.is_object() {
            continue;
        }
        let Some(name) = str_field(item, "name").map(|s| s.to_string()) else {
            continue;
        };
        let value = str_field(item, "value").map(|s| s.to_string());
        if is_sensitive_key(&name, extra_keys) {
            let Some(value) = value else { continue };
            if value.is_empty() || is_mask_marker(&value) {
                continue;
            }
            ctx.add(phase, &format!("{}[{}]", prefix, name), kind, 1);
            if apply {
                obj_set(
                    item.as_object_mut().unwrap(),
                    "value",
                    JsonValue::Str(mask_value(&value, kind, &policy.mode)),
                );
            }
            continue;
        }
        if policy.pii_enabled() {
            if let Some(value) = value {
                if !value.is_empty() {
                    let (new_value, pii) = mask_pii_text(&value, policy);
                    if !pii.is_empty() {
                        for (pii_kind, count) in &pii {
                            ctx.add(phase, &format!("{}[{}]", prefix, name), pii_kind, *count);
                        }
                        if apply {
                            obj_set(
                                item.as_object_mut().unwrap(),
                                "value",
                                JsonValue::Str(new_value),
                            );
                        }
                    }
                }
            }
        }
    }
}

fn join_location(base: &str, path: &str) -> String {
    if path.is_empty() {
        base.to_string()
    } else if path.starts_with('[') {
        format!("{}{}", base, path)
    } else {
        format!("{}.{}", base, path)
    }
}

fn process_request(req: &mut JsonValue, ctx: &mut Collector, policy: &Policy, apply: bool) {
    if let Some(url) = str_field(req, "url").map(|s| s.to_string()) {
        if !url.is_empty() {
            let (mut new_url, url_findings) = mask_url(&url, policy);
            for (location, kind, count) in url_findings {
                ctx.add("request", &location, &kind, count);
            }
            if policy.pii_enabled() && !new_url.is_empty() {
                let (new_url_pii, pii) = mask_pii_text(&new_url, policy);
                if !pii.is_empty() {
                    for (kind, count) in &pii {
                        ctx.add("request", "url", kind, *count);
                    }
                    new_url = new_url_pii;
                }
            }
            if apply && new_url != url {
                obj_set(req.as_object_mut().unwrap(), "url", JsonValue::Str(new_url));
            }
        }
    }

    process_headers(req.get_mut("headers"), ctx, "request", policy, apply);
    process_cookies(req.get_mut("cookies"), ctx, "request", policy, apply);
    process_params_list(
        req.get_mut("queryString"),
        ctx,
        "request",
        "queryString",
        "query",
        &policy.extra_query_keys,
        policy,
        apply,
    );

    if req.get("postData").map(|v| v.is_object()).unwrap_or(false) {
        let post = req.get_mut("postData").unwrap();
        process_params_list(
            post.get_mut("params"),
            ctx,
            "request",
            "postData.params",
            "body",
            &policy.extra_body_keys,
            policy,
            apply,
        );
        if let Some(text) = str_field(post, "text").map(|s| s.to_string()) {
            if !text.is_empty() {
                let mime = str_field(post, "mimeType").unwrap_or("").to_string();
                let outcome = mask_body_text(&text, &mime, policy);
                if !outcome.findings.is_empty() {
                    for body_finding in &outcome.findings {
                        let location = join_location("postData.text", &body_finding.path);
                        ctx.add("request", &location, &body_finding.kind, body_finding.count);
                    }
                    if apply {
                        obj_set(
                            post.as_object_mut().unwrap(),
                            "text",
                            JsonValue::Str(outcome.text),
                        );
                    }
                }
            }
        }
    }
}

fn process_response(
    resp: &mut JsonValue,
    ctx: &mut Collector,
    policy: &Policy,
    apply: bool,
) -> usize {
    let mut stripped = 0usize;
    process_headers(resp.get_mut("headers"), ctx, "response", policy, apply);
    process_cookies(resp.get_mut("cookies"), ctx, "response", policy, apply);
    if !resp.get("content").map(|v| v.is_object()).unwrap_or(false) {
        return stripped;
    }
    let content = resp.get_mut("content").unwrap();
    let text = str_field(content, "text").map(|s| s.to_string());
    if policy.strip_response_body && apply {
        if let Some(text) = text {
            if !text.is_empty() {
                let obj = content.as_object_mut().unwrap();
                obj_remove(obj, "text");
                obj_remove(obj, "encoding");
                obj_set(obj, "size", JsonValue::Int(0));
                obj_set(obj, "_stripped", JsonValue::Bool(true));
                stripped += 1;
            }
        }
        return stripped;
    }
    if let Some(text) = text {
        if !text.is_empty() {
            let mime = str_field(content, "mimeType").unwrap_or("").to_string();
            let encoded = str_field(content, "encoding") == Some("base64");
            let outcome = if encoded {
                if is_text_like_mime(&mime) {
                    mask_body_text_base64(&text, &mime, policy)
                } else {
                    None
                }
            } else {
                Some(mask_body_text(&text, &mime, policy))
            };
            if let Some(outcome) = outcome {
                if !outcome.findings.is_empty() {
                    for body_finding in &outcome.findings {
                        let location = join_location("content.text", &body_finding.path);
                        ctx.add(
                            "response",
                            &location,
                            &body_finding.kind,
                            body_finding.count,
                        );
                    }
                    if apply {
                        obj_set(
                            content.as_object_mut().unwrap(),
                            "text",
                            JsonValue::Str(outcome.text),
                        );
                    }
                }
            }
        }
    }
    stripped
}

/// Audit (`apply=false`, never mutates `har`) or redact (`apply=true`, mutates in place).
pub fn process_har(har: &mut JsonValue, policy: &Policy, apply: bool) -> ProcessResult {
    let log = har
        .as_object_mut()
        .and_then(|obj| obj.iter_mut().find(|(k, _)| k == "log").map(|(_, v)| v))
        .expect("validated HAR has a log object");
    let entries_value = log
        .as_object_mut()
        .and_then(|obj| obj.iter_mut().find(|(k, _)| k == "entries").map(|(_, v)| v))
        .expect("validated HAR has log.entries");
    let entries = match entries_value {
        JsonValue::Array(items) => std::mem::take(items),
        _ => return ProcessResult::default(),
    };

    let entries_total = entries.len();
    let mut findings: Vec<Finding> = Vec::new();
    let mut index: HashMap<SinkKey, usize> = HashMap::new();
    let mut out_entries: Vec<JsonValue> = Vec::new();
    let mut kept_entries: Vec<JsonValue> = Vec::new();
    let mut dropped: Vec<DroppedEntry> = Vec::new();
    let mut stripped_bodies = 0usize;

    for (i, entry) in entries.into_iter().enumerate() {
        let request_obj = entry.get("request").map(|v| v.is_object()).unwrap_or(false);
        let url = if request_obj {
            entry
                .get("request")
                .and_then(|r| str_field(r, "url"))
                .unwrap_or("")
                .to_string()
        } else {
            String::new()
        };
        let method = if request_obj {
            entry
                .get("request")
                .and_then(|r| str_field(r, "method"))
                .unwrap_or("")
                .to_string()
        } else {
            String::new()
        };
        let (host, path) = url_label(&url);
        let raw = raw_host(&url);

        if !raw.is_empty()
            && policy
                .drop_hosts
                .iter()
                .any(|pattern| host_matches(&raw, pattern))
        {
            dropped.push(DroppedEntry {
                entry: i,
                method,
                host,
                path,
            });
            if !apply {
                kept_entries.push(entry);
            }
            continue;
        }

        let mut maybe_entry = Some(entry);
        if apply {
            out_entries.push(maybe_entry.take().unwrap());
        }
        let target: &mut JsonValue = if apply {
            out_entries.last_mut().unwrap()
        } else {
            maybe_entry.as_mut().unwrap()
        };

        {
            let mut ctx = Collector::new(i, method, host, path, &mut findings, &mut index);
            if target
                .get("request")
                .map(|v| v.is_object())
                .unwrap_or(false)
            {
                process_request(target.get_mut("request").unwrap(), &mut ctx, policy, apply);
            }
            if target
                .get("response")
                .map(|v| v.is_object())
                .unwrap_or(false)
            {
                stripped_bodies +=
                    process_response(target.get_mut("response").unwrap(), &mut ctx, policy, apply);
            }
            if policy.redact_ips {
                if let Some(server_ip) = str_field(target, "serverIPAddress").map(|s| s.to_string())
                {
                    if !server_ip.is_empty() && !is_mask_marker(&server_ip) {
                        ctx.add("entry", "serverIPAddress", "ip", 1);
                        if apply {
                            obj_set(
                                target.as_object_mut().unwrap(),
                                "serverIPAddress",
                                JsonValue::Str(mask_value(&server_ip, "ip", &policy.mode)),
                            );
                        }
                    }
                }
            }
        }
        if !apply {
            kept_entries.push(maybe_entry.take().unwrap());
        }
    }

    let entries_out = if apply {
        let count = out_entries.len();
        if let JsonValue::Array(items) = entries_value {
            *items = out_entries;
        }
        count
    } else {
        if let JsonValue::Array(items) = entries_value {
            *items = kept_entries;
        }
        entries_total - dropped.len()
    };

    ProcessResult {
        findings,
        entries_total,
        entries_scanned: entries_total - dropped.len(),
        entries_out,
        dropped,
        stripped_bodies,
    }
}

/// Count kind totals as a JSON object in first-seen order.
pub fn by_kind_json(pairs: &[(String, usize)]) -> JsonValue {
    JsonValue::Object(
        pairs
            .iter()
            .map(|(k, v)| (k.clone(), JsonValue::Int(*v as i64)))
            .collect(),
    )
}

/// Parse a HAR text with `json::parse` (used by tests) — convenience re-export.
pub fn parse_har_text(text: &str) -> Result<JsonValue, json::JsonError> {
    json::parse(text)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::field_reassign_with_default)]
    use super::*;
    use crate::har::validate_har;
    use crate::sha256::{hex, sha256};

    fn hj(text: &str) -> JsonValue {
        json::parse(text).unwrap()
    }

    fn har_with_entries(entries: Vec<JsonValue>) -> JsonValue {
        JsonValue::Object(vec![(
            "log".to_string(),
            JsonValue::Object(vec![
                ("version".to_string(), JsonValue::Str("1.2".to_string())),
                (
                    "creator".to_string(),
                    hj(r#"{"name": "rust-fixture", "version": "1.0"}"#),
                ),
                ("pages".to_string(), JsonValue::Array(vec![])),
                ("entries".to_string(), JsonValue::Array(entries)),
            ]),
        )])
    }

    fn rich_har_text() -> String {
        r#"{
          "log": {
            "version": "1.2",
            "entries": [
              {
                "request": {
                  "method": "GET",
                  "url": "https://api.example.com/v1/users?api_key=RAW_API_KEY_1&page=2",
                  "headers": [
                    {"name": "Accept", "value": "application/json"},
                    {"name": "Authorization", "value": "Bearer RAW_BEARER_1"},
                    {"name": "Cookie", "value": "session=RAW_SESSION_1; theme=dark"}
                  ],
                  "cookies": [{"name": "session", "value": "RAW_SESSION_1"}, {"name": "theme", "value": "dark"}],
                  "queryString": [{"name": "api_key", "value": "RAW_API_KEY_1"}, {"name": "page", "value": "2"}]
                },
                "response": {
                  "headers": [
                    {"name": "Content-Type", "value": "application/json"},
                    {"name": "Set-Cookie", "value": "session=RAW_SESSION_1; Path=/; HttpOnly"}
                  ],
                  "cookies": [{"name": "session", "value": "RAW_SESSION_1"}],
                  "content": {"size": 42, "mimeType": "application/json", "text": "[{\"id\":1,\"email\":\"user@example.com\"}]"}
                },
                "serverIPAddress": "198.51.100.10"
              },
              {
                "request": {
                  "method": "POST",
                  "url": "https://auth.example.com/token",
                  "headers": [
                    {"name": "Content-Type", "value": "application/json"},
                    {"name": "Authorization", "value": "Basic RAW_BASIC_1"},
                    {"name": "X-CSRF-Token", "value": "RAW_CSRF_1"}
                  ],
                  "postData": {
                    "mimeType": "application/json",
                    "text": "{\"username\":\"login@example.com\",\"password\":\"RAW_PASSWORD_1\",\"client_secret\":\"RAW_CLIENT_SECRET_1\"}"
                  }
                },
                "response": {
                  "headers": [
                    {"name": "Content-Type", "value": "application/json"},
                    {"name": "Set-Cookie", "value": "refresh=RAW_REFRESH_COOKIE_1; Path=/"}
                  ],
                  "content": {"size": 90, "mimeType": "application/json", "text": "{\"access_token\":\"RAW_ACCESS_1\",\"refresh_token\":\"RAW_REFRESH_1\",\"token_type\":\"Bearer\",\"expires_in\":3600}"}
                },
                "serverIPAddress": "198.51.100.20"
              },
              {
                "request": {
                  "method": "GET",
                  "url": "https://demo:RAW_URL_PASS_1@internal.example.com/status?debug=1",
                  "headers": [
                    {"name": "Accept", "value": "application/json"},
                    {"name": "X-API-Key", "value": "RAW_X_API_KEY_1"},
                    {"name": "X-Forwarded-For", "value": "198.51.100.7"}
                  ]
                },
                "response": {
                  "content": {"size": 39, "mimeType": "application/json", "text": "{\"status\":\"ok\",\"owner\":\"ops@example.com\"}"}
                }
              },
              {
                "request": {
                  "method": "POST",
                  "url": "https://forms.example.com/submit",
                  "headers": [{"name": "Content-Type", "value": "application/x-www-form-urlencoded"}],
                  "postData": {
                    "mimeType": "application/x-www-form-urlencoded",
                    "params": [
                      {"name": "name", "value": "Demo User"},
                      {"name": "password", "value": "RAW_FORM_PASS_1"},
                      {"name": "csrf_token", "value": "RAW_FORM_CSRF_1"}
                    ],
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
        }"#
        .to_string()
    }

    fn rich_har() -> JsonValue {
        let mut value = hj(&rich_har_text());
        validate_har(&value, "fixture.har").unwrap();
        // round-trip through text so number/bool/bigint types are normalised
        value = hj(&json::dump_tight(&value));
        value
    }

    const RAW_SECRETS: [&str; 18] = [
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

    fn entry(har: &JsonValue, index: usize) -> &JsonValue {
        &har.get("log")
            .unwrap()
            .get("entries")
            .unwrap()
            .as_array()
            .unwrap()[index]
    }

    fn header_value<'a>(entry: &'a JsonValue, phase: &str, name: &str) -> Option<&'a str> {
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
    }

    #[test]
    fn audit_findings_for_rich_har() {
        let mut har = rich_har();
        let result = process_har(&mut har, &Policy::default(), false);
        assert_eq!(result.entries_total, 6);
        assert_eq!(result.entries_scanned, 6);
        assert!(result.dropped.is_empty());
        assert_eq!(result.findings.len(), 26);
        assert_eq!(result.total_findings(), 27);
        assert_eq!(result.entries_affected(), 6);
        assert_eq!(
            result.by_kind(),
            vec![
                ("query".to_string(), 5),
                ("auth".to_string(), 2),
                ("cookie".to_string(), 8),
                ("csrf".to_string(), 1),
                ("body".to_string(), 8),
                ("url-password".to_string(), 1),
                ("api-key".to_string(), 1),
                ("session".to_string(), 1),
            ]
        );
        let has = |e: usize, phase: &str, loc: &str, kind: &str, count: usize| {
            result.findings.iter().any(|f| {
                f.entry == e
                    && f.phase == phase
                    && f.location == loc
                    && f.kind == kind
                    && f.count == count
            })
        };
        assert!(has(0, "request", "url.query[api_key]", "query", 1));
        assert!(has(0, "request", "headers[Cookie]", "cookie", 2));
        assert!(has(0, "response", "headers[Set-Cookie]", "cookie", 1));
        assert!(has(1, "request", "postData.text.password", "body", 1));
        assert!(has(1, "response", "content.text.access_token", "body", 1));
        assert!(has(1, "response", "content.text.refresh_token", "body", 1));
        assert!(has(2, "request", "url.userinfo", "url-password", 1));
        assert!(has(3, "request", "postData.params[password]", "body", 1));
        assert!(has(3, "request", "postData.text.password", "body", 1));
        assert!(has(4, "request", "url.query[session_id]", "query", 1));
        assert!(has(5, "request", "url.fragment[access_token]", "query", 1));
        assert!(has(5, "request", "headers[X-Session-Token]", "session", 1));
        assert!(result
            .findings
            .iter()
            .all(|f| !f.location.contains("token_type") && !f.location.contains("username")));
    }

    #[test]
    fn audit_does_not_mutate_har() {
        let mut har = rich_har();
        let before = har.clone();
        process_har(&mut har, &Policy::default(), false);
        assert_eq!(har, before);
        let mut policy = Policy::default();
        policy.redact_emails = true;
        policy.redact_ips = true;
        policy.strip_response_body = true;
        process_har(&mut har, &policy, false);
        assert_eq!(har, before);
    }

    #[test]
    fn audit_findings_carry_no_raw_values() {
        let mut har = rich_har();
        let mut policy = Policy::default();
        policy.redact_emails = true;
        policy.redact_ips = true;
        let result = process_har(&mut har, &policy, false);
        let findings_json = JsonValue::Array(result.findings.iter().map(|f| f.to_json()).collect());
        let blob = json::dump_tight(&findings_json);
        for secret in RAW_SECRETS {
            assert!(!blob.contains(secret), "leaked {secret}");
        }
        for value in [
            "user@example.com",
            "login@example.com",
            "ops@example.com",
            "198.51.100.10",
        ] {
            assert!(!blob.contains(value), "leaked {value}");
        }
        for f in &result.findings {
            for label in [&f.host, &f.path] {
                assert!(!label.contains("RAW_"));
                assert!(!label.contains('@'));
                assert!(!label.contains('?'));
            }
        }
    }

    #[test]
    fn redact_removes_every_secret_and_keeps_structure() {
        let mut har = rich_har();
        let result = process_har(&mut har, &Policy::default(), true);
        assert_eq!(result.total_findings(), 27);
        assert_eq!(result.entries_out, 6);
        assert_eq!(
            har.get("log")
                .unwrap()
                .get("entries")
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            6
        );
        assert_eq!(
            har.get("log").unwrap().get("version"),
            Some(&JsonValue::Str("1.2".to_string()))
        );
        let blob = json::dump_tight(&har);
        for secret in RAW_SECRETS {
            assert!(!blob.contains(secret), "leaked {secret}");
        }
        let e0 = entry(&har, 0);
        assert_eq!(
            e0.get("request").unwrap().get("url"),
            Some(&JsonValue::Str(
                "https://api.example.com/v1/users?api_key=[REDACTED]&page=2".to_string()
            ))
        );
        assert_eq!(
            header_value(e0, "request", "Authorization"),
            Some("Bearer [REDACTED]")
        );
        assert_eq!(
            header_value(e0, "request", "Cookie"),
            Some("session=[REDACTED]; theme=[REDACTED]")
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
            e0.get("request")
                .unwrap()
                .get("queryString")
                .unwrap()
                .as_array()
                .unwrap()[1]
                .get("value"),
            Some(&JsonValue::Str("2".to_string()))
        );
        assert_eq!(
            header_value(e0, "response", "Set-Cookie"),
            Some("session=[REDACTED]; Path=/; HttpOnly")
        );
        let e1 = entry(&har, 1);
        let body_text = e1
            .get("response")
            .unwrap()
            .get("content")
            .unwrap()
            .get("text")
            .unwrap()
            .as_str()
            .unwrap();
        assert_eq!(
            json::parse(body_text).unwrap(),
            hj(
                r#"{"access_token": "[REDACTED]", "refresh_token": "[REDACTED]", "token_type": "Bearer", "expires_in": 3600}"#
            )
        );
        let req_body = e1
            .get("request")
            .unwrap()
            .get("postData")
            .unwrap()
            .get("text")
            .unwrap()
            .as_str()
            .unwrap();
        let parsed = json::parse(req_body).unwrap();
        assert_eq!(
            parsed.get("password"),
            Some(&JsonValue::Str("[REDACTED]".to_string()))
        );
        assert_eq!(
            parsed.get("client_secret"),
            Some(&JsonValue::Str("[REDACTED]".to_string()))
        );
        assert_eq!(
            parsed.get("username"),
            Some(&JsonValue::Str("login@example.com".to_string()))
        );
        let e2 = entry(&har, 2);
        assert_eq!(
            e2.get("request").unwrap().get("url"),
            Some(&JsonValue::Str(
                "https://demo:[REDACTED]@internal.example.com/status?debug=1".to_string()
            ))
        );
        assert_eq!(header_value(e2, "request", "X-API-Key"), Some("[REDACTED]"));
        let e3 = entry(&har, 3);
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
            Some(&JsonValue::Str("[REDACTED]".to_string()))
        );
        assert_eq!(
            e3.get("request")
                .unwrap()
                .get("postData")
                .unwrap()
                .get("text"),
            Some(&JsonValue::Str(
                "name=Demo+User&password=%5BREDACTED%5D&csrf_token=%5BREDACTED%5D".to_string()
            ))
        );
        let e5 = entry(&har, 5);
        assert_eq!(
            e5.get("request").unwrap().get("url"),
            Some(&JsonValue::Str(
                "https://app.example.com/cb#access_token=[REDACTED]&token_type=Bearer".to_string()
            ))
        );
    }

    #[test]
    fn redact_is_idempotent_and_second_audit_is_clean() {
        let mut har = rich_har();
        let first = process_har(&mut har, &Policy::default(), true);
        let snapshot = har.clone();
        let second = process_har(&mut har, &Policy::default(), true);
        assert_eq!(first.total_findings(), 27);
        assert_eq!(second.total_findings(), 0);
        assert!(second.findings.is_empty());
        assert_eq!(har, snapshot);
        let audit = process_har(&mut har, &Policy::default(), false);
        assert_eq!(audit.total_findings(), 0);
    }

    #[test]
    fn hash_mode_correlation_across_locations() {
        let mut har = rich_har();
        let mut policy = Policy::default();
        policy.mode = "hash".to_string();
        let result = process_har(&mut har, &policy, true);
        assert_eq!(result.total_findings(), 27);
        let h6 = |v: &str| hex(&sha256(v.as_bytes()))[..6].to_string();
        let e0 = entry(&har, 0);
        assert_eq!(
            header_value(e0, "request", "Cookie"),
            Some(
                format!(
                    "session=[REDACTED:cookie#{}]; theme=[REDACTED:cookie#{}]",
                    h6("RAW_SESSION_1"),
                    h6("dark")
                )
                .as_str()
            )
        );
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
                h6("RAW_SESSION_1")
            )))
        );
        assert_eq!(
            header_value(e0, "response", "Set-Cookie"),
            Some(
                format!(
                    "session=[REDACTED:cookie#{}]; Path=/; HttpOnly",
                    h6("RAW_SESSION_1")
                )
                .as_str()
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
                h6("RAW_SESSION_1")
            )))
        );
        assert!(e0
            .get("request")
            .unwrap()
            .get("url")
            .unwrap()
            .as_str()
            .unwrap()
            .ends_with(&format!(
                "?api_key=[REDACTED:query%23{}]&page=2",
                h6("RAW_API_KEY_1")
            )));
        assert_eq!(
            e0.get("request")
                .unwrap()
                .get("queryString")
                .unwrap()
                .as_array()
                .unwrap()[0]
                .get("value"),
            Some(&JsonValue::Str(format!(
                "[REDACTED:query#{}]",
                h6("RAW_API_KEY_1")
            )))
        );
        let e3 = entry(&har, 3);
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
            Some(&JsonValue::Str(format!(
                "[REDACTED:body#{}]",
                h6("RAW_FORM_PASS_1")
            )))
        );
        assert_eq!(
            e3.get("request").unwrap().get("postData").unwrap().get("text"),
            Some(&JsonValue::Str(format!(
                "name=Demo+User&password=%5BREDACTED%3Abody%23{}%5D&csrf_token=%5BREDACTED%3Abody%23{}%5D",
                h6("RAW_FORM_PASS_1"),
                h6("RAW_FORM_CSRF_1")
            )))
        );
        let e5 = entry(&har, 5);
        assert!(e5
            .get("request")
            .unwrap()
            .get("url")
            .unwrap()
            .as_str()
            .unwrap()
            .ends_with(&format!(
                "#access_token=[REDACTED:query%23{}]&token_type=Bearer",
                h6("RAW_FRAGMENT_1")
            )));
    }

    #[test]
    fn keep_header_exempts_header_but_not_cookies_array() {
        let mut har = rich_har();
        let mut policy = Policy::default();
        policy.keep_headers.insert("cookie".to_string());
        let result = process_har(&mut har, &policy, true);
        let e0 = entry(&har, 0);
        assert_eq!(
            header_value(e0, "request", "Cookie"),
            Some("session=RAW_SESSION_1; theme=dark")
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
        assert!(!result
            .findings
            .iter()
            .any(|f| f.location == "headers[Cookie]"));
        assert_eq!(
            header_value(entry(&har, 4), "request", "Cookie"),
            Some("aid=RAW_ANALYTICS_AID")
        );
        assert_eq!(result.total_findings(), 27 - 3);
    }

    #[test]
    fn keep_header_wins_over_redact_header() {
        let mk = || {
            har_with_entries(vec![hj(
                r#"{"request": {"method": "GET", "url": "https://x.example.com/", "headers": [{"name": "X-Custom", "value": "value"}]}}"#,
            )])
        };
        let mut keep = Policy::default();
        keep.keep_headers.insert("x-custom".to_string());
        keep.extra_headers.insert("x-custom".to_string());
        assert_eq!(process_har(&mut mk(), &keep, false).total_findings(), 0);
        let mut custom = Policy::default();
        custom.extra_headers.insert("x-custom".to_string());
        let mut har2 = mk();
        let result = process_har(&mut har2, &custom, true);
        assert_eq!(result.total_findings(), 1);
        assert_eq!(result.findings[0].kind, "header");
        assert_eq!(
            header_value(entry(&har2, 0), "request", "X-Custom"),
            Some("[REDACTED]")
        );
    }

    #[test]
    fn custom_query_and_body_keys() {
        let mut har = har_with_entries(vec![hj(
            r#"{"request": {"method": "POST", "url": "https://x.example.com/?coupon=SAVE50&page=1", "postData": {"mimeType": "application/json", "text": "{\"pin\":\"1234\",\"name\":\"Demo\"}"}}}"#,
        )]);
        let mut policy = Policy::default();
        policy.extra_query_keys.insert("coupon".to_string());
        policy.extra_body_keys.insert("pin".to_string());
        let result = process_har(&mut har, &policy, true);
        let got: Vec<(&str, &str)> = result
            .findings
            .iter()
            .map(|f| (f.location.as_str(), f.kind.as_str()))
            .collect();
        assert_eq!(
            got,
            vec![
                ("url.query[coupon]", "query"),
                ("postData.text.pin", "body")
            ]
        );
        let e = entry(&har, 0);
        assert_eq!(
            e.get("request").unwrap().get("url"),
            Some(&JsonValue::Str(
                "https://x.example.com/?coupon=[REDACTED]&page=1".to_string()
            ))
        );
        let text = e
            .get("request")
            .unwrap()
            .get("postData")
            .unwrap()
            .get("text")
            .unwrap()
            .as_str()
            .unwrap();
        assert_eq!(
            json::parse(text).unwrap(),
            hj(r#"{"pin": "[REDACTED]", "name": "Demo"}"#)
        );
    }

    #[test]
    fn strip_response_body_behavior() {
        let mut har = rich_har();
        let mut policy = Policy::default();
        policy.strip_response_body = true;
        let result = process_har(&mut har, &policy, true);
        assert_eq!(result.stripped_bodies, 4);
        for index in [0usize, 1, 2, 5] {
            let content = entry(&har, index)
                .get("response")
                .unwrap()
                .get("content")
                .unwrap();
            assert!(content.get("text").is_none());
            assert!(content.get("encoding").is_none());
            assert_eq!(content.get("size"), Some(&JsonValue::Int(0)));
            assert_eq!(content.get("_stripped"), Some(&JsonValue::Bool(true)));
            assert!(content
                .get("mimeType")
                .and_then(|v| v.as_str())
                .map(|s| !s.is_empty())
                .unwrap_or(false));
        }
        for index in [3usize, 4] {
            assert!(entry(&har, index)
                .get("response")
                .unwrap()
                .get("content")
                .unwrap()
                .get("text")
                .is_some());
        }
        assert!(!json::dump_tight(&har).contains("user@example.com"));
        assert!(!result
            .findings
            .iter()
            .any(|f| f.location == "content.text.access_token"));
        let mut audit_har = rich_har();
        let audit = process_har(&mut audit_har, &policy, false);
        assert!(audit
            .findings
            .iter()
            .any(|f| f.location == "content.text.access_token"));
        assert_eq!(audit.stripped_bodies, 0);
    }

    #[test]
    fn drop_host_behavior() {
        let mut har = rich_har();
        let mut policy = Policy::default();
        policy.drop_hosts.push("analytics.example.com".to_string());
        let result = process_har(&mut har, &policy, true);
        assert_eq!(
            result.dropped.iter().map(|d| d.entry).collect::<Vec<_>>(),
            vec![4]
        );
        assert_eq!(result.entries_total, 6);
        assert_eq!(result.entries_scanned, 5);
        assert_eq!(result.entries_out, 5);
        assert_eq!(
            har.get("log")
                .unwrap()
                .get("entries")
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            5
        );
        let blob = json::dump_tight(&har);
        assert!(!blob.contains("RAW_ANALYTICS"));
        assert!(!blob.contains("analytics.example.com"));
        assert!(!result.findings.iter().any(|f| f.entry == 4));
        assert!(result.findings.iter().any(|f| f.entry == 5));

        let mut har2 = rich_har();
        let mut p2 = Policy::default();
        p2.drop_hosts.push("internal.example.com".to_string());
        p2.drop_hosts.push("*.example.com".to_string());
        let r2 = process_har(&mut har2, &p2, true);
        assert_eq!(
            r2.dropped.iter().map(|d| d.entry).collect::<Vec<_>>(),
            vec![0, 1, 2, 3, 4, 5]
        );
        assert!(har2
            .get("log")
            .unwrap()
            .get("entries")
            .unwrap()
            .as_array()
            .unwrap()
            .is_empty());
        assert_eq!(r2.entries_out, 0);

        let mut har3 = rich_har();
        let mut p3 = Policy::default();
        p3.drop_hosts.push("example.com".to_string());
        let r3 = process_har(&mut har3, &p3, false);
        assert_eq!(r3.dropped.len(), 6);
        assert_eq!(r3.total_findings(), 0);
        assert_eq!(
            har3.get("log")
                .unwrap()
                .get("entries")
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            6
        );
    }

    #[test]
    fn drop_host_audit_reports_dropped_entries() {
        let mut har = rich_har();
        let mut policy = Policy::default();
        policy.drop_hosts.push("analytics.example.com".to_string());
        let result = process_har(&mut har, &policy, false);
        assert_eq!(result.dropped.len(), 1);
        let d = &result.dropped[0];
        assert_eq!(
            (d.entry, d.method.as_str(), d.host.as_str(), d.path.as_str()),
            (4, "GET", "analytics.example.com", "/collect")
        );
        assert!(result.findings.iter().all(|f| f.entry != 4));
    }

    #[test]
    fn response_cookies_and_base64_body() {
        let payload = "{\"password\": \"RAW_B64_PASS\", \"keep\": 1}";
        let encoded = crate::urlparse::b64encode(payload.as_bytes());
        let entry_json = format!(
            r#"{{"request": {{"method": "POST", "url": "https://x.example.com/login", "cookies": [{{"name": "sid", "value": "RAW_SID"}}]}}, "response": {{"cookies": [{{"name": "sid2", "value": "RAW_SID2"}}], "headers": [{{"name": "Set-Cookie", "value": "sid3=RAW_SID3; Path=/; Secure; HttpOnly"}}], "content": {{"size": {}, "mimeType": "application/json", "encoding": "base64", "text": "{}"}}}}}}"#,
            payload.len(),
            encoded
        );
        let mut har = har_with_entries(vec![hj(&entry_json)]);
        let result = process_har(&mut har, &Policy::default(), true);
        assert_eq!(result.total_findings(), 4);
        let e = entry(&har, 0);
        assert_eq!(
            e.get("request")
                .unwrap()
                .get("cookies")
                .unwrap()
                .as_array()
                .unwrap()[0]
                .get("value"),
            Some(&JsonValue::Str("[REDACTED]".to_string()))
        );
        assert_eq!(
            e.get("response")
                .unwrap()
                .get("cookies")
                .unwrap()
                .as_array()
                .unwrap()[0]
                .get("value"),
            Some(&JsonValue::Str("[REDACTED]".to_string()))
        );
        assert_eq!(
            header_value(e, "response", "Set-Cookie"),
            Some("sid3=[REDACTED]; Path=/; Secure; HttpOnly")
        );
        let content = e.get("response").unwrap().get("content").unwrap();
        let text = content.get("text").unwrap().as_str().unwrap();
        let decoded = String::from_utf8(crate::urlparse::b64decode_lenient(text).unwrap()).unwrap();
        assert_eq!(
            json::parse(&decoded).unwrap(),
            hj(r#"{"password": "[REDACTED]", "keep": 1}"#)
        );
        assert_eq!(
            content.get("encoding"),
            Some(&JsonValue::Str("base64".to_string()))
        );
        assert!(result
            .findings
            .iter()
            .any(|f| f.location == "content.text.password"));
    }

    #[test]
    fn non_text_base64_body_untouched() {
        let encoded = crate::urlparse::b64encode(b"\x89PNG token=RAW_PNG token");
        let entry_json = format!(
            r#"{{"request": {{"method": "GET", "url": "https://x.example.com/logo.png"}}, "response": {{"content": {{"size": 24, "mimeType": "image/png", "encoding": "base64", "text": "{}"}}}}}}"#,
            encoded
        );
        let mut har = har_with_entries(vec![hj(&entry_json)]);
        let result = process_har(&mut har, &Policy::default(), true);
        assert!(result.findings.is_empty());
        assert_eq!(
            entry(&har, 0)
                .get("response")
                .unwrap()
                .get("content")
                .unwrap()
                .get("text"),
            Some(&JsonValue::Str(encoded))
        );
    }

    #[test]
    fn redact_ips_masks_server_ip_headers_and_urls() {
        let mut har = rich_har();
        let mut policy = Policy::default();
        policy.redact_ips = true;
        let result = process_har(&mut har, &policy, true);
        let mut got: Vec<(usize, String, String)> = result
            .findings
            .iter()
            .filter(|f| f.kind == "ip")
            .map(|f| (f.entry, f.phase.clone(), f.location.clone()))
            .collect();
        got.sort();
        let mut expected = vec![
            (0, "entry".to_string(), "serverIPAddress".to_string()),
            (1, "entry".to_string(), "serverIPAddress".to_string()),
            (4, "entry".to_string(), "serverIPAddress".to_string()),
            (
                2,
                "request".to_string(),
                "headers[X-Forwarded-For]".to_string(),
            ),
        ];
        expected.sort();
        assert_eq!(got, expected);
        let blob = json::dump_tight(&har);
        for ip in [
            "198.51.100.10",
            "198.51.100.20",
            "198.51.100.7",
            "198.51.100.30",
        ] {
            assert!(!blob.contains(ip), "leaked {ip}");
        }
        assert_eq!(
            entry(&har, 0).get("serverIPAddress"),
            Some(&JsonValue::Str("[REDACTED]".to_string()))
        );
        assert_eq!(
            header_value(entry(&har, 2), "request", "X-Forwarded-For"),
            Some("[REDACTED]")
        );
        assert!(entry(&har, 2).get("serverIPAddress").is_none());
    }

    #[test]
    fn redact_emails_masks_headers_urls_bodies() {
        let entry_json = r#"{"request": {"method": "POST", "url": "https://x.example.com/users/demo@example.com?contact=ops@example.com", "headers": [{"name": "X-Contact", "value": "help@example.com"}, {"name": "Accept", "value": "application/json"}], "postData": {"mimeType": "application/json", "text": "{\"email\":\"login@example.com\",\"keep\":\"ok\"}"}}, "response": {"content": {"size": 35, "mimeType": "text/plain", "text": "mail support@example.com now"}}}"#;
        let mut har = har_with_entries(vec![hj(entry_json)]);
        let mut policy = Policy::default();
        policy.redact_emails = true;
        let result = process_har(&mut har, &policy, true);
        let e = entry(&har, 0);
        assert_eq!(
            e.get("request").unwrap().get("url"),
            Some(&JsonValue::Str(
                "https://x.example.com/users/[REDACTED]?contact=[REDACTED]".to_string()
            ))
        );
        assert_eq!(header_value(e, "request", "X-Contact"), Some("[REDACTED]"));
        let text = e
            .get("request")
            .unwrap()
            .get("postData")
            .unwrap()
            .get("text")
            .unwrap()
            .as_str()
            .unwrap();
        assert_eq!(
            json::parse(text).unwrap(),
            hj(r#"{"email": "[REDACTED]", "keep": "ok"}"#)
        );
        assert_eq!(
            e.get("response")
                .unwrap()
                .get("content")
                .unwrap()
                .get("text"),
            Some(&JsonValue::Str("mail [REDACTED] now".to_string()))
        );
        assert_eq!(result.by_kind(), vec![("email".to_string(), 5)]);
        let mut locs: Vec<(String, String)> = result
            .findings
            .iter()
            .map(|f| (f.phase.clone(), f.location.clone()))
            .collect();
        locs.sort();
        locs.dedup();
        let mut expected = vec![
            ("request".to_string(), "url".to_string()),
            ("request".to_string(), "headers[X-Contact]".to_string()),
            ("request".to_string(), "postData.text.email".to_string()),
            ("response".to_string(), "content.text".to_string()),
        ];
        expected.sort();
        assert_eq!(locs, expected);
    }

    #[test]
    fn pii_disabled_leaves_emails_and_ips() {
        let mut har = rich_har();
        let result = process_har(&mut har, &Policy::default(), true);
        let blob = json::dump_tight(&har);
        assert!(blob.contains("user@example.com"));
        assert!(blob.contains("198.51.100.10"));
        assert!(result
            .findings
            .iter()
            .all(|f| f.kind != "email" && f.kind != "ip"));
    }

    #[test]
    fn kept_header_still_gets_pii_masking() {
        let mut har = har_with_entries(vec![hj(
            r#"{"request": {"method": "GET", "url": "https://x.example.com/", "headers": [{"name": "X-Contact", "value": "help@example.com"}]}}"#,
        )]);
        let mut policy = Policy::default();
        policy.extra_headers.insert("x-contact".to_string());
        policy.keep_headers.insert("x-contact".to_string());
        policy.redact_emails = true;
        let result = process_har(&mut har, &policy, true);
        assert_eq!(
            header_value(entry(&har, 0), "request", "X-Contact"),
            Some("[REDACTED]")
        );
        let got: Vec<(&str, &str)> = result
            .findings
            .iter()
            .map(|f| (f.location.as_str(), f.kind.as_str()))
            .collect();
        assert_eq!(got, vec![("headers[X-Contact]", "email")]);
    }

    #[test]
    fn findings_aggregate_duplicate_locations() {
        let mut har = har_with_entries(vec![hj(
            r#"{"request": {"method": "GET", "url": "https://x.example.com/?token=A&token=B", "queryString": [{"name": "token", "value": "A"}, {"name": "token", "value": "B"}]}}"#,
        )]);
        let result = process_har(&mut har, &Policy::default(), false);
        let by_loc: Vec<(&str, &str, usize)> = result
            .findings
            .iter()
            .map(|f| (f.location.as_str(), f.kind.as_str(), f.count))
            .collect();
        assert_eq!(
            by_loc,
            vec![
                ("url.query[token]", "query", 2),
                ("queryString[token]", "query", 2)
            ]
        );
    }

    #[test]
    fn json_array_root_pii_location() {
        let mut har = har_with_entries(vec![hj(
            r#"{"request": {"method": "GET", "url": "https://api.example.com/users"}, "response": {"content": {"size": 42, "mimeType": "application/json", "text": "[{\"id\":1,\"email\":\"user@example.com\"}]"}}}"#,
        )]);
        let mut policy = Policy::default();
        policy.redact_emails = true;
        let result = process_har(&mut har, &policy, true);
        let got: Vec<(&str, &str)> = result
            .findings
            .iter()
            .map(|f| (f.location.as_str(), f.kind.as_str()))
            .collect();
        assert_eq!(got, vec![("content.text[0].email", "email")]);
        let text = entry(&har, 0)
            .get("response")
            .unwrap()
            .get("content")
            .unwrap()
            .get("text")
            .unwrap()
            .as_str()
            .unwrap();
        assert_eq!(
            json::parse(text).unwrap(),
            hj(r#"[{"id": 1, "email": "[REDACTED]"}]"#)
        );
    }

    #[test]
    fn malformed_entries_do_not_crash() {
        let bad_entry = hj(r#"{
              "startedDateTime": "2026-12-30T09:00:00.000Z",
              "time": 1,
              "request": {
                "method": 123,
                "url": 456,
                "headers": "not-a-list",
                "cookies": {"a": 1},
                "queryString": [{"name": null, "value": "x"}, "str", {"name": "token", "value": 5}],
                "postData": {"text": 5, "params": "nope", "mimeType": 5}
              },
              "response": {"headers": [null, {"name": 5, "value": "x"}, {"name": "Set-Cookie", "value": 7}], "cookies": 5, "content": "bad"},
              "serverIPAddress": 123
            }"#);
        let entry2 =
            hj(r#"{"request": {"method": "GET", "url": "http://[::1/path?token=RAW_BAD_URL"}}"#);
        let entry3 = hj(
            r#"{"request": {"method": "GET", "url": "https://x.example.com/", "headers": [{"name": "Cookie", "value": 5}, {"value": "no-name"}, {"name": "Cookie"}], "postData": {"mimeType": "application/json", "text": "{broken"}}, "response": {"content": {"mimeType": "application/json", "text": "not json at all"}}}"#,
        );
        let base = har_with_entries(vec![bad_entry, entry2, entry3]);
        for policy in [Policy::default(), {
            let mut p = Policy::default();
            p.redact_emails = true;
            p.redact_ips = true;
            p.strip_response_body = true;
            p
        }] {
            let mut copy_har = base.clone();
            let result = process_har(&mut copy_har, &policy, true);
            assert_eq!(result.entries_total, 3);
        }
        let mut copy_har = base.clone();
        let result = process_har(&mut copy_har, &Policy::default(), false);
        let got: Vec<(usize, &str)> = result
            .findings
            .iter()
            .map(|f| (f.entry, f.location.as_str()))
            .collect();
        assert_eq!(got, vec![(1, "url.query[token]")]);
    }

    #[test]
    fn url_label_sanitises() {
        assert_eq!(
            url_label("https://api.example.com/v1/users?token=x#frag"),
            ("api.example.com".to_string(), "/v1/users".to_string())
        );
        assert_eq!(
            url_label("https://demo:pass@internal.example.com:8443/status"),
            (
                "internal.example.com:8443".to_string(),
                "/status".to_string()
            )
        );
        assert_eq!(
            url_label("https://203.0.113.7/health"),
            ("[REDACTED]".to_string(), "/health".to_string())
        );
        assert_eq!(
            url_label("https://x.example.com/users/demo@example.com"),
            ("x.example.com".to_string(), "/users/[REDACTED]".to_string())
        );
        assert_eq!(
            url_label("http://[::1/broken"),
            (String::new(), String::new())
        );
        assert_eq!(
            url_label("https://x.example.com"),
            ("x.example.com".to_string(), "/".to_string())
        );
    }

    #[test]
    fn entries_without_response_and_empty_har() {
        let mut har = hj(
            r#"{"log": {"version": "1.2", "entries": [{"request": {"method": "GET", "url": "https://x.example.com/?token=ABC", "headers": []}}]}}"#,
        );
        let result = process_har(&mut har, &Policy::default(), true);
        assert_eq!(result.total_findings(), 1);
        assert_eq!(
            entry(&har, 0).get("request").unwrap().get("url"),
            Some(&JsonValue::Str(
                "https://x.example.com/?token=[REDACTED]".to_string()
            ))
        );
        let mut empty = hj(r#"{"log": {"entries": []}}"#);
        let empty_result = process_har(&mut empty, &Policy::default(), true);
        assert!(empty_result.findings.is_empty());
        assert_eq!(empty_result.entries_total, 0);
        assert_eq!(empty_result.entries_out, 0);
    }

    #[test]
    fn redact_with_pii_and_hash_is_idempotent() {
        let mut har = rich_har();
        let mut policy = Policy::default();
        policy.mode = "hash".to_string();
        policy.strip_response_body = true;
        policy.drop_hosts.push("analytics.example.com".to_string());
        policy.redact_emails = true;
        policy.redact_ips = true;
        let first = process_har(&mut har, &policy, true);
        assert!(first.total_findings() > 0);
        let snapshot = har.clone();
        let second = process_har(&mut har, &policy, true);
        assert_eq!(second.total_findings(), 0);
        assert_eq!(har, snapshot);
        assert_eq!(process_har(&mut har, &policy, false).total_findings(), 0);
        let blob = json::dump_tight(&har);
        for secret in RAW_SECRETS {
            assert!(!blob.contains(secret), "leaked {secret}");
        }
        for value in [
            "user@example.com",
            "login@example.com",
            "ops@example.com",
            "198.51.100.10",
            "198.51.100.20",
        ] {
            assert!(!blob.contains(value), "leaked {value}");
        }
    }

    #[test]
    fn multiple_nested_json_paths_and_key_order_preserved() {
        let mut har = har_with_entries(vec![hj(
            r#"{"request": {"method": "POST", "url": "https://x.example.com/", "postData": {"mimeType": "application/json", "text": "{\"b\": 1, \"a\": {\"nested\": [{\"secret\": \"S\"}]}}"}}}"#,
        )]);
        let result = process_har(&mut har, &Policy::default(), true);
        assert_eq!(
            result.findings[0].location,
            "postData.text.a.nested[0].secret"
        );
        let text = entry(&har, 0)
            .get("request")
            .unwrap()
            .get("postData")
            .unwrap()
            .get("text")
            .unwrap()
            .as_str()
            .unwrap();
        // top-level key order (b before a) is preserved
        assert!(text.starts_with("{\"b\":1,\"a\":"));
    }

    #[test]
    fn by_kind_json_preserves_first_seen_order() {
        let mut har = rich_har();
        let result = process_har(&mut har, &Policy::default(), false);
        let json_value = by_kind_json(&result.by_kind());
        let dumped = json::dump_tight(&json_value);
        assert!(dumped
            .starts_with(r#"{"query":5,"auth":2,"cookie":8,"csrf":1,"body":8,"url-password":1"#));
    }
}
