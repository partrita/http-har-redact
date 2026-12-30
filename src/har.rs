//! HAR file loading, validation and writing.

use std::fs;
use std::path::Path;

use crate::json::{self, JsonValue};

/// Strip Rust's " (os error N)" suffix so the message reads like Python's `exc.strerror`.
pub fn io_strerror(err: &std::io::Error) -> String {
    let text = err.to_string();
    match text.find(" (os error ") {
        Some(pos) => text[..pos].to_string(),
        None => text,
    }
}

/// Validate the HAR structure; `Err(message)` mirrors the Python `HarError` text.
pub fn validate_har(data: &JsonValue, source: &str) -> Result<(), String> {
    if !data.is_object() {
        return Err(format!(
            "{}: top-level JSON value must be an object",
            source
        ));
    }
    let log = data.get("log");
    if !log.map(|v| v.is_object()).unwrap_or(false) {
        return Err(format!("{}: missing 'log' object — not a HAR file", source));
    }
    let log = log.unwrap();
    let entries = match log.get("entries") {
        Some(JsonValue::Array(items)) => items,
        _ => {
            return Err(format!("{}: 'log.entries' must be an array", source));
        }
    };
    for (index, entry) in entries.iter().enumerate() {
        if !entry.is_object() {
            return Err(format!(
                "{}: log.entries[{}] must be an object",
                source, index
            ));
        }
        if !entry.get("request").map(|v| v.is_object()).unwrap_or(false) {
            return Err(format!(
                "{}: log.entries[{}].request must be an object",
                source, index
            ));
        }
        if let Some(response) = entry.get("response") {
            if !response.is_null() && !response.is_object() {
                return Err(format!(
                    "{}: log.entries[{}].response must be an object",
                    source, index
                ));
            }
        }
    }
    Ok(())
}

/// Load and validate a HAR file (UTF-8 with optional BOM, like Python's `utf-8-sig`).
pub fn load_har(path: &str) -> Result<JsonValue, String> {
    let file_path = Path::new(path);
    if !file_path.exists() {
        return Err(format!("file not found: {}", path));
    }
    if !file_path.is_file() {
        return Err(format!("not a file: {}", path));
    }
    let raw = match fs::read(file_path) {
        Ok(bytes) => bytes,
        Err(err) => return Err(format!("cannot read {}: {}", path, io_strerror(&err))),
    };
    let raw = match raw.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        Some(rest) => rest.to_vec(),
        None => raw,
    };
    let text = match String::from_utf8(raw) {
        Ok(text) => text,
        Err(_) => return Err(format!("{}: not valid UTF-8 text", path)),
    };
    let data = match json::parse(&text) {
        Ok(value) => value,
        Err(err) => {
            return Err(format!(
                "{}: not valid JSON: {} (line {}, column {})",
                path, err.msg, err.line, err.col
            ));
        }
    };
    validate_har(&data, path)?;
    Ok(data)
}

/// Re-serialise a HAR to `path` with `indent=2`, `ensure_ascii=False` and a trailing newline.
pub fn save_har(path: &str, data: &JsonValue) -> Result<(), String> {
    let mut payload = json::dump_pretty(data);
    payload.push('\n');
    match fs::write(path, payload.as_bytes()) {
        Ok(()) => Ok(()),
        Err(err) => Err(format!("cannot write {}: {}", path, io_strerror(&err))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn temp_path(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "har_redact_har_test_{}_{}",
            std::process::id(),
            name
        ));
        let _ = fs::create_dir_all(&dir);
        dir.join("file.har")
    }

    fn sample_har() -> JsonValue {
        json::parse(
            r#"{"log": {"version": "1.2", "entries": [{"request": {"method": "GET", "url": "https://example.com/"}}]}}"#,
        )
        .unwrap()
    }

    #[test]
    fn load_valid_har() {
        let path = temp_path("valid");
        save_har(path.to_str().unwrap(), &sample_har()).unwrap();
        let data = load_har(path.to_str().unwrap()).unwrap();
        assert_eq!(
            data.get("log").unwrap().get("version"),
            Some(&JsonValue::Str("1.2".to_string()))
        );
        assert_eq!(
            data.get("log")
                .unwrap()
                .get("entries")
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn load_accepts_utf8_bom() {
        let path = temp_path("bom");
        let mut f = fs::File::create(&path).unwrap();
        f.write_all(&[0xEF, 0xBB, 0xBF]).unwrap();
        f.write_all(br#"{"log": {"entries": []}}"#).unwrap();
        drop(f);
        let data = load_har(path.to_str().unwrap()).unwrap();
        assert!(data
            .get("log")
            .unwrap()
            .get("entries")
            .unwrap()
            .as_array()
            .unwrap()
            .is_empty());
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn save_and_load_roundtrip() {
        let path = temp_path("roundtrip");
        let data = sample_har();
        save_har(path.to_str().unwrap(), &data).unwrap();
        assert_eq!(load_har(path.to_str().unwrap()).unwrap(), data);
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.ends_with('\n'));
        assert!(text.contains("\n  "));
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn save_unwritable() {
        let missing = std::env::temp_dir()
            .join(format!("har_redact_missing_{}", std::process::id()))
            .join("missing-dir")
            .join("out.har");
        let err = save_har(missing.to_str().unwrap(), &sample_har()).unwrap_err();
        assert!(err.contains("cannot write"), "{err}");
    }

    #[test]
    fn load_missing_file() {
        let err = load_har("/nonexistent/definitely-missing.har").unwrap_err();
        assert!(err.contains("file not found"), "{err}");
    }

    #[test]
    fn load_directory() {
        let dir = std::env::temp_dir();
        let err = load_har(dir.to_str().unwrap()).unwrap_err();
        assert!(err.contains("not a file"), "{err}");
    }

    #[test]
    fn load_invalid_json() {
        let path = temp_path("badjson");
        fs::write(&path, "{not json").unwrap();
        let err = load_har(path.to_str().unwrap()).unwrap_err();
        assert!(err.contains("not valid JSON"), "{err}");
        assert!(err.contains("line 1, column"), "{err}");
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn load_non_utf8() {
        let path = temp_path("nonutf8");
        fs::write(&path, [0xFFu8, 0xFE, 0x00, 0x01]).unwrap();
        let err = load_har(path.to_str().unwrap()).unwrap_err();
        assert!(err.contains("UTF-8"), "{err}");
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn validate_rejects_invalid_structures() {
        let cases = [
            ("[]", "top-level"),
            (r#"{"log": []}"#, "log"),
            (r#"{"log": {}}"#, "entries"),
            (r#"{"log": {"entries": {}}}"#, "entries"),
            (r#"{"log": {"entries": [1]}}"#, "log.entries[0]"),
            (r#"{"log": {"entries": [{}]}}"#, "request"),
            (r#"{"log": {"entries": [{"request": "x"}]}}"#, "request"),
            (
                r#"{"log": {"entries": [{"request": {}, "response": "x"}]}}"#,
                "response",
            ),
        ];
        for (text, fragment) in cases {
            let payload = json::parse(text).unwrap();
            let err = validate_har(&payload, "demo.har").unwrap_err();
            assert!(err.contains(fragment), "{text}: {err}");
            assert!(err.contains("demo.har"), "{text}: {err}");
        }
    }

    #[test]
    fn validate_accepts_missing_or_null_response() {
        let a =
            json::parse(r#"{"log": {"entries": [{"request": {"url": "https://example.com/"}}]}}"#)
                .unwrap();
        assert!(validate_har(&a, "input").is_ok());
        let b =
            json::parse(r#"{"log": {"entries": [{"request": {}, "response": null}]}}"#).unwrap();
        assert!(validate_har(&b, "input").is_ok());
    }
}
