//! Python `urllib.parse`-compatible helpers: `urlsplit`-derived host/port/path,
//! `quote`, `unquote` / `unquote_plus`, plus minimal RFC 3986 IPv6 checks.

use std::net::{Ipv4Addr, Ipv6Addr};

/// Error returned by `urlsplit` when Python's `urllib.parse.urlsplit` raises `ValueError`
/// (invalid IPv6 bracketed host, etc.).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UrlError;

/// Result of splitting a URL the way `urlsplit()` + `.hostname` / `.port` do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlParts {
    /// Lowercased hostname without brackets (IPv6 hosts keep their inner colons). Empty = none.
    pub hostname: String,
    /// Valid numeric port 0..=65535, or `None` when absent / invalid.
    pub port: Option<u32>,
    /// Raw path (may be empty).
    pub path: String,
}

/// WHATWG C0 control or space (U+0000..=U+0020).
fn is_c0_or_space(c: char) -> bool {
    (c as u32) <= 0x20
}

fn check_bracketed_host(hostname: &str) -> Result<(), UrlError> {
    if let Some(rest) = hostname.strip_prefix('v') {
        // IPvFuture: v<hex>.<...>
        let mut parts = rest.splitn(2, '.');
        let hex = parts.next().unwrap_or("");
        let tail = parts.next().unwrap_or("");
        if hex.is_empty() || !hex.chars().all(|c| c.is_ascii_hexdigit()) || tail.is_empty() {
            return Err(UrlError);
        }
        return Ok(());
    }
    // Scoped IPv6: strip the zone (%25.. in URLs is already decoded here? keep raw)
    let addr = hostname.split('%').next().unwrap_or(hostname);
    if addr.parse::<Ipv6Addr>().is_ok() {
        return Ok(());
    }
    if addr.parse::<Ipv4Addr>().is_ok() {
        return Err(UrlError); // "An IPv4 address cannot be in brackets"
    }
    Err(UrlError)
}

fn check_bracketed_netloc(netloc: &str) -> Result<(), UrlError> {
    let hostname_and_port = match netloc.rfind('@') {
        Some(pos) => &netloc[pos + 1..],
        None => netloc,
    };
    match hostname_and_port.find('[') {
        Some(pos) => {
            let before = &hostname_and_port[..pos];
            if !before.is_empty() {
                return Err(UrlError);
            }
            let bracketed = &hostname_and_port[pos + 1..];
            let (hostname, after) = match bracketed.find(']') {
                Some(end) => (&bracketed[..end], &bracketed[end + 1..]),
                None => (bracketed, ""),
            };
            if !after.is_empty() && !after.starts_with(':') {
                return Err(UrlError);
            }
            check_bracketed_host(hostname)
        }
        None => {
            let hostname = hostname_and_port.split(':').next().unwrap_or("");
            check_bracketed_host(hostname)
        }
    }
}

/// Mirror of Python 3.12 `urlsplit(url)` as used by `url_label` / `_raw_host`.
pub fn urlsplit(url: &str) -> Result<UrlParts, UrlError> {
    let mut cleaned: String = url.trim_start_matches(is_c0_or_space).to_string();
    for b in ['\t', '\r', '\n'] {
        if cleaned.contains(b) {
            cleaned = cleaned.replace(b, "");
        }
    }
    let url = cleaned.as_str();

    // scheme
    let mut rest = url;
    if let Some(colon) = url.find(':') {
        if colon > 0 {
            let first = url.as_bytes()[0];
            if first.is_ascii_alphabetic() {
                let prefix = &url[..colon];
                let ok = prefix
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '-' || c == '.');
                if ok {
                    rest = &url[colon + 1..];
                }
            }
        }
    }

    // netloc
    let mut netloc = "";
    let mut remainder = rest;
    if let Some(after) = rest.strip_prefix("//") {
        let mut delim = after.len();
        for c in ['/', '?', '#'] {
            if let Some(pos) = after.find(c) {
                if pos < delim {
                    delim = pos;
                }
            }
        }
        netloc = &after[..delim];
        remainder = &after[delim..];
        let open = netloc.contains('[');
        let close = netloc.contains(']');
        if (open && !close) || (close && !open) {
            return Err(UrlError);
        }
        if open && close {
            check_bracketed_netloc(netloc)?;
        }
    }

    // fragment then query (allow_fragments=True)
    let mut path_query = remainder;
    if let Some(pos) = remainder.find('#') {
        path_query = &remainder[..pos];
    }
    let path = match path_query.find('?') {
        Some(pos) => &path_query[..pos],
        None => path_query,
    };

    // hostname / port from netloc
    let hostinfo = match netloc.rfind('@') {
        Some(pos) => &netloc[pos + 1..],
        None => netloc,
    };
    let (hostname_raw, port_raw): (&str, Option<&str>) = match hostinfo.find('[') {
        Some(pos) => {
            let bracketed = &hostinfo[pos + 1..];
            let (host, after) = match bracketed.find(']') {
                Some(end) => (&bracketed[..end], &bracketed[end + 1..]),
                None => (bracketed, ""),
            };
            let port = after.find(':').map(|colon| &after[colon + 1..]);
            (host, port)
        }
        None => match hostinfo.find(':') {
            Some(colon) => (&hostinfo[..colon], Some(&hostinfo[colon + 1..])),
            None => (hostinfo, None),
        },
    };
    let hostname = if hostname_raw.is_empty() {
        String::new()
    } else {
        match hostname_raw.find('%') {
            Some(pos) => format!(
                "{}{}",
                hostname_raw[..pos].to_lowercase(),
                &hostname_raw[pos..]
            ),
            None => hostname_raw.to_lowercase(),
        }
    };
    let port = match port_raw {
        None | Some("") => None,
        Some(text) => {
            if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) {
                match text.parse::<u64>() {
                    Ok(v) if v <= 65535 => Some(v as u32),
                    _ => None, // out of range -> Python ValueError -> caller treats port as None
                }
            } else {
                None
            }
        }
    };

    Ok(UrlParts {
        hostname,
        port,
        path: path.to_string(),
    })
}

/// Mirror of `_raw_host(url)`: `urlsplit(url).hostname or ""` with ValueError -> "".
pub fn raw_host(url: &str) -> String {
    match urlsplit(url) {
        Ok(parts) => parts.hostname,
        Err(_) => String::new(),
    }
}

const ALWAYS_SAFE: &[u8] = b"-.0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz~";

fn is_always_safe(b: u8) -> bool {
    ALWAYS_SAFE.contains(&b)
}

/// Mirror of `urllib.parse.quote(string, safe=safe)` (UTF-8, uppercase hex).
pub fn quote(text: &str, safe: &str) -> String {
    let safe_bytes: Vec<u8> = safe.bytes().filter(|b| b.is_ascii()).collect();
    let mut out = String::with_capacity(text.len());
    for &b in text.as_bytes() {
        if is_always_safe(b) || safe_bytes.contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Mirror of `urllib.parse.unquote(string)` (UTF-8, errors='replace').
pub fn unquote(text: &str) -> String {
    if !text.contains('%') {
        return text.to_string();
    }
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                // Collect a run of %XX escapes and decode them as UTF-8 with replacement.
                let mut buf: Vec<u8> = Vec::new();
                while i + 2 < bytes.len() && bytes[i] == b'%' {
                    match (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                        (Some(h), Some(l)) => {
                            buf.push((h << 4) | l);
                            i += 3;
                        }
                        _ => break,
                    }
                }
                out.push_str(&String::from_utf8_lossy(&buf));
                let _ = hi + lo;
                continue;
            }
        }
        if b < 0x80 {
            out.push(b as char);
            i += 1;
        } else {
            // Non-ASCII characters are passed through untouched (never percent-decoded).
            let ch = text[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Mirror of `urllib.parse.unquote_plus(string)`.
pub fn unquote_plus(text: &str) -> String {
    if !text.contains('+') {
        return unquote(text);
    }
    unquote(&text.replace('+', " "))
}

/// Standard base64 decoding with Python `base64.b64decode(s, validate=False)` semantics.
///
/// Non-alphabet characters are discarded; the remaining data-length must not be
/// `1 mod 4`; the string must be correctly padded (`=` only at the end).
pub fn b64decode_lenient(text: &str) -> Option<Vec<u8>> {
    let mut alphabet: Vec<u8> = Vec::with_capacity(text.len());
    for &b in text.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=') {
            alphabet.push(b);
        }
    }
    if alphabet.iter().all(|&b| b == b'=') {
        return Some(Vec::new());
    }
    if alphabet.len() % 4 == 1 {
        return None;
    }
    if alphabet.len() % 4 != 0 && !alphabet.contains(&b'=') {
        // Python needs padding when no '=' is present
        return None;
    }
    if alphabet.contains(&b'=') && alphabet.len() % 4 != 0 {
        return None;
    }
    // '=' may only appear in the last two positions
    let mut seen_pad = false;
    for (idx, &b) in alphabet.iter().enumerate() {
        if b == b'=' {
            if idx < alphabet.len() - 2 {
                return None;
            }
            seen_pad = true;
        } else if seen_pad {
            return None;
        }
    }
    let mut out = Vec::with_capacity(alphabet.len() / 4 * 3);
    let mut i = 0usize;
    while i < alphabet.len() {
        let c0 = decode_b64_char(alphabet[i])?;
        let c1 = decode_b64_char(alphabet[i + 1])?;
        let pad2 = alphabet[i + 2] == b'=';
        let pad3 = alphabet[i + 3] == b'=';
        let c2 = if pad2 {
            0
        } else {
            decode_b64_char(alphabet[i + 2])?
        };
        let c3 = if pad3 {
            0
        } else {
            decode_b64_char(alphabet[i + 3])?
        };
        if pad2 && !pad3 {
            return None;
        }
        if (pad2 || pad3) && i + 4 != alphabet.len() {
            return None;
        }
        out.push((c0 << 2) | (c1 >> 4));
        if !pad2 {
            out.push(((c1 & 0x0f) << 4) | (c2 >> 2));
        }
        if !pad2 && !pad3 {
            out.push(((c2 & 0x03) << 6) | c3);
        }
        i += 4;
    }
    Some(out)
}

fn decode_b64_char(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 encoding (`base64.b64encode`).
pub fn b64encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    let mut i = 0usize;
    while i < data.len() {
        let b0 = data[i] as u32;
        let b1 = if i + 1 < data.len() {
            data[i + 1] as u32
        } else {
            0
        };
        let b2 = if i + 2 < data.len() {
            data[i + 2] as u32
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ALPHABET[((triple >> 18) & 0x3f) as usize] as char);
        out.push(B64_ALPHABET[((triple >> 12) & 0x3f) as usize] as char);
        if i + 1 < data.len() {
            out.push(B64_ALPHABET[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < data.len() {
            out.push(B64_ALPHABET[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urlsplit_typical_cases() {
        let p = urlsplit("https://api.example.com/v1/users?token=x#frag").unwrap();
        assert_eq!(p.hostname, "api.example.com");
        assert_eq!(p.port, None);
        assert_eq!(p.path, "/v1/users");

        let p = urlsplit("https://demo:pass@internal.example.com:8443/status").unwrap();
        assert_eq!(p.hostname, "internal.example.com");
        assert_eq!(p.port, Some(8443));
        assert_eq!(p.path, "/status");

        let p = urlsplit("https://x.example.com").unwrap();
        assert_eq!(p.hostname, "x.example.com");
        assert_eq!(p.path, "");

        // Python 3.12 raises ValueError for a bracketed non-IP netloc (e.g. a redacted userinfo),
        // so url_label() yields ("", "") for such URLs — mirrored here.
        assert!(urlsplit("https://demo:[REDACTED]@internal.example.com/status?debug=1").is_err());
        let p = urlsplit("https://x.example.com/users/[REDACTED]?contact=x").unwrap();
        assert_eq!(p.hostname, "x.example.com");
        assert_eq!(p.path, "/users/[REDACTED]");
    }

    #[test]
    fn urlsplit_invalid_ipv6_errors() {
        assert!(urlsplit("http://[::1/broken").is_err());
        assert!(urlsplit("http://[::1]extra/").is_err());
        assert!(urlsplit("http://[not-an-ip]/").is_err());
        assert!(urlsplit("http://[127.0.0.1]/").is_err());
        assert!(urlsplit("http://[::1]:8080/p").is_ok());
        let p = urlsplit("http://[::1]:8080/p").unwrap();
        assert_eq!(p.hostname, "::1");
        assert_eq!(p.port, Some(8080));
    }

    #[test]
    fn urlsplit_port_edge_cases() {
        let p = urlsplit("https://example.com:0/x").unwrap();
        assert_eq!(p.port, Some(0));
        let p = urlsplit("https://example.com:abc/x").unwrap();
        assert_eq!(p.port, None);
        assert_eq!(p.hostname, "example.com");
        let p = urlsplit("https://example.com:70000/x").unwrap();
        assert_eq!(p.port, None);
        let p = urlsplit("https://example.com:/x").unwrap();
        assert_eq!(p.port, None);
    }

    #[test]
    fn urlsplit_strips_controls_and_whitespace() {
        let p = urlsplit("  \nhttps://exa\tmple.com/p q ").unwrap();
        assert_eq!(p.hostname, "example.com");
        assert_eq!(p.path, "/p q ");
    }

    #[test]
    fn quote_matches_python() {
        assert_eq!(
            quote("[REDACTED:query#abcdef]", "[]:"),
            "[REDACTED:query%23abcdef]"
        );
        assert_eq!(
            quote("[REDACTED:body#abcdef]", ""),
            "%5BREDACTED%3Abody%23abcdef%5D"
        );
        assert_eq!(quote("é x", ""), "%C3%A9%20x");
        assert_eq!(quote("a/b~c-d.e_f", ""), "a%2Fb~c-d.e_f");
    }

    #[test]
    fn unquote_matches_python() {
        assert_eq!(unquote("%zz"), "%zz");
        assert_eq!(unquote("%4"), "%4");
        assert_eq!(unquote("%41%4"), "A%4");
        assert_eq!(unquote("%%41"), "%A");
        assert_eq!(unquote("a%20b"), "a b");
        assert_eq!(unquote("%C3%A9"), "é");
        assert_eq!(unquote("%e2%9c"), "\u{FFFD}");
        assert_eq!(unquote("%E2%28%A1"), "\u{FFFD}(\u{FFFD}");
        assert_eq!(unquote("%FF"), "\u{FFFD}");
        assert_eq!(unquote("x+%20y"), "x+ y");
        assert_eq!(unquote_plus("x+%20y"), "x  y");
        assert_eq!(unquote("ab%"), "ab%");
        assert_eq!(unquote_plus("Demo+User"), "Demo User");
    }

    #[test]
    fn b64_roundtrip_and_python_errors() {
        assert_eq!(b64encode(b"a"), "YQ==");
        assert_eq!(b64encode(b"ab"), "YWI=");
        assert_eq!(b64encode(b"abc"), "YWJj");
        assert_eq!(b64encode(b""), "");
        assert_eq!(b64decode_lenient("YQ=="), Some(b"a".to_vec()));
        assert_eq!(b64decode_lenient("Y Q = ="), Some(b"a".to_vec()));
        assert_eq!(b64decode_lenient("YQ==\n"), Some(b"a".to_vec()));
        assert_eq!(b64decode_lenient("abcd"), Some(vec![0x69, 0xb7, 0x1d]));
        assert_eq!(b64decode_lenient("===="), Some(vec![]));
        assert_eq!(b64decode_lenient("YQ"), None);
        assert_eq!(b64decode_lenient("YQ="), None);
        assert_eq!(b64decode_lenient("abc"), None);
        assert_eq!(b64decode_lenient("!!!not base64!!!"), None);
        assert_eq!(b64decode_lenient("ab=c"), None);
        assert_eq!(b64decode_lenient("a"), None);
    }
}
