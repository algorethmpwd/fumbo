//! Example WASM plugin for Fumbo.
//!
//! ABI (see crates/fumbo/src/plugins.rs in the Fumbo repo): the module
//! exports `memory`, `alloc(i32) -> i32` and
//! `fumbo_hook(i32, i32) -> i64`. The host writes one JSON object into
//! memory at the pointer returned by `alloc`, calls `fumbo_hook`, and
//! reads the JSON response from the packed return value
//! `(ptr << 32) | len`. No host imports are provided, so this plugin
//! cannot touch disk, network or environment.
//!
//! Hooks, same JSON protocol as subprocess plugins:
//! - passive: input `{"hook":"passive","entry":{...,"resp_body":"..."}}`,
//!   output `{"findings":[...]}`. Flags a `fumbo-wasm-canary` marker
//!   and a `DEBUG=true` marker in the response body.
//! - active: input `{"hook":"active","url":...,"param":...}`,
//!   output `{"payload":...,"match_regex":...}`. Fumbo itself sends
//!   baseline/control/probe under scope and budget; the plugin only
//!   proposes the payload and never sends traffic.
//! - match-replace: input `{"hook":"match-replace","text":"..."}`,
//!   output `{"text":"..."}` with `debug=false` flipped to
//!   `debug=true`.
//!
//! No dependencies: the small JSON string reader/writer below is
//! hand-rolled. It only extracts top-level-ish string fields by key
//! and handles JSON string escapes; it is not a general JSON parser,
//! which is fine for this example but worth knowing before copying it
//! into a plugin that parses untrusted nested JSON.

use std::alloc::{alloc as sys_alloc, Layout};

/// Host-side allocation entry point. The host calls this to reserve
/// space for the JSON input, then writes the bytes into `memory`.
/// Memory is intentionally leaked: the host instantiates the module
/// per call and discards it, so there is nothing to free.
#[no_mangle]
pub extern "C" fn alloc(len: i32) -> i32 {
    let size = if len <= 0 { 1 } else { len as usize };
    let layout = match Layout::from_size_align(size, 1) {
        Ok(layout) => layout,
        Err(_) => return 0,
    };
    let ptr = unsafe { sys_alloc(layout) };
    ptr as i32
}

/// Hook entry point. Returns packed `(ptr << 32) | len` of a JSON
/// response string in exported memory.
#[no_mangle]
pub extern "C" fn fumbo_hook(ptr: i32, len: i32) -> i64 {
    if ptr <= 0 || len <= 0 {
        return pack(br#"{}"#);
    }
    let input = unsafe { std::slice::from_raw_parts(ptr as *const u8, len as usize) };
    let text = String::from_utf8_lossy(input);
    let hook = json_string_field(&text, "hook").unwrap_or_default();
    let out = match hook.as_str() {
        "passive" => passive(&text),
        "active" => active(),
        "match-replace" => match_replace(&text),
        _ => "{}".to_string(),
    };
    pack(out.as_bytes())
}

fn pack(bytes: &[u8]) -> i64 {
    let out_ptr = alloc(bytes.len() as i32);
    if out_ptr == 0 {
        return 0;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), out_ptr as *mut u8, bytes.len());
    }
    ((out_ptr as i64) << 32) | (bytes.len() as i64)
}

fn passive(input: &str) -> String {
    let body = json_string_field(input, "resp_body").unwrap_or_default();
    let mut findings: Vec<String> = Vec::new();
    if body.contains("fumbo-wasm-canary") {
        findings.push(finding(
            "wasm-canary",
            "WASM plugin canary marker in response",
            "info",
            "certain",
            "response body contains fumbo-wasm-canary",
            "CWE-200",
            "Remove test markers from production responses.",
        ));
    }
    if contains_case_insensitive(&body, "debug=true") {
        findings.push(finding(
            "debug-enabled",
            "Debug flag enabled in response",
            "low",
            "firm",
            "response body contains DEBUG=true",
            "CWE-215",
            "Disable debug output in production.",
        ));
    }
    format!("{{\"findings\":[{}]}}", findings.join(","))
}

fn active() -> String {
    // Template/expression injection probe: 997 * 991 = 988027. Fumbo
    // reports only when the probe response matches and the baseline
    // and control responses do not, so a merely reflected payload
    // does not count.
    "{\"payload\":\"${997*991}\",\"match_regex\":\"988027\",\
     \"title\":\"Expression language injection (WASM plugin)\",\
     \"severity\":\"high\",\"cwe\":\"CWE-917\",\
     \"remediation\":\"Never evaluate user input as an expression.\"}"
        .to_string()
}

fn match_replace(input: &str) -> String {
    let text = json_string_field(input, "text").unwrap_or_default();
    let replaced = text
        .replace("debug=false", "debug=true")
        .replace("DEBUG=false", "DEBUG=true")
        .replace("Debug=false", "Debug=true");
    format!("{{\"text\":\"{}\"}}", json_escape(&replaced))
}

fn finding(
    check_id: &str,
    title: &str,
    severity: &str,
    confidence: &str,
    evidence: &str,
    cwe: &str,
    remediation: &str,
) -> String {
    format!(
        "{{\"check_id\":\"{}\",\"title\":\"{}\",\"severity\":\"{}\",\
         \"confidence\":\"{}\",\"evidence\":\"{}\",\"cwe\":\"{}\",\
         \"remediation\":\"{}\"}}",
        json_escape(check_id),
        json_escape(title),
        json_escape(severity),
        json_escape(confidence),
        json_escape(evidence),
        json_escape(cwe),
        json_escape(remediation),
    )
}

fn contains_case_insensitive(haystack: &str, needle: &str) -> bool {
    // ASCII-only case folding is enough for the DEBUG=true marker and
    // avoids allocating a lowercased copy of a large response body
    // more than once per check.
    let haystack = haystack.to_ascii_lowercase();
    haystack.contains(&needle.to_ascii_lowercase())
}

/// Extract the string value of `"key"` from a JSON object text.
/// Handles the standard JSON string escapes, including \uXXXX and
/// surrogate pairs. Returns None when the key or a string value for
/// it is not found.
fn json_string_field(input: &str, key: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let pattern = format!("\"{key}\"");
    let mut search_from = 0usize;
    while let Some(rel) = input[search_from..].find(&pattern) {
        let mut i = search_from + rel + pattern.len();
        // Skip whitespace, expect ':', skip whitespace, expect '"'.
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r') {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b':' {
            search_from = search_from + rel + pattern.len();
            continue;
        }
        i += 1;
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r') {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'"' {
            return None;
        }
        return parse_json_string(input, i);
    }
    None
}

/// Parse a JSON string starting at the opening quote at `start`.
fn parse_json_string(input: &str, start: usize) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = String::new();
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => return Some(out),
            b'\\' => {
                i += 1;
                if i >= bytes.len() {
                    return None;
                }
                match bytes[i] {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let (ch, next) = parse_unicode_escape(input, i + 1)?;
                        out.push(ch);
                        i = next;
                        continue;
                    }
                    _ => return None,
                }
                i += 1;
            }
            _ => {
                // Copy one UTF-8 character verbatim.
                let rest = &input[i..];
                let ch = rest.chars().next()?;
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    None
}

/// Parse the 4 hex digits after `\u`, combining surrogate pairs.
/// `start` is the index of the first hex digit. Returns the char and
/// the index just past the escape.
fn parse_unicode_escape(input: &str, start: usize) -> Option<(char, usize)> {
    let bytes = input.as_bytes();
    let hex4 = |at: usize| -> Option<u32> {
        if at + 4 > bytes.len() {
            return None;
        }
        let mut value: u32 = 0;
        for &b in &bytes[at..at + 4] {
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as u32,
                b'a'..=b'f' => (b - b'a' + 10) as u32,
                b'A'..=b'F' => (b - b'A' + 10) as u32,
                _ => return None,
            };
            value = (value << 4) | digit;
        }
        Some(value)
    };
    let first = hex4(start)?;
    let mut next = start + 4;
    if (0xD800..0xDC00).contains(&first) {
        // High surrogate: expect a following \uDC00-\uDFFF escape.
        if next + 6 <= bytes.len() && bytes[next] == b'\\' && bytes[next + 1] == b'u' {
            if let Some(second) = hex4(next + 2) {
                if (0xDC00..0xE000).contains(&second) {
                    let combined = 0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00);
                    next += 6;
                    return char::from_u32(combined).map(|ch| (ch, next));
                }
            }
        }
        return Some(('\u{fffd}', next));
    }
    if (0xDC00..0xE000).contains(&first) {
        return Some(('\u{fffd}', next));
    }
    char::from_u32(first).map(|ch| (ch, next))
}

/// Escape a string for inclusion inside a JSON string literal.
fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            ch if (ch as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", ch as u32));
            }
            ch => out.push(ch),
        }
    }
    out
}
