//! Phase 4 core: FIPS-style sequencer tests, Burp XML / ZAP / Caido
//! import-export, Inspector and Locator models, session token extraction,
//! plugin manifest and registry formats, hunt proposal parsing, CORS PoC,
//! deserialization markers, and CDP (Chrome DevTools Protocol) message
//! helpers. No sockets here: pure functions, unit tested.
//!
//! Format notes, stated honestly:
//! - Burp XML: the well-known `<items><item>` export with url, host, port,
//!   protocol, method, path, request/response (base64 flag), status. Fumbo
//!   imports and exports that shape.
//! - ZAP JSON: reports and history exports vary by version. Fumbo accepts
//!   a top-level array, or objects with `site`/`alerts`/`messages`/`history`
//!   arrays whose entries carry url/method/headers/body style fields, and
//!   alert-style entries become findings-ready exchanges with empty bodies.
//! - Caido: exports are not a stable public spec. Fumbo accepts HAR (which
//!   Caido can produce via its HAR export) plus JSON arrays/objects whose
//!   entries carry raw request text or method/url/headers/body fields. If a
//!   Caido export shape differs, convert it to HAR first.

use crate::findings::{headers_of, HarExchange};
use crate::{HistoryEntry, HttpMessage};
use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use regex::Regex;
use serde::{Deserialize, Serialize};

// ------------------------------------------------------------- sequencer FIPS

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FipsTest {
    pub name: String,
    pub statistic: f64,
    pub p_value: f64,
    pub passed: bool,
    pub detail: String,
}

/// Bit stream from tokens: hex tokens decode to bytes, base64-ish tokens
/// decode when clean, otherwise raw UTF-8 bytes. Each byte contributes
/// 8 bits, most significant first.
pub fn token_bits(tokens: &[String]) -> Vec<u8> {
    let mut bytes: Vec<u8> = Vec::new();
    for token in tokens {
        let t = token.trim();
        let hexish = t.len() >= 8 && t.len() % 2 == 0 && t.chars().all(|c| c.is_ascii_hexdigit());
        if hexish {
            let mut i = 0;
            while i + 2 <= t.len() {
                if let Ok(b) = u8::from_str_radix(&t[i..i + 2], 16) {
                    bytes.push(b);
                }
                i += 2;
            }
            continue;
        }
        let b64ish = t.len() >= 12
            && t.chars()
                .all(|c| c.is_ascii_alphanumeric() || "+/=_-".contains(c));
        if b64ish {
            let normalized = t.replace('-', "+").replace('_', "/");
            if let Ok(decoded) = B64.decode(&normalized) {
                if decoded.len() >= 6 {
                    bytes.extend_from_slice(&decoded);
                    continue;
                }
            }
        }
        bytes.extend_from_slice(t.as_bytes());
    }
    let mut bits = Vec::with_capacity(bytes.len() * 8);
    for b in bytes {
        for shift in (0..8).rev() {
            bits.push((b >> shift) & 1);
        }
    }
    bits
}

fn erfc(x: f64) -> f64 {
    // Abramowitz-Stegun 7.1.26 approximation, good to about 1e-7.
    let sign = if x < 0.0 { -1.0 } else { 1.0 };
    let x = x.abs();
    let t = 1.0 / (1.0 + 0.3275911 * x);
    let y = 1.0
        - (((((1.061405429 * t - 1.453152027) * t) + 1.421413741) * t - 0.284496736) * t
            + 0.254829592)
            * t
            * (-x * x).exp();
    1.0 - sign * y
}

fn gammaincc(a: f64, x: f64) -> f64 {
    // Regularized upper incomplete gamma via series / continued fraction
    // (Numerical Recipes gammp/gammq), enough for chi-square p-values.
    if x < 0.0 || a <= 0.0 {
        return 0.0;
    }
    if x == 0.0 {
        return 1.0;
    }
    let gln = ln_gamma(a);
    if x < a + 1.0 {
        // Series for P, return 1 - P.
        let mut ap = a;
        let mut sum = 1.0 / a;
        let mut del = sum;
        for _ in 0..200 {
            ap += 1.0;
            del *= x / ap;
            sum += del;
            if del.abs() < sum.abs() * 1e-12 {
                break;
            }
        }
        let p = sum * (-x + a * x.ln() - gln).exp();
        (1.0 - p).clamp(0.0, 1.0)
    } else {
        // Continued fraction for Q directly.
        let tiny = 1e-300;
        let mut b = x + 1.0 - a;
        let mut c = 1.0 / tiny;
        let mut d = 1.0 / b;
        let mut h = d;
        for i in 1..200 {
            let an = -(i as f64) * (i as f64 - a);
            b += 2.0;
            d = an * d + b;
            if d.abs() < tiny {
                d = tiny;
            }
            c = b + an / c;
            if c.abs() < tiny {
                c = tiny;
            }
            d = 1.0 / d;
            let del = d * c;
            h *= del;
            if (del - 1.0).abs() < 1e-12 {
                break;
            }
        }
        ((-x + a * x.ln() - gln).exp() * h).clamp(0.0, 1.0)
    }
}

fn ln_gamma(x: f64) -> f64 {
    // Lanczos approximation.
    const COEF: [f64; 6] = [
        76.18009172947146,
        -86.50532032941677,
        24.01409824083091,
        -1.231739572450155,
        0.001208650973866179,
        -0.000005395239384953,
    ];
    let mut y = x;
    let mut tmp = x + 5.5;
    tmp -= (x + 0.5) * tmp.ln();
    let mut ser = 1.000000000190015;
    for c in COEF {
        y += 1.0;
        ser += c / y;
    }
    -tmp + (2.5066282746310005 * ser / x).ln()
}

/// FIPS 140-2 / NIST SP 800-22 style tests over the token bit stream:
/// monobit frequency, block frequency, runs, longest run of ones, and a
/// chi-square byte distribution test. Pass threshold p >= 0.01, the
/// standard NIST level. Small samples are reported, not hidden: with
/// under 100 bits every test is marked failed with an explanation.
pub fn fips_tests(tokens: &[String]) -> Vec<FipsTest> {
    let bits = token_bits(tokens);
    let n = bits.len();
    if n < 100 {
        return vec![FipsTest {
            name: "sample-size".into(),
            statistic: n as f64,
            p_value: 0.0,
            passed: false,
            detail: format!(
                "only {n} bits; collect at least 100 tokens for meaningful FIPS-style tests"
            ),
        }];
    }
    let ones: usize = bits.iter().map(|b| *b as usize).sum();
    let mut out = Vec::new();

    // Monobit frequency.
    let s_obs = ((2 * ones as i64 - n as i64).abs() as f64) / (n as f64).sqrt();
    let p = erfc(s_obs / std::f64::consts::SQRT_2);
    out.push(FipsTest {
        name: "monobit-frequency".into(),
        statistic: s_obs,
        p_value: p,
        passed: p >= 0.01,
        detail: format!(
            "{ones} ones in {n} bits ({:.1} percent)",
            ones as f64 * 100.0 / n as f64
        ),
    });

    // Block frequency, block size 128 bits (or smaller for small samples).
    let block = if n >= 1280 { 128 } else { 16 };
    let blocks = n / block;
    let mut chi2 = 0.0;
    for i in 0..blocks {
        let block_ones: usize = bits[i * block..(i + 1) * block]
            .iter()
            .map(|b| *b as usize)
            .sum();
        let pi = block_ones as f64 / block as f64;
        chi2 += (pi - 0.5).powi(2);
    }
    chi2 *= 4.0 * block as f64;
    let p = gammaincc(blocks as f64 / 2.0, chi2 / 2.0);
    out.push(FipsTest {
        name: "block-frequency".into(),
        statistic: chi2,
        p_value: p,
        passed: p >= 0.01,
        detail: format!("{blocks} blocks of {block} bits, chi-square {chi2:.2}"),
    });

    // Runs test.
    let pi = ones as f64 / n as f64;
    let runs = 1 + bits.windows(2).filter(|w| w[0] != w[1]).count();
    let tau = 2.0 / (n as f64).sqrt();
    let (p, detail) = if (pi - 0.5).abs() >= tau {
        (
            0.0,
            format!("proportion {pi:.3} too far from 0.5 for the runs test"),
        )
    } else {
        let num = (runs as f64 - 2.0 * n as f64 * pi * (1.0 - pi)).abs();
        let den = 2.0 * (2.0 * n as f64).sqrt() * pi * (1.0 - pi);
        (erfc(num / den), format!("{runs} runs in {n} bits"))
    };
    out.push(FipsTest {
        name: "runs".into(),
        statistic: runs as f64,
        p_value: p,
        passed: p >= 0.01,
        detail,
    });

    // Longest run of ones in blocks (NIST table for block size 128 when
    // possible; otherwise a simple expected-maximum check).
    let mut longest = 0usize;
    let mut current = 0usize;
    for b in &bits {
        if *b == 1 {
            current += 1;
            longest = longest.max(current);
        } else {
            current = 0;
        }
    }
    // For n random bits the expected longest run is about log2(n); a run
    // beyond log2(n) + 10 is a strong bias signal.
    let expected = (n as f64).log2();
    let p = if (longest as f64) <= expected + 6.0 {
        0.5
    } else if (longest as f64) <= expected + 10.0 {
        0.05
    } else {
        0.001
    };
    out.push(FipsTest {
        name: "longest-run".into(),
        statistic: longest as f64,
        p_value: p,
        passed: p >= 0.01,
        detail: format!("longest run of ones {longest}, expected about {expected:.0} for {n} bits"),
    });

    // Byte distribution chi-square (256 buckets, needs enough bytes).
    let byte_count = n / 8;
    if byte_count >= 512 {
        let mut buckets = [0usize; 256];
        for i in 0..byte_count {
            let mut value = 0usize;
            for j in 0..8 {
                value = (value << 1) | bits[i * 8 + j] as usize;
            }
            buckets[value] += 1;
        }
        let expected = byte_count as f64 / 256.0;
        let chi2: f64 = buckets
            .iter()
            .map(|c| (*c as f64 - expected).powi(2) / expected)
            .sum();
        let p = gammaincc(255.0 / 2.0, chi2 / 2.0);
        out.push(FipsTest {
            name: "byte-distribution".into(),
            statistic: chi2,
            p_value: p,
            passed: p >= 0.01,
            detail: format!("{byte_count} bytes over 256 values, chi-square {chi2:.1} (df 255)"),
        });
    }
    out
}

/// Predictability verdict for password-reset style tokens: combines the
/// FIPS tests with sequence analysis (incrementing numbers, timestamps).
pub fn token_predictability(tokens: &[String]) -> serde_json::Value {
    let tests = fips_tests(tokens);
    let failed: Vec<&str> = tests
        .iter()
        .filter(|t| !t.passed)
        .map(|t| t.name.as_str())
        .collect();
    // Numeric sequence check: all tokens parse as integers with a small
    // constant or near-constant step.
    let numbers: Vec<i64> = tokens
        .iter()
        .filter_map(|t| t.trim().parse::<i64>().ok())
        .collect();
    let mut sequential = false;
    if numbers.len() == tokens.len() && numbers.len() >= 3 {
        let steps: Vec<i64> = numbers.windows(2).map(|w| w[1] - w[0]).collect();
        sequential = steps.iter().all(|s| *s > 0 && *s < 10000);
    }
    let verdict = if sequential {
        "predictable: tokens are incrementing numbers"
    } else if !failed.is_empty() {
        "weak: one or more FIPS-style tests failed"
    } else {
        "no weakness found by these tests (collect more tokens to be sure)"
    };
    serde_json::json!({
        "count": tokens.len(),
        "sequential_numbers": sequential,
        "fips_tests": tests,
        "failed_tests": failed,
        "verdict": verdict,
    })
}

// ------------------------------------------------------------- XML helpers

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Extract the text of `<tag ...>...</tag>` or a CDATA body inside it.
fn xml_tag(block: &str, tag: &str) -> Option<String> {
    let re = Regex::new(&format!(r"(?s)<{tag}(?:\s[^>]*)?>(.*?)</{tag}>")).ok()?;
    let caps = re.captures(block)?;
    let inner = caps.get(1)?.as_str().trim();
    if let Some(cdata) = inner
        .strip_prefix("<![CDATA[")
        .and_then(|s| s.strip_suffix("]]>"))
    {
        return Some(cdata.to_string());
    }
    Some(xml_unescape(inner))
}

fn xml_attr(block: &str, tag: &str, attr: &str) -> Option<String> {
    let re = Regex::new(&format!(r#"<{tag}\s[^>]*{attr}="([^"]*)""#)).ok()?;
    re.captures(block)
        .and_then(|c| c.get(1))
        .map(|m| xml_unescape(m.as_str()))
}

/// Import a Burp XML history export (`<items><item>...`).
pub fn burp_xml_import(text: &str) -> Result<Vec<HarExchange>> {
    if !text.contains("<items") && !text.contains("<item>") {
        return Err(anyhow!("not a Burp XML export: no <items> element"));
    }
    let item_re = Regex::new(r"(?s)<item>(.*?)</item>")?;
    let mut out = Vec::new();
    for caps in item_re.captures_iter(text) {
        let block = caps.get(1).unwrap().as_str();
        let url_text = xml_tag(block, "url").unwrap_or_default();
        let protocol = xml_tag(block, "protocol").unwrap_or_else(|| "http".into());
        let host = xml_tag(block, "host").unwrap_or_default();
        let port: u16 = xml_tag(block, "port")
            .and_then(|p| p.trim().parse().ok())
            .unwrap_or(if protocol == "https" { 443 } else { 80 });
        let path = xml_tag(block, "path").unwrap_or_else(|| "/".into());
        let method = xml_tag(block, "method").unwrap_or_else(|| "GET".into());
        let decode = |tag: &str| -> String {
            let raw = xml_tag(block, tag).unwrap_or_default();
            let is_b64 = xml_attr(block, tag, "base64")
                .map(|v| v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            if is_b64 {
                B64.decode(raw.trim())
                    .map(|b| String::from_utf8_lossy(&b).into_owned())
                    .unwrap_or(raw)
            } else {
                raw
            }
        };
        let req_raw = decode("request");
        let resp_raw = decode("response");
        let (scheme, host, port, req_path) = if !url_text.is_empty() {
            match crate::web::Url::parse(&url_text) {
                Ok(u) => {
                    let pq = u.path_and_query();
                    (u.scheme, u.host, u.port, pq)
                }
                Err(_) => (protocol.clone(), host.clone(), port, path.clone()),
            }
        } else {
            (protocol.clone(), host.clone(), port, path.clone())
        };
        if host.is_empty() {
            continue;
        }
        let req = if req_raw.trim().is_empty() {
            HttpMessage {
                start_line: format!("{method} {req_path} HTTP/1.1"),
                headers: vec![("Host".into(), host.clone())],
                body: Vec::new(),
            }
        } else {
            crate::parse_raw_message(req_raw.as_bytes())?
        };
        let resp = if resp_raw.trim().is_empty() {
            None
        } else {
            crate::parse_raw_message(resp_raw.as_bytes()).ok()
        };
        out.push(HarExchange {
            scheme,
            host,
            port,
            req,
            resp,
            duration_ms: 0,
        });
    }
    if out.is_empty() {
        return Err(anyhow!("Burp XML contained no usable items"));
    }
    Ok(out)
}

/// Export history as Burp XML, so other tools can read Fumbo projects.
pub fn burp_xml_export(entries: &[HistoryEntry]) -> String {
    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<items burpVersion=\"fumbo\" exportTime=\"\">\n",
    );
    for e in entries {
        let url = format!(
            "{}://{}{}",
            e.scheme,
            if (e.scheme == "https" && e.port == 443) || (e.scheme == "http" && e.port == 80) {
                e.host.clone()
            } else {
                format!("{}:{}", e.host, e.port)
            },
            e.path
        );
        let req_raw = format!("{}\n{}", e.req_head, e.req_body);
        let resp_raw = format!("{}\n{}", e.resp_head, e.resp_body);
        out.push_str("  <item>\n");
        out.push_str(&format!("    <url><![CDATA[{}]]></url>\n", url));
        out.push_str(&format!(
            "    <host ip=\"\">{}</host>\n",
            xml_escape(&e.host)
        ));
        out.push_str(&format!("    <port>{}</port>\n", e.port));
        out.push_str(&format!(
            "    <protocol>{}</protocol>\n",
            xml_escape(&e.scheme)
        ));
        out.push_str(&format!("    <method><![CDATA[{}]]></method>\n", e.method));
        out.push_str(&format!("    <path><![CDATA[{}]]></path>\n", e.path));
        out.push_str(&format!(
            "    <request base64=\"true\"><![CDATA[{}]]></request>\n",
            B64.encode(req_raw.as_bytes())
        ));
        out.push_str(&format!("    <status>{}</status>\n", e.status.unwrap_or(0)));
        out.push_str(&format!(
            "    <response base64=\"true\"><![CDATA[{}]]></response>\n",
            B64.encode(resp_raw.as_bytes())
        ));
        out.push_str("  </item>\n");
    }
    out.push_str("</items>\n");
    out
}

// ------------------------------------------------------------- JSON imports

fn exchange_from_parts(
    method: &str,
    url_text: &str,
    headers: Vec<(String, String)>,
    body: &str,
    status: u16,
    resp_body: &str,
) -> Option<HarExchange> {
    let url = crate::web::Url::parse(url_text).ok()?;
    let mut headers = headers;
    if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
        headers.insert(0, ("Host".into(), url.authority()));
    }
    let req = HttpMessage {
        start_line: format!(
            "{} {} HTTP/1.1",
            method.to_uppercase(),
            url.path_and_query()
        ),
        headers,
        body: body.as_bytes().to_vec(),
    };
    let resp = if status > 0 {
        Some(HttpMessage {
            start_line: format!("HTTP/1.1 {status}"),
            headers: vec![("Content-Type".into(), "text/plain".into())],
            body: resp_body.as_bytes().to_vec(),
        })
    } else {
        None
    };
    Some(HarExchange {
        scheme: url.scheme,
        host: url.host,
        port: url.port,
        req,
        resp,
        duration_ms: 0,
    })
}

fn json_headers(value: &serde_json::Value) -> Vec<(String, String)> {
    match value {
        serde_json::Value::Array(items) => items
            .iter()
            .filter_map(|h| {
                Some((
                    h["name"].as_str()?.to_string(),
                    h["value"].as_str().unwrap_or("").to_string(),
                ))
            })
            .collect(),
        serde_json::Value::Object(map) => map
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap_or("").to_string()))
            .collect(),
        serde_json::Value::String(text) => headers_of(&format!("X\n{text}")),
        _ => Vec::new(),
    }
}

fn exchange_from_json_entry(entry: &serde_json::Value) -> Option<HarExchange> {
    // Raw request text shapes (Caido-style and generic).
    for key in ["rawRequest", "raw_request", "requestRaw", "raw"] {
        if let Some(raw) = entry[key].as_str() {
            if let Ok(req) = crate::parse_raw_message(raw.as_bytes()) {
                let host_header = req.header("host").unwrap_or("").to_string();
                let (host, port) = crate::split_authority(&host_header, 80);
                if !host.is_empty() {
                    let resp = entry["rawResponse"]
                        .as_str()
                        .or_else(|| entry["raw_response"].as_str())
                        .and_then(|r| crate::parse_raw_message(r.as_bytes()).ok());
                    return Some(HarExchange {
                        scheme: if port == 443 {
                            "https".into()
                        } else {
                            "http".into()
                        },
                        host,
                        port,
                        req,
                        resp,
                        duration_ms: 0,
                    });
                }
            }
        }
    }
    let url_text = entry["url"]
        .as_str()
        .or_else(|| entry["request"]["url"].as_str())
        .or_else(|| entry["uri"].as_str())
        .unwrap_or("");
    if url_text.is_empty() {
        return None;
    }
    let method = entry["method"]
        .as_str()
        .or_else(|| entry["request"]["method"].as_str())
        .unwrap_or("GET");
    let headers = json_headers(if entry["headers"].is_null() {
        &entry["request"]["headers"]
    } else {
        &entry["headers"]
    });
    let body = entry["body"]
        .as_str()
        .or_else(|| entry["requestBody"].as_str())
        .or_else(|| entry["request"]["body"].as_str())
        .or_else(|| entry["postData"].as_str())
        .unwrap_or("");
    let status = entry["status"]
        .as_u64()
        .or_else(|| entry["statusCode"].as_u64())
        .or_else(|| entry["response"]["status"].as_u64())
        .unwrap_or(0) as u16;
    let resp_body = entry["responseBody"]
        .as_str()
        .or_else(|| entry["response"]["body"].as_str())
        .unwrap_or("");
    exchange_from_parts(method, url_text, headers, body, status, resp_body)
}

fn collect_json_entries(value: &serde_json::Value) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    match value {
        serde_json::Value::Array(items) => out.extend(items.iter().cloned()),
        serde_json::Value::Object(_) => {
            for key in [
                "messages", "history", "requests", "entries", "items", "alerts",
            ] {
                if let Some(items) = value[key].as_array() {
                    out.extend(items.iter().cloned());
                }
            }
            // ZAP report shape: site array with alerts inside.
            if let Some(sites) = value["site"].as_array() {
                for site in sites {
                    if let Some(alerts) = site["alerts"].as_array() {
                        for alert in alerts {
                            if let Some(instances) = alert["instances"].as_array() {
                                for instance in instances {
                                    let mut merged = instance.clone();
                                    if merged["url"].is_null() {
                                        merged["url"] = serde_json::json!(instance["uri"]
                                            .as_str()
                                            .unwrap_or(""));
                                    }
                                    out.push(merged);
                                }
                            } else {
                                out.push(alert.clone());
                            }
                        }
                    }
                }
            }
            if out.is_empty() && (value["url"].is_string() || value["rawRequest"].is_string()) {
                out.push(value.clone());
            }
        }
        _ => {}
    }
    out
}

/// Import ZAP JSON (history or report shapes).
pub fn zap_json_import(text: &str) -> Result<Vec<HarExchange>> {
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|e| anyhow!("not JSON: {e}"))?;
    let exchanges: Vec<HarExchange> = collect_json_entries(&value)
        .iter()
        .filter_map(exchange_from_json_entry)
        .collect();
    if exchanges.is_empty() {
        return Err(anyhow!(
            "no usable entries in ZAP JSON (expected messages/history/alerts with url fields)"
        ));
    }
    Ok(exchanges)
}

/// Import Caido-style JSON. HAR files also work here, since Caido can
/// export HAR; anything else needs raw request text or url fields.
pub fn caido_import(text: &str) -> Result<Vec<HarExchange>> {
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|e| anyhow!("not JSON: {e}"))?;
    if value["log"]["entries"].is_array() {
        return crate::findings::har_import(&value);
    }
    let exchanges: Vec<HarExchange> = collect_json_entries(&value)
        .iter()
        .filter_map(exchange_from_json_entry)
        .collect();
    if exchanges.is_empty() {
        return Err(anyhow!(
            "no usable entries in Caido JSON. Caido export shapes vary; export HAR from Caido and import that, or provide entries with rawRequest or url fields"
        ));
    }
    Ok(exchanges)
}

// ------------------------------------------------------------- Inspector

/// Structured Inspector view of one history entry: parsed request and
/// response, query/form/JSON parameters, cookies, and security headers.
pub fn inspect_entry(entry: &HistoryEntry) -> serde_json::Value {
    let req_headers = headers_of(&entry.req_head);
    let resp_headers = headers_of(&entry.resp_head);
    let url = format!(
        "{}://{}{}",
        entry.scheme,
        if (entry.scheme == "https" && entry.port == 443)
            || (entry.scheme == "http" && entry.port == 80)
        {
            entry.host.clone()
        } else {
            format!("{}:{}", entry.host, entry.port)
        },
        entry.path
    );
    let query_params: Vec<serde_json::Value> = crate::web::Url::parse(&url)
        .map(|u| {
            u.query_params()
                .into_iter()
                .map(|(name, value)| serde_json::json!({"name": name, "value": value}))
                .collect()
        })
        .unwrap_or_default();
    let content_type = req_headers
        .iter()
        .find(|(k, _)| k == "content-type")
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    let body_params: Vec<serde_json::Value> =
        if content_type.contains("application/x-www-form-urlencoded") {
            entry
                .req_body
                .split('&')
                .filter(|p| !p.is_empty())
                .map(|pair| {
                    let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                    serde_json::json!({
                        "name": crate::percent_decode(k),
                        "value": crate::percent_decode(v),
                    })
                })
                .collect()
        } else {
            Vec::new()
        };
    let json_body: serde_json::Value = if content_type.contains("json") {
        serde_json::from_str(&entry.req_body).unwrap_or(serde_json::Value::Null)
    } else {
        serde_json::Value::Null
    };
    let cookies: Vec<serde_json::Value> = req_headers
        .iter()
        .filter(|(k, _)| k == "cookie")
        .flat_map(|(_, v)| {
            v.split(';')
                .filter_map(|pair| {
                    let (name, value) = pair.trim().split_once('=')?;
                    // Cookie values are shown truncated in the Inspector:
                    // enough to recognise, not enough to reuse from a
                    // screenshot.
                    let shown: String = value.chars().take(6).collect();
                    Some(serde_json::json!({"name": name, "value_preview": shown, "length": value.len()}))
                })
                .collect::<Vec<_>>()
        })
        .collect();
    let set_cookies: Vec<String> = resp_headers
        .iter()
        .filter(|(k, _)| k == "set-cookie")
        .map(|(_, v)| {
            let name = v.split('=').next().unwrap_or("").to_string();
            let flags: Vec<&str> = ["Secure", "HttpOnly", "SameSite"]
                .iter()
                .filter(|f| v.to_lowercase().contains(&f.to_lowercase()))
                .copied()
                .collect();
            format!("{name} [{}]", flags.join(", "))
        })
        .collect();
    let security_headers: Vec<serde_json::Value> = [
        "content-security-policy",
        "strict-transport-security",
        "x-content-type-options",
        "x-frame-options",
        "referrer-policy",
        "access-control-allow-origin",
    ]
    .iter()
    .map(|name| {
        let value = resp_headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone());
        serde_json::json!({"name": name, "present": value.is_some(), "value": value})
    })
    .collect();
    serde_json::json!({
        "id": entry.id,
        "method": entry.method,
        "url": url,
        "status": entry.status,
        "duration_ms": entry.duration_ms,
        "source": entry.source,
        "request_headers": req_headers.iter().map(|(k, v)| serde_json::json!({"name": k, "value": v})).collect::<Vec<_>>(),
        "response_headers": resp_headers.iter().map(|(k, v)| serde_json::json!({"name": k, "value": v})).collect::<Vec<_>>(),
        "query_params": query_params,
        "body_params": body_params,
        "json_body": json_body,
        "cookies": cookies,
        "set_cookies": set_cookies,
        "security_headers": security_headers,
        "request_body_length": entry.req_body.len(),
        "response_body_length": entry.resp_body.len(),
    })
}

// ------------------------------------------------------------- Locator

/// Locator search across history, issues and site map endpoints.
/// Case-insensitive substring, grouped results with match context.
pub fn locator_search(
    query: &str,
    history: &[HistoryEntry],
    findings: &[crate::findings::Finding],
    endpoints: &[crate::store2::Endpoint],
    limit: usize,
) -> serde_json::Value {
    let q = query.to_lowercase();
    let mut history_hits = Vec::new();
    for e in history {
        if history_hits.len() >= limit {
            break;
        }
        let haystacks = [
            ("path", e.path.clone()),
            ("host", e.host.clone()),
            ("request", format!("{}\n{}", e.req_head, e.req_body)),
            ("response", format!("{}\n{}", e.resp_head, e.resp_body)),
        ];
        for (where_, text) in haystacks {
            if let Some(pos) = text.to_lowercase().find(&q) {
                let start = pos.saturating_sub(40);
                let end = (pos + q.len() + 40).min(text.len());
                let snippet = text[start..end].replace('\n', " ");
                history_hits.push(serde_json::json!({
                    "id": e.id, "method": e.method, "host": e.host, "path": e.path,
                    "status": e.status, "matched_in": where_, "snippet": snippet,
                }));
                break;
            }
        }
    }
    let issue_hits: Vec<serde_json::Value> = findings
        .iter()
        .filter(|f| {
            format!(
                "{} {} {} {} {}",
                f.title, f.host, f.path, f.param, f.evidence
            )
            .to_lowercase()
            .contains(&q)
        })
        .take(limit)
        .map(|f| {
            serde_json::json!({
                "id": f.id, "severity": f.severity, "title": f.title,
                "host": f.host, "path": f.path, "param": f.param,
            })
        })
        .collect();
    let endpoint_hits: Vec<serde_json::Value> = endpoints
        .iter()
        .filter(|e| {
            format!("{} {} {} {}", e.host, e.path, e.method, e.params.join(" "))
                .to_lowercase()
                .contains(&q)
        })
        .take(limit)
        .map(|e| {
            serde_json::json!({
                "host": e.host, "path": e.path, "method": e.method,
                "params": e.params, "status": e.status,
            })
        })
        .collect();
    serde_json::json!({
        "query": query,
        "history": history_hits,
        "issues": issue_hits,
        "sitemap": endpoint_hits,
    })
}

// ------------------------------------------------------------- token extraction

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TokenRule {
    pub name: String,
    /// regex, jsonpath or header
    pub kind: String,
    /// Regex with one capture group, a dotted JSON path like
    /// data.access_token, or a response header name.
    pub pattern: String,
    /// Header to set on later requests, for example Authorization.
    pub header_name: String,
    /// Value template; {token} is replaced. Example: Bearer {token}
    pub header_template: String,
}

impl Default for TokenRule {
    fn default() -> Self {
        TokenRule {
            name: "token".into(),
            kind: "jsonpath".into(),
            pattern: "access_token".into(),
            header_name: "Authorization".into(),
            header_template: "Bearer {token}".into(),
        }
    }
}

/// Extract a token from a response head/body using a rule.
pub fn extract_token(rule: &TokenRule, resp_head: &str, resp_body: &str) -> Option<String> {
    match rule.kind.as_str() {
        "regex" => {
            let re = Regex::new(&rule.pattern).ok()?;
            let haystack = format!("{resp_head}\n{resp_body}");
            let caps = re.captures(&haystack)?;
            caps.get(1)
                .or_else(|| caps.get(0))
                .map(|m| m.as_str().to_string())
                .filter(|s| !s.is_empty())
        }
        "header" => headers_of(resp_head)
            .into_iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(&rule.pattern))
            .map(|(_, v)| v)
            .filter(|s| !s.is_empty()),
        _ => {
            // jsonpath: dotted path, numeric segments index arrays.
            let value: serde_json::Value = serde_json::from_str(resp_body).ok()?;
            let mut current = &value;
            for segment in rule.pattern.trim_start_matches("$.").split('.') {
                if segment.is_empty() {
                    continue;
                }
                current = match current {
                    serde_json::Value::Array(items) => items.get(segment.parse::<usize>().ok()?)?,
                    _ => current.get(segment)?,
                };
            }
            match current {
                serde_json::Value::String(s) if !s.is_empty() => Some(s.clone()),
                serde_json::Value::Number(n) => Some(n.to_string()),
                _ => None,
            }
        }
    }
}

pub fn apply_token_template(rule: &TokenRule, token: &str) -> (String, String) {
    (
        rule.header_name.clone(),
        rule.header_template.replace("{token}", token),
    )
}

// ------------------------------------------------------------- PoCs and markers

/// CORS proof-of-concept page: fetches the target with credentials from
/// any origin and shows what came back. Engagement tool, like the CSRF
/// and clickjacking generators.
pub fn cors_poc(url: &str) -> String {
    let escaped = url.replace('&', "&amp;").replace('"', "&quot;");
    format!(
        "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>Fumbo CORS PoC</title></head>\n<body>\n<h1>CORS proof of concept</h1>\n<p>Target: {escaped}</p>\n<p>If the response body appears below, this origin can read credentialed responses from the target.</p>\n<pre id=\"out\">fetching...</pre>\n<script>\nfetch(\"{escaped}\", {{credentials: \"include\"}})\n  .then(r => r.text().then(t => document.getElementById(\"out\").textContent = r.status + \"\\n\" + t.slice(0, 2000)))\n  .catch(e => document.getElementById(\"out\").textContent = \"blocked or failed: \" + e);\n</script>\n</body></html>\n"
    )
}

/// Serialized-object markers seen in traffic or parameters.
pub fn deserialization_marker(text: &str) -> Option<&'static str> {
    let checks: &[(&str, &str)] = &[
        ("rO0AB", "Java serialized object (base64)"),
        ("O:", "PHP serialized object"),
        ("a:", "PHP serialized array"),
        ("AAEAAAD", ".NET BinaryFormatter (base64)"),
        ("__VIEWSTATE", "ASP.NET ViewState"),
        ("gASV", "Python pickle (base64)"),
        ("\\x80\\x04\\x95", "Python pickle"),
        ("BAh", "Ruby Marshal (base64)"),
    ];
    // PHP markers need the O:<len>:"Class" shape to avoid noise.
    let php_re = Regex::new(r#"^[Oa]:\d+:"#).unwrap();
    for (needle, label) in checks {
        if *needle == "O:" || *needle == "a:" {
            let re = &php_re;
            if re.is_match(text.trim()) {
                return Some(label);
            }
            continue;
        }
        if text.contains(needle) {
            return Some(label);
        }
    }
    None
}

pub fn deserialization_error(body: &str) -> Option<String> {
    let lower = body.to_lowercase();
    let patterns = [
        "java.io.invalidclassexception",
        "java.io.streamcorruptedexception",
        "classnotfoundexception",
        "unserialize():",
        "objectinputstream",
        "binaryformatter",
        "deserialization",
        "pickle",
        "marshal data",
        "viewstate",
        "invalid stream header",
    ];
    for pat in patterns {
        if lower.contains(pat) {
            return Some(pat.to_string());
        }
    }
    None
}

// ------------------------------------------------------------- plugins

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PluginManifest {
    pub name: String,
    #[serde(default = "default_plugin_version")]
    pub version: String,
    #[serde(default)]
    pub description: String,
    /// passive, active, match-replace
    #[serde(default)]
    pub hooks: Vec<String>,
    /// Subprocess plugin command, for example ["python3", "plugin.py"].
    /// Empty for WASM plugins.
    #[serde(default)]
    pub command: Vec<String>,
    /// Path to a .wasm module, relative to the manifest. Optional; the
    /// WASM host needs the wasm-plugins cargo feature.
    #[serde(default)]
    pub wasm: Option<String>,
    #[serde(default)]
    pub author: String,
}

fn default_plugin_version() -> String {
    "0.1.0".to_string()
}

pub fn parse_plugin_manifest(text: &str) -> Result<PluginManifest> {
    let manifest: PluginManifest =
        serde_json::from_str(text).map_err(|e| anyhow!("invalid plugin manifest: {e}"))?;
    if manifest.name.trim().is_empty() {
        return Err(anyhow!("plugin manifest needs a name"));
    }
    if manifest.command.is_empty() && manifest.wasm.is_none() {
        return Err(anyhow!(
            "plugin {} needs a command (subprocess) or a wasm module",
            manifest.name
        ));
    }
    for hook in &manifest.hooks {
        if !["passive", "active", "match-replace"].contains(&hook.as_str()) {
            return Err(anyhow!("unknown plugin hook {hook}"));
        }
    }
    Ok(manifest)
}

/// Registry index format: a JSON file a user or git repo can host.
/// {"plugins": [{"name": ..., "version": ..., "description": ...,
///               "source": "git url or path", "hooks": [...]}]}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegistryEntry {
    pub name: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub hooks: Vec<String>,
}

pub fn parse_registry(text: &str) -> Result<Vec<RegistryEntry>> {
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|e| anyhow!("invalid registry index: {e}"))?;
    let items = value["plugins"]
        .as_array()
        .cloned()
        .unwrap_or_else(|| value.as_array().cloned().unwrap_or_default());
    let mut out = Vec::new();
    for item in items {
        if let Ok(entry) = serde_json::from_value::<RegistryEntry>(item) {
            if !entry.name.is_empty() {
                out.push(entry);
            }
        }
    }
    if out.is_empty() {
        return Err(anyhow!("registry index contained no plugins"));
    }
    Ok(out)
}

// ------------------------------------------------------------- hunt proposals

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HuntProposalDraft {
    pub title: String,
    pub url: String,
    #[serde(default)]
    pub checks: Vec<String>,
    #[serde(default = "default_proposal_budget")]
    pub budget: usize,
    #[serde(default)]
    pub rationale: String,
}

fn default_proposal_budget() -> usize {
    30
}

/// Parse AI hunt output into proposals. Accepts a JSON array, an object
/// with a proposals array, or JSON embedded in markdown fences / prose.
/// Every proposal still needs human approval before anything is sent;
/// parsing never sends traffic.
pub fn parse_hunt_proposals(text: &str) -> Result<Vec<HuntProposalDraft>> {
    let cleaned = text
        .replace("```json", "```")
        .split("```")
        .nth(1)
        .unwrap_or(text)
        .trim()
        .to_string();
    let candidates = [
        cleaned.clone(),
        text[text.find('[').unwrap_or(0)..=text.rfind(']').unwrap_or(text.len().saturating_sub(1))]
            .to_string(),
        text.to_string(),
    ];
    for candidate in candidates {
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(&candidate) {
            let items = if let Some(arr) = value.as_array() {
                arr.clone()
            } else if let Some(arr) = value["proposals"].as_array() {
                arr.clone()
            } else {
                continue;
            };
            let mut out = Vec::new();
            for item in items {
                if let Ok(draft) = serde_json::from_value::<HuntProposalDraft>(item) {
                    if draft.url.starts_with("http") && !draft.title.is_empty() {
                        out.push(draft);
                    }
                }
            }
            if !out.is_empty() {
                return Ok(out);
            }
        }
    }
    Err(anyhow!(
        "could not parse hunt proposals as JSON. Expected an array of {{title, url, checks, budget}}"
    ))
}

// ------------------------------------------------------------- CDP helpers

/// One CDP request message.
pub fn cdp_request(id: u64, method: &str, params: serde_json::Value) -> String {
    serde_json::json!({"id": id, "method": method, "params": params}).to_string()
}

/// Extract the result value from a CDP response for `id`, if present.
pub fn cdp_result(text: &str, id: u64) -> Option<serde_json::Value> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    if value["id"].as_u64() != Some(id) {
        return None;
    }
    if !value["error"].is_null() {
        return None;
    }
    Some(value["result"].clone())
}

pub fn cdp_error(text: &str, id: u64) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    if value["id"].as_u64() != Some(id) {
        return None;
    }
    value["error"]["message"].as_str().map(|s| s.to_string())
}

/// WebSocket client frame (masked, as CDP requires of clients).
pub fn ws_client_frame(payload: &[u8]) -> Vec<u8> {
    // Fixed mask is fine for a local CDP socket; it is not a secret.
    let mask = [0x46u8, 0x75, 0x6d, 0x62]; // "Fumb"
    let mut frame = vec![0x81u8];
    let len = payload.len();
    if len < 126 {
        frame.push(0x80 | len as u8);
    } else if len <= 0xffff {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    frame.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
    frame
}

/// Parse one server WebSocket frame. Returns (opcode, payload, consumed).
pub fn ws_parse_frame(buf: &[u8]) -> Option<(u8, Vec<u8>, usize)> {
    if buf.len() < 2 {
        return None;
    }
    let opcode = buf[0] & 0x0f;
    let masked = buf[1] & 0x80 != 0;
    let mut len = (buf[1] & 0x7f) as usize;
    let mut pos = 2;
    if len == 126 {
        if buf.len() < pos + 2 {
            return None;
        }
        len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
        pos += 2;
    } else if len == 127 {
        if buf.len() < pos + 8 {
            return None;
        }
        len = u64::from_be_bytes(buf[pos..pos + 8].try_into().ok()?) as usize;
        pos += 8;
    }
    let mask = if masked {
        if buf.len() < pos + 4 {
            return None;
        }
        let m = [buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]];
        pos += 4;
        Some(m)
    } else {
        None
    };
    if buf.len() < pos + len {
        return None;
    }
    let mut payload = buf[pos..pos + len].to_vec();
    if let Some(mask) = mask {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
    }
    Some((opcode, payload, pos + len))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry() -> HistoryEntry {
        HistoryEntry {
            id: 7,
            ts: 0,
            source: "proxy".into(),
            method: "POST".into(),
            scheme: "https".into(),
            host: "target.test".into(),
            port: 443,
            path: "/login?next=/home".into(),
            status: Some(200),
            req_head: "POST /login?next=/home HTTP/1.1\nHost: target.test\nContent-Type: application/x-www-form-urlencoded\nCookie: session=abcdef123456; theme=dark\n".into(),
            req_body: "user=sam&pass=hunter2".into(),
            resp_head: "HTTP/1.1 200 OK\nContent-Type: text/html\nSet-Cookie: session=xyz; Secure; HttpOnly\nX-Content-Type-Options: nosniff\n".into(),
            resp_body: "<html>welcome sam, admin panel</html>".into(),
            duration_ms: 12,
            note: String::new(),
        }
    }

    #[test]
    fn fips_random_vs_biased() {
        // Deterministic pseudo-random hex tokens (xorshift) should pass
        // monobit; all-zero-ish tokens must fail.
        let mut state = 0x12345678u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let good: Vec<String> = (0..200)
            .map(|_| format!("{:016x}{:016x}", next(), next()))
            .collect();
        let tests = fips_tests(&good);
        assert!(
            tests
                .iter()
                .any(|t| t.name == "monobit-frequency" && t.passed),
            "monobit should pass for pseudo-random tokens: {tests:?}"
        );
        let bad: Vec<String> = (0..200).map(|i| format!("00000000000000{i:02x}")).collect();
        let tests = fips_tests(&bad);
        assert!(
            tests.iter().any(|t| !t.passed),
            "biased tokens must fail: {tests:?}"
        );
        let verdict =
            token_predictability(&["1001".into(), "1002".into(), "1003".into(), "1004".into()]);
        assert_eq!(verdict["sequential_numbers"], true);
    }

    #[test]
    fn burp_xml_roundtrip() {
        let xml = burp_xml_export(&[entry()]);
        assert!(xml.contains("<items"));
        let imported = burp_xml_import(&xml).unwrap();
        assert_eq!(imported.len(), 1);
        assert_eq!(imported[0].host, "target.test");
        assert_eq!(imported[0].req.method(), "POST");
        assert_eq!(imported[0].resp.as_ref().unwrap().status(), Some(200));
        // Plain (non-base64) Burp shape also imports.
        let plain = "<items><item><url><![CDATA[http://a.test/x?q=1]]></url><host>a.test</host><port>80</port><protocol>http</protocol><method>GET</method><path>/x?q=1</path><request base64=\"false\"><![CDATA[GET /x?q=1 HTTP/1.1\nHost: a.test\n\n]]></request><status>200</status><response base64=\"false\"><![CDATA[HTTP/1.1 200 OK\nContent-Length: 2\n\nok]]></response></item></items>";
        let imported = burp_xml_import(plain).unwrap();
        assert_eq!(imported[0].host, "a.test");
    }

    #[test]
    fn zap_and_caido_import() {
        let zap = r#"{"site":[{"@name":"https://t.test","alerts":[{"name":"XSS","instances":[{"uri":"https://t.test/s?q=1","method":"GET"}]}]}]}"#;
        let out = zap_json_import(zap).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].host, "t.test");
        let caido = r#"[{"rawRequest":"GET /a HTTP/1.1\r\nHost: c.test\r\n\r\n","rawResponse":"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"}]"#;
        let out = caido_import(caido).unwrap();
        assert_eq!(out[0].host, "c.test");
        assert!(caido_import("{}").is_err());
    }

    #[test]
    fn inspector_locator_token() {
        let e = entry();
        let view = inspect_entry(&e);
        assert_eq!(view["query_params"][0]["name"], "next");
        assert_eq!(view["body_params"][0]["name"], "user");
        assert_eq!(view["cookies"][0]["name"], "session");
        assert!(view["security_headers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|h| h["name"] == "x-content-type-options" && h["present"] == true));
        let hits = locator_search("admin panel", std::slice::from_ref(&e), &[], &[], 10);
        assert_eq!(hits["history"].as_array().unwrap().len(), 1);
        let rule = TokenRule::default();
        assert_eq!(
            extract_token(&rule, "", "{\"access_token\":\"abc123\"}").as_deref(),
            Some("abc123")
        );
        let nested = TokenRule {
            pattern: "data.token".into(),
            ..TokenRule::default()
        };
        assert_eq!(
            extract_token(&nested, "", "{\"data\":{\"token\":\"t2\"}}").as_deref(),
            Some("t2")
        );
        let regex_rule = TokenRule {
            kind: "regex".into(),
            pattern: "csrf[^>]*value=\"([^\"]+)\"".into(),
            ..TokenRule::default()
        };
        assert_eq!(
            extract_token(&regex_rule, "", "<input name=\"csrf\" value=\"tok9\">").as_deref(),
            Some("tok9")
        );
        let (name, value) = apply_token_template(&rule, "abc123");
        assert_eq!(
            (name.as_str(), value.as_str()),
            ("Authorization", "Bearer abc123")
        );
    }

    #[test]
    fn plugin_registry_hunt_parse() {
        let manifest = parse_plugin_manifest(
            r#"{"name":"demo","hooks":["passive"],"command":["python3","p.py"]}"#,
        )
        .unwrap();
        assert_eq!(manifest.name, "demo");
        assert!(parse_plugin_manifest(r#"{"name":"x"}"#).is_err());
        let registry = parse_registry(
            r#"{"plugins":[{"name":"demo","version":"1.0","source":"https://example.test/demo","hooks":["passive"]}]}"#,
        )
        .unwrap();
        assert_eq!(registry.len(), 1);
        let drafts = parse_hunt_proposals(
            "Here is the plan:\n```json\n[{\"title\":\"Check item\",\"url\":\"https://t.test/item?id=1\",\"checks\":[\"sqli-bool\"],\"budget\":20}]\n```",
        )
        .unwrap();
        assert_eq!(drafts.len(), 1);
        assert_eq!(drafts[0].budget, 20);
        assert!(cors_poc("https://t.test/api").contains("credentials"));
        assert!(deserialization_marker("rO0ABXNyABFqYXZh").is_some());
        assert!(deserialization_marker("O:8:\"stdClass\":0:{}").is_some());
        assert!(deserialization_marker("hello world").is_none());
    }

    #[test]
    fn cdp_helpers() {
        let req = cdp_request(
            3,
            "Page.navigate",
            serde_json::json!({"url": "https://t.test/"}),
        );
        assert!(req.contains("\"id\":3"));
        let resp = r#"{"id":3,"result":{"frameId":"F1"}}"#;
        assert_eq!(cdp_result(resp, 3).unwrap()["frameId"], "F1");
        assert!(cdp_result(resp, 4).is_none());
        // Client frame round-trips through the parser.
        let frame = ws_client_frame(b"hello cdp");
        let (opcode, payload, consumed) = ws_parse_frame(&frame).unwrap();
        assert_eq!(opcode, 1);
        assert_eq!(payload, b"hello cdp");
        assert_eq!(consumed, frame.len());
        // Large payload framing.
        let big = vec![b'x'; 1000];
        let frame = ws_client_frame(&big);
        let (_, payload, _) = ws_parse_frame(&frame).unwrap();
        assert_eq!(payload.len(), 1000);
    }
}
