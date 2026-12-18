//! API specification import: OpenAPI 3 (JSON and a YAML subset),
//! Postman collections, and basic WSDL/SOAP operation extraction.
//! Import only builds request templates; sending stays scope-gated
//! and budget-capped in the scanner. Clean room.

use anyhow::{anyhow, Result};
use serde::Serialize;

#[derive(Clone, Debug, Serialize)]
pub struct ApiRequest {
    pub name: String,
    pub method: String,
    pub url: String,
    pub params: Vec<String>,
    pub body: String,
    pub content_type: String,
}

fn example_value(schema: &serde_json::Value) -> serde_json::Value {
    if let Some(example) = schema.get("example") {
        return example.clone();
    }
    if let Some(default) = schema.get("default") {
        return default.clone();
    }
    if let Some(first) = schema
        .get("enum")
        .and_then(|e| e.as_array())
        .and_then(|a| a.first())
    {
        return first.clone();
    }
    match schema
        .get("type")
        .and_then(|t| t.as_str())
        .unwrap_or("string")
    {
        "integer" | "number" => serde_json::json!(1),
        "boolean" => serde_json::json!(true),
        "array" => serde_json::json!([example_value(
            schema.get("items").unwrap_or(&serde_json::json!({}))
        )]),
        "object" => {
            let mut map = serde_json::Map::new();
            if let Some(props) = schema.get("properties").and_then(|p| p.as_object()) {
                for (k, v) in props {
                    map.insert(k.clone(), example_value(v));
                }
            }
            serde_json::Value::Object(map)
        }
        _ => serde_json::json!("fumbo"),
    }
}

fn join_base(base: &str, path: &str) -> String {
    format!(
        "{}{}",
        base.trim_end_matches('/'),
        if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        }
    )
}

/// Parse an OpenAPI 3 document already decoded to JSON value.
pub fn parse_openapi_value(
    doc: &serde_json::Value,
    base_override: Option<&str>,
) -> Result<Vec<ApiRequest>> {
    let paths = doc
        .get("paths")
        .and_then(|p| p.as_object())
        .ok_or_else(|| anyhow!("OpenAPI document has no paths object"))?;
    let base = base_override
        .map(|s| s.to_string())
        .or_else(|| doc["servers"][0]["url"].as_str().map(|s| s.to_string()))
        .unwrap_or_default();
    let mut out = Vec::new();
    for (path, item) in paths {
        let Some(item) = item.as_object() else {
            continue;
        };
        for method in ["get", "post", "put", "patch", "delete", "head", "options"] {
            let Some(op) = item.get(method) else { continue };
            let mut url_path = path.clone();
            let mut params: Vec<String> = Vec::new();
            let mut query: Vec<String> = Vec::new();
            let mut body = String::new();
            let mut content_type = String::new();
            if let Some(parameters) = op.get("parameters").and_then(|p| p.as_array()) {
                for param in parameters {
                    let name = param["name"].as_str().unwrap_or("").to_string();
                    if name.is_empty() {
                        continue;
                    }
                    params.push(name.clone());
                    let example =
                        example_value(param.get("schema").unwrap_or(&serde_json::json!({})));
                    let value = match &example {
                        serde_json::Value::String(s) => s.clone(),
                        other => other.to_string(),
                    };
                    match param["in"].as_str().unwrap_or("query") {
                        "path" => {
                            url_path = url_path.replace(&format!("{{{name}}}"), &value);
                        }
                        "query" => {
                            query.push(format!("{}={}", name, crate::percent_encode(&value)))
                        }
                        _ => {}
                    }
                }
            }
            // Any remaining {placeholder} gets a harmless value.
            while let Some(start) = url_path.find('{') {
                if let Some(end) = url_path[start..].find('}') {
                    let name = url_path[start + 1..start + end].to_string();
                    params.push(name);
                    url_path.replace_range(start..=start + end, "1");
                } else {
                    break;
                }
            }
            if let Some(content) = op
                .pointer("/requestBody/content")
                .and_then(|c| c.as_object())
            {
                if let Some((ct, media)) = content.iter().next() {
                    content_type = ct.clone();
                    let example =
                        example_value(media.get("schema").unwrap_or(&serde_json::json!({})));
                    body = if ct.contains("json") {
                        example.to_string()
                    } else if let serde_json::Value::Object(map) = &example {
                        map.iter()
                            .map(|(k, v)| {
                                let value = match v {
                                    serde_json::Value::String(s) => s.clone(),
                                    other => other.to_string(),
                                };
                                format!("{}={}", k, crate::percent_encode(&value))
                            })
                            .collect::<Vec<_>>()
                            .join("&")
                    } else {
                        example.to_string()
                    };
                    if let serde_json::Value::Object(map) = &example {
                        for k in map.keys() {
                            params.push(k.clone());
                        }
                    }
                }
            }
            let mut url = if base.is_empty() {
                url_path.clone()
            } else {
                join_base(&base, &url_path)
            };
            if !query.is_empty() {
                url.push('?');
                url.push_str(&query.join("&"));
            }
            params.sort();
            params.dedup();
            out.push(ApiRequest {
                name: op["operationId"]
                    .as_str()
                    .unwrap_or(&format!("{method} {path}"))
                    .to_string(),
                method: method.to_uppercase(),
                url,
                params,
                body,
                content_type,
            });
        }
    }
    out.sort_by(|a, b| a.url.cmp(&b.url).then(a.method.cmp(&b.method)));
    Ok(out)
}

/// Minimal YAML subset to JSON: nested maps by indentation, lists with
/// "- ", scalars (strings, numbers, booleans, null). Enough for typical
/// OpenAPI YAML. Anchors, multiline strings and flow maps are not
/// supported; convert those to JSON first.
pub fn yaml_subset_to_json(text: &str) -> Result<serde_json::Value> {
    #[derive(Debug)]
    struct Line {
        indent: usize,
        content: String,
    }
    let mut lines: Vec<Line> = Vec::new();
    for raw in text.lines() {
        if raw.trim().is_empty() || raw.trim_start().starts_with('#') || raw.trim() == "---" {
            continue;
        }
        let indent = raw.len() - raw.trim_start().len();
        lines.push(Line {
            indent,
            content: raw.trim().to_string(),
        });
    }
    fn scalar(s: &str) -> serde_json::Value {
        let s = s.trim();
        if (s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')) {
            return serde_json::Value::String(s[1..s.len() - 1].to_string());
        }
        match s {
            "true" => return serde_json::json!(true),
            "false" => return serde_json::json!(false),
            "null" | "~" => return serde_json::Value::Null,
            _ => {}
        }
        if let Ok(n) = s.parse::<i64>() {
            return serde_json::json!(n);
        }
        if let Ok(n) = s.parse::<f64>() {
            return serde_json::json!(n);
        }
        if s.starts_with('[') && s.ends_with(']') {
            let inner = &s[1..s.len() - 1];
            if inner.trim().is_empty() {
                return serde_json::json!([]);
            }
            return serde_json::Value::Array(inner.split(',').map(scalar).collect());
        }
        serde_json::Value::String(s.to_string())
    }
    fn parse_block(lines: &[Line], pos: &mut usize, indent: usize) -> serde_json::Value {
        if *pos >= lines.len() {
            return serde_json::Value::Null;
        }
        if lines[*pos].content.starts_with("- ") || lines[*pos].content == "-" {
            let mut arr = Vec::new();
            while *pos < lines.len()
                && lines[*pos].indent == indent
                && (lines[*pos].content.starts_with("- ") || lines[*pos].content == "-")
            {
                let rest = lines[*pos]
                    .content
                    .trim_start_matches('-')
                    .trim()
                    .to_string();
                if rest.is_empty() {
                    *pos += 1;
                    let child_indent = lines.get(*pos).map(|l| l.indent).unwrap_or(indent + 2);
                    arr.push(parse_block(lines, pos, child_indent));
                } else if rest.contains(": ") || rest.ends_with(':') {
                    // Inline first key of a map item: rewrite as a line.
                    let mut sub: Vec<Line> = vec![Line {
                        indent: indent + 2,
                        content: rest,
                    }];
                    *pos += 1;
                    while *pos < lines.len() && lines[*pos].indent > indent {
                        sub.push(Line {
                            indent: lines[*pos].indent,
                            content: lines[*pos].content.clone(),
                        });
                        *pos += 1;
                    }
                    let mut sub_pos = 0;
                    arr.push(parse_block(&sub, &mut sub_pos, indent + 2));
                } else {
                    arr.push(scalar(&rest));
                    *pos += 1;
                }
            }
            return serde_json::Value::Array(arr);
        }
        let mut map = serde_json::Map::new();
        while *pos < lines.len() && lines[*pos].indent == indent {
            let content = lines[*pos].content.clone();
            let Some((key, value)) = content.split_once(':') else {
                break;
            };
            let key = key.trim().trim_matches('"').trim_matches('\'').to_string();
            let value = value.trim().to_string();
            *pos += 1;
            if value.is_empty() {
                if *pos < lines.len() && lines[*pos].indent > indent {
                    let child_indent = lines[*pos].indent;
                    map.insert(key, parse_block(lines, pos, child_indent));
                } else if *pos < lines.len()
                    && lines[*pos].indent == indent
                    && lines[*pos].content.starts_with("- ")
                {
                    map.insert(key, parse_block(lines, pos, indent));
                } else {
                    map.insert(key, serde_json::Value::Null);
                }
            } else {
                map.insert(key, scalar(&value));
            }
        }
        serde_json::Value::Object(map)
    }
    if lines.is_empty() {
        return Err(anyhow!("empty YAML document"));
    }
    let mut pos = 0;
    let indent = lines[0].indent;
    Ok(parse_block(&lines, &mut pos, indent))
}

pub fn parse_openapi_text(text: &str, base_override: Option<&str>) -> Result<Vec<ApiRequest>> {
    let trimmed = text.trim();
    let doc: serde_json::Value = if trimmed.starts_with('{') {
        serde_json::from_str(trimmed)?
    } else {
        yaml_subset_to_json(trimmed)?
    };
    parse_openapi_value(&doc, base_override)
}

/// Postman collection v2.x: walk item tree, build request templates.
pub fn parse_postman(text: &str) -> Result<Vec<ApiRequest>> {
    let doc: serde_json::Value = serde_json::from_str(text)?;
    fn walk(items: &serde_json::Value, out: &mut Vec<ApiRequest>) {
        let Some(items) = items.as_array() else {
            return;
        };
        for item in items {
            if let Some(children) = item.get("item") {
                walk(children, out);
                continue;
            }
            let Some(req) = item.get("request") else {
                continue;
            };
            let method = req["method"].as_str().unwrap_or("GET").to_uppercase();
            let url = match &req["url"] {
                serde_json::Value::String(s) => s.clone(),
                obj => obj["raw"].as_str().unwrap_or("").to_string(),
            };
            if url.is_empty() {
                continue;
            }
            let mut params: Vec<String> = Vec::new();
            if let Some(query) = req.pointer("/url/query").and_then(|q| q.as_array()) {
                for q in query {
                    if let Some(k) = q["key"].as_str() {
                        params.push(k.to_string());
                    }
                }
            }
            let (body, content_type) = match req["body"]["mode"].as_str().unwrap_or("") {
                "raw" => (
                    req["body"]["raw"].as_str().unwrap_or("").to_string(),
                    "application/json".to_string(),
                ),
                "urlencoded" => {
                    let pairs: Vec<String> = req["body"]["urlencoded"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(|p| {
                                    let k = p["key"].as_str()?;
                                    params.push(k.to_string());
                                    Some(format!("{}={}", k, p["value"].as_str().unwrap_or("")))
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    (
                        pairs.join("&"),
                        "application/x-www-form-urlencoded".to_string(),
                    )
                }
                _ => (String::new(), String::new()),
            };
            params.sort();
            params.dedup();
            out.push(ApiRequest {
                name: item["name"]
                    .as_str()
                    .unwrap_or("postman request")
                    .to_string(),
                method,
                url,
                params,
                body,
                content_type,
            });
        }
    }
    let mut out = Vec::new();
    walk(&doc["item"], &mut out);
    if out.is_empty() {
        return Err(anyhow!("no requests found in Postman collection"));
    }
    Ok(out)
}

/// Basic WSDL import: service address plus operation names become SOAP
/// POST templates. Types are not resolved; body is a skeleton to edit.
pub fn parse_wsdl(text: &str, base_override: Option<&str>) -> Result<Vec<ApiRequest>> {
    let address_re = regex::Regex::new(r#"location="([^"]+)""#).unwrap();
    let op_re = regex::Regex::new(r#"<(?:wsdl:)?operation[^>]*name="([^"]+)""#).unwrap();
    let base = base_override
        .map(|s| s.to_string())
        .or_else(|| address_re.captures(text).map(|c| c[1].to_string()))
        .ok_or_else(|| anyhow!("WSDL has no service address; pass --base"))?;
    let mut ops: Vec<String> = op_re
        .captures_iter(text)
        .map(|c| c[1].to_string())
        .collect();
    ops.sort();
    ops.dedup();
    if ops.is_empty() {
        return Err(anyhow!("no operations found in WSDL"));
    }
    Ok(ops.into_iter().map(|op| ApiRequest {
        name: op.clone(),
        method: "POST".into(),
        url: base.clone(),
        params: vec![op.clone()],
        body: format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><soapenv:Envelope xmlns:soapenv=\"http://schemas.xmlsoap.org/soap/envelope/\" xmlns:tns=\"urn:fumbo\"><soapenv:Body><tns:{op}><input>fumbo</input></tns:{op}></soapenv:Body></soapenv:Envelope>"
        ),
        content_type: "text/xml; charset=utf-8".into(),
    }).collect())
}

/// Detect format and parse. kind: auto, openapi, postman, wsdl.
pub fn parse_api_spec(
    text: &str,
    kind: &str,
    base_override: Option<&str>,
) -> Result<Vec<ApiRequest>> {
    match kind {
        "openapi" => parse_openapi_text(text, base_override),
        "postman" => parse_postman(text),
        "wsdl" | "soap" => parse_wsdl(text, base_override),
        _ => {
            let trimmed = text.trim_start();
            if trimmed.starts_with('<') {
                parse_wsdl(text, base_override)
            } else if text.contains("\"openapi\"")
                || text.contains("openapi:")
                || text.contains("\"swagger\"")
                || text.contains("paths:")
            {
                parse_openapi_text(text, base_override)
            } else if text.contains("postman") || text.contains("\"item\"") {
                parse_postman(text)
            } else {
                parse_openapi_text(text, base_override)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openapi_json_yaml_postman_wsdl() {
        let json = r#"{"openapi":"3.0.0","servers":[{"url":"http://127.0.0.1:9000"}],
          "paths":{"/users/{id}":{"get":{"operationId":"getUser","parameters":[
            {"name":"id","in":"path","schema":{"type":"integer"}},
            {"name":"q","in":"query","schema":{"type":"string","example":"hi"}}]}},
          "/login":{"post":{"operationId":"login","requestBody":{"content":{
            "application/json":{"schema":{"type":"object","properties":{
              "user":{"type":"string"},"pass":{"type":"string"}}}}}}}}}}"#;
        let reqs = parse_openapi_text(json, None).unwrap();
        assert_eq!(reqs.len(), 2);
        assert!(reqs
            .iter()
            .any(|r| r.url == "http://127.0.0.1:9000/users/1?q=hi"));
        assert!(reqs.iter().any(|r| r.body.contains("\"user\":\"fumbo\"")));

        let yaml = "openapi: 3.0.0\nservers:\n  - url: http://127.0.0.1:9000\npaths:\n  /search:\n    get:\n      operationId: search\n      parameters:\n        - name: q\n          in: query\n          schema:\n            type: string\n            example: hello\n";
        let reqs = parse_openapi_text(yaml, None).unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].url, "http://127.0.0.1:9000/search?q=hello");

        let postman = r#"{"info":{"name":"x","schema":"https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
          "item":[{"name":"folder","item":[{"name":"get item","request":{"method":"GET",
          "url":{"raw":"http://127.0.0.1:9000/item?id=1","query":[{"key":"id","value":"1"}]}}}]}]}"#;
        let reqs = parse_postman(postman).unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].params, vec!["id".to_string()]);

        let wsdl = r#"<wsdl:definitions><wsdl:portType><wsdl:operation name="GetUser"/></wsdl:portType>
          <wsdl:service><wsdl:port><soap:address location="http://127.0.0.1:9000/soap"/></wsdl:port></wsdl:service></wsdl:definitions>"#;
        let reqs = parse_wsdl(wsdl, None).unwrap();
        assert_eq!(reqs.len(), 1);
        assert!(reqs[0].body.contains("GetUser"));
    }
}
