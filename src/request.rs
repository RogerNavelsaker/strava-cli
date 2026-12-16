//! Build HTTP requests from registry operations or raw method/path input.

use crate::registry::{Operation, Param};
use crate::transport::Prepared;
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use std::collections::BTreeMap;

pub const API_PREFIX: &str = "/api/v3";
const UNRESERVED: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

pub fn enc(s: &str) -> String {
    utf8_percent_encode(s, UNRESERVED).to_string()
}

fn norm(name: &str) -> String {
    name.trim_start_matches('-').replace('-', "_")
}

/// Parsed `--name value` operation arguments.
#[derive(Debug, Default)]
pub struct OpArgs {
    pub params: BTreeMap<String, String>,
    /// Raw JSON body text (already resolved from `@file`/stdin by the caller).
    pub json: Option<String>,
}

/// Parse `--name value` / `--name=value` against the operation's parameters.
/// `--json` is resolved through `read_json` (handles `@file`, `-`, literal).
pub fn parse_args(
    op: &Operation,
    raw: &[String],
    read_json: &mut dyn FnMut(&str) -> Result<String, String>,
) -> Result<OpArgs, String> {
    let mut out = OpArgs::default();
    let mut it = raw.iter();
    while let Some(a) = it.next() {
        let Some(flag) = a.strip_prefix("--") else {
            return Err(format!(
                "unexpected argument `{a}`; parameters are `--name value`"
            ));
        };
        let (name, inline) = match flag.split_once('=') {
            Some((n, v)) => (n, Some(v.to_string())),
            None => (flag, None),
        };
        let value = match inline {
            Some(v) => v,
            None => it
                .next()
                .cloned()
                .ok_or_else(|| format!("`--{name}` needs a value"))?,
        };
        let key = norm(name);
        if key == "json" {
            if op.body.is_none() {
                return Err(format!("operation `{}` takes no JSON body", op.id));
            }
            if out.json.replace(read_json(&value)?).is_some() {
                return Err("`--json` given twice".into());
            }
            continue;
        }
        if !op.params().any(|(_, p)| p.name == key) {
            let known: Vec<&str> = op.params().map(|(_, p)| p.name.as_str()).collect();
            return Err(format!(
                "operation `{}` has no parameter `{key}` (known: {}{})",
                op.id,
                known.join(", "),
                if op.body.is_some() { ", json" } else { "" }
            ));
        }
        if out.params.insert(key.clone(), value).is_some() {
            return Err(format!("`--{name}` given twice"));
        }
    }
    Ok(out)
}

fn check_type(p: &Param, v: &str) -> Result<(), String> {
    let ok = match p.ty.as_str() {
        "integer" => v.parse::<i64>().is_ok(),
        "number" => v.parse::<f64>().is_ok_and(f64::is_finite),
        "boolean" => matches!(v, "true" | "false"),
        _ => true,
    };
    if ok {
        Ok(())
    } else {
        Err(format!(
            "parameter `{}` must be of type {} (got `{v}`)",
            p.name, p.ty
        ))
    }
}

fn header_safe(s: &str) -> Result<String, String> {
    if s.contains(['\r', '\n']) {
        return Err("control characters in multipart field".into());
    }
    Ok(s.replace('"', "%22"))
}

pub struct Part {
    pub name: String,
    pub filename: Option<String>,
    pub data: Vec<u8>,
}

/// Encode a multipart/form-data body. Returns (content type, body).
pub fn multipart(parts: &[Part]) -> Result<(String, Vec<u8>), String> {
    let mut rnd = [0u8; 12];
    getrandom::fill(&mut rnd).map_err(|e| format!("no secure randomness: {e}"))?;
    let boundary = format!(
        "----strava-cli-{}",
        rnd.iter().map(|b| format!("{b:02x}")).collect::<String>()
    );
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        let name = header_safe(&p.name)?;
        match &p.filename {
            Some(f) => body.extend_from_slice(
                format!(
                    "Content-Disposition: form-data; name=\"{name}\"; filename=\"{}\"\r\nContent-Type: application/octet-stream\r\n\r\n",
                    header_safe(f)?
                )
                .as_bytes(),
            ),
            None => body.extend_from_slice(
                format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n").as_bytes(),
            ),
        }
        body.extend_from_slice(&p.data);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    Ok((format!("multipart/form-data; boundary={boundary}"), body))
}

fn urlencoded(pairs: &[(String, String)]) -> Vec<u8> {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", enc(k), enc(v)))
        .collect::<Vec<_>>()
        .join("&")
        .into_bytes()
}

fn read_file(spec: &str) -> Result<(String, Vec<u8>), String> {
    let path = spec.strip_prefix('@').unwrap_or(spec);
    let data = std::fs::read(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    let name = std::path::Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file")
        .to_string();
    Ok((name, data))
}

/// Build the request for a registry operation. File parameters take `@path` (or a path).
pub fn build(op: &Operation, args: &OpArgs) -> Result<Prepared, String> {
    build_with(op, args, &read_file)
}

/// Reads a file parameter: (file name, bytes).
pub type FileReader<'a> = &'a dyn Fn(&str) -> Result<(String, Vec<u8>), String>;

/// Like [`build`], with the file-parameter reader supplied by the caller (the MCP server
/// decodes inline base64 instead of touching its own filesystem).
pub fn build_with(
    op: &Operation,
    args: &OpArgs,
    read_file: FileReader,
) -> Result<Prepared, String> {
    for (_, p) in op.params() {
        if p.required && !args.params.contains_key(&p.name) {
            return Err(format!("operation `{}` requires `--{}`", op.id, p.name));
        }
        if let Some(v) = args.params.get(&p.name) {
            if !p.file && p.ty != "array" {
                check_type(p, v)?;
            }
        }
    }
    let mut path = op.path.clone();
    for p in &op.path_params {
        path = path.replace(&format!("{{{}}}", p.name), &enc(&args.params[&p.name]));
    }
    let mut target = format!("{API_PREFIX}{path}");
    let query: Vec<(String, String)> = op
        .query_params
        .iter()
        .filter_map(|p| {
            args.params
                .get(&p.name)
                .map(|v| (p.name.clone(), v.clone()))
        })
        .collect();
    if !query.is_empty() {
        target.push('?');
        // Array parameters are comma separated (swagger csv); keep commas readable.
        target.push_str(
            &query
                .iter()
                .map(|(k, v)| format!("{}={}", enc(k), enc(v).replace("%2C", ",")))
                .collect::<Vec<_>>()
                .join("&"),
        );
    }
    let form: Vec<&Param> = op.form_params.iter().collect();
    let (content_type, body) = match op.body_kind.as_str() {
        "json" => match &args.json {
            Some(j) => {
                serde_json::from_str::<serde_json::Value>(j)
                    .map_err(|e| format!("--json is not valid JSON: {e}"))?;
                (Some("application/json".to_string()), j.clone().into_bytes())
            }
            None if op.body.as_ref().is_some_and(|b| b.required) => {
                return Err(format!("operation `{}` requires `--json`", op.id))
            }
            None => (None, Vec::new()),
        },
        "form" => {
            let pairs: Vec<(String, String)> = form
                .iter()
                .filter_map(|p| {
                    args.params
                        .get(&p.name)
                        .map(|v| (p.name.clone(), v.clone()))
                })
                .collect();
            (
                Some("application/x-www-form-urlencoded".to_string()),
                urlencoded(&pairs),
            )
        }
        "multipart" => {
            let mut parts = Vec::new();
            for p in &form {
                let Some(v) = args.params.get(&p.name) else {
                    continue;
                };
                if p.file {
                    let (fname, data) = read_file(v)?;
                    parts.push(Part {
                        name: p.name.clone(),
                        filename: Some(fname),
                        data,
                    });
                } else {
                    parts.push(Part {
                        name: p.name.clone(),
                        filename: None,
                        data: v.clone().into_bytes(),
                    });
                }
            }
            let (ct, b) = multipart(&parts)?;
            (Some(ct), b)
        }
        _ => (None, Vec::new()),
    };
    Ok(Prepared {
        method: op.method.clone(),
        target,
        content_type,
        body,
    })
}

/// Raw `request METHOD /path`. `path` is relative to `/api/v3` unless it already starts with it.
pub fn build_raw(
    method: &str,
    path: &str,
    query: &[String],
    json: Option<&str>,
    form: &[String],
    files: &[String],
) -> Result<Prepared, String> {
    let method = method.to_ascii_uppercase();
    if !matches!(method.as_str(), "GET" | "POST" | "PUT" | "PATCH" | "DELETE") {
        return Err(format!("unsupported method `{method}`"));
    }
    if !path.starts_with('/')
        || path.starts_with("//")
        || path.contains("://")
        || path.contains('\\')
    {
        return Err("path must be origin-relative, e.g. /athlete".into());
    }
    if path
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .split('/')
        .any(|s| s == "..")
    {
        return Err("path must not contain `..`".into());
    }
    let mut target = if path == API_PREFIX || path.starts_with(&format!("{API_PREFIX}/")) {
        path.to_string()
    } else {
        format!("{API_PREFIX}{path}")
    };
    let kv = |s: &String| -> Result<(String, String), String> {
        s.split_once('=')
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .ok_or_else(|| format!("`{s}` must be name=value"))
    };
    let q = query.iter().map(kv).collect::<Result<Vec<_>, _>>()?;
    if !q.is_empty() {
        target.push(if target.contains('?') { '&' } else { '?' });
        target.push_str(&String::from_utf8(urlencoded(&q)).unwrap_or_default());
    }
    let f = form.iter().map(kv).collect::<Result<Vec<_>, _>>()?;
    let (content_type, body) = if let Some(j) = json {
        if !f.is_empty() || !files.is_empty() {
            return Err("--json cannot be combined with --form/--file".into());
        }
        serde_json::from_str::<serde_json::Value>(j)
            .map_err(|e| format!("--json is not valid JSON: {e}"))?;
        (Some("application/json".to_string()), j.as_bytes().to_vec())
    } else if !files.is_empty() {
        let mut parts: Vec<Part> = f
            .into_iter()
            .map(|(k, v)| Part {
                name: k,
                filename: None,
                data: v.into_bytes(),
            })
            .collect();
        for s in files {
            let (k, v) = kv(s)?;
            let (fname, data) = read_file(&v)?;
            parts.push(Part {
                name: k,
                filename: Some(fname),
                data,
            });
        }
        let (ct, b) = multipart(&parts)?;
        (Some(ct), b)
    } else if !f.is_empty() {
        (
            Some("application/x-www-form-urlencoded".to_string()),
            urlencoded(&f),
        )
    } else {
        (None, Vec::new())
    };
    Ok(Prepared {
        method,
        target,
        content_type,
        body,
    })
}
