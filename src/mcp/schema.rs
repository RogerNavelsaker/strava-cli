//! MCP tool definitions generated from the operation registry.

use crate::registry::{Operation, Param};
use serde_json::{json, Map, Value};

pub const SERVER_INFO: &str = "server_info";

fn param_schema(p: &Param) -> Value {
    let mut s = match p.ty.as_str() {
        "integer" => json!({"type": "integer"}),
        "number" => json!({"type": "number"}),
        "boolean" => json!({"type": "boolean"}),
        "array" => json!({"type": "array", "items": {"type": ["string", "integer"]},
            "description": ""}),
        "file" => json!({"type": "string", "contentEncoding": "base64"}),
        _ => json!({"type": "string"}),
    };
    let desc = if p.file {
        format!(
            "{} Inline file content, base64 encoded (the server never reads its own files).",
            p.description
        )
    } else {
        p.description.clone()
    };
    s["description"] = json!(desc);
    s
}

/// JSON Schema for the tool arguments: path/query/form params by name, JSON body as `body`.
pub fn input_schema(op: &Operation) -> Value {
    let mut props = Map::new();
    let mut required = Vec::new();
    for (_, p) in op.params() {
        props.insert(p.name.clone(), param_schema(p));
        if p.required {
            required.push(json!(p.name));
        }
    }
    if let Some(b) = &op.body {
        props.insert(
            "body".into(),
            json!({"type": "object", "additionalProperties": true,
                "description": "JSON request body (see the Strava API reference for this operation)."}),
        );
        if b.required {
            required.push(json!("body"));
        }
    }
    let mut schema = json!({"type": "object", "properties": props, "additionalProperties": false});
    if !required.is_empty() {
        schema["required"] = Value::Array(required);
    }
    schema
}

pub fn annotations(op: &Operation, title: &str) -> Value {
    let (read_only, destructive, idempotent) = match op.method.as_str() {
        "GET" => (true, false, true),
        "PUT" => (false, false, true),
        "DELETE" => (false, true, true),
        _ => (false, false, false),
    };
    json!({"title": title, "readOnlyHint": read_only, "destructiveHint": destructive,
        "idempotentHint": idempotent, "openWorldHint": true})
}

pub fn tool(op: &Operation) -> Value {
    let mut desc = format!(
        "{} [{} /api/v3{}] Requires scope: {}.",
        op.summary,
        op.method,
        op.path,
        op.scopes.join(" or ")
    );
    if op.binary_response {
        desc.push_str(" Returns the file content as text (must be valid UTF-8, <= 1 MiB).");
    }
    json!({"name": op.id, "title": op.summary, "description": desc,
        "inputSchema": input_schema(op), "annotations": annotations(op, &op.summary)})
}

pub fn server_info_tool() -> Value {
    json!({"name": SERVER_INFO, "title": "Server info",
        "description": "Profile name, granted Strava scopes, rate-limit status and server policy. Never returns tokens.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false},
        "annotations": {"title": "Server info", "readOnlyHint": true, "destructiveHint": false,
            "idempotentHint": true, "openWorldHint": false}})
}
