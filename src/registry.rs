//! Operation registry generated from the pinned spec (`tools/gen_registry.py`).

use serde::Deserialize;

const RAW: &str = include_str!("../registry/operations.json");
/// The pinned spec itself; tests cross-check the registry against it.
pub const SPEC_JSON: &str = include_str!("../spec/swagger.json");

#[derive(Debug, Deserialize)]
pub struct Registry {
    pub spec_source: String,
    pub spec_sha256: String,
    pub base_path: String,
    pub operations: Vec<Operation>,
}

#[derive(Debug, Deserialize)]
pub struct Param {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
    pub required: bool,
    pub description: String,
    #[serde(default)]
    pub file: bool,
}

#[derive(Debug, Deserialize)]
pub struct Body {
    pub required: bool,
}

#[derive(Debug, Deserialize)]
pub struct Operation {
    pub id: String,
    pub method: String,
    pub path: String,
    pub tag: String,
    pub summary: String,
    pub description: String,
    pub path_params: Vec<Param>,
    pub query_params: Vec<Param>,
    pub form_params: Vec<Param>,
    pub body: Option<Body>,
    /// `none`, `json`, `form` (urlencoded) or `multipart`.
    pub body_kind: String,
    /// Any one of these scopes satisfies the operation.
    pub scopes: Vec<String>,
    pub quirks: Vec<String>,
    pub binary_response: bool,
}

impl Operation {
    pub fn params(&self) -> impl Iterator<Item = (&'static str, &Param)> {
        self.path_params
            .iter()
            .map(|p| ("path", p))
            .chain(self.query_params.iter().map(|p| ("query", p)))
            .chain(self.form_params.iter().map(|p| ("form", p)))
    }
}

pub fn load() -> Registry {
    serde_json::from_str(RAW).expect("embedded registry/operations.json is invalid")
}

pub fn find<'a>(reg: &'a Registry, id: &str) -> Option<&'a Operation> {
    reg.operations.iter().find(|o| o.id == id)
}
