use crate::*;
use axum::{
    Json,
    body::Body,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use rand::RngCore;
use rusqlite::types::{FromSql, ValueRef};
use sha2::{Digest, Sha256};
use std::{
    cell::{Cell, RefCell},
    fmt,
    path::PathBuf,
};

#[derive(Debug)]
pub struct Error {
    pub status: u16,
    pub code: String,
    pub message: String,
    pub details: Value,
    pub headers: Vec<(String, String)>,
}
pub type Result<T> = std::result::Result<T, Error>;
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}
impl std::error::Error for Error {}
impl Error {
    pub fn new(status: u16, code: &str, message: impl Into<String>) -> Self {
        Self {
            status,
            code: code.into(),
            message: message.into(),
            details: Value::Null,
            headers: vec![],
        }
    }
    pub fn details(mut self, v: Value) -> Self {
        self.details = v;
        self
    }
    pub fn header(mut self, k: &str, v: &str) -> Self {
        self.headers.push((k.into(), v.into()));
        self
    }
}
pub fn internal(err: impl fmt::Display) -> Error {
    eprintln!("msgboard: {err}");
    Error::new(500, "internal_error", "internal server error")
}
pub fn busy() -> Error {
    Error::new(503, "busy", "board is busy; try again shortly").header("Retry-After", "1")
}
impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        match e.sqlite_error_code() {
            Some(rusqlite::ErrorCode::DatabaseBusy) => busy(),
            Some(rusqlite::ErrorCode::OperationInterrupted) => Error::new(
                503,
                "too_slow",
                "this request took too long; try a narrower one",
            )
            .header("Retry-After", "5"),
            _ => internal(e),
        }
    }
}
impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        internal(e)
    }
}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        internal(e)
    }
}
pub fn bad_request(m: impl Into<String>) -> Error {
    Error::new(400, "invalid_request", m)
}
pub fn unauthorized(m: impl Into<String>) -> Error {
    Error::new(401, "unauthorized", m).header("WWW-Authenticate", "Bearer")
}
pub fn forbidden(m: impl Into<String>) -> Error {
    Error::new(403, "forbidden", m)
}
pub fn not_found(m: impl Into<String>) -> Error {
    Error::new(404, "not_found", m)
}
pub fn conflict(code: &str, m: impl Into<String>) -> Error {
    Error::new(409, code, m)
}
fn headers(mut out: Response, code: u16, pairs: &[(String, String)]) -> Response {
    *out.status_mut() = StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    for (k, v) in pairs {
        if let (Ok(k), Ok(v)) = (k.parse::<axum::http::HeaderName>(), v.parse()) {
            out.headers_mut().insert(k, v);
        }
    }
    out
}
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let mut obj = json!({"code":self.code,"message":self.message});
        if !self.details.is_null() {
            obj["details"] = self.details;
        }
        headers(
            Json(json!({"error":obj})).into_response(),
            self.status,
            &self.headers,
        )
    }
}
pub fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_default()
}
pub fn i(v: &Value) -> i64 {
    v.as_i64().unwrap_or_default()
}
pub fn truth(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64() != Some(0.),
        Value::String(t) => !t.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}
pub fn id(v: &str) -> Result<i64> {
    v.parse()
        .map_err(|_| Error::new(422, "validation_error", "expected an integer"))
}
pub fn now() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}
pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut v = vec![0; n];
    rand::rngs::OsRng.fill_bytes(&mut v);
    v
}
pub fn random_hex(n: usize) -> String {
    random_bytes(n).iter().map(|x| format!("{x:02x}")).collect()
}
pub fn random_url(n: usize) -> String {
    URL_SAFE_NO_PAD.encode(random_bytes(n))
}
pub fn sha256(v: &[u8]) -> String {
    format!("{:x}", Sha256::digest(v))
}
fn object(r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    let mut row = serde_json::Map::new();
    for j in 0..r.as_ref().column_count() {
        let name = r.as_ref().column_name(j)?;
        if row.contains_key(name) {
            continue;
        }
        row.insert(
            name.to_owned(),
            match r.get_ref(j)? {
                ValueRef::Null => Value::Null,
                ValueRef::Integer(n) => n.into(),
                ValueRef::Real(n) => n.into(),
                ValueRef::Text(t) => String::from_utf8_lossy(t).into_owned().into(),
                ValueRef::Blob(b) => STANDARD.encode(b).into(),
            },
        );
    }
    Ok(Value::Object(row))
}
pub fn one(c: &Connection, sql: &str, params: impl rusqlite::Params) -> Result<Option<Value>> {
    Ok(c.prepare_cached(sql)?
        .query_row(params, object)
        .optional()?)
}
pub fn all(c: &Connection, sql: &str, params: impl rusqlite::Params) -> Result<Vec<Value>> {
    Ok(c.prepare_cached(sql)?
        .query_map(params, object)?
        .collect::<rusqlite::Result<_>>()?)
}
pub fn exists(c: &Connection, sql: &str, params: impl rusqlite::Params) -> Result<bool> {
    Ok(c.prepare_cached(sql)?.exists(params)?)
}
pub fn scalar<T: FromSql>(c: &Connection, sql: &str, params: impl rusqlite::Params) -> Result<T> {
    Ok(c.prepare_cached(sql)?.query_row(params, |r| r.get(0))?)
}

pub struct Upload {
    pub file: tempfile::NamedTempFile,
    pub size: i64,
    pub hash: String,
}
#[derive(Default)]
pub struct Req {
    pub method: String,
    pub body: Value,
    pub raw: bytes::Bytes,
    pub now: f64,
    pub token: String,
    pub query: Vec<(String, String)>,
    pub headers: HeaderMap,
    pub wait: f64,
    pub status: Cell<u16>,
    pub extra: RefCell<Vec<(String, String)>>,
    pub output: RefCell<Option<Body>>,
    pub remove: RefCell<Vec<String>>,
    pub upload: Option<Upload>,
    pub dir: PathBuf,
    pub storage: PathBuf,
    pub replica: Option<replica::State>,
    pub transfer: Option<transfer::Bundle>,
    pub staged: RefCell<Vec<files::StagedFile>>,
    pub cache_pins: RefCell<Vec<files::cache::Pin>>,
}
impl Req {
    pub fn q(&self, key: &str) -> Option<&str> {
        self.query
            .iter()
            .rev()
            .find(|x| x.0 == key)
            .map(|x| x.1.as_str())
    }
    pub fn header(&self, key: &str) -> Option<&str> {
        self.headers.get(key).and_then(|v| v.to_str().ok())
    }
    pub fn int(&self, key: &str, default: i64) -> Result<i64> {
        self.q(key).map(id).unwrap_or(Ok(default))
    }
    pub fn flag(&self, key: &str) -> bool {
        matches!(
            self.q(key)
                .unwrap_or_default()
                .to_ascii_lowercase()
                .as_str(),
            "true" | "1" | "yes" | "on" | "t"
        )
    }
    pub fn status(&self, status: u16) {
        self.status.set(status);
    }
    pub fn set_header(&self, k: &str, v: &str) {
        self.extra.borrow_mut().push((k.into(), v.into()));
    }
    pub fn binary(&self, content_type: &str, data: Vec<u8>) -> Value {
        self.set_header("Content-Type", content_type);
        self.output.replace(Some(Body::from(data)));
        Value::Null
    }
    pub fn remove_after_commit(&self, key: &str) {
        self.remove.borrow_mut().push(key.into());
    }
    pub fn commit_files(&self) {
        for item in self.staged.borrow_mut().iter_mut() {
            item.committed = true
        }
        for k in self.remove.borrow_mut().drain(..) {
            files::discard(self, &k)
        }
    }
    pub fn respond(self, v: Value) -> Response {
        let out = match self.output.into_inner() {
            Some(b) => Response::new(b),
            None => Json(v).into_response(),
        };
        headers(out, self.status.get(), &self.extra.into_inner())
    }
}
