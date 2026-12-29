//! Version 1 public-channel ZIP bundles. The server authenticates before upload,
//! verifies the archive outside the writer, and rechecks access in the transaction.
//! No ZIP member is ever used as a local path.
use crate::*;
use regex::Regex;
use std::{
    collections::{HashMap, HashSet},
    fs::File,
    io::Read,
    path::Path,
    sync::LazyLock,
};
mod export;
mod import;
mod links;
mod validate;
pub(crate) use import::import_request;
pub use validate::read_bundle;
const MAX_BUNDLE: u64 = 512 << 20;
const MAX_MANIFEST: u64 = 32 << 20;
pub struct Bundle {
    stage: tempfile::TempDir,
    manifest: Value,
    digest: String,
    roots: HashMap<i64, i64>,
}
fn large(message: &str) -> Error {
    Error::new(413, "too_large", message)
}

/// Bundle digests use compact, sorted UTF-8 JSON. The producer formats a
/// timestamp smaller than 0.0001 with at least two digits in its exponent.
/// A different spelling of the same number would break replay detection.
fn canonical(manifest: &Value) -> serde_json::Result<Vec<u8>> {
    use serde::Serialize;
    use serde_json::ser::{CompactFormatter, Formatter, Serializer};
    use std::io::{self, Write};

    struct BundleFormat;
    impl Formatter for BundleFormat {
        fn write_f64<W: Write + ?Sized>(&mut self, w: &mut W, value: f64) -> io::Result<()> {
            if (1e-9..1e-4).contains(&value.abs()) {
                let scientific = format!("{value:e}");
                if let Some((mantissa, exponent)) = scientific.split_once("e-") {
                    return write!(w, "{mantissa}e-{exponent:0>2}");
                }
            }
            CompactFormatter.write_f64(w, value)
        }
    }
    let mut bytes = Vec::new();
    manifest.serialize(&mut Serializer::with_formatter(&mut bytes, BundleFormat))?;
    Ok(bytes)
}

fn records<'a>(m: &'a Value, key: &str) -> &'a [Value] {
    m[key].as_array().map(Vec::as_slice).unwrap_or_default()
}
pub fn public(c: &Connection, p: &Principal, cid: i64) -> Result<Value> {
    if !p.is_admin() {
        return Err(forbidden("channel export/import requires an admin"));
    }
    let ch = channel_for(c, p, cid, "messages:read")?;
    if ch["kind"] != "public" {
        return Err(bad_request(
            "only public channels can be exported or imported",
        ));
    }
    Ok(ch)
}
pub fn dispatch(c: &Connection, p: &Principal, r: &Req, cid: i64) -> Result<Value> {
    let channel = public(c, p, cid)?;
    match r.method.as_str() {
        "GET" => export::export(c, r, &channel),
        _ => Err(not_found("not found")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn canonical_bundle_preserves_python_timestamp_spelling() {
        let manifest = json!({"z":"한글", "a":[0.0, 3e-4, 3e-5, 1e-9, 1e-12, 1e16]});
        assert_eq!(
            canonical(&manifest).unwrap(),
            r#"{"a":[0.0,0.0003,3e-05,1e-09,1e-12,1e+16],"z":"한글"}"#.as_bytes()
        );
    }
}
