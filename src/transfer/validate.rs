//! Validate all references and content boundaries before creating any identities.
use super::*;
use std::io::{Seek, SeekFrom};
static HANDLE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new("^[A-Za-z0-9][A-Za-z0-9_.:@/-]{0,127}$").unwrap());
static AID: LazyLock<Regex> = LazyLock::new(|| Regex::new("^att_[A-Za-z0-9_-]{1,120}$").unwrap());
fn hex(v: &Value, n: usize) -> bool {
    s(v).len() == n
        && s(v)
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}
fn text(v: &Value, key: &str, n: usize) -> Result<()> {
    if v.as_str().is_none_or(|x| x.len() > n) {
        return Err(bad_request(format!("invalid or oversized {key}")));
    }
    Ok(())
}
fn positive(v: &Value, key: &str) -> Result<i64> {
    v.as_i64()
        .filter(|n| *n > 0)
        .ok_or_else(|| bad_request(format!("{key} must be a positive integer")))
}
fn timestamp(v: &Value, what: &str) -> Result<()> {
    if v.as_f64().is_none_or(|n| !n.is_finite() || n < 0.) {
        return Err(bad_request(format!(
            "{what} must be a finite UTC timestamp"
        )));
    }
    Ok(())
}
fn defaults(v: &mut Value, keys: &[&str]) {
    for k in keys {
        if v.get(*k).is_none() {
            v[*k] = Value::Null
        }
    }
}
pub(super) fn manifest(m: &mut Value) -> Result<HashMap<i64, i64>> {
    if m["format"] != "msgboard-channel" || m["version"] != 1 {
        return Err(bad_request("expected a version 1 msgboard-channel bundle"));
    }
    if !hex(&m["source"]["board_id"], 32) {
        return Err(bad_request("invalid source board ID"));
    }
    positive(&m["source"]["channel_id"], "source channel ID")?;
    text(&m["source"]["board_url"], "source URL", 2048)?;
    let source = s(&m["source"]["board_url"]).to_owned();
    if !url::Url::parse(&source).is_ok_and(|u| {
        matches!(u.scheme(), "http" | "https")
            && u.host().is_some()
            && u.username().is_empty()
            && u.password().is_none()
            && u.query().is_none()
            && u.fragment().is_none()
    }) {
        return Err(bad_request("source URL must be an HTTP(S) board address"));
    }
    if m.get("storage_files").is_none() {
        m["storage_files"] = json!([])
    }
    for (key, limit) in [
        ("principals", 11000),
        ("messages", 10000),
        ("reactions", 1000000),
        ("attachments", 1000),
        ("storage_files", 1000),
    ] {
        if m[key]
            .as_array()
            .is_none_or(|a| a.len() > limit || a.iter().any(|v| !v.is_object()))
        {
            return Err(bad_request(format!("invalid or oversized {key} list")));
        }
    }
    let mut ppl = HashSet::new();
    let mut handles = HashSet::new();
    for author in m["principals"].as_array_mut().unwrap() {
        defaults(author, &["display_name"]);
        let pid = positive(&author["id"], "author ID")?;
        let name = s(&author["external_id"]);
        if !HANDLE.is_match(name) || !ppl.insert(pid) || !handles.insert(name.to_ascii_lowercase())
        {
            return Err(bad_request("duplicate or invalid author handle/ID"));
        }
        if !matches!(s(&author["identity_type"]), "agent" | "system" | "user") {
            return Err(bad_request("invalid author type"));
        }
        if !author["display_name"].is_null() {
            text(&author["display_name"], "display name", 1024)?
        }
    }
    let mut atts = HashSet::new();
    for a in m["attachments"].as_array_mut().unwrap() {
        defaults(a, &["filename", "content_type"]);
        let key = s(&a["id"]);
        if !AID.is_match(key) || !atts.insert(key.to_owned()) {
            return Err(bad_request("duplicate or invalid attachment ID"));
        }
        if !ppl.contains(&i(&a["uploader_id"])) || !hex(&a["sha256"], 64) {
            return Err(bad_request("invalid attachment author or checksum"));
        }
        if a["size"].as_u64().is_none_or(|x| x > 50 << 20) {
            return Err(bad_request("invalid attachment size"));
        }
        for (k, n) in [("filename", 1024), ("content_type", 128)] {
            if !a[k].is_null() {
                text(&a[k], k, n)?
            }
        }
        timestamp(&a["created_at"], "attachment timestamp")?;
    }
    let mut aliases = HashSet::new();
    let mut paths = HashSet::new();
    for file in m["storage_files"].as_array_mut().unwrap() {
        defaults(file, &["content_type"]);
        let owner = i(&file["owner_id"]);
        if !ppl.contains(&owner) || !hex(&file["sha256"], 64) {
            return Err(bad_request("invalid storage owner or checksum"));
        }
        let path = files::checked(s(&file["path"]))?.to_owned();
        file["path"] = json!(path);
        if file["size"].as_u64().is_none_or(|x| x > MAX_BUNDLE) {
            return Err(bad_request("invalid storage file size"));
        }
        timestamp(&file["updated_at"], "storage timestamp")?;
        if !file["content_type"].is_null() {
            text(&file["content_type"], "storage content type", 128)?
        }
        let handles = file["handles"]
            .as_array()
            .filter(|a| !a.is_empty())
            .ok_or_else(|| bad_request("storage handle aliases are required"))?;
        for handle in handles {
            let handle = s(handle);
            if !HANDLE.is_match(handle) || !aliases.insert((handle.to_owned(), path.clone())) {
                return Err(bad_request("invalid or duplicate storage alias"));
            }
        }
        if !paths.insert((owner, path)) {
            return Err(bad_request("duplicate storage path"));
        }
    }
    for (owner, path) in &paths {
        if path
            .match_indices('/')
            .any(|(idx, _)| paths.contains(&(*owner, path[..idx].to_owned())))
        {
            return Err(bad_request("storage files have a file/folder collision"));
        }
    }
    if paths.len() + atts.len() > 1000 {
        return Err(bad_request("too many attachment/storage files"));
    }
    let mut parents = HashMap::new();
    let mut seqs = HashSet::new();
    for msg in m["messages"].as_array_mut().unwrap() {
        defaults(msg, &["reply_to", "edited_at"]);
        let mid = positive(&msg["id"], "message ID")?;
        let seq = positive(&msg["seq"], "message sequence")?;
        if parents.contains_key(&mid) || !seqs.insert(seq) || !ppl.contains(&i(&msg["sender_id"])) {
            return Err(bad_request(
                "duplicate message ID/sequence or missing author",
            ));
        }
        text(&msg["body"], "message body", 65536)?;
        timestamp(&msg["created_at"], "message timestamp")?;
        if !msg["edited_at"].is_null() {
            timestamp(&msg["edited_at"], "edit timestamp")?
        }
        let attachments = msg["attachments"]
            .as_array()
            .filter(|a| a.len() <= 16)
            .ok_or_else(|| bad_request("invalid message attachments"))?;
        if attachments.iter().any(|a| !atts.contains(s(a))) {
            return Err(bad_request("message refers to a missing attachment"));
        }
        let parent = if msg["reply_to"].is_null() {
            None
        } else {
            Some(positive(&msg["reply_to"], "reply_to")?)
        };
        parents.insert(mid, parent);
    }
    // Use memoized roots, not the sender's thread_id. This stays linear for a chain of 10k replies.
    let mut roots = HashMap::new();
    for &mid in parents.keys() {
        let mut cursor = mid;
        let mut seen = HashSet::new();
        let root = loop {
            if let Some(&known) = roots.get(&cursor) {
                break known;
            }
            if !seen.insert(cursor) {
                return Err(bad_request("missing parent or cyclic thread"));
            }
            match parents.get(&cursor) {
                Some(Some(n)) => cursor = *n,
                Some(None) => break cursor,
                None => return Err(bad_request("missing parent or cyclic thread")),
            }
        };
        for id in seen {
            roots.insert(id, root);
        }
    }
    let mut reactions = HashSet::new();
    for r in records(m, "reactions") {
        let mid = i(&r["message_id"]);
        let pid = i(&r["principal_id"]);
        if !parents.contains_key(&mid) || !ppl.contains(&pid) {
            return Err(bad_request(
                "reaction refers to a missing message or author",
            ));
        }
        let emoji = s(&r["emoji"]).trim();
        if !(1..=16).contains(&emoji.chars().count())
            || emoji
                .chars()
                .any(|x| x.is_ascii_alphanumeric() || x.is_whitespace())
        {
            return Err(bad_request("invalid reaction emoji"));
        }
        timestamp(&r["created_at"], "reaction timestamp")?;
        if !reactions.insert((mid, pid, s(&r["emoji"]))) {
            return Err(bad_request("duplicate reaction"));
        }
    }
    defaults(m, &["doc"]);
    let doc = &m["doc"];
    if !doc.is_null() {
        if !ppl.contains(&i(&doc["author_id"])) {
            return Err(bad_request("invalid channel doc author"));
        }
        text(&doc["body"], "channel doc", 200000)?;
        timestamp(&doc["created_at"], "doc timestamp")?;
    }
    for row in records(m, "messages").iter().chain([doc]) {
        for link in links::storage(s(&row["body"]), &source)? {
            if !aliases.contains(&(link.handle, link.path)) {
                return Err(bad_request("bundle omits a linked same-board storage file"));
            }
        }
    }
    Ok(roots)
}
fn invalid(_: impl std::fmt::Display) -> Error {
    bad_request("invalid channel bundle")
}
// ZipArchive indexes members by name. Compare that index with the physical entry
// count to catch duplicate filenames before any extraction. Bounds exclude ZIP64.
fn entry_count(file: &mut File) -> Result<usize> {
    let len = file.metadata()?.len();
    if len > MAX_BUNDLE {
        return Err(large("channel bundle exceeds 512 MiB"));
    }
    let n = len.min(65557) as usize;
    let mut tail = vec![0u8; n];
    file.seek(SeekFrom::End(-(n as i64)))?;
    file.read_exact(&mut tail)?;
    for pos in (0..=n.saturating_sub(22)).rev() {
        if !tail[pos..].starts_with(b"PK\x05\x06") || n - pos < 22 {
            continue;
        }
        let u16_at = |i: usize| u16::from_le_bytes([tail[pos + i], tail[pos + i + 1]]) as usize;
        if pos + 22 + u16_at(20) != n {
            continue;
        }
        let count = u16_at(10);
        if count > 1001 || count != u16_at(8) {
            return Err(bad_request("duplicate ZIP members or too many files"));
        }
        return Ok(count);
    }
    Err(bad_request("invalid channel bundle"))
}
pub fn read_bundle(mut file: File, dir: &Path) -> Result<Bundle> {
    let count = entry_count(&mut file)?;
    let mut z = zip::ZipArchive::new(file).map_err(invalid)?;
    if z.len() != count || z.has_overlapping_files().map_err(invalid)? {
        return Err(bad_request("duplicate ZIP members or too many files"));
    }
    // Archives written without seeking can have data descriptors. Use their
    // central directory sizes and bound actual decompression separately below.
    let mut remaining = MAX_BUNDLE;
    for index in 0..count {
        let size = z.by_index_raw(index).map_err(invalid)?.size();
        remaining = remaining
            .checked_sub(size)
            .ok_or_else(|| large("expanded bundle exceeds 512 MiB"))?;
    }
    let mut bytes = Vec::new();
    let manifest_entry = z.by_name("manifest.json").map_err(invalid)?;
    if manifest_entry.size() > MAX_MANIFEST {
        return Err(large("manifest exceeds 32 MiB"));
    }
    let expected_size = manifest_entry.size();
    manifest_entry
        .take(MAX_MANIFEST + 1)
        .read_to_end(&mut bytes)
        .map_err(invalid)?;
    if bytes.len() > MAX_MANIFEST as usize {
        return Err(large("manifest exceeds 32 MiB"));
    }
    if bytes.len() as u64 != expected_size {
        return Err(bad_request("invalid manifest length"));
    }
    let mut m: Value = serde_json::from_slice(&bytes).map_err(invalid)?;
    let roots = manifest(&mut m)?;
    let digest = sha256(&canonical(&m)?);
    let mut lengths = HashMap::new();
    for record in records(&m, "attachments")
        .iter()
        .chain(records(&m, "storage_files"))
    {
        let sha = s(&record["sha256"]);
        let n = i(&record["size"]) as u64;
        if lengths.insert(sha, n).is_some_and(|v| v != n) {
            return Err(bad_request("attachment length does not match manifest"));
        }
    }
    if lengths.len() + 1 != count {
        return Err(bad_request(
            "ZIP members must exactly match the manifest's blobs",
        ));
    }
    let stage = tempfile::tempdir_in(dir.join("blobs/tmp"))?;
    for (sha, len) in lengths {
        let entry = z.by_name(&format!("blobs/{sha}")).map_err(invalid)?;
        if entry.size() != len || !entry.is_file() || entry.is_symlink() {
            return Err(bad_request("attachment length does not match manifest"));
        }
        let path = stage.path().join(sha);
        let mut out = File::create_new(&path)?;
        let actual = std::io::copy(&mut entry.take(len + 1), &mut out).map_err(invalid)?;
        if actual != len || files::digest(&path)? != sha {
            return Err(bad_request("attachment checksum does not match manifest"));
        }
        out.sync_all()?;
    }
    Ok(Bundle {
        manifest: m,
        roots,
        digest,
        stage,
    })
}
