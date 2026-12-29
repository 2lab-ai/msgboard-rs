//! Streamed uploads and authenticated downloads. User-controlled names never
//! select an attachment object. The SQLite writer serializes final publication.
pub(crate) mod cache;
use crate::*;
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use pulldown_cmark::{Event, Parser, Tag};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::{self, File},
    io::{Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::{LazyLock, Mutex},
};

pub fn digest(path: &Path) -> std::io::Result<String> {
    let mut f = File::open(path)?;
    hash_file(&mut f)
}
fn hash_file(f: &mut File) -> std::io::Result<String> {
    let mut sha = Sha256::new();
    std::io::copy(f, &mut sha)?;
    f.rewind()?;
    Ok(format!("{:x}", sha.finalize()))
}
pub fn safe_key(key: &str) -> bool {
    !key.split('/')
        .any(|x| x.is_empty() || matches!(x, "." | "..") || x.contains(['\\', '\0']))
        && !Path::new(key).is_absolute()
}
pub fn fetch(r: &Req, key: &str, sha: &str) -> Result<()> {
    if let Some(remote) = r.replica.as_ref() {
        if remote.is_hub() {
            r.cache_pins
                .borrow_mut()
                .push(cache::Pin::new(r.storage.join(key)));
        }
        remote.fetch(key, sha).map_err(|e| {
            eprintln!("replica fetch: {e}");
            Error::new(
                503,
                "storage_unavailable",
                "the file is listed but could not be fetched from storage; try again",
            )
        })?
    }
    Ok(())
}
pub struct StagedFile {
    remote: Option<(replica::State, String)>,
    path: PathBuf,
    backup: Option<tempfile::TempPath>,
    pub committed: bool,
}
impl Drop for StagedFile {
    fn drop(&mut self) {
        if !self.committed {
            if let Some((remote, key)) = &self.remote {
                let rollback = if let Some(old) = &self.backup {
                    remote.upload(key, old)
                } else {
                    remote.remove(key)
                };
                if let Err(e) = rollback {
                    eprintln!("storage rollback: {e}")
                }
            }
            if let Some(old) = &self.backup {
                let _ = fs::rename(old, &self.path);
            } else {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}
pub fn publish(r: &Req, src: &Path, dest: &Path) -> Result<()> {
    let dir = dest
        .parent()
        .ok_or_else(|| bad_request("invalid destination"))?;
    fs::create_dir_all(dir)?;
    let remote = r.replica.as_ref().filter(|v| v.is_hub()).and_then(|state| {
        let key = dest
            .strip_prefix(&r.storage)
            .ok()?
            .to_str()?
            .replace('\\', "/");
        key.starts_with("storage/").then(|| (state.clone(), key))
    });
    if remote.is_some() {
        r.cache_pins.borrow_mut().push(cache::Pin::new(dest.into()));
    }
    let backup = if dest.is_file() {
        let previous = tempfile::NamedTempFile::new_in(dir)?.into_temp_path();
        fs::remove_file(&previous)?;
        fs::hard_link(dest, &previous)?;
        Some(previous)
    } else {
        None
    };
    if let Err(e) = fs::rename(src, dest) {
        if e.kind() != std::io::ErrorKind::CrossesDevices {
            return Err(e.into());
        }
        let stage = tempfile::NamedTempFile::new_in(dir)?;
        fs::copy(src, stage.path())?;
        stage.as_file().sync_all()?;
        stage.persist(dest).map_err(|e| e.error)?;
    }
    r.staged.borrow_mut().push(StagedFile {
        remote: remote.clone(),
        path: dest.to_owned(),
        backup,
        committed: false,
    });
    if let Some((state, key)) = remote {
        state.upload(&key, dest).map_err(internal)?
    }
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    Ok(())
}
pub fn discard(r: &Req, key: &str) {
    if !safe_key(key) {
        return;
    }
    if key.starts_with("storage/")
        && let Some(remote) = r.replica.as_ref().filter(|x| x.is_hub())
        && let Err(e) = remote.remove(key)
    {
        eprintln!("storage cleanup: {e}")
    }
    let root = if key.starts_with("storage/") {
        r.storage.clone()
    } else {
        r.dir.join("blobs/objects")
    };
    let path = root.join(key);
    let _ = fs::remove_file(&path);
    if let Some(mut parent) = path.parent() {
        while parent != root && fs::remove_dir(parent).is_ok() {
            if let Some(p) = parent.parent() {
                parent = p
            } else {
                break;
            }
        }
    }
}
fn attachment_json(row: &Value) -> Value {
    let mut out = json!({"published":truth(&row["published"])});
    for field in [
        "id",
        "channel_id",
        "upload_id",
        "filename",
        "content_type",
        "size",
        "sha256",
        "state",
    ] {
        out[field] = row[field].clone()
    }
    out
}
fn upload(c: &Connection, p: &Principal, r: &Req, cid: i64, key: &str) -> Result<Value> {
    channel_for(c, p, cid, "attachments:write")?;
    if key.is_empty()
        || key.len() > 128
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
    {
        return Err(bad_request("upload_id must match ^[A-Za-z0-9_.:-]{1,128}$"));
    }
    let name = percent_decode_str(r.header("x-filename").unwrap_or(""))
        .decode_utf8_lossy()
        .rsplit('/')
        .next()
        .unwrap_or("")
        .chars()
        .take(255)
        .collect::<String>();
    if name.chars().any(|c| c < ' ') {
        return Err(bad_request("invalid filename"));
    }
    let mime = r
        .header("content-type")
        .unwrap_or("application/octet-stream")
        .chars()
        .take(128)
        .collect::<String>();
    let u = r
        .upload
        .as_ref()
        .ok_or_else(|| bad_request("missing upload"))?;
    let (aid, storage_key) = if let Some(row) = one(
        c,
        "SELECT * FROM attachments WHERE uploader_id=? AND upload_id=?",
        params![p.id, key],
    )? {
        if row["channel_id"] != cid {
            return Err(conflict(
                "upload_conflict",
                "upload_id already used for another channel",
            ));
        }
        if row["state"] == "ready" {
            if row["sha256"] != u.hash {
                return Err(conflict(
                    "upload_conflict",
                    "upload_id already holds different content",
                ));
            }
            return Ok(attachment_json(&row));
        }
        (s(&row["id"]).to_owned(), s(&row["storage_key"]).to_owned())
    } else {
        let aid = format!("att_{}", random_hex(12));
        let storage_key = format!("{}/{aid}", &aid[4..6]);
        c.execute("INSERT INTO attachments (id,channel_id,uploader_id,upload_id,storage_key,filename,content_type,state,created_at) VALUES(?,?,?,?,?,?,?,'pending',?)",params![aid,cid,p.id,key,storage_key,(!name.is_empty()).then_some(name),mime,r.now])?;
        (aid, storage_key)
    };
    if !safe_key(&storage_key) {
        return Err(bad_request("invalid object key"));
    }
    publish(
        r,
        u.file.path(),
        &r.dir.join("blobs/objects").join(&storage_key),
    )?;
    c.execute(
        "UPDATE attachments SET state='ready',size=?,sha256=? WHERE id=?",
        params![u.size, u.hash, aid],
    )?;
    r.status(201);
    Ok(attachment_json(
        &one(c, "SELECT * FROM attachments WHERE id=?", [aid])?
            .ok_or_else(|| not_found("attachment not found"))?,
    ))
}
fn attachment(c: &Connection, p: &Principal, aid: &str) -> Result<Value> {
    let missing = || not_found("attachment not found");
    let row = one(
        c,
        "SELECT * FROM attachments WHERE id=? AND state='ready'",
        [aid],
    )?
    .ok_or_else(missing)?;
    if !p.is_admin()
        && row["uploader_id"] != p.id
        && (!truth(&row["published"])
            || channel_for(c, p, i(&row["channel_id"]), "messages:read").is_err())
    {
        return Err(missing());
    }
    Ok(row)
}
pub fn checked(path: &str) -> Result<&str> {
    let path = path.trim_matches('/');
    if path.chars().count() > 512
        || path.split('/').count() > 24
        || path.split('/').any(|x| {
            matches!(x, "" | "." | "..")
                || x.chars().count() > 128
                || x.chars().any(|c| c == '\\' || c < ' ')
        })
    {
        return Err(bad_request(
            "path must be like `runs/1/loss.png`: up to 24 folders, no `.`/`..`, at most 512 characters",
        ));
    }
    Ok(path)
}
pub fn account(c: &Connection, handle: &str) -> Result<Option<Value>> {
    if handle == "operator" {
        return people::setup_account(c);
    }
    one(
        c,
        "SELECT * FROM principals WHERE external_id=?1 OR hf_username=?1 ORDER BY (external_id=?1) DESC,id LIMIT 1",
        [handle],
    )
}
fn shared(c: &Connection, p: &Principal, owner: &Value, path: &str) -> Result<bool> {
    let sql = format!(
        "SELECT m.body FROM messages m JOIN principals s ON s.id=m.sender_id WHERE m.channel_id IN ({VISIBLE_CHANNELS_SQL}) AND instr(m.body,'/v1/storage/')>0 AND (s.role!='guest' OR s.id=:owner OR s.id=:human_owner)"
    );
    let rows = all(
        c,
        &sql,
        named_params! {":role":p.role,":pid":p.id,":owner":i(&owner["id"]),":human_owner":owner["owner_id"].as_i64()},
    )?;
    for row in rows {
        for event in Parser::new(s(&row["body"])) {
            let Event::Start(Tag::Link { dest_url, .. } | Tag::Image { dest_url, .. }) = event
            else {
                continue;
            };
            let Some((handle, location)) = dest_url
                .split(['?', '#'])
                .next()
                .and_then(|s| s.strip_prefix("/v1/storage/"))
                .and_then(|s| s.split_once('/'))
            else {
                continue;
            };
            if location.ends_with('/')
                || checked(&percent_decode_str(location).decode_utf8_lossy()).ok() != Some(path)
            {
                continue;
            }
            if account(c, &percent_decode_str(handle).decode_utf8_lossy())?
                .is_some_and(|x| x["id"] == owner["id"])
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}
fn owner(
    c: &Connection,
    p: &Principal,
    handle: &str,
    write: bool,
    path: Option<&str>,
) -> Result<Value> {
    let missing = || not_found("no such storage folder");
    let row = account(c, handle)?
        .filter(|x| !truth(&x["disabled"]) || x["joined_via"] == "import")
        .ok_or_else(missing)?;
    let mine = row["id"] == p.id || row["owner_id"] == p.id;
    if write {
        if !(p.is_admin() || mine && p.may_post()) {
            return Err(forbidden(
                "only the folder's owner (or an admin) can change it",
            ));
        }
    } else if p.role == "guest" && !mine && !shared(c, p, &row, path.ok_or_else(missing)?)? {
        return Err(missing());
    }
    Ok(row)
}
pub fn limits(c: &Connection) -> Result<(i64, i64)> {
    let st = people::get_settings(c)?;
    Ok((
        i(&st["storage_max_file_mb"]) << 20,
        i(&st["storage_quota_mb"]) << 20,
    ))
}
pub fn usage(c: &Connection, pid: i64) -> Result<i64> {
    scalar(
        c,
        "SELECT COALESCE(SUM(size),0) FROM storage_files WHERE owner_id=?",
        [pid],
    )
}
fn size_str(n: i64) -> String {
    if n >= 1 << 30 {
        format!("{} GB", n as f64 / 1073741824.)
    } else {
        format!("{} MB", n as f64 / 1048576.)
    }
}
pub fn file_limit(n: i64) -> String {
    format!("files are limited to {} on this board", size_str(n))
}
pub fn preflight(
    c: &Connection,
    p: &Principal,
    handle: &str,
    path: &str,
    size: Option<i64>,
) -> Result<i64> {
    let pid = i(&owner(c, p, handle, true, None)?["id"]);
    let path = checked(path)?;
    let (max, quota) = limits(c)?;
    if let Some(size) = size {
        if size > max {
            return Err(Error::new(413, "too_large", file_limit(max)));
        }
        let other: i64 = scalar(
            c,
            "SELECT COALESCE(SUM(size),0) FROM storage_files WHERE owner_id=? AND path!=?",
            params![pid, path],
        )?;
        if size > quota - other {
            return Err(Error::new(
                413,
                "quota_exceeded",
                format!(
                    "this folder is limited to {} in total on this board",
                    size_str(quota)
                ),
            ));
        }
    }
    if exists(
        c,
        "SELECT 1 FROM storage_files WHERE owner_id=?1 AND (instr(path,?2||'/')=1 OR instr(?2,path||'/')=1)",
        params![pid, path],
    )? {
        return Err(conflict(
            "is_folder",
            format!("`{path}` is a folder or conflicts with a file"),
        ));
    }
    Ok(max)
}
fn metadata(row: &Value, handle: &str) -> Value {
    json!({"path":row["path"],"size":row["size"],"sha256":row["sha256"],"content_type":row["content_type"],"updated_at":row["updated_at"],"url":format!("/v1/storage/{handle}/{}",s(&row["path"]))})
}
fn listing(c: &Connection, p: &Principal, handle: &str, prefix: &str) -> Result<Value> {
    let row = owner(c, p, handle, false, None)?;
    let pid = i(&row["id"]);
    let prefix = if prefix.trim_matches('/').is_empty() {
        String::new()
    } else {
        format!("{}/", checked(prefix)?)
    };
    let rows = all(
        c,
        "SELECT * FROM storage_files WHERE owner_id=? AND substr(path,1,?)=? ORDER BY path",
        params![pid, prefix.chars().count(), prefix],
    )?;
    let (max, quota) = limits(c)?;
    let files = rows
        .iter()
        .map(|x| metadata(x, s(&row["external_id"])))
        .collect::<Vec<_>>();
    let mut brief = people::brief(c, pid)?;
    if people::directory_ids(c, p)?.is_some_and(|a| !a.contains(&pid)) {
        for key in ["disabled", "suspended", "imported"] {
            brief.as_object_mut().unwrap().remove(key);
        }
    }
    Ok(
        json!({"owner":brief,"prefix":prefix,"files":files,"used_bytes":usage(c,pid)?,"quota_bytes":quota,"max_file_bytes":max}),
    )
}
fn put(c: &Connection, p: &Principal, r: &Req, handle: &str, path: &str) -> Result<Value> {
    let u = r
        .upload
        .as_ref()
        .ok_or_else(|| bad_request("missing upload"))?;
    preflight(c, p, handle, path, Some(u.size))?;
    let path = checked(path)?;
    let row = owner(c, p, handle, true, None)?;
    let pid = i(&row["id"]);
    let mime = r
        .header("content-type")
        .map(str::to_owned)
        .unwrap_or_else(|| {
            mime_guess::from_path(path)
                .first_or_octet_stream()
                .to_string()
        })
        .chars()
        .take(128)
        .collect::<String>();
    c.execute("INSERT INTO storage_files(owner_id,path,size,sha256,content_type,updated_at,updated_by) VALUES(?,?,?,?,?,?,?) ON CONFLICT(owner_id,path) DO UPDATE SET size=excluded.size,sha256=excluded.sha256,content_type=excluded.content_type,updated_at=excluded.updated_at,updated_by=excluded.updated_by",params![pid,path,u.size,u.hash,mime,r.now,p.id])?;
    r.status(201);
    Ok(metadata(
        &json!({"path":path,"size":u.size,"sha256":u.hash,"content_type":mime,"updated_at":r.now}),
        s(&row["external_id"]),
    ))
}
fn delete(c: &Connection, p: &Principal, r: &Req, handle: &str, path: &str) -> Result<Value> {
    let pid = i(&owner(c, p, handle, true, None)?["id"]);
    let path = checked(path)?;
    let rows = all(
        c,
        "DELETE FROM storage_files WHERE owner_id=?1 AND (path=?2 OR instr(path,?2||'/')=1) RETURNING path",
        params![pid, path],
    )?;
    if rows.is_empty() {
        return Err(not_found(format!(
            "no file or folder `{path}` in {handle}'s storage"
        )));
    }
    let mut paths = vec![];
    for x in &rows {
        let path = s(&x["path"]);
        paths.push(path);
        r.remove_after_commit(&format!("storage/{pid}/{path}"))
    }
    audit(
        c,
        Some(p.id),
        "storage.delete",
        &format!("principal:{pid}"),
        json!({"path":path,"files":paths.len()}),
        r.now,
    )?;
    Ok(json!({"deleted":paths}))
}
struct Object {
    file: File,
    sha: String,
    name: String,
    mime: String,
    stored: bool,
}
fn lookup(
    c: &Connection,
    p: &Principal,
    r: &Req,
    fid: &str,
    info: bool,
) -> Result<std::result::Result<Object, Value>> {
    let stored = fid.starts_with("storage:");
    let (meta, path, name) = if let Some(file) = fid.strip_prefix("storage:") {
        let (handle, path) = file
            .split_once('/')
            .filter(|(_, v)| !v.is_empty() && !v.ends_with('/'))
            .ok_or_else(|| bad_request("choose a file, not a storage folder"))?;
        let path = checked(path)?;
        let person = owner(c, p, handle, false, Some(path))?;
        let pid = i(&person["id"]);
        let row = one(
            c,
            "SELECT * FROM storage_files WHERE owner_id=? AND path=?",
            params![pid, path],
        )?
        .ok_or_else(|| not_found(format!("no file `{path}` in {handle}'s storage")))?;
        if info {
            return Ok(Err(metadata(&row, s(&person["external_id"]))));
        }
        let key = format!("storage/{pid}/{path}");
        fetch(r, &key, s(&row["sha256"]))?;
        (
            row,
            r.storage.join(key),
            path.rsplit('/').next().unwrap().to_owned(),
        )
    } else {
        let row = attachment(c, p, fid)?;
        if info {
            return Ok(Err(attachment_json(&row)));
        }
        let key = s(&row["storage_key"]);
        if !safe_key(key) {
            return Err(not_found("invalid object key"));
        }
        let name = row["filename"].as_str().unwrap_or(fid).to_owned();
        let path = r.dir.join("blobs/objects").join(key);
        (row, path, name)
    };
    let mut f = File::open(path).map_err(|_| {
        if stored {
            Error::new(
                503,
                "storage_unavailable",
                "the file is listed but could not be fetched from storage; try again",
            )
        } else {
            not_found("this file is no longer available")
        }
    })?;
    let sha = s(&meta["sha256"]).to_owned();
    if stored && hash_file(&mut f)? != sha {
        return Err(conflict(
            "storage_mismatch",
            "the stored bytes do not match this file's recorded checksum",
        ));
    }
    Ok(Ok(Object {
        file: f,
        sha,
        name,
        mime: meta["content_type"]
            .as_str()
            .unwrap_or("application/octet-stream")
            .into(),
        stored,
    }))
}
fn send(r: &Req, mut obj: Object, link: bool) -> Result<Value> {
    use tokio::io::AsyncReadExt;
    let size = obj.file.metadata()?.len();
    let mut length = size;
    if let Some(range) = r.header("range").and_then(|r| r.strip_prefix("bytes=")) {
        let invalid = || {
            Error::new(416, "range_not_satisfiable", "invalid byte range")
                .header("Content-Range", &format!("bytes */{size}"))
        };
        let (a, b) = range.split_once('-').ok_or_else(invalid)?;
        let (start, end) = if a.is_empty() {
            (
                size.saturating_sub(b.parse().map_err(|_| invalid())?),
                size.saturating_sub(1),
            )
        } else {
            (
                a.parse().map_err(|_| invalid())?,
                if b.is_empty() {
                    size.saturating_sub(1)
                } else {
                    b.parse::<u64>()
                        .map_err(|_| invalid())?
                        .min(size.saturating_sub(1))
                },
            )
        };
        if start >= size || end < start {
            return Err(invalid());
        }
        length = end - start + 1;
        obj.file.seek(SeekFrom::Start(start))?;
        r.status(206);
        r.set_header("Content-Range", &format!("bytes {start}-{end}/{size}"));
    }
    let filename = if obj
        .name
        .bytes()
        .all(|x| x.is_ascii_alphanumeric() || b"._-".contains(&x))
    {
        format!("attachment; filename=\"{}\"", obj.name)
    } else {
        format!(
            "attachment; filename*=utf-8''{}",
            utf8_percent_encode(&obj.name, NON_ALPHANUMERIC)
        )
    };
    for (k, v) in [
        ("Content-Type", "application/octet-stream"),
        ("Content-Disposition", &filename),
        ("X-Checksum-Sha256", &obj.sha),
        ("X-Content-Type-Options", "nosniff"),
        ("X-Upload-Content-Type", &obj.mime),
        ("Accept-Ranges", "bytes"),
        ("Content-Length", &length.to_string()),
    ] {
        r.set_header(k, v)
    }
    if obj.stored || link {
        r.set_header("Content-Security-Policy", "sandbox");
        r.set_header(
            "Cache-Control",
            if link {
                "private, no-store"
            } else {
                "private, no-cache"
            },
        )
    }
    if link {
        r.set_header("Referrer-Policy", "no-referrer")
    }
    let data = tokio::fs::File::from_std(obj.file).take(length);
    r.output.replace(Some(axum::body::Body::from_stream(
        tokio_util::io::ReaderStream::new(data),
    )));
    Ok(Value::Null)
}
#[derive(Clone)]
struct Link {
    pid: i64,
    token: String,
    file: String,
    sha: String,
    expires: f64,
}
static LINKS: LazyLock<Mutex<HashMap<(PathBuf, String), Link>>> = LazyLock::new(Default::default);
fn prepare(c: &Connection, p: &Principal, r: &Req) -> Result<Value> {
    let fid = r.body["file_id"]
        .as_str()
        .filter(|v| !v.is_empty() && v.chars().count() <= 1024)
        .ok_or_else(|| bad_request("file_id must name an attachment or storage file"))?;
    let obj = lookup(c, p, r, fid, false)?.map_err(|_| not_found("not found"))?;
    let mut links = LINKS.lock().unwrap();
    links.retain(|_, v| v.expires > now());
    if links.len() >= 2048 || links.values().filter(|x| x.pid == p.id).count() >= 32 {
        return Err(Error::new(
            429,
            "too_many_downloads",
            "too many recent downloads; try again shortly",
        )
        .header("Retry-After", "120"));
    }
    let key = random_url(24);
    links.insert(
        (r.dir.clone(), key.clone()),
        Link {
            pid: p.id,
            token: r.token.clone(),
            file: fid.into(),
            sha: obj.sha,
            expires: now() + 120.,
        },
    );
    r.set_header("Cache-Control", "no-store");
    Ok(json!({"url":format!("v1/downloads/{key}"),"filename":obj.name,"expires_in":120}))
}
pub fn download(c: &Connection, r: &Req, key: &str) -> Result<Value> {
    let expired = || {
        Error::new(
            404,
            "download_expired",
            "download link expired; click Download again",
        )
    };
    let link = LINKS
        .lock()
        .unwrap()
        .get(&(r.dir.clone(), key.into()))
        .filter(|x| x.expires > now())
        .cloned()
        .ok_or_else(expired)?;
    let p = authenticate(c, &link.token, now())?;
    if p.id != link.pid {
        return Err(expired());
    }
    presence::seen(c, &p, r.now);
    let obj = lookup(c, &p, r, &link.file, false)?.map_err(|_| expired())?;
    if obj.sha != link.sha {
        return Err(conflict(
            "download_changed",
            "this file changed; click Download again",
        ));
    }
    send(r, obj, true)
}
pub fn dispatch(c: &Connection, p: &Principal, r: &Req, path: &[&str]) -> Result<Option<Value>> {
    let out = match (r.method.as_str(), path) {
        ("PUT", ["channels", cid, "attachments", key]) => upload(c, p, r, id(cid)?, key)?,
        ("GET", ["attachments", aid, "info"]) => attachment_json(&attachment(c, p, aid)?),
        ("GET", ["attachments", aid]) => send(
            r,
            lookup(c, p, r, aid, false)?.map_err(|_| not_found("not found"))?,
            false,
        )?,
        ("GET", ["storage", handle]) => listing(c, p, handle, r.q("prefix").unwrap_or(""))?,
        ("GET", ["storage", handle, rest @ ..]) => {
            let path = rest.join("/");
            if path.ends_with('/') || path.is_empty() {
                listing(c, p, handle, &path)?
            } else {
                match lookup(c, p, r, &format!("storage:{handle}/{path}"), r.flag("info"))? {
                    Ok(obj) => send(r, obj, false)?,
                    Err(v) => v,
                }
            }
        }
        ("POST", ["downloads"]) => prepare(c, p, r)?,
        _ => return Ok(None),
    };
    Ok(Some(out))
}

// Pin just this owner's path and its ancestors/descendants. The final metadata
// update rechecks both authorization and aggregate quota under BEGIN IMMEDIATE.
pub async fn storage_write(
    board: std::sync::Arc<server::Board>,
    r: Req,
    handle: String,
    path: String,
) -> Result<axum::response::Response> {
    let path = checked(&path)?.to_owned();
    let (r, handle, pid) = board
        .db(false, move |c| {
            let p = authenticate(c, &r.token, now())?;
            let pid = i(&owner(c, &p, &handle, true, None)?["id"]);
            Ok((r, handle, pid))
        })
        .await?;
    let _path_guard = board.reserve(vec![(pid, path.clone())]).await;
    let (r, handle, path, old) = board
        .db(false, move |c| {
            let p = authenticate(c, &r.token, now())?;
            if owner(c, &p, &handle, true, None)?["id"] != pid {
                return Err(conflict("owner_changed", "storage owner changed"));
            }
            let old = if let Some(u) = &r.upload {
                preflight(c, &p, &handle, &path, Some(u.size))?;
                one(
                    c,
                    "SELECT sha256 FROM storage_files WHERE owner_id=? AND path=?",
                    params![pid, path],
                )?
            } else {
                None
            };
            Ok((r, handle, path, old))
        })
        .await?;
    let r = if r.method == "PUT" {
        let key = format!("storage/{pid}/{path}");
        tokio::task::spawn_blocking(move || -> Result<Req> {
            if let Some(prev) = old {
                fetch(&r, &key, s(&prev["sha256"]))?
            }
            let u = r
                .upload
                .as_ref()
                .ok_or_else(|| bad_request("missing upload"))?;
            publish(&r, u.file.path(), &r.storage.join(key))?;
            Ok(r)
        })
        .await
        .map_err(internal)??
    } else {
        r
    };
    let (r, result) = board
        .db(true, move |conn| {
            let result = (|| -> Result<Value> {
                let tx =
                    conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                let p = authenticate(&tx, &r.token, now())?;
                presence::seen(&tx, &p, r.now);
                if owner(&tx, &p, &handle, true, None)?["id"] != pid {
                    return Err(conflict("owner_changed", "storage owner changed"));
                }
                let out = if r.method == "PUT" {
                    put(&tx, &p, &r, &handle, &path)?
                } else {
                    delete(&tx, &p, &r, &handle, &path)?
                };
                tx.commit()?;
                Ok(out)
            })();
            Ok((r, result))
        })
        .await?;
    tokio::task::spawn_blocking(move || {
        let value = result?;
        r.commit_files();
        Ok(r.respond(value))
    })
    .await
    .map_err(internal)?
}
pub async fn reserve_read(
    board: &std::sync::Arc<server::Board>,
    handle: String,
    path: String,
) -> Result<Option<server::Reservation>> {
    let pid = board
        .db(
            false,
            move |c| Ok(account(c, &handle)?.map(|v| i(&v["id"]))),
        )
        .await?;
    if let Some(pid) = pid {
        return Ok(Some(
            board.reserve(vec![(pid, checked(&path)?.into())]).await,
        ));
    }
    Ok(None)
}
