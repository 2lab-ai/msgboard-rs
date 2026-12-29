use super::*;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Seek, Write};
use zip::write::SimpleFileOptions;

type Objects = BTreeMap<String, std::path::PathBuf>;

fn manifest(c: &Connection, r: &Req, ch: &Value) -> Result<(Value, Objects)> {
    let cid = i(&ch["id"]);
    let origin = server::origin(r);
    let mut messages = all(
        c,
        "SELECT id,seq,sender_id,body,reply_to,thread_id,created_at,edited_at,attachments
        FROM messages WHERE channel_id=? ORDER BY created_at,seq,id LIMIT 10001",
        [cid],
    )?;
    if messages.len() > 10000 {
        return Err(large("a channel bundle supports at most 10000 messages"));
    }
    let mut people = BTreeSet::new();
    let mut ids = BTreeSet::new();
    for m in &mut messages {
        people.insert(i(&m["sender_id"]));
        let attachments: Vec<String> =
            serde_json::from_str(m["attachments"].as_str().unwrap_or("[]"))?;
        ids.extend(attachments.iter().cloned());
        m["attachments"] = json!(attachments);
    }
    let reactions = all(
        c,
        "SELECT r.* FROM message_reactions r JOIN messages m ON m.id=r.message_id WHERE m.channel_id=? ORDER BY r.created_at,r.rowid",
        [cid],
    )?;
    people.extend(reactions.iter().map(|row| i(&row["principal_id"])));
    let doc=one(c,"SELECT body,author_id,created_at FROM channel_doc_versions WHERE channel_id=? AND version=?",[cid,i(&ch["doc_version"])])?.unwrap_or_default();
    if !doc.is_null() {
        people.insert(i(&doc["author_id"]));
    }
    let mut storage: Vec<Value> = vec![];
    let mut positions = HashMap::new();
    for m in messages.iter().chain([&doc]) {
        let body = s(&m["body"]);
        for cap in links::ATT.captures_iter(body) {
            if exists(
                c,
                "SELECT 1 FROM attachments WHERE id=? AND channel_id=? AND state='ready'",
                params![&cap[1], cid],
            )? {
                ids.insert(cap[1].to_owned());
            }
        }
        for link in links::storage(body, &origin)? {
            let missing = || {
                conflict(
                    "export_missing_storage",
                    format!(
                        "linked storage file is missing: {}/{}",
                        link.handle, link.path
                    ),
                )
            };
            let owner = files::account(c, &link.handle)?.ok_or_else(missing)?;
            let pid = i(&owner["id"]);
            people.insert(pid);
            let pos = if let Some(&pos) = positions.get(&(pid, link.path.clone())) {
                pos
            } else {
                let mut record=one(c,"SELECT owner_id,path,size,sha256,content_type,updated_at FROM storage_files WHERE owner_id=? AND path=?",params![pid,link.path])?.ok_or_else(missing)?;
                record["handles"] = json!([]);
                let idx = storage.len();
                positions.insert((pid, link.path.clone()), idx);
                storage.push(record);
                idx
            };
            let aliases = storage[pos]["handles"].as_array_mut().unwrap();
            if !aliases.iter().any(|name| name == &link.handle) {
                aliases.push(json!(link.handle))
            }
        }
        if storage.len() + ids.len() > 1000 {
            return Err(large("too many attachment/storage files for one bundle"));
        }
    }
    let mut attachments = Vec::new();
    let mut keys = Objects::new();
    for aid in ids {
        let mut row=one(c,"SELECT id,uploader_id,filename,content_type,size,sha256,created_at,storage_key FROM attachments
           WHERE id=? AND channel_id=? AND state='ready'",params![aid,cid])?.ok_or_else(||conflict("export_changed","an attachment is missing; export again after checking the channel"))?;
        let key = row.as_object_mut().unwrap().remove("storage_key").unwrap();
        if !files::safe_key(s(&key)) {
            return Err(bad_request("invalid attachment key"));
        }
        people.insert(i(&row["uploader_id"]));
        keys.insert(
            s(&row["sha256"]).into(),
            r.dir.join("blobs/objects").join(s(&key)),
        );
        attachments.push(row);
    }
    for row in &storage {
        let owner = i(&row["owner_id"]);
        let name = files::checked(s(&row["path"]))?;
        let key = format!("storage/{owner}/{name}");
        files::fetch(r, &key, s(&row["sha256"]))?;
        keys.entry(s(&row["sha256"]).into())
            .or_insert_with(|| r.storage.join(key));
    }
    let mut principals = vec![];
    for pid in people {
        principals.push(
            one(
                c,
                "SELECT id,external_id,display_name,identity_type FROM principals WHERE id=?",
                [pid],
            )?
            .ok_or_else(|| conflict("export_changed", "author disappeared"))?,
        );
    }
    let board_id: String = scalar(
        c,
        "SELECT value FROM settings WHERE key='transfer_board_id'",
        [],
    )?;
    let source = json!({"board_id":board_id,"board_url":origin.trim_end_matches('/'),"channel_id":cid,"channel_name":ch["name"]});
    let mut m = json!({"format":"msgboard-channel","version":1,"source":source,"principals":principals,"messages":messages,
        "reactions":reactions,"doc":doc,"storage_files":storage,"attachments":attachments});
    validate::manifest(&mut m)?;
    Ok((m, keys))
}
pub(super) fn export(c: &Connection, r: &Req, ch: &Value) -> Result<Value> {
    let (m, keys) = manifest(c, r, ch)?;
    let bytes = canonical(&m)?;
    let mut total = bytes.len() as u64;
    if total > MAX_MANIFEST {
        return Err(large("channel manifest is too large"));
    }
    let out = tempfile::tempfile_in(r.dir.join("blobs/tmp"))?;
    let mut z = zip::ZipWriter::new(out);
    let options = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    z.start_file("manifest.json", options).map_err(internal)?;
    z.write_all(&bytes)?;
    let mut buf = vec![0; 1024 * 1024];
    for (hash, path) in keys {
        let mut file = File::open(path).map_err(|_| {
            conflict(
                "export_changed",
                "attachment bytes disappeared; retry the export",
            )
        })?;
        z.start_file(format!("blobs/{hash}"), options)
            .map_err(internal)?;
        let mut sha = Sha256::new();
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total += n as u64;
            if total > MAX_BUNDLE {
                return Err(large("channel bundle exceeds 512 MiB"));
            }
            sha.update(&buf[..n]);
            z.write_all(&buf[..n])?;
        }
        if format!("{:x}", sha.finalize()) != hash {
            return Err(conflict(
                "export_changed",
                "attachment bytes do not match their recorded checksum",
            ));
        }
    }
    let mut out = z.finish().map_err(internal)?;
    let size = out.metadata()?.len();
    if size > MAX_BUNDLE {
        return Err(large("channel ZIP exceeds 512 MiB"));
    }
    out.rewind()?;
    let cid = i(&ch["id"]);
    r.set_header("Content-Type", "application/zip");
    r.set_header(
        "Content-Disposition",
        &format!("attachment; filename=\"channel-{cid}.zip\""),
    );
    r.set_header("Content-Length", &size.to_string());
    r.output.replace(Some(axum::body::Body::from_stream(
        tokio_util::io::ReaderStream::new(tokio::fs::File::from_std(out)),
    )));
    Ok(Value::Null)
}
