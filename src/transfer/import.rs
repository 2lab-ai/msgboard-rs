use super::*;
use tempfile::NamedTempFile;
fn same_bytes(path: &Path, entry: &Value) -> Result<bool> {
    Ok(path.is_file()
        && path.metadata()?.len() == i(&entry["size"]) as u64
        && files::digest(path)? == s(&entry["sha256"]))
}
fn plan(c: &Connection, keep: bool, ch: &Value, bundle: &Bundle) -> Result<Value> {
    let cid = i(&ch["id"]);
    let m = &bundle.manifest;

    let existing = one(c, "SELECT * FROM channel_imports WHERE channel_id=?", [cid])?;
    let mut blockers = Vec::<String>::new();
    let replay = existing
        .as_ref()
        .is_some_and(|old| old["digest"] == bundle.digest);
    if existing.is_some() && !replay {
        blockers.push(
            "target already holds a different import; incremental imports are not supported".into(),
        )
    }
    if existing.is_none() {
        if exists(
            c,
            "SELECT 1 FROM messages WHERE channel_id=? LIMIT 1",
            [cid],
        )? {
            blockers.push("initial import requires an empty target channel".into())
        }
        if i(&ch["doc_version"]) != 0 && !keep {
            blockers.push("initial import requires a target with no channel doc".into())
        }
    }
    if truth(&ch["archived"]) {
        blockers.push("target channel is archived".into())
    }
    let mut authors = vec![];
    let mut targets = HashMap::new();
    for author in records(m, "principals") {
        let handle = s(&author["external_id"]);
        let rows = all(
            c,
            "SELECT id,identity_type,disabled,joined_via FROM principals WHERE lower(external_id)=lower(?)",
            [handle],
        )?;
        if rows.len() > 1
            || rows
                .first()
                .is_some_and(|x| x["identity_type"] != author["identity_type"])
        {
            blockers.push(format!("ambiguous or different-type handle: {handle}"))
        }
        if rows.is_empty() && people::reserved(c, handle)? {
            blockers.push(format!("reserved owner handle: {handle}"))
        }
        let pid = (rows.len() == 1).then(|| i(&rows[0]["id"]));
        let disabled = rows
            .first()
            .is_some_and(|row| truth(&row["disabled"]) && row["joined_via"] != "import");
        targets.insert(i(&author["id"]), (handle, pid, disabled));
        authors.push(json!({"source_id":author["id"],"handle":handle,"display_name":author["display_name"],"target_id":pid,"action":if rows.is_empty(){"ghost"}else{"existing"}}));
    }
    let mut storage = vec![];
    let mut additions = HashMap::new();
    let (max_file, quota) = files::limits(c)?;
    for file in records(m, "storage_files") {
        let source_id = i(&file["owner_id"]);
        let (handle, pid, disabled) = targets[&source_id];
        let name = s(&file["path"]);
        let size = i(&file["size"]);
        if disabled {
            blockers.push(format!("mapped storage owner is disabled: {handle}"))
        }
        let old = one(
            c,
            "SELECT size,sha256 FROM storage_files WHERE owner_id=? AND path=?",
            params![pid, name],
        )?;
        let action = if let Some(old) = old {
            if old["sha256"] == file["sha256"] && old["size"] == size {
                "reuse"
            } else {
                blockers.push(format!("different target storage file: {handle}/{name}"));
                "conflict"
            }
        } else {
            *additions.entry(source_id).or_insert(0i64) += size;
            "create"
        };
        if size > max_file {
            blockers.push(format!(
                "storage file exceeds target per-file limit: {handle}/{name}"
            ))
        }
        if pid.is_some()
            && exists(
                c,
                "SELECT 1 FROM storage_files WHERE owner_id=?1 AND (instr(path,?2 || '/')=1 OR instr(?2,path || '/')=1)",
                params![pid, name],
            )?
        {
            blockers.push(format!("file/folder collision: {handle}/{name}"))
        }
        storage.push(json!({"handle":handle,"target_id":pid,"path":name,"size":size,"sha256":file["sha256"],"action":action}));
    }
    for (sid, size) in additions {
        let (handle, pid, _) = targets[&sid];
        let used = pid
            .map(|n| files::usage(c, n))
            .transpose()?
            .unwrap_or_default();
        if used + size > quota {
            blockers.push(format!("storage folder exceeds target quota: {handle}"))
        }
    }
    let attachments = records(m, "attachments");
    let bytes: i64 = attachments
        .iter()
        .chain(records(m, "storage_files"))
        .map(|a| i(&a["size"]))
        .sum();
    let counts = json!({"messages":records(m,"messages").len(),"attachments":attachments.len(),"storage_files":storage.len(),"bytes":bytes,
        "reactions":records(m,"reactions").len(),"ghosts":authors.iter().filter(|a|a["action"]=="ghost").count(),"doc":i64::from(!m["doc"].is_null())});
    let mut create = counts.clone();
    create["storage_files"] = json!(storage.iter().filter(|e| e["action"] == "create").count());
    if keep {
        create["doc"] = json!(0)
    }
    let mut document = json!({"action":if keep{"keep_target"}else if m["doc"].is_null(){"none"}else{"import_source"},"target_version":ch["doc_version"]});
    if replay {
        for v in create.as_object_mut().unwrap().values_mut() {
            *v = json!(0)
        }
        let saved: Value = serde_json::from_str(s(&existing.unwrap()["report"]))?;
        if saved["document"].is_object() {
            document = saved["document"].clone()
        }
    }
    Ok(
        json!({"source":m["source"],"target_channel_id":cid,"digest":bundle.digest,"already_imported":replay,
        "can_import":blockers.is_empty(),"blockers":blockers,"counts":counts,"would_create":create,
        "authors":authors,"storage_files":storage,"document":document}),
    )
}
// Stage by content hash once, but publish independent copies. An attachment and a
// mutable storage file can have the same bytes without sharing later writes.
fn publish(r: &Req, bundle: &Bundle, entry: &Value, dest: &Path) -> Result<()> {
    let stage = NamedTempFile::new_in(bundle.stage.path())?;
    let src = bundle.stage.path().join(s(&entry["sha256"]));
    std::fs::copy(src, stage.path())?;
    stage.as_file().sync_all()?;
    files::publish(r, stage.path(), dest)
}
fn apply(
    c: &Connection,
    p: &Principal,
    keep: bool,
    ch: &Value,
    bundle: &Bundle,
    report: &mut Value,
) -> Result<()> {
    let cid = i(&ch["id"]);
    let m = &bundle.manifest;
    let source = &m["source"];
    let source_url = s(&source["board_url"]);
    let now = now();
    let mut targets = HashMap::new();
    let mut handles = HashMap::new();
    let mappings = report["authors"].as_array_mut().unwrap();
    for (author, mapping) in records(m, "principals").iter().zip(mappings) {
        let sid = i(&author["id"]);
        let pid = positive_target(mapping)?;
        targets.insert(sid, pid);
        handles.insert(
            sid,
            scalar::<String>(c, "SELECT external_id FROM principals WHERE id=?", [pid])?,
        );
    }
    let mut rewrite = links::Rewrite {
        source: source_url,
        attachments: HashMap::new(),
        aliases: HashMap::new(),
    };
    for (entry, planned) in records(m, "storage_files")
        .iter()
        .zip(report["storage_files"].as_array_mut().unwrap())
    {
        let owner = i(&entry["owner_id"]);
        let pid = targets[&owner];
        let path = s(&entry["path"]);
        planned["target_id"] = json!(pid);
        for alias in records(entry, "handles") {
            rewrite.aliases.insert(
                (s(alias).to_owned(), path.to_owned()),
                handles[&owner].clone(),
            );
        }
        if planned["action"] == "reuse" {
            continue;
        }

        c.execute("INSERT INTO storage_files(owner_id,path,size,sha256,content_type,updated_at,updated_by) VALUES(?,?,?,?,?,?,?)",
            params![pid,path,i(&entry["size"]),s(&entry["sha256"]),entry["content_type"].as_str(),entry["updated_at"].as_f64(),p.id])?;
    }
    for a in records(m, "attachments") {
        let aid = format!("att_{}", &bundle_key(cid, source, &a["id"])[..32]);
        let storage_key = format!("{}/{aid}", &aid[4..6]);
        c.execute("INSERT INTO attachments(id,channel_id,uploader_id,upload_id,storage_key,filename,content_type,size,sha256,state,published,created_at)
            VALUES(?,?,?,?,?,?,?,?,?,'ready',1,?)",params![aid,cid,targets[&i(&a["uploader_id"])],format!("import:{aid}"),storage_key,
            a["filename"].as_str(),a["content_type"].as_str(),i(&a["size"]),s(&a["sha256"]),a["created_at"].as_f64()])?;
        rewrite.attachments.insert(s(&a["id"]).into(), aid);
    }
    let mut seq = i(&ch["next_seq"]);
    let mut ids = HashMap::new();
    let mut ordered: Vec<_> = records(m, "messages").iter().collect();
    ordered.sort_by(|a, b| {
        a["created_at"]
            .as_f64()
            .unwrap()
            .total_cmp(&b["created_at"].as_f64().unwrap())
            .then(i(&a["seq"]).cmp(&i(&b["seq"])))
    });
    for msg in &ordered {
        let origin = json!({"board_url":source_url,"channel_id":source["channel_id"],"message_id":msg["id"]});
        let attachments = records(msg, "attachments")
            .iter()
            .map(|v| &rewrite.attachments[s(v)])
            .collect::<Vec<_>>();
        let body = rewrite.body(s(&msg["body"]))?;
        c.execute("INSERT INTO messages(channel_id,seq,sender_id,body,attachments,request_id,payload_hash,created_at,edited_at,imported,import_source)
            VALUES(?,?,?,?,?,?,?,?,?,1,?)",params![cid,seq,targets[&i(&msg["sender_id"])],body,serde_json::to_string(&attachments)?,
            format!("import:{}",bundle_key(cid,source,&msg["id"])),bundle.digest,msg["created_at"].as_f64(),msg["edited_at"].as_f64(),origin.to_string()])?;
        ids.insert(i(&msg["id"]), c.last_insert_rowid());
        seq += 1;
    }
    for msg in ordered {
        if let Some(parent) = msg["reply_to"].as_i64() {
            let mid = i(&msg["id"]);
            c.execute(
                "UPDATE messages SET reply_to=?,thread_id=? WHERE id=?",
                [ids[&parent], ids[&bundle.roots[&mid]], ids[&mid]],
            )?;
        }
    }
    for row in records(m, "reactions") {
        c.execute("INSERT INTO message_reactions(message_id,principal_id,emoji,created_at) VALUES(?,?,?,?)",
          params![ids[&i(&row["message_id"])],targets[&i(&row["principal_id"])],s(&row["emoji"]),row["created_at"].as_f64()])?;
    }
    let doc = &m["doc"];
    if !doc.is_null() && !keep {
        c.execute("INSERT INTO channel_doc_versions(channel_id,version,body,author_id,created_at) VALUES(?,1,?,?,?)",
            params![cid,rewrite.body(s(&doc["body"]))?,targets[&i(&doc["author_id"])],doc["created_at"].as_f64()])?;
        c.execute("UPDATE channels SET doc_version=1 WHERE id=?", [cid])?;
    }
    c.execute("UPDATE channels SET next_seq=? WHERE id=?", [seq, cid])?;
    c.execute("INSERT INTO channel_reads(principal_id,channel_id,last_read_seq,thread_floor,updated_at)
        SELECT id,?1,?2,?2,?3 FROM principals WHERE true ON CONFLICT(principal_id,channel_id) DO UPDATE SET
        last_read_seq=max(last_read_seq,excluded.last_read_seq),thread_floor=max(thread_floor,excluded.thread_floor)",params![cid,seq-1,now])?;
    c.execute(
        "INSERT INTO channel_imports VALUES(?,?,?,?,?,?)",
        params![
            cid,
            s(&source["board_id"]),
            i(&source["channel_id"]),
            bundle.digest,
            report.to_string(),
            now
        ],
    )?;
    audit(
        c,
        Some(p.id),
        "channel.import",
        &format!("channel:{cid}"),
        json!({"source":source,"digest":bundle.digest,"counts":report["counts"]}),
        now,
    )
}

use rusqlite::TransactionBehavior::Immediate;
use std::sync::Arc;

struct Job {
    bundle: Bundle,
    cid: i64,
    keep: bool,
    token: String,
}
struct Prepared {
    targets: HashMap<i64, i64>,
    created: HashMap<i64, String>,
    timestamp: f64,
}
fn positive_target(row: &Value) -> Result<i64> {
    row["target_id"].as_i64().ok_or_else(|| {
        conflict(
            "import_blocked",
            "author mappings changed; retry the import",
        )
    })
}
fn check(report: &Value) -> Result<()> {
    if report["can_import"] != true {
        return Err(conflict("import_blocked", "channel import is blocked").details(report.clone()));
    }
    Ok(())
}
fn block(report: &mut Value, msg: impl Into<String>) {
    report["blockers"]
        .as_array_mut()
        .unwrap()
        .push(json!(msg.into()));
    report["can_import"] = json!(false)
}
fn bundle_key(cid: i64, source: &Value, v: &Value) -> String {
    sha256(
        json!([cid, source["board_id"], source["channel_id"], v])
            .to_string()
            .as_bytes(),
    )
}
impl Job {
    fn inspect(&self, c: &Connection) -> Result<(Principal, Value, Value)> {
        let p = authenticate(c, &self.token, now())?;
        let ch = public(c, &p, self.cid)?;
        let report = plan(c, self.keep, &ch, &self.bundle)?;
        Ok((p, ch, report))
    }
    fn prepare(&self, c: &Connection) -> Result<Prepared> {
        let (p, _, report) = self.inspect(c)?;
        check(&report)?;
        let ts = now();
        let mut created = HashMap::new();
        let mut targets = HashMap::new();
        for (author, mapping) in records(&self.bundle.manifest, "principals")
            .iter()
            .zip(records(&report, "authors"))
        {
            let pid = if let Some(pid) = mapping["target_id"].as_i64() {
                pid
            } else {
                let role = if author["identity_type"] == "user" {
                    "viewer"
                } else {
                    "guest"
                };
                let handle = s(&author["external_id"]);
                c.execute("INSERT INTO principals(issuer,external_id,identity_type,role,display_name,disabled,created_at,created_by,joined_via)
                    VALUES('import',?,?,?,?,1,?,?,'import')",params![handle,s(&author["identity_type"]),role,author["display_name"].as_str(),ts,p.id])?;
                let pid = c.last_insert_rowid();
                created.insert(pid, handle.to_owned());
                pid
            };
            targets.insert(i(&author["id"]), pid);
        }
        Ok(Prepared {
            created,
            targets,
            timestamp: ts,
        })
    }

    // Recompute permissions, conflicts, available storage, and document version
    // after waiting for paths and again before publishing imported messages.
    fn recheck(&self, c: &Connection, prep: &Prepared) -> Result<(Principal, Value, Value)> {
        let (p, ch, mut report) = self.inspect(c)?;
        if records(&report, "authors")
            .iter()
            .any(|a| a["target_id"].as_i64() != prep.targets.get(&i(&a["source_id"])).copied())
        {
            block(
                &mut report,
                "author mappings changed during preparation; retry the import",
            )
        }
        check(&report)?;
        report["counts"]["ghosts"] = json!(prep.created.len());
        if report["already_imported"] != true {
            report["would_create"]["ghosts"] = json!(prep.created.len())
        }
        for a in report["authors"].as_array_mut().unwrap() {
            if prep.created.contains_key(&i(&a["target_id"])) {
                a["action"] = json!("ghost")
            }
        }
        Ok((p, ch, report))
    }
    fn stage(&self, r: &Req, mut report: Value, dry: bool) -> Result<Value> {
        let m = &self.bundle.manifest;
        let mut unavailable = vec![];
        for row in records(&report, "storage_files") {
            if row["action"] != "reuse" {
                continue;
            }
            let key = format!("storage/{}/{}", positive_target(row)?, s(&row["path"]));
            if files::fetch(r, &key, s(&row["sha256"])).is_err()
                || !same_bytes(&r.storage.join(key), row)?
            {
                unavailable.push(format!(
                    "target storage bytes unavailable or mismatched: {}/{}",
                    s(&row["handle"]),
                    s(&row["path"])
                ));
            }
        }
        for message in unavailable {
            block(&mut report, message)
        }
        if dry {
            return Ok(report);
        }
        check(&report)?;
        if report["already_imported"] == true {
            return Ok(report);
        }
        for (f, planned) in records(m, "storage_files")
            .iter()
            .zip(records(&report, "storage_files"))
        {
            if planned["action"] == "reuse" {
                continue;
            }
            let dest = r.storage.join(format!(
                "storage/{}/{}",
                positive_target(planned)?,
                s(&f["path"])
            ));
            publish(r, &self.bundle, f, &dest)?;
        }
        for a in records(m, "attachments") {
            let aid = format!(
                "att_{}",
                &bundle_key(self.cid, &m["source"], &a["id"])[..32]
            );
            let dest = r.dir.join("blobs/objects").join(&aid[4..6]).join(&aid);
            if dest.exists() {
                if !same_bytes(&dest, a)? {
                    return Err(conflict(
                        "import_blob_conflict",
                        "an existing attachment blob has different bytes",
                    ));
                }
            } else {
                publish(r, &self.bundle, a, &dest)?
            }
        }
        Ok(report)
    }
}

fn cleanup(c: &Connection, prep: &Prepared) -> Result<()> {
    for (&pid, handle) in &prep.created {
        let removed = c.execute(
            "DELETE FROM principals WHERE id=? AND external_id=? AND created_at=?
                AND joined_via='import' AND disabled=1 AND owner_id IS NULL
                AND NOT EXISTS(SELECT 1 FROM credentials WHERE principal_id=principals.id)
                AND NOT EXISTS(SELECT 1 FROM audit_log WHERE target='principal:' || principals.id)",
            params![pid, handle, prep.timestamp],
        );
        if let Err(e) = removed
            && e.sqlite_error_code() != Some(rusqlite::ErrorCode::ConstraintViolation)
        {
            return Err(e.into());
        }
    }
    Ok(())
}
async fn publish_job(
    board: &Arc<server::Board>,
    r: Req,
    job: Arc<Job>,
    prep: Arc<Prepared>,
) -> Result<(Req, Value)> {
    let snapshot = job.clone();
    let author_map = prep.clone();
    let report = board
        .db(false, move |c| {
            let tx = c.transaction()?;
            let (_, _, report) = snapshot.recheck(&tx, &author_map)?;
            Ok(report)
        })
        .await?;
    let staged = job.clone();
    let (r, report) = tokio::task::spawn_blocking(move || -> Result<_> {
        let report = staged.stage(&r, report, false)?;
        Ok((r, report))
    })
    .await
    .map_err(internal)??;
    // Never perform storage rollback under the SQLite writer. Retain all
    // staged handles in the outer task until the final COMMIT succeeds.
    let outcome = board
        .db(true, move |c| {
            let tx = c.transaction_with_behavior(Immediate)?;
            let (p, ch, mut updated) = job.recheck(&tx, &prep)?;
            if updated["storage_files"] != report["storage_files"]
                || updated["already_imported"] != report["already_imported"]
            {
                block(
                    &mut updated,
                    "target storage changed during preparation; retry the import",
                );
                check(&updated)?;
            }
            if updated["already_imported"] != true {
                apply(&tx, &p, job.keep, &ch, &job.bundle, &mut updated)?
            }
            tx.commit()?;
            Ok(updated)
        })
        .await;
    match outcome {
        Ok(updated) => {
            r.commit_files();
            Ok((r, updated))
        }
        Err(err) => {
            tokio::task::spawn_blocking(move || drop(r))
                .await
                .map_err(internal)?;
            Err(err)
        }
    }
}

pub(crate) async fn import_request(
    board: Arc<server::Board>,
    mut r: Req,
    cid: i64,
) -> Result<axum::response::Response> {
    let dry = r.flag("dry_run");
    let job = Arc::new(Job {
        bundle: r
            .transfer
            .take()
            .ok_or_else(|| bad_request("invalid channel bundle"))?,
        token: r.token.clone(),
        keep: r.flag("keep_target_doc"),
        cid,
    });
    if dry {
        let read = job.clone();
        let report = board
            .db(false, move |c| {
                let tx = c.transaction()?;
                let (_, _, report) = read.inspect(&tx)?;
                Ok(report)
            })
            .await?;
        return tokio::task::spawn_blocking(move || {
            let mut checked = job.stage(&r, report, true)?;
            checked["dry_run"] = json!(true);
            Ok(r.respond(checked))
        })
        .await
        .map_err(internal)?;
    }
    let mut names = vec![(-1, cid.to_string())];
    names.extend(
        records(&job.bundle.manifest, "principals")
            .iter()
            .map(|a| (-2, s(&a["external_id"]).to_ascii_lowercase())),
    );
    let _names = board.reserve(names).await;
    let prepare = job.clone();
    let prep = Arc::new(
        board
            .db(true, move |c| {
                let tx = c.transaction_with_behavior(Immediate)?;
                let plan = prepare.prepare(&tx)?;
                tx.commit()?;
                Ok(plan)
            })
            .await?,
    );
    let keys = records(&job.bundle.manifest, "storage_files")
        .iter()
        .map(|f| (prep.targets[&i(&f["owner_id"])], s(&f["path"]).to_owned()))
        .collect();
    let _paths = board.reserve(keys).await;
    match publish_job(&board, r, job, prep.clone()).await {
        Ok((r, mut report)) => {
            report["dry_run"] = json!(false);
            Ok(r.respond(report))
        }
        Err(err) => {
            if !prep.created.is_empty()
                && let Err(problem) = board
                    .db(true, move |c| {
                        let tx = c.transaction_with_behavior(Immediate)?;
                        cleanup(&tx, &prep)?;
                        tx.commit()?;
                        Ok(())
                    })
                    .await
            {
                eprintln!("channel import cleanup: {problem}")
            }
            Err(err)
        }
    }
}
