use super::*;

fn current(c: &Connection, p: &Principal, ch: &Value) -> Result<Value> {
    let row = one(
        c,
        "SELECT * FROM channel_doc_versions WHERE channel_id=? AND version=?",
        [i(&ch["id"]), i(&ch["doc_version"])],
    )?
    .unwrap_or_default();
    let vis = people::directory_ids(c, p)?;
    Ok(
        json!({"channel_id":ch["id"],"version":ch["doc_version"],"body":s(&row["body"]),
        "updated_by":brief_for(c,i(&row["author_id"]),vis.as_ref())?,"updated_at":row["created_at"],"can_edit":can_write_channel(c,p,ch)?}),
    )
}
pub(super) fn dispatch(
    c: &Connection,
    p: &Principal,
    r: &Req,
    cid: i64,
    path: &[&str],
) -> Result<Option<Value>> {
    let b = &r.body;
    let write = r.method == "PUT" && path.is_empty();
    if write {
        if !b["body"].is_string()
            || b.as_object()
                .is_none_or(|o| o.keys().any(|k| k != "body" && k != "base_version"))
        {
            return Err(bad_request(
                r#"request body must be {"body": "...", "base_version": <version you edited>}"#,
            ));
        }
        if b["base_version"].as_i64().is_none_or(|n| n < 0) {
            return Err(bad_request(
                "base_version is required: the version you started from (0 for a new doc)",
            ));
        }
    }
    if people::get_settings(c)?["channel_docs"] != true {
        return Err(forbidden(
            "channel docs are switched off on this board (an admin can turn them on in Settings > Board)",
        ));
    }
    let mut ch = channel_for(
        c,
        p,
        cid,
        if write { "docs:write" } else { "messages:read" },
    )?;
    let vis = people::directory_ids(c, p)?;
    Ok(Some(match (r.method.as_str(), path) {
        ("GET", []) => current(c, p, &ch)?,
        ("PUT", []) => {
            let text = s(&b["body"]);
            if text.len() > 200000 {
                return Err(Error::new(413, "too_large", "the doc is limited to 200 KB"));
            }
            if p.identity_type == "agent" {
                reject_control_chars(text, "body")?
            }
            let old = current(c, p, &ch)?;
            let version = i(&old["version"]);
            let base = i(&b["base_version"]);
            if base != version {
                let who = &old["updated_by"];
                let name = who["display_name"]
                    .as_str()
                    .or(who["external_id"].as_str())
                    .unwrap_or("someone");
                return Err(conflict("doc_conflict",format!("{name} saved version {version} after the version you edited ({base}). Merge your change into theirs and save again with base_version={version}.")).details(json!({"current":old})));
            }
            if old["body"] == text {
                return Ok(Some(old));
            }
            let version = version + 1;
            c.execute("INSERT INTO channel_doc_versions(channel_id,version,body,author_id,created_at) VALUES(?,?,?,?,?)",params![cid,version,text,p.id,r.now])?;
            c.execute(
                "UPDATE channels SET doc_version=? WHERE id=?",
                [version, cid],
            )?;
            audit(
                c,
                Some(p.id),
                "doc.save",
                &format!("channel:{cid}"),
                json!({"version":version}),
                r.now,
            )?;
            ch["doc_version"] = json!(version);
            current(c, p, &ch)?
        }
        ("GET", ["versions"]) => {
            let mut versions = vec![];
            for row in all(
                c,
                "SELECT * FROM channel_doc_versions WHERE channel_id=? ORDER BY version DESC",
                [cid],
            )? {
                versions.push(json!({"version":row["version"],"author":brief_for(c,i(&row["author_id"]),vis.as_ref())?,"created_at":row["created_at"],"size":s(&row["body"]).len()}));
            }
            json!({"versions":versions})
        }
        ("GET", ["versions", v]) => {
            let row = one(
                c,
                "SELECT * FROM channel_doc_versions WHERE channel_id=? AND version=?",
                [cid, id(v)?],
            )?
            .ok_or_else(|| not_found("no such version"))?;
            json!({"version":row["version"],"body":row["body"],"author":brief_for(c,i(&row["author_id"]),vis.as_ref())?,"created_at":row["created_at"]})
        }
        _ => return Ok(None),
    }))
}
