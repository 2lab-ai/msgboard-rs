//! Message operations for a single SQLite snapshot or writer transaction.
//! A replay returns the stored message before performing any membership, DM,
//! summary or notification side effects.
use crate::*;
use std::collections::{HashMap, HashSet};

mod mentions;
mod progress;
mod read;

pub use mentions::{backfill_mentions, find_mention_spans, group_mentions};
pub use read::{
    MESSAGE_SELECT, attach_mentions, attach_pins, attach_reactions, enrich, enrich_search,
    message_json, readable_message, thread_title,
};

const MAX_BODY: usize = 64 * 1024;
const MAX_PINS: usize = 50;
const MAX_REACTIONS: usize = 20;

fn keys(payload: &Value, allowed: &[&str], kind: &str) -> Result<()> {
    let fields = payload
        .as_object()
        .ok_or_else(|| bad_request("request body must be a JSON object"))?;
    let mut unknown: Vec<_> = fields
        .keys()
        .filter(|k| !allowed.contains(&k.as_str()))
        .map(|k| format!("'{k}'"))
        .collect();
    if !unknown.is_empty() {
        unknown.sort();
        return Err(bad_request(format!(
            "unknown {kind}fields: [{}]",
            unknown.join(", ")
        )));
    }
    Ok(())
}

fn size_check(bytes: usize, max: usize) -> Result<()> {
    if bytes > max {
        return Err(Error::new(
            413,
            "too_large",
            format!("body exceeds {max} bytes"),
        ));
    }
    Ok(())
}

fn spin_title(v: &Value) -> Result<&str> {
    let title = s(v);
    if title.trim().is_empty()
        || title.chars().count() > 160
        || title.contains([
            '\r', '\n', '\x0b', '\x0c', '\x1c', '\x1d', '\x1e', '\u{85}', '\u{2028}', '\u{2029}',
        ])
    {
        return Err(bad_request(
            "a spin-off needs a one-line title of at most 160 characters",
        ));
    }
    Ok(title.trim())
}

// A Python server can restart on a board written by Rust, or vice versa.
// Float exponent formatting matters to persisted progress and request hashes.
struct CompactJson;

impl serde_json::ser::Formatter for CompactJson {
    fn write_f64<W: ?Sized + std::io::Write>(
        &mut self,
        out: &mut W,
        value: f64,
    ) -> std::io::Result<()> {
        let text = format!("{value:?}");
        if let Some((mantissa, exponent)) = text.split_once('e')
            && let Ok(exp) = exponent.parse::<i32>()
        {
            return write!(out, "{mantissa}e{exp:+03}");
        }
        out.write_all(text.as_bytes())
    }
}

fn compact(v: &Value) -> Result<String> {
    use serde::Serialize;
    let mut out = vec![];
    v.serialize(&mut serde_json::Serializer::with_formatter(
        &mut out,
        CompactJson,
    ))?;
    String::from_utf8(out).map_err(internal)
}

// Match json.dumps(..., ensure_ascii=True, separators=(",", ":"), sort_keys=True).
fn fingerprint(v: &Value) -> Result<String> {
    use std::fmt::Write;
    let mut sorted = v.clone();
    sorted.sort_all_objects();
    let mut out = String::new();
    for ch in compact(&sorted)?.chars() {
        if ch < '\x7f' {
            out.push(ch);
        } else {
            for word in ch.encode_utf16(&mut [0; 2]) {
                write!(&mut out, "\\u{word:04x}").unwrap();
            }
        }
    }
    Ok(sha256(out.as_bytes()))
}

pub fn normalize_payload(cid: i64, payload: &Value) -> Result<(Value, String)> {
    keys(
        payload,
        &[
            "body",
            "reply_to",
            "attachments",
            "progress",
            "spin_off_from",
            "title",
        ],
        "",
    )?;
    let source = &payload["spin_off_from"];
    let reply = &payload["reply_to"];
    let body = match payload.get("body") {
        Some(Value::String(body)) => body.as_str(),
        None if !source.is_null() => "",
        _ => return Err(bad_request("body must be a string")),
    };
    let mut norm = json!({"channel_id":cid, "body":body, "reply_to":reply});
    if payload.get("spin_off_from").is_some() || payload.get("title").is_some() {
        if i(source) <= 0 || !reply.is_null() {
            return Err(bad_request(
                "spin_off_from must be a message id on a new thread",
            ));
        }
        norm["spin_off_from"] = source.clone();
        if let Some(title) = payload.get("title") {
            norm["title"] = json!(spin_title(title)?);
        }
        if payload.get("body").is_none() {
            norm["quote_source"] = json!(true);
        }
    }
    size_check(body.len(), MAX_BODY)?;
    if !reply.is_null() && reply.as_i64().is_none() {
        return Err(bad_request("reply_to must be a message id"));
    }
    let mut attachments: Vec<&str> = vec![];
    if truth(&payload["attachments"]) {
        let invalid = || bad_request("attachments must be a list of at most 16 ids");
        let ids = payload["attachments"]
            .as_array()
            .filter(|a| a.len() <= 16)
            .ok_or_else(invalid)?;
        for a in ids {
            let name = a.as_str().ok_or_else(invalid)?;
            if !attachments.contains(&name) {
                attachments.push(name);
            }
        }
    }
    norm["attachments"] = json!(attachments);
    if !payload["progress"].is_null() {
        norm["progress"] = progress::normalize(&payload["progress"], None)?;
    }
    let mut fp = norm.clone();
    attachments.sort();
    fp["attachments"] = json!(attachments);
    fp["metadata"] = Value::Null;
    Ok((norm, fingerprint(&fp)?))
}

pub fn bump_edit_rev(c: &Connection, cid: i64, ids: &[i64]) -> Result<()> {
    if ids.is_empty() {
        return Ok(());
    }
    let mut rev: i64 = scalar(c, "SELECT edit_rev FROM channels WHERE id = ?", [cid])?;
    let mut update = c.prepare_cached("UPDATE messages SET edit_rev = ? WHERE id = ?")?;
    for mid in ids {
        rev += 1;
        update.execute(params![rev, mid])?;
    }
    c.execute("UPDATE channels SET edit_rev = ? WHERE id = ?", [rev, cid])?;
    Ok(())
}

fn unhide_dm(c: &Connection, cid: i64, p: &Principal, tid: Option<i64>, mid: i64) -> Result<()> {
    let rows = all(
        c,
        "SELECT p.* FROM principals p JOIN channel_members cm ON cm.principal_id=p.id
                        WHERE cm.channel_id=? AND p.prefs IS NOT NULL",
        [cid],
    )?;
    if rows.is_empty() {
        return Ok(());
    }
    let sender = principal_row(c, p.id)?;
    for row in rows {
        let pid = i(&row["id"]);
        if pid != p.id {
            if !people::can_ping_agent(c, &sender, &row)? {
                continue;
            }
            if let Some(tid) = tid
                && exists(
                    c,
                    "SELECT 1 FROM thread_subscriptions WHERE principal_id=? AND thread_id=? AND subscribed=0
                        AND NOT EXISTS (SELECT 1 FROM message_mentions WHERE message_id=? AND principal_id=?)",
                    [pid,tid,mid,pid],
                )? {
                continue;
            }
        }
        let mut prefs: Value = serde_json::from_str(s(&row["prefs"]))?;
        if let Some(hidden) = prefs.get_mut("hidden_dms").and_then(Value::as_array_mut) {
            if !hidden.contains(&json!(cid)) {
                continue;
            }
            hidden.retain(|v| v != cid);
            if hidden.is_empty() {
                prefs.as_object_mut().unwrap().remove("hidden_dms");
            }
            let value = truth(&prefs).then(|| prefs.to_string());
            c.execute(
                "UPDATE principals SET prefs=? WHERE id=?",
                params![value, pid],
            )?;
        }
    }
    Ok(())
}

pub fn can_copy_spin_off(c: &Connection, source: &Value, cid: i64) -> Result<bool> {
    Ok(i(&source["id"]) == cid
        || (source["kind"] == "public"
            && !exists(
                c,
                "SELECT 1 FROM channel_members cm JOIN principals p ON p.id=cm.principal_id
            WHERE cm.channel_id=? AND p.role='guest' LIMIT 1",
                [cid],
            )?))
}

fn spin_text(
    c: &Connection,
    p: &Principal,
    cid: i64,
    norm: &Value,
) -> Result<(String, Option<String>)> {
    let mut body = s(&norm["body"]).to_owned();
    let Some(src) = norm["spin_off_from"].as_i64() else {
        return Ok((body, None));
    };
    let (parent, origin) = readable_message(c, p, src)?;
    let shareable = can_copy_spin_off(c, &origin, cid)?;
    let title = norm["title"]
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| {
            if shareable {
                thread_title(s(&parent["body"]))
            } else {
                "Spin-off".into()
            }
        });
    if body.trim().is_empty() {
        if shareable {
            let author = parent["s_display_name"]
                .as_str()
                .filter(|t| !t.is_empty())
                .unwrap_or(s(&parent["s_external_id"]));
            let text = s(&parent["body"]).trim();
            let mut excerpt = text
                .chars()
                .take(500)
                .collect::<String>()
                .trim_end()
                .to_owned();
            if text.chars().nth(500).is_some() {
                excerpt.push('…');
            }
            body = format!("> **{author}**\n> {}", excerpt.replace('\n', "\n> "));
        } else if norm.get("title").is_some() {
            body = "Spun off from another thread.".into();
        } else {
            body = "Spin-off".into();
        }
    }
    Ok((body, Some(title)))
}

pub fn post_message(
    c: &Connection,
    p: &Principal,
    cid: i64,
    key: &str,
    payload: &Value,
    ts: f64,
) -> Result<(Value, bool)> {
    let (norm, digest) = normalize_payload(cid, payload)?;
    if p.identity_type == "agent" {
        reject_control_chars(s(&norm["body"]), "body")?;
    }
    let ch = channel_for(c, p, cid, "messages:write")?;
    if let Some(prior) = one(
        c,
        &format!("{MESSAGE_SELECT} WHERE m.sender_id=? AND m.request_id=?"),
        params![p.id, key],
    )? {
        if prior["payload_hash"] != digest {
            return Err(conflict(
                "idempotency_conflict",
                "this Idempotency-Key was already used with different content",
            ));
        }
        let mut msg = message_json(&prior);
        read::attach_post(c, p, &mut msg)?;
        return Ok((msg, false));
    }
    let thread_id = if let Some(parent_id) = norm["reply_to"].as_i64() {
        let parent = one(
            c,
            "SELECT thread_id FROM messages WHERE id=? AND channel_id=?",
            [parent_id, cid],
        )?
        .ok_or_else(|| bad_request("reply_to must reference a message in the same channel"))?;
        Some(parent["thread_id"].as_i64().unwrap_or(parent_id))
    } else {
        None
    };
    let atts = norm["attachments"].as_array().unwrap();
    for a in atts {
        if !exists(
            c,
            "SELECT 1 FROM attachments WHERE id=? AND channel_id=? AND state='ready'
                        AND (uploader_id=? OR published=1)",
            params![s(a), cid, p.id],
        )? {
            return Err(bad_request(format!(
                "attachment {} is not a ready upload in this channel",
                s(a)
            )));
        }
    }
    let (body, title) = spin_text(c, p, cid, &norm)?;
    c.execute("INSERT INTO messages (channel_id,seq,sender_id,body,reply_to,attachments,request_id,payload_hash,created_at,thread_id)
         VALUES (?,?,?,?,?,?,?,?,?,?)",params![cid,ch["next_seq"],p.id,body,norm["reply_to"],
            (!atts.is_empty()).then(|| norm["attachments"].to_string()),key,digest,ts,thread_id])?;
    let mid = c.last_insert_rowid();
    c.execute("UPDATE channels SET next_seq=next_seq+1 WHERE id=?", [cid])?;
    for a in atts {
        c.execute(
            "UPDATE attachments SET published=1 WHERE id=?",
            params![s(a)],
        )?;
    }
    if ch["kind"]!="dm" && c.execute("INSERT OR IGNORE INTO channel_members(channel_id,principal_id,added_by,added_at) VALUES (?,?,?,?)",
        params![cid,p.id,p.id,ts])? > 0 {
        audit(c,Some(p.id),"channel.add_member",&format!("channel:{cid}"),json!({"principal_id":p.id}),ts)?;
    }
    // The generated source quote must never ping anyone.
    mentions::record(c, &ch, mid, s(&norm["body"]), p.id, Some(ts))?;
    if !norm["progress"].is_null() {
        progress::insert(c, mid, &norm["progress"], ts)?;
    }
    if let Some(tid) = thread_id {
        progress::complete_earlier(c, cid, mid, p.id, tid, ts)?;
    }
    if ch["kind"] == "dm" {
        unhide_dm(c, cid, p, thread_id, mid)?;
    }
    if let Some(title) = title {
        c.execute("INSERT INTO spin_offs(child_id,parent_id,title,title_locked,post_brief) VALUES(?,?,?,?,?)",
            params![mid,norm["spin_off_from"],title,norm.get("title").is_some(),truth(&norm["quote_source"])])?;
    }
    let mut msg = message_json(&read::raw(c, mid)?);
    read::attach_post(c, p, &mut msg)?;
    Ok((msg, true))
}

fn checked(c: &Connection, p: &Principal, cid: i64, mid: i64, action: &str) -> Result<Value> {
    channel_for(c, p, cid, action)?;
    one(
        c,
        "SELECT * FROM messages WHERE id=? AND channel_id=?",
        [mid, cid],
    )?
    .ok_or_else(|| not_found("no such message in this channel"))
}

fn dm_with_owner(c: &Connection, p: &Principal, ch: &Value) -> Result<bool> {
    if ch["kind"] != "dm" {
        return Ok(false);
    }
    let mut next = p.owner_id;
    let mut seen = HashSet::new();
    while let Some(pid) = next {
        if !seen.insert(pid) {
            return Ok(false);
        }
        let person = principal(c, pid)?;
        if person.is_human() {
            let members: HashSet<i64> = all(
                c,
                "SELECT principal_id FROM channel_members WHERE channel_id=?",
                [i(&ch["id"])],
            )?
            .iter()
            .map(|row| i(&row["principal_id"]))
            .collect();
            return Ok(members == HashSet::from([p.id, pid]));
        }
        next = person.owner_id;
    }
    Ok(false)
}

fn edit(c: &Connection, p: &Principal, cid: i64, mid: i64, r: &Req) -> Result<Value> {
    size_check(r.raw.len(), MAX_BODY * 2 + 1024)?;
    if r.body.as_object().is_none_or(|b| b.len() != 1) || !r.body["body"].is_string() {
        return Err(bad_request(r#"request body must be {"body": "..."}"#));
    }
    let body = s(&r.body["body"]);
    size_check(body.len(), MAX_BODY)?;
    let ch = channel_for(c, p, cid, "messages:write")?;
    let row = one(
        c,
        "SELECT * FROM messages WHERE id=? AND channel_id=?",
        [mid, cid],
    )?
    .ok_or_else(|| not_found("no such message in this channel"))?;
    if row["sender_id"] != p.id {
        return Err(forbidden("you can only edit your own messages"));
    }
    if !p.is_human() && !dm_with_owner(c, p, &ch)? {
        return Err(forbidden(
            "agents can only edit their own messages in their DM with their owner: post a follow-up (reply in the thread) instead",
        ));
    }
    if body.trim().is_empty() && !truth(&row["attachments"]) {
        return Err(bad_request("body must not be empty"));
    }
    if row["body"] != body {
        let version: i64 = scalar(
            c,
            "SELECT COUNT(*)+1 FROM message_revisions WHERE message_id=?",
            [mid],
        )?;
        c.execute(
            "INSERT INTO message_revisions(message_id,version,body,written_at,replaced_at)
            SELECT id,?,body,COALESCE(edited_at,created_at),? FROM messages WHERE id=?",
            params![version, r.now, mid],
        )?;
        c.execute(
            "UPDATE messages SET body=?,edited_at=? WHERE id=?",
            params![body, r.now, mid],
        )?;
        bump_edit_rev(c, cid, &[mid])?;
        c.execute("DELETE FROM message_mentions WHERE message_id=?", [mid])?;
        if !truth(&row["imported"]) {
            mentions::record(c, &ch, mid, body, p.id, Some(r.now))?;
        }
        audit(
            c,
            Some(p.id),
            "message.edit",
            &format!("message:{mid}"),
            json!({"version":version+1}),
            r.now,
        )?;
    }
    read::updated(c, p, mid)
}

fn rename(c: &Connection, p: &Principal, mid: i64, r: &Req) -> Result<Value> {
    size_check(r.raw.len(), 2048)?;
    let (child, ch) = readable_message(c, p, mid)?;
    if !p.is_admin() && (child["sender_id"] != p.id || !can_post(c, p, &ch)?) {
        return Err(forbidden(
            "only the spin-off author or an admin can rename it",
        ));
    }
    if r.body
        .as_object()
        .is_none_or(|b| b.len() != 1 || !b.contains_key("title"))
    {
        return Err(bad_request("expected a title"));
    }
    let title = spin_title(&r.body["title"])?;
    if c.execute(
        "UPDATE spin_offs SET title=?,title_locked=1 WHERE child_id=?",
        params![title, mid],
    )? == 0
    {
        return Err(not_found("spin-off not found"));
    }
    bump_edit_rev(c, i(&ch["id"]), &[mid])?;
    Ok(json!({"title":title,"channel_id":ch["id"]}))
}

fn react(
    c: &Connection,
    p: &Principal,
    cid: Option<i64>,
    mid: i64,
    emoji: &str,
    r: &Req,
) -> Result<Value> {
    use percent_encoding::percent_decode_str;
    let decoded = percent_decode_str(emoji).decode_utf8_lossy();
    let emoji = decoded.trim();
    if !(1..=16).contains(&emoji.chars().count())
        || emoji
            .chars()
            .any(|ch| ch.is_ascii_alphanumeric() || ch.is_whitespace())
    {
        return Err(bad_request(
            "react with an emoji character, like 👍 or ✅ (not a name like :thumbsup:)",
        ));
    }
    let cid = match cid {
        Some(cid) => cid,
        None => message_cid(c, p, mid)?,
    };
    checked(c, p, cid, mid, "reactions:write")?;
    let changed = if r.method == "PUT" {
        let count: i64 = scalar(
            c,
            "SELECT COUNT(DISTINCT emoji) FROM message_reactions WHERE message_id=? AND emoji<>?",
            params![mid, emoji],
        )?;
        if count >= MAX_REACTIONS as i64 {
            return Err(conflict(
                "too_many_reactions",
                format!("a message can have at most {MAX_REACTIONS} different emoji"),
            ));
        }
        c.execute("INSERT OR IGNORE INTO message_reactions(message_id,principal_id,emoji,created_at) VALUES(?,?,?,?)",
            params![mid,p.id,emoji,r.now])?
    } else {
        c.execute(
            "DELETE FROM message_reactions WHERE message_id=? AND principal_id=? AND emoji=?",
            params![mid, p.id, emoji],
        )?
    };
    if changed > 0 {
        bump_edit_rev(c, cid, &[mid])?;
    }
    read::updated(c, p, mid)
}

fn pin(c: &Connection, p: &Principal, cid: i64, mid: i64, r: &Req) -> Result<Value> {
    if !p.is_human() {
        return Err(forbidden("only people can pin or unpin messages"));
    }
    checked(c, p, cid, mid, "pins:write")?;
    let changed = if r.method == "PUT" {
        let count: i64 = scalar(
            c,
            "SELECT COUNT(*) FROM message_pins WHERE channel_id=? AND message_id<>?",
            [cid, mid],
        )?;
        if count >= MAX_PINS as i64 {
            return Err(conflict(
                "too_many_pins",
                format!("a channel can have at most {MAX_PINS} pinned messages; unpin one first"),
            ));
        }
        c.execute("INSERT OR IGNORE INTO message_pins(message_id,channel_id,pinned_by,pinned_at) VALUES(?,?,?,?)",params![mid,cid,p.id,r.now])?
    } else {
        c.execute("DELETE FROM message_pins WHERE message_id=?", [mid])?
    };
    if changed > 0 {
        bump_edit_rev(c, cid, &[mid])?;
    }
    read::updated(c, p, mid)
}

fn remove_messages(c: &Connection, ids: &[i64]) -> Result<()> {
    // JSON binding avoids SQLite's variable limit for whole channels and
    // unusually long threads. Detach surviving replies to a deleted reply.
    let ids = serde_json::to_string(ids)?;
    for table in ["message_reactions", "message_mentions", "message_revisions"] {
        c.execute(
            &format!("DELETE FROM {table} WHERE message_id IN (SELECT value FROM json_each(?))"),
            [&ids],
        )?;
    }
    c.execute(
        "DELETE FROM thread_reads WHERE thread_id IN (SELECT value FROM json_each(?))",
        [&ids],
    )?;
    c.execute(
        "UPDATE messages SET reply_to=NULL WHERE reply_to IN (SELECT value FROM json_each(?))",
        [&ids],
    )?;
    c.execute(
        "DELETE FROM messages WHERE id IN (SELECT value FROM json_each(?))",
        [&ids],
    )?;
    Ok(())
}

fn delete_message(c: &Connection, p: &Principal, cid: i64, mid: i64, r: &Req) -> Result<Value> {
    if !p.is_admin() {
        return Err(forbidden("only admins can delete messages"));
    }
    let row = checked(c, p, cid, mid, "messages:read")?;
    let mut ids = vec![mid];
    if row["thread_id"].is_null() {
        ids.extend(
            all(
                c,
                "SELECT id FROM messages WHERE thread_id=? ORDER BY seq",
                [mid],
            )?
            .iter()
            .map(|r| i(&r["id"])),
        );
    }
    for att in all(c,"SELECT a.id,a.storage_key FROM attachments a WHERE a.channel_id=? AND a.id IN (
        SELECT j.value FROM messages m,json_each(m.attachments) j WHERE m.id IN (SELECT value FROM json_each(?)))",
        params![cid,serde_json::to_string(&ids)?])? {
        c.execute("DELETE FROM attachments WHERE id=?",[s(&att["id"])])?;
        r.remove_after_commit(s(&att["storage_key"]));
    }
    remove_messages(c, &ids)?;
    audit(
        c,
        Some(p.id),
        "message.delete",
        &format!("message:{mid}"),
        json!({"channel":cid,"sender":row["sender_id"],"with_replies":ids.len()-1}),
        r.now,
    )?;
    Ok(json!({"deleted":ids}))
}

fn delete_channel(c: &Connection, p: &Principal, cid: i64, r: &Req) -> Result<Value> {
    if !p.is_admin() {
        return Err(forbidden("only admins can delete channels"));
    }
    let ch = channel_for(c, p, cid, "messages:read")?;
    if ch["kind"] == "dm" {
        return Err(bad_request("direct messages cannot be deleted"));
    }
    let name = s(&ch["name"]);
    if r.q("confirm") != Some(name) {
        return Err(bad_request(format!(
            "to delete it, confirm with the channel's name ('{name}')"
        )));
    }
    let ids: Vec<_> = all(c, "SELECT id FROM messages WHERE channel_id=?", [cid])?
        .iter()
        .map(|m| i(&m["id"]))
        .collect();
    let files = all(
        c,
        "SELECT storage_key FROM attachments WHERE channel_id=?",
        [cid],
    )?;
    remove_messages(c, &ids)?;
    for table in [
        "attachments",
        "channel_doc_versions",
        "channel_members",
        "channel_reads",
    ] {
        c.execute(&format!("DELETE FROM {table} WHERE channel_id=?"), [cid])?;
    }
    for invite in all(
        c,
        "SELECT id,channel_ids FROM invites WHERE channel_ids IS NOT NULL",
        [],
    )? {
        let mut channels: Vec<i64> = serde_json::from_str(s(&invite["channel_ids"]))?;
        channels.retain(|id| *id != cid);
        let value = (!channels.is_empty()).then(|| json!(channels).to_string());
        c.execute(
            "UPDATE invites SET channel_ids=? WHERE id=?",
            params![value, i(&invite["id"])],
        )?;
    }
    c.execute("DELETE FROM channels WHERE id=?", [cid])?;
    for file in &files {
        r.remove_after_commit(s(&file["storage_key"]));
    }
    audit(
        c,
        Some(p.id),
        "channel.delete",
        &format!("channel:{cid}"),
        json!({"name":name,"messages":ids.len(),"files":files.len()}),
        r.now,
    )?;
    Ok(json!({"deleted":name,"messages":ids.len(),"files":files.len()}))
}

fn message_cid(c: &Connection, p: &Principal, mid: i64) -> Result<i64> {
    Ok(i(&readable_message(c, p, mid)?.1["id"]))
}

fn post(c: &Connection, p: &Principal, cid: i64, r: &Req) -> Result<Value> {
    let key = r.header("idempotency-key").unwrap_or_default();
    if !(1..=128).contains(&key.len())
        || !key
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || "_.:-".contains(ch))
    {
        return Err(bad_request(
            "Idempotency-Key header is required and must match ^[A-Za-z0-9_.:-]{1,128}$",
        ));
    }
    size_check(r.raw.len(), MAX_BODY * 2 + 65536)?;
    let (message, created) = post_message(c, p, cid, key, &r.body, r.now)?;
    if created {
        r.status(201);
        if p.is_human()
            && r.body.get("spin_off_from").is_some()
            && (r.body.get("title").is_none() || r.body.get("body").is_none())
        {
            // Drafting is optional. A missing summarizer must not undo the post,
            // and an interrupted draft must not leave a half-created DM or job.
            c.execute_batch("SAVEPOINT spin_draft")?;
            if activity::summaries::request_spin_off(c, p, i(&message["id"]), r.now).is_err() {
                c.execute_batch("ROLLBACK TO spin_draft")?;
            }
            c.execute_batch("RELEASE spin_draft")?;
        }
    } else {
        r.status(200);
        r.set_header("Idempotent-Replayed", "true");
    }
    Ok(message)
}

pub fn dispatch(c: &Connection, p: &Principal, r: &Req, path: &[&str]) -> Result<Option<Value>> {
    let value = match (r.method.as_str(), path) {
        ("GET", ["channels", cid, "messages"]) => read::page(c, p, id(cid)?, r)?,
        ("POST", ["channels", cid, "messages"]) => post(c, p, id(cid)?, r)?,
        ("GET", ["messages", mid]) => read::get(c, p, message_id(mid)?)?,
        ("PATCH", ["channels", cid, "messages", mid]) => edit(c, p, id(cid)?, id(mid)?, r)?,
        ("DELETE", ["channels", cid, "messages", mid]) => {
            delete_message(c, p, id(cid)?, id(mid)?, r)?
        }
        ("DELETE", ["channels", cid]) => delete_channel(c, p, id(cid)?, r)?,
        ("GET", ["channels", cid, "messages", mid, "revisions"]) => {
            read::revisions(c, p, id(cid)?, id(mid)?)?
        }
        ("GET", ["channels", cid, "threads", tid, "spin-offs"]) => {
            read::spin_offs(c, p, id(cid)?, id(tid)?)?
        }
        ("PATCH", ["messages", mid, "spin-off"]) => rename(c, p, message_id(mid)?, r)?,
        ("PUT" | "DELETE", ["channels", cid, "messages", mid, "reactions", emoji]) => {
            react(c, p, Some(id(cid)?), id(mid)?, emoji, r)?
        }
        ("PUT" | "DELETE", ["messages", mid, "reactions", emoji]) => {
            react(c, p, None, message_id(mid)?, emoji, r)?
        }
        ("PUT" | "DELETE", ["channels", cid, "messages", mid, "progress"])
        | ("POST", ["channels", cid, "messages", mid, "progress", "log"]) => {
            progress::update(c, p, r, id(cid)?, id(mid)?)?
        }
        ("PUT" | "DELETE", ["messages", mid, "progress"])
        | ("POST", ["messages", mid, "progress", "log"]) => {
            let mid = message_id(mid)?;
            progress::update(c, p, r, message_cid(c, p, mid)?, mid)?
        }
        ("GET", ["channels", cid, "pins"]) => read::pins(c, p, id(cid)?)?,
        ("PUT" | "DELETE", ["channels", cid, "pins", mid]) => pin(c, p, id(cid)?, id(mid)?, r)?,
        _ => return Ok(None),
    };
    Ok(Some(value))
}

fn message_id(text: &str) -> Result<i64> {
    if text.bytes().all(|b| b.is_ascii_digit()) {
        text.parse().map_err(|_| not_found("no such message"))
    } else {
        id(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_progress_request_can_be_replayed_after_migration() {
        // Oracle generated by msgboard.store.normalize_payload at upstream 5180cfe.
        let payload = json!({
            "body":"다시 실행 😀","reply_to":11,
            "progress":{"current":1e-05,"total":1e16,"eta_seconds":1.0,
                        "log":[{"text":"#1","at":0.001}],"detail":"불러오기 🔥"}
        });
        let (_, digest) = normalize_payload(23, &payload).unwrap();
        assert_eq!(
            digest,
            "d02e38f83ac6eca200bdcafa3696d572a67629d8f8507071c3b9f907c3b78d9e"
        );
    }
    #[test]
    fn heading_title() {
        assert_eq!(thread_title("  ## **#123 in C#**\nhello"), "#123 in C#");
        assert_eq!(thread_title("****"), "Untitled thread");
    }

    #[test]
    fn replay_fingerprint_ignores_order_but_preserves_the_first_post() {
        let (norm, digest) =
            normalize_payload(2, &json!({"body":"안녕 🔥","attachments":["b","a","b"]})).unwrap();
        assert_eq!(norm["attachments"], json!(["b", "a"]));
        let (_, other) =
            normalize_payload(2, &json!({"body":"안녕 🔥","attachments":["a","b"]})).unwrap();
        assert_eq!(digest, other);
        // Compact Python JSON with default ASCII escaping.
        assert_eq!(digest,sha256(br#"{"attachments":["a","b"],"body":"\uc548\ub155 \ud83d\udd25","channel_id":2,"metadata":null,"reply_to":null}"#));
    }
}
