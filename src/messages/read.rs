//! Assemble pages by collecting all visible IDs before joining additional
//! properties. This avoids running a query per message for each property.
use super::*;

pub const MESSAGE_SELECT: &str = "
SELECT m.*, p.external_id AS s_external_id, p.identity_type AS s_identity_type,
       p.display_name AS s_display_name, p.role AS s_role, substr(av.sha256,1,12) AS s_avatar,
       p.pattern_seed AS s_pattern, p.disabled AS s_disabled, p.suspended_at AS s_suspended_at,
       p.joined_via AS s_joined_via, so.child_id AS spin_off_id, so.title AS spin_off_title
FROM messages m JOIN principals p ON p.id=m.sender_id
LEFT JOIN avatars av ON av.principal_id=m.sender_id
LEFT JOIN spin_offs so ON so.child_id=m.id ";

fn parsed(v: &Value, default: Value) -> Value {
    serde_json::from_str(s(v)).unwrap_or(default)
}

pub fn thread_title(body: &str) -> String {
    let mut title = body.trim().split('\n').next().unwrap_or("").trim();
    let heading = title.trim_start_matches('#');
    if (1..=6).contains(&(title.len() - heading.len())) && heading.starts_with(char::is_whitespace)
    {
        title = heading.trim_start();
    }
    if title.len() >= 4 && title.starts_with("**") && title.ends_with("**") {
        title = title[2..title.len() - 2].trim();
    }
    if title.is_empty() {
        "Untitled thread".to_owned()
    } else {
        title.chars().take(160).collect()
    }
}

pub fn message_json(row: &Value) -> Value {
    let mut msg = json!({
        "id":row["id"],"seq":row["seq"],"channel_id":row["channel_id"],
        "sender":{"id":row["sender_id"],"external_id":row["s_external_id"],
                  "identity_type":row["s_identity_type"],"display_name":row["s_display_name"],
                  "avatar":row["s_avatar"],"pattern":row["s_pattern"],"role":row["s_role"],
                  "disabled":truth(&row["s_disabled"]),"suspended":!row["s_suspended_at"].is_null(),
                  "imported":row["s_joined_via"]=="import"},
        "body":row["body"],"reply_to":row["reply_to"],"thread_id":row["thread_id"],
        "attachments":parsed(&row["attachments"],json!([])),"request_id":row["request_id"],
        "created_at":row["created_at"],"edited_at":row["edited_at"],"history":truth(&row["imported"]),
        "imported_from":parsed(&row["import_source"],Value::Null),"pinned":null,"progress":null
    });
    if !row["spin_off_id"].is_null() {
        msg["spin_off_title"] = title_or_body(&row["spin_off_title"], &row["body"]);
    }
    msg
}

fn title_or_body(title: &Value, body: &Value) -> Value {
    if truth(title) {
        title.clone()
    } else {
        json!(thread_title(s(body)))
    }
}

pub(super) fn raw(c: &Connection, mid: i64) -> Result<Value> {
    one(c, &format!("{MESSAGE_SELECT} WHERE m.id=?"), [mid])?
        .ok_or_else(|| not_found("no such message"))
}

pub fn readable_message(c: &Connection, p: &Principal, mid: i64) -> Result<(Value, Value)> {
    let row = raw(c, mid)?;
    let ch = one(
        c,
        "SELECT * FROM channels WHERE id=?",
        [i(&row["channel_id"])],
    )?
    .ok_or_else(|| not_found("no such message"))?;
    if !can_see(c, p, &ch)? {
        return Err(not_found("no such message"));
    }
    Ok((row, ch))
}

// The interpolated IDs are integer SQLite primary keys, never request strings.
fn ids(msgs: &[Value]) -> String {
    msgs.iter()
        .map(|m| i(&m["id"]).to_string())
        .collect::<Vec<_>>()
        .join(",")
}

fn visible(c: &Connection, p: &Principal) -> Result<Option<HashSet<i64>>> {
    if p.role == "guest" {
        people::directory_ids(c, p)
    } else {
        Ok(None)
    }
}

fn person(row: &Value, vis: Option<&HashSet<i64>>) -> Value {
    if row["id"].is_null() {
        return Value::Null;
    }
    let mut result = json!({"id":row["id"], "external_id":row["external_id"],
        "display_name":row["display_name"],"identity_type":row["identity_type"]});
    if vis.is_none_or(|v| v.contains(&i(&row["id"]))) {
        result["disabled"] = json!(truth(&row["disabled"]));
        result["suspended"] = json!(!row["suspended_at"].is_null());
        result["imported"] = json!(row["joined_via"] == "import");
    }
    result
}

pub fn attach_mentions(c: &Connection, p: &Principal, msgs: &mut [Value]) -> Result<()> {
    if msgs.is_empty() {
        return Ok(());
    }
    let vis = visible(c, p)?;
    let mut by_id: HashMap<i64, Vec<Value>> = HashMap::new();
    for row in all(c,&format!("SELECT mm.message_id,p.id,p.external_id,p.display_name,p.identity_type,p.hf_username,
            mm.mentioned_as,p.disabled,p.suspended_at,p.joined_via FROM message_mentions mm JOIN principals p ON p.id=mm.principal_id
            WHERE mm.message_id IN ({}) ORDER BY mm.message_id,p.id",ids(msgs)),[])? {
        let mut who=person(&row,vis.as_ref());
        who["hf_username"]=row["hf_username"].clone();
        who["as"]=row["mentioned_as"].clone();
        by_id.entry(i(&row["message_id"])).or_default().push(who);
    }
    for msg in msgs {
        msg["mentions"] = Value::Array(by_id.remove(&i(&msg["id"])).unwrap_or_default());
    }
    Ok(())
}

pub fn attach_reactions(c: &Connection, p: &Principal, msgs: &mut [Value]) -> Result<()> {
    if msgs.is_empty() {
        return Ok(());
    }
    let vis = visible(c, p)?;
    let mut by_id: HashMap<i64, Vec<Value>> = HashMap::new();
    for row in all(c,&format!("SELECT r.message_id,r.emoji,p.id,p.external_id,p.display_name,p.identity_type,
            p.disabled,p.suspended_at,p.joined_via FROM message_reactions r JOIN principals p ON p.id=r.principal_id
            WHERE r.message_id IN ({}) ORDER BY r.created_at,r.rowid",ids(msgs)),[])? {
        let list=by_id.entry(i(&row["message_id"])).or_default();
        let index=list.iter().position(|a|a["emoji"]==row["emoji"]).unwrap_or_else(||{
            list.push(json!({"emoji":row["emoji"],"count":0,"me":false,"by":[]}));
            list.len()-1
        });
        let reaction=&mut list[index];
        reaction["count"]=json!(i(&reaction["count"])+1);
        if row["id"]==p.id {reaction["me"]=json!(true);}
        reaction["by"].as_array_mut().unwrap().push(person(&row,vis.as_ref()));
    }
    for msg in msgs {
        msg["reactions"] = Value::Array(by_id.remove(&i(&msg["id"])).unwrap_or_default());
    }
    Ok(())
}

pub fn attach_pins(c: &Connection, p: &Principal, msgs: &mut [Value]) -> Result<()> {
    if msgs.is_empty() {
        return Ok(());
    }
    let vis = visible(c, p)?;
    let mut entries = HashMap::new();
    for row in all(c,&format!("SELECT mp.message_id,mp.pinned_at,mp.pinned_by AS id,p.external_id,p.display_name,
            p.identity_type,p.disabled,p.suspended_at,p.joined_via FROM message_pins mp LEFT JOIN principals p ON p.id=mp.pinned_by
            WHERE mp.message_id IN ({})",ids(msgs)),[])? {
        entries.insert(i(&row["message_id"]),json!({"at":row["pinned_at"],"by":person(&row,vis.as_ref())}));
    }
    for msg in &mut *msgs {
        msg["pinned"] = entries.remove(&i(&msg["id"])).unwrap_or(Value::Null);
    }
    attach_progress(c, msgs)
}

fn attach_progress(c: &Connection, msgs: &mut [Value]) -> Result<()> {
    if msgs.is_empty() {
        return Ok(());
    }
    let mut entries = HashMap::new();
    for row in all(
        c,
        &format!(
            "SELECT * FROM message_progress WHERE message_id IN ({})",
            ids(msgs)
        ),
        [],
    )? {
        let mut fields = progress::stored(&row)?;
        for key in ["state", "started_at", "updated_at", "completed_at"] {
            fields[key] = row[key].clone();
        }
        entries.insert(i(&row["message_id"]), fields);
    }
    for msg in msgs {
        msg["progress"] = entries.remove(&i(&msg["id"])).unwrap_or(Value::Null);
    }
    Ok(())
}

fn attach_parents(c: &Connection, p: &Principal, msgs: &mut [Value]) -> Result<()> {
    if !msgs.iter().any(|m| m.get("spin_off_title").is_some()) {
        return Ok(());
    }
    let mut entries = HashMap::new();
    for row in all(c,&format!("SELECT so.child_id,so.parent_id,root.body,origin.title AS parent_title,c.id,c.kind
        FROM spin_offs so JOIN messages m ON m.id=so.parent_id JOIN messages root ON root.id=COALESCE(m.thread_id,m.id)
        LEFT JOIN spin_offs origin ON origin.child_id=root.id JOIN channels c ON c.id=m.channel_id
        WHERE so.child_id IN ({})",ids(msgs)),[])? {
        if can_see(c,p,&row)? {
            entries.insert(i(&row["child_id"]),json!({"id":row["parent_id"],"channel_id":row["id"],
                "title":title_or_body(&row["parent_title"],&row["body"])}));
        }
    }
    for msg in msgs {
        if let Some(parent) = entries.remove(&i(&msg["id"])) {
            msg["spun_off_from"] = parent;
        }
    }
    Ok(())
}

fn attach_thread_summaries(
    c: &Connection,
    viewer: Option<&Principal>,
    msgs: &mut [Value],
) -> Result<()> {
    if msgs.is_empty() {
        return Ok(());
    }
    if let Some(p) = viewer {
        activity::attach_thread_subscriptions(c, p, msgs)?;
        attach_parents(c, p, msgs)?;
    }
    let roots = msgs
        .iter()
        .filter(|m| m["thread_id"].is_null())
        .map(|m| i(&m["id"]).to_string())
        .collect::<Vec<_>>()
        .join(",");
    if roots.is_empty() {
        return Ok(());
    }
    let summaries: HashSet<i64> = all(
        c,
        &format!(
            "SELECT DISTINCT thread_id FROM summary_requests
        WHERE thread_id IN ({roots}) AND scope_key='thread' AND status IN ('ready','pending')"
        ),
        [],
    )?
    .iter()
    .map(|r| i(&r["thread_id"]))
    .collect();
    for msg in &mut *msgs {
        if summaries.contains(&i(&msg["id"])) {
            msg["has_thread_summary"] = json!(true);
        }
    }
    let counts = all(
        c,
        &format!(
            "SELECT thread_id,COUNT(*) AS n,MAX(created_at) AS last FROM messages
        WHERE thread_id IN ({roots}) GROUP BY thread_id"
        ),
        [],
    )?;
    if counts.is_empty() {
        return Ok(());
    }
    let mut participants: HashMap<i64, Vec<Value>> = HashMap::new();
    for row in all(c,&format!("SELECT m.thread_id,p.id,p.external_id,p.display_name,p.identity_type,MAX(m.seq) AS last,
            substr(av.sha256,1,12) AS avatar,p.pattern_seed,p.role,p.disabled,p.suspended_at,p.joined_via
            FROM messages m JOIN principals p ON p.id=m.sender_id LEFT JOIN avatars av ON av.principal_id=p.id
            WHERE m.thread_id IN ({roots}) GROUP BY m.thread_id,p.id ORDER BY last DESC"),[])? {
        let list=participants.entry(i(&row["thread_id"])).or_default();
        if list.len()==5 {continue;}
        let mut who=person(&row,None);
        who["avatar"]=row["avatar"].clone();
        who["pattern"]=row["pattern_seed"].clone();
        who["role"]=row["role"].clone();
        list.push(who);
    }
    let me = match viewer {
        Some(p) => activity::threads_for_me(c, p, msgs)?,
        None => HashMap::new(),
    };
    let mut replies = HashMap::new();
    for row in counts {
        let mid = i(&row["thread_id"]);
        replies.insert(mid,json!({"count":row["n"],"last_at":row["last"],"participants":participants.remove(&mid).unwrap_or_default(),
            "for_me_unread":me.get(&mid).copied().unwrap_or_default()}));
    }
    for msg in msgs {
        if let Some(summary) = replies.remove(&i(&msg["id"])) {
            msg["replies"] = summary;
        }
    }
    Ok(())
}

pub(super) fn attach_post(c: &Connection, p: &Principal, msg: &mut Value) -> Result<()> {
    let msgs = std::slice::from_mut(msg);
    attach_mentions(c, p, msgs)?;
    attach_reactions(c, p, msgs)?;
    attach_progress(c, msgs)?;
    attach_parents(c, p, msgs)
}

fn basic(c: &Connection, p: &Principal, msgs: &mut [Value]) -> Result<()> {
    attach_mentions(c, p, msgs)?;
    attach_reactions(c, p, msgs)?;
    attach_pins(c, p, msgs)
}

pub fn enrich(c: &Connection, p: &Principal, msgs: &mut [Value]) -> Result<()> {
    attach_thread_summaries(c, Some(p), msgs)?;
    basic(c, p, msgs)
}

pub fn enrich_search(c: &Connection, p: &Principal, msgs: &mut [Value]) -> Result<()> {
    attach_thread_summaries(c, None, msgs)?;
    basic(c, p, msgs)
}

pub(super) fn updated(c: &Connection, p: &Principal, mid: i64) -> Result<Value> {
    let mut msg = message_json(&raw(c, mid)?);
    basic(c, p, std::slice::from_mut(&mut msg))?;
    Ok(msg)
}

pub(super) fn get(c: &Connection, p: &Principal, mid: i64) -> Result<Value> {
    let (row, ch) = readable_message(c, p, mid)?;
    let mut msg = message_json(&row);
    let msgs = std::slice::from_mut(&mut msg);
    attach_parents(c, p, msgs)?;
    activity::attach_thread_subscriptions(c, p, msgs)?;
    basic(c, p, msgs)?;
    msg["channel"] = json!({"id":ch["id"],"kind":ch["kind"],"name":ch["name"]});
    if ch["kind"] == "dm" {
        let mut members = vec![];
        for row in all(
            c,
            "SELECT principal_id FROM channel_members WHERE channel_id=? ORDER BY principal_id",
            [i(&ch["id"])],
        )? {
            members.push(people::brief(c, i(&row["principal_id"]))?);
        }
        msg["channel"]["members"] = Value::Array(members);
    }
    Ok(msg)
}

pub(super) fn pins(c: &Connection, p: &Principal, cid: i64) -> Result<Value> {
    channel_for(c, p, cid, "messages:read")?;
    let mut msgs: Vec<_> = all(
        c,
        &format!(
            "{MESSAGE_SELECT} JOIN message_pins mp ON mp.message_id=m.id
        WHERE mp.channel_id=? ORDER BY mp.pinned_at DESC,m.id DESC"
        ),
        [cid],
    )?
    .iter()
    .map(message_json)
    .collect();
    basic(c, p, &mut msgs)?;
    Ok(json!({"pins":msgs,"max":MAX_PINS}))
}

pub(super) fn spin_offs(c: &Connection, p: &Principal, cid: i64, tid: i64) -> Result<Value> {
    channel_for(c, p, cid, "messages:read")?;
    let vis = visible(c, p)?;
    let mut children = vec![];
    for row in all(c,"SELECT so.parent_id,so.child_id,so.title,child.body,child.sender_id,child.created_at,c.id,c.kind
        FROM spin_offs so JOIN messages child ON child.id=so.child_id JOIN channels c ON c.id=child.channel_id
        WHERE so.parent_id IN (SELECT id FROM messages WHERE +channel_id=? AND (id=? OR thread_id=?))
        ORDER BY so.child_id",[cid,tid,tid])? {
        if !can_see(c,p,&row)? {continue;}
        let counts=one(c,"SELECT COUNT(*) AS n,MAX(created_at) AS last FROM messages WHERE thread_id=?",[i(&row["child_id"])])?.unwrap();
        let sid=i(&row["sender_id"]);
        let mut sender=people::brief(c,sid)?;
        if let Some(obj)=sender.as_object_mut().filter(|_|vis.as_ref().is_some_and(|v|!v.contains(&sid))) {
            for key in ["disabled","suspended","imported"] {obj.remove(key);}
        }
        children.push(json!({"id":row["child_id"],"parent_id":row["parent_id"],"channel_id":row["id"],
            "title":title_or_body(&row["title"],&row["body"]),"sender":sender,"reply_count":counts["n"],
            "last_reply_at":counts["last"],"created_at":row["created_at"]}));
    }
    Ok(json!({"spin_offs":children}))
}

pub(super) fn revisions(c: &Connection, p: &Principal, cid: i64, mid: i64) -> Result<Value> {
    channel_for(c, p, cid, "messages:read")?;
    let mut versions = all(
        c,
        "SELECT version,body,written_at,replaced_at FROM message_revisions WHERE message_id=? ORDER BY version",
        [mid],
    )?;
    let mut current=one(c,"SELECT body,COALESCE(edited_at,created_at) AS written_at,NULL AS replaced_at FROM messages WHERE id=? AND channel_id=?",[mid,cid])?
        .ok_or_else(||not_found("no such message in this channel"))?;
    current["version"] = json!(versions.len() + 1);
    versions.push(current);
    Ok(json!({"message_id":mid,"versions":versions}))
}

pub(super) fn page(c: &Connection, p: &Principal, cid: i64, r: &Req) -> Result<Value> {
    let after = r.int("after", 0)?;
    let limit = r.int("limit", 100)?;
    let before = r.q("before").map(|_| r.int("before", 0)).transpose()?;
    let thread = r.q("thread").map(|_| r.int("thread", 0)).transpose()?;
    let edits = r
        .q("edits_after")
        .map(|_| r.int("edits_after", 0))
        .transpose()?;
    let top = r.flag("top_level");
    if !(1..=500).contains(&limit)
        || after < 0
        || before.is_some_and(|n| n < 1)
        || thread.is_some_and(|n| n < 1)
        || edits.is_some_and(|n| n < 0)
        || !(0.0..=30.0).contains(&r.wait)
    {
        return Err(Error::new(
            422,
            "validation_error",
            "invalid page limit, cursor or wait",
        ));
    }
    if (before.is_some() || thread.is_some() || top) && (r.wait > 0.0 || edits.is_some()) {
        return Err(bad_request(
            "wait and edits_after only work with plain `after` reads",
        ));
    }
    let ch = channel_for(c, p, cid, "messages:read")?;
    let mut args = vec![cid];
    let mut query = String::from(MESSAGE_SELECT);
    if let Some(tid) = thread {
        query.push_str(" WHERE +m.channel_id=? AND m.id IN (SELECT ? UNION ALL SELECT id FROM messages WHERE thread_id=?)");
        args.extend([tid, tid]);
    } else {
        query.push_str(" WHERE m.channel_id=?");
    }
    if top {
        query.push_str(" AND m.thread_id IS NULL");
    }
    query.push_str(if before.is_some() {
        " AND m.seq<? ORDER BY m.seq DESC LIMIT ?"
    } else {
        " AND m.seq>? ORDER BY m.seq LIMIT ?"
    });
    args.extend([before.unwrap_or(after), limit + 1]);
    let rows = all(c, &query, params_from_iter(args))?;
    let mut messages = vec![];
    let mut size = 0;
    for row in rows.iter().take(limit as usize) {
        size += s(&row["body"]).len() + 256;
        if !messages.is_empty() && size > 4 * 1024 * 1024 {
            break;
        }
        messages.push(message_json(row));
    }
    if before.is_some() {
        messages.reverse();
    }
    enrich(c, p, &mut messages)?;
    let cursor = messages
        .last()
        .map(|m| i(&m["seq"]))
        .unwrap_or_else(|| before.map_or(after, |n| n - 1));
    let mut out =
        json!({"messages":messages,"next_cursor":cursor,"has_more":messages.len()<rows.len()});
    if let Some(rev) = edits {
        let rows = all(
            c,
            &format!(
                "{MESSAGE_SELECT} WHERE m.channel_id=? AND m.edit_rev>? ORDER BY m.edit_rev LIMIT ?"
            ),
            [cid, rev, limit],
        )?;
        let cursor = if rows.len() == limit as usize {
            i(&rows[rows.len() - 1]["edit_rev"])
        } else {
            i(&ch["edit_rev"])
        };
        let mut edited: Vec<_> = rows.iter().map(message_json).collect();
        enrich(c, p, &mut edited)?;
        out["edits"] = Value::Array(edited);
        out["edit_cursor"] = json!(cursor.max(rev));
    }
    Ok(out)
}
