//! Task cards, stable operation receipts, and durable batched DM notices.
use super::*;
pub(super) static CLIENT_ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new("^[A-Za-z0-9_.:-]{1,128}$").unwrap());
pub(super) fn positive(v: &Value, name: &str) -> Result<i64> {
    v.as_i64()
        .filter(|n| *n > 0)
        .ok_or_else(|| bad_request(format!("{name} must be a positive integer")))
}
fn optional(v: &Value, name: &str) -> Result<Option<i64>> {
    if v.is_null() {
        Ok(None)
    } else {
        positive(v, name).map(Some)
    }
}
fn fields(b: &Value, keys: &[&str]) -> Result<()> {
    if b.as_object()
        .is_none_or(|o| o.keys().any(|k| !keys.contains(&k.as_str())))
    {
        return Err(bad_request(
            "unsupported task fields or invalid request body",
        ));
    }
    Ok(())
}
pub(super) fn text<'a>(
    v: &'a Value,
    name: &str,
    limit: usize,
    empty: bool,
    controls: bool,
) -> Result<&'a str> {
    let t = v
        .as_str()
        .filter(|t| t.chars().count() <= limit && (empty || !t.trim().is_empty()))
        .ok_or_else(|| {
            bad_request(format!(
                "{name} must be {}at most {limit} characters",
                if empty { "" } else { "nonempty and " }
            ))
        })?;
    if controls {
        reject_control_chars(t, name)?
    }
    Ok(t)
}
fn list<'a>(b: &'a Value, name: &str, limit: usize, error: &str) -> Result<&'a [Value]> {
    match b.get(name) {
        None => Ok(&[]),
        Some(v) => v
            .as_array()
            .map(Vec::as_slice)
            .filter(|a| a.len() <= limit)
            .ok_or_else(|| bad_request(error)),
    }
}
fn flag(b: &Value, name: &str, default: bool) -> Result<bool> {
    b.get(name)
        .map(|v| {
            v.as_bool()
                .ok_or_else(|| bad_request(format!("{name} must be a boolean")))
        })
        .unwrap_or(Ok(default))
}
pub(super) fn current(c: &Connection, pid: i64) -> Result<Principal> {
    let row = principal_row(c, pid).map_err(|_| unauthorized("identity is no longer active"))?;
    if truth(&row["disabled"]) {
        return Err(unauthorized("identity is no longer active"));
    }
    let p = principal(c, pid)?;
    if !p.is_human()&&!exists(c,"SELECT 1 FROM principals WHERE id=?1 AND identity_type='user' AND disabled=0 AND
    (role='admin' OR (role='member' AND ?2 NOT IN ('admin','reader')) OR (role='guest' AND ?2='guest'))",params![p.owner_id,p.role])?{return Err(unauthorized("agent no longer has an active human owner"))}
    Ok(p)
}
fn owner(p: &Principal) -> i64 {
    if p.is_human() {
        p.id
    } else {
        p.owner_id.unwrap_or_default()
    }
}
fn sources(c: &Connection, tid: i64) -> Result<Vec<Value>> {
    all(
        c,
        "SELECT * FROM task_sources WHERE item_id=? ORDER BY position",
        [tid],
    )
}
fn can_read(c: &Connection, p: &Principal, cid: i64) -> Result<bool> {
    let Some(ch) = one(c, "SELECT * FROM channels WHERE id=?", [cid])? else {
        return Ok(false);
    };
    can_see(c, p, &ch)
}
fn visible(c: &Connection, p: &Principal, row: &Value) -> Result<bool> {
    if row["owner_id"] != owner(p) {
        return Ok(false);
    }
    if let Some(cid) = row["channel_id"].as_i64() {
        if !can_read(c, p, cid)? {
            return Ok(false);
        }
    } else if !p.is_human() && !row["original_channel_id"].is_null() {
        return Ok(false);
    }
    for src in sources(c, i(&row["id"]))? {
        if let Some(cid) = src["channel_id"].as_i64()
            && !can_read(c, p, cid)?
        {
            return Ok(false);
        }
        if !p.is_human() && (src["message_id"].is_null() || src["channel_id"].is_null()) {
            return Ok(false);
        }
    }
    Ok(true)
}
fn get(c: &Connection, p: &Principal, tid: i64) -> Result<Value> {
    if tid < 1 {
        return Err(bad_request("item id must be a positive integer"));
    }
    if let Some(row) = one(
        c,
        "SELECT * FROM task_items WHERE id=? AND owner_id=?",
        [tid, owner(p)],
    )? && visible(c, p, &row)?
    {
        return Ok(row);
    }
    Err(not_found("task not found"))
}
fn message(c: &Connection, p: &Principal, mid: &Value) -> Result<Value> {
    if let Some(mid) = mid.as_i64()
        && let Some(r) = one(
            c,
            &format!("{} WHERE m.id=?", messages::MESSAGE_SELECT),
            [mid],
        )?
        && can_read(c, p, i(&r["channel_id"]))?
    {
        let mut m = messages::message_json(&r);
        messages::attach_mentions(c, p, std::slice::from_mut(&mut m))?;
        messages::attach_reactions(c, p, std::slice::from_mut(&mut m))?;
        return Ok(m);
    }
    Ok(Value::Null)
}
fn item(c: &Connection, p: &Principal, row: &Value) -> Result<Value> {
    let mut refs = Vec::new();
    for src in sources(c, i(&row["id"]))? {
        let msg = message(c, p, &src["message_id"])?;
        refs.push(json!({"message_id":src["original_message_id"],"channel_id":src["original_channel_id"],"message":msg,"unavailable":msg.is_null()}));
    }
    let ch = one(
        c,
        "SELECT id,name,kind,archived,posting_mode FROM channels WHERE id=?",
        [i(&row["channel_id"])],
    )?
    .unwrap_or_default();
    let cid = &row["original_channel_id"];
    let anchor = &row["original_anchor_id"];
    let aid = i(&row["agent_id"]);
    let unavailable = if cid.is_null() {
        !current(c, aid)
            .is_ok_and(|a| !a.is_human() && a.owner_id == row["owner_id"].as_i64() && a.may_post())
    } else {
        ch.is_null() || (!anchor.is_null() && row["anchor_id"].is_null()) || !can_post(c, p, &ch)?
    };
    let mut v = json!({"key":row["item_key"],"agent":brief(c,aid)?,"channel_id":cid,"anchor_id":anchor,
        "channel":ch,"sources":refs,"options":serde_json::from_str::<Value>(s(&row["options"]))?,
        "blocks":serde_json::from_str::<Value>(s(&row["blocks"]))?,"multiple":truth(&row["multiple"]),
        "unread":row["state"]=="open"&&!truth(&row["seen"]),"answer":message(c,p,&row["answer_id"])?,
        "answer_message_id":row["original_answer_id"],"destination_unavailable":unavailable,
        "destination":{"kind":if !anchor.is_null(){"thread"}else if !cid.is_null(){"channel"}else{"dm"},"channel_id":cid,"anchor_id":anchor,"agent_id":aid}});
    for k in [
        "id",
        "title",
        "description",
        "version",
        "state",
        "closed_reason",
        "closed_at",
        "created_at",
        "updated_at",
        "rank",
    ] {
        v[k] = row[k].clone()
    }
    Ok(v)
}
fn order(c: &Connection, p: &Principal) -> Result<i64> {
    scalar(
        c,
        "SELECT coalesce((SELECT version FROM task_orders WHERE owner_id=?),0)",
        [owner(p)],
    )
}
fn bump(c: &Connection, p: &Principal) -> Result<()> {
    c.execute("INSERT INTO task_orders(owner_id,version) VALUES(?,1) ON CONFLICT(owner_id) DO UPDATE SET version=version+1",[owner(p)])?;
    Ok(())
}
fn listing(c: &Connection, p: &Principal, archive: bool, sort: &str, dir: &str) -> Result<Value> {
    if !matches!(sort, "manual" | "latest" | "channel" | "agent") || !matches!(dir, "asc" | "desc")
    {
        return Err(bad_request(
            "sort must be manual/latest/channel/agent; direction must be asc/desc",
        ));
    }
    let (mut items, mut open, mut closed) = (Vec::new(), 0, 0);
    for row in all(
        c,
        "SELECT * FROM task_items WHERE owner_id=? ORDER BY rank,id",
        [owner(p)],
    )? {
        if !visible(c, p, &row)? {
            continue;
        }
        if row["state"] == "open" {
            open += 1
        } else {
            closed += 1;
            if !archive {
                continue;
            }
        }
        items.push(item(c, p, &row)?)
    }
    match sort {
        "latest" => items.sort_by(|a, b| {
            f(&a["created_at"])
                .total_cmp(&f(&b["created_at"]))
                .then(i(&a["id"]).cmp(&i(&b["id"])))
        }),
        "channel" => items.sort_by_key(|a| s(&a["channel"]["name"]).to_lowercase()),
        "agent" => items.sort_by_key(|a| {
            a["agent"]["display_name"]
                .as_str()
                .unwrap_or(s(&a["agent"]["external_id"]))
                .to_owned()
        }),
        _ => {}
    }
    if dir == "desc" {
        items.reverse()
    }
    Ok(json!({"items":items,"counts":{"open":open,"archived":closed},"order_version":order(c,p)?}))
}
fn unread(c: &Connection, p: &Principal) -> Result<Value> {
    let (mut unread, mut open) = (0, 0);
    for row in all(
        c,
        "SELECT * FROM task_items WHERE owner_id=? AND state='open'",
        [owner(p)],
    )? {
        if visible(c, p, &row)? {
            open += 1;
            unread += i32::from(!truth(&row["seen"]))
        }
    }
    Ok(json!({"open":open,"unread":unread}))
}
fn read(c: &Connection, p: &Principal, b: &Value) -> Result<Value> {
    if !p.is_human() {
        return Err(forbidden("only the human can mark tasks read"));
    }
    fields(b, &["ids"])?;
    let mut keys = HashSet::new();
    for n in b["ids"]
        .as_array()
        .filter(|a| a.len() <= 200)
        .ok_or_else(|| bad_request("ids must be at most 200 task IDs"))?
    {
        let tid = positive(n, "task id")?;
        get(c, p, tid)?;
        keys.insert(tid);
    }
    if !keys.is_empty() {
        c.execute(
            &format!(
                "UPDATE task_items SET seen=1 WHERE owner_id=? AND id IN ({})",
                ids(keys)
            ),
            [p.id],
        )?;
    }
    unread(c, p)
}
fn notice(c: &Connection, p: &Principal, now: f64) -> Result<()> {
    c.execute("INSERT INTO task_notices(owner_id,agent_id,due_at,updated_at) VALUES(?,?,?,?)
        ON CONFLICT(owner_id,agent_id) WHERE state='pending' DO UPDATE SET changes=changes+1,updated_at=excluded.updated_at",params![owner(p),p.id,now+5.,now])?;
    Ok(())
}
fn put(c: &Connection, p: &Principal, key: &str, b: &Value, now: f64) -> Result<Value> {
    if !matches!(p.identity_type.as_str(), "agent" | "system") {
        return Err(forbidden("only your own agents can add tasks"));
    }
    if !CLIENT_ID.is_match(key) {
        return Err(bad_request("task key must be a valid client ID"));
    }
    fields(
        b,
        &[
            "title",
            "description",
            "blocks",
            "channel_id",
            "anchor_id",
            "sources",
            "options",
            "multiple",
            "base_version",
            "notify",
        ],
    )?;
    let base = b
        .get("base_version")
        .map(|v| positive(v, "base_version"))
        .transpose()?;
    let notify = flag(b, "notify", true)?;
    let control = p.identity_type == "agent";
    let title = text(&b["title"], "title", 240, false, control)?;
    let desc = b
        .get("description")
        .map(|v| text(v, "description", 16000, true, control))
        .transpose()?
        .unwrap_or("");
    let mut cid = optional(&b["channel_id"], "channel_id")?;
    let anchor = optional(&b["anchor_id"], "anchor_id")?;
    let human = current(c, owner(p))?;
    if let Some(a) = anchor {
        let actual = c
            .query_row("SELECT channel_id FROM messages WHERE id=?", [a], |r| {
                r.get::<_, i64>(0)
            })
            .optional()?
            .ok_or_else(|| bad_request("anchor_id must reference an existing message"))?;
        if cid.is_some_and(|n| n != actual) {
            return Err(bad_request("anchor_id must belong to channel_id"));
        }
        cid = Some(actual);
    }
    let check = |channel| -> Result<()> {
        channel_for(c, p, channel, "messages:read")?;
        channel_for(c, &human, channel, "messages:read")?;
        Ok(())
    };
    if let Some(ch) = cid {
        check(ch)?
    }
    let mut mids = Vec::new();
    for src in list(b, "sources", 20, "sources must be at most 20 message IDs")? {
        let mid = positive(src, "source message id")?;
        if !mids.contains(&mid) {
            mids.push(mid)
        }
    }
    let blocks = list(
        b,
        "blocks",
        40,
        "blocks must be a list of at most 40 text or quote blocks",
    )?;
    let mut chars = desc.chars().count();
    for block in blocks {
        match s(&block["type"]) {
            "text" => {
                fields(block, &["type", "text"])?;
                chars += text(&block["text"], "block text", 16000, true, control)?
                    .chars()
                    .count()
            }
            "quote" => {
                fields(block, &["type", "message_id"])?;
                let mid = positive(&block["message_id"], "quote message_id")?;
                if !mids.contains(&mid) {
                    mids.push(mid)
                }
            }
            _ => return Err(bad_request("block type must be text or quote")),
        }
    }
    if chars > 16000 {
        return Err(bad_request(
            "description and text blocks together must be at most 16000 characters",
        ));
    }
    if mids.len() > 20 {
        return Err(bad_request(
            "sources and quotes must reference at most 20 unique messages",
        ));
    }
    let mut refs = Vec::new();
    for mid in &mids {
        let channel = c
            .query_row("SELECT channel_id FROM messages WHERE id=?", [mid], |r| {
                r.get::<_, i64>(0)
            })
            .optional()?
            .ok_or_else(|| bad_request("sources must reference existing messages"))?;
        check(channel)?;
        refs.push((*mid, channel));
    }
    let options = list(b, "options", 20, "options must be at most 20 choices")?;
    let mut seen = HashSet::new();
    for option in options {
        fields(option, &["id", "label"])?;
        let k = s(&option["id"]);
        if !CLIENT_ID.is_match(k) || !seen.insert(k) {
            return Err(bad_request("options need unique valid string IDs"));
        }
        text(&option["label"], "option label", 8000, false, control)?;
    }
    let multiple = flag(b, "multiple", false)?;
    let mut content = json!({"title":title,"description":desc,"channel_id":cid,"anchor_id":anchor,"sources":mids,"options":options,"multiple":multiple});
    if !blocks.is_empty() {
        content["blocks"] = json!(blocks)
    }
    let hash = sha256(&serde_json::to_vec(&content)?);
    let opts = serde_json::to_string(options)?;
    let blocks = serde_json::to_string(blocks)?;
    let tid = if let Some(row) = one(
        c,
        "SELECT * FROM task_items WHERE owner_id=? AND agent_id=? AND item_key=?",
        params![human.id, p.id, key],
    )? {
        let tid = i(&row["id"]);
        get(c, p, tid)?;
        if row["content_hash"] == hash {
            return item(c, p, &row);
        }
        if base.ok_or_else(|| bad_request("base_version must be a positive integer"))?
            != row["version"]
        {
            return Err(conflict(
                "task_version_conflict",
                "task changed; reload before updating",
            ));
        }
        c.execute("UPDATE task_items SET title=?1,description=?2,channel_id=?3,original_channel_id=?3,anchor_id=?4,original_anchor_id=?4,
                options=?5,multiple=?6,content_hash=?7,blocks=?8,version=version+1,updated_at=?9 WHERE id=?10",params![title,desc,cid,anchor,opts,multiple,hash,blocks,now,tid])?;
        c.execute("DELETE FROM task_sources WHERE item_id=?", [tid])?;
        tid
    } else {
        if base.is_some() {
            return Err(conflict(
                "task_version_conflict",
                "task does not exist; omit base_version to create",
            ));
        }
        c.execute("INSERT INTO task_items(owner_id,agent_id,item_key,title,description,channel_id,original_channel_id,anchor_id,
            original_anchor_id,options,multiple,content_hash,blocks,created_at,updated_at,rank)
            VALUES(?1,?2,?3,?4,?5,?6,?6,?7,?7,?8,?9,?10,?11,?12,?12,(SELECT coalesce(max(rank),0)+1 FROM task_items WHERE owner_id=?1))",
            params![human.id,p.id,key,title,desc,cid,anchor,opts,multiple,hash,blocks,now])?;
        let tid = c.last_insert_rowid();
        bump(c, p)?;
        tid
    };
    for (pos, (mid, channel)) in refs.into_iter().enumerate() {
        c.execute("INSERT INTO task_sources(item_id,position,message_id,original_message_id,channel_id,original_channel_id) VALUES(?1,?2,?3,?3,?4,?4)",params![tid,pos,mid,channel])?;
    }
    if notify {
        notice(c, p, now)?
    }
    audit(
        c,
        Some(p.id),
        "task.put",
        &format!("task:{tid}"),
        json!({"key":key}),
        now,
    )?;
    item(c, p, &get(c, p, tid)?)
}

fn answer(
    c: &Connection,
    p: &Principal,
    row: &Value,
    b: &Value,
    key: &str,
    now: f64,
) -> Result<Value> {
    let body = b
        .get("body")
        .map(|v| text(v, "body", 65536, true, false))
        .transpose()?
        .unwrap_or("");
    let err = "option_ids must be a list of distinct option IDs";
    let selected = list(b, "option_ids", 20, err)?;
    let mut seen = HashSet::new();
    if !selected
        .iter()
        .all(|v| v.as_str().is_some_and(|n| seen.insert(n)))
    {
        return Err(bad_request(err));
    }
    let options: Vec<Value> = serde_json::from_str(s(&row["options"]))?;
    let mut parts: Vec<_> = selected
        .iter()
        .filter_map(|v| {
            options
                .iter()
                .find(|o| o["id"] == *v)
                .map(|o| s(&o["label"]))
        })
        .collect();
    if parts.len() != selected.len() || (!truth(&row["multiple"]) && parts.len() > 1) {
        return Err(bad_request(
            "unknown option or multiple selections are not allowed",
        ));
    }
    if !body.is_empty() {
        parts.push(body)
    }
    let content = parts.join("\n");
    if content.trim().is_empty() {
        return Err(bad_request("choose an answer or write a message"));
    }
    let cid = if !row["original_channel_id"].is_null() {
        if row["channel_id"].is_null()
            || (!row["original_anchor_id"].is_null() && row["anchor_id"].is_null())
        {
            return Err(conflict(
                "task_destination_unavailable",
                "the specified destination was deleted",
            ));
        }
        i(&row["channel_id"])
    } else {
        let a = current(c, i(&row["agent_id"])).map_err(|_| {
            conflict(
                "task_destination_unavailable",
                "the proposing agent is no longer active",
            )
        })?;
        if a.is_human() || a.owner_id != Some(p.id) || !a.may_post() {
            return Err(conflict(
                "task_destination_unavailable",
                "the proposing agent is no longer available to you",
            ));
        }
        i(&people::open_dm(c, p, a.id, now)?["id"])
    };
    let (msg, _) = messages::post_message(
        c,
        p,
        cid,
        &format!("#queue-answer:{}:{key}", p.id),
        &json!({"body":content,"reply_to":row["anchor_id"]}),
        now,
    )?;
    c.execute(
        "UPDATE task_items SET answer_id=?1,original_answer_id=?1 WHERE id=?2",
        [i(&msg["id"]), i(&row["id"])],
    )?;
    message(c, p, &msg["id"])
}
fn action(c: &Connection, p: &Principal, tid: i64, r: &Req) -> Result<Value> {
    let key = r
        .header("idempotency-key")
        .filter(|k| CLIENT_ID.is_match(k))
        .ok_or_else(|| {
            bad_request(
                "Idempotency-Key header is required and must match ^[A-Za-z0-9_.:-]{1,128}$",
            )
        })?;
    let b = &r.body;
    fields(b, &["action", "version", "body", "option_ids", "notify"])?;
    let kind = s(&b["action"]);
    let reason = match kind {
        "answer" => Some("answered"),
        "done" => Some("done"),
        "dismiss" => Some("dismissed"),
        "restore" => None,
        _ => return Err(bad_request("action must be answer/done/dismiss/restore")),
    };
    let version = positive(&b["version"], "version")?;
    if kind == "answer" && !p.is_human() {
        return Err(forbidden("only the human owner can answer a task"));
    }
    if kind != "answer" && (b.get("body").is_some() || b.get("option_ids").is_some()) {
        return Err(bad_request("body and option_ids are only valid for answer"));
    }
    if kind == "answer" && b.get("notify").is_some() {
        return Err(bad_request("notify is not valid for answer"));
    }
    let notify = flag(b, "notify", true)?;
    let mut payload = b.clone();
    if notify {
        payload.as_object_mut().unwrap().remove("notify");
    }
    let hash = sha256(&serde_json::to_vec(
        &json!({"item_id":tid,"payload":payload}),
    )?);
    if let Some(prior) = one(
        c,
        "SELECT * FROM task_receipts WHERE actor_id=? AND request_key=?",
        params![p.id, key],
    )? {
        if prior["payload_hash"] != hash {
            return Err(conflict(
                "idempotency_conflict",
                "this key was already used with different content",
            ));
        }
        let receipt: Value = serde_json::from_str(s(&prior["result"]))?;
        let mut card = item(c, p, &get(c, p, tid)?)?;
        for k in ["version", "state", "closed_reason", "closed_at"] {
            card[k] = receipt[k].clone()
        }
        let msg = message(c, p, &receipt["message_id"])?;
        if kind == "answer" {
            card["answer"] = msg.clone();
            card["answer_message_id"] = receipt["message_id"].clone()
        }
        r.set_header("Idempotent-Replayed", "true");
        return Ok(json!({"item":card,"message":msg}));
    }
    let row = get(c, p, tid)?;
    if row["version"] != version {
        return Err(conflict(
            "task_version_conflict",
            "task changed; reload before acting",
        ));
    }
    if kind == "restore" {
        if row["state"] != "closed" {
            return Err(conflict("task_state_conflict", "task is already open"));
        }
    } else if row["state"] != "open" {
        return Err(conflict("task_closed", "task is already closed"));
    }
    let msg = if kind == "answer" {
        answer(c, p, &row, b, key, r.now)?
    } else {
        Value::Null
    };
    let state = if kind == "restore" { "open" } else { "closed" };
    let closed = reason.map(|_| r.now);
    c.execute("UPDATE task_items SET state=?,closed_reason=?,closed_at=?,version=version+1,updated_at=?,seen=1 WHERE id=?",params![state,reason,closed,r.now,tid])?;
    let receipt = json!({"action":kind,"version":version+1,"state":state,"closed_reason":reason,"closed_at":closed,"message_id":msg["id"]});
    c.execute("INSERT INTO task_receipts(actor_id,request_key,item_id,payload_hash,result,created_at) VALUES(?,?,?,?,?,?)",params![p.id,key,tid,hash,receipt.to_string(),r.now])?;
    audit(
        c,
        Some(p.id),
        &format!("task.{kind}"),
        &format!("task:{tid}"),
        json!({"message_id":msg["id"]}),
        r.now,
    )?;
    if !p.is_human() && notify {
        notice(c, p, r.now)?
    }
    Ok(json!({"item":item(c,p,&get(c,p,tid)?)?,"message":msg}))
}
fn move_item(c: &Connection, p: &Principal, tid: i64, b: &Value, now: f64) -> Result<Value> {
    get(c, p, tid)?;
    fields(b, &["order_version", "before_id", "after_id"])?;
    let version = b["order_version"]
        .as_i64()
        .filter(|v| *v >= 0)
        .ok_or_else(|| bad_request("order_version must be a nonnegative integer"))?;
    if version != order(c, p)? {
        return Err(conflict(
            "task_order_conflict",
            "task order changed; reload before moving",
        ));
    }
    let before = optional(&b["before_id"], "before_id")?;
    let after = optional(&b["after_id"], "after_id")?;
    if before.is_some() && after.is_some() {
        return Err(bad_request("specify only before_id or after_id"));
    }
    let old: Vec<_> = all(
        c,
        "SELECT id FROM task_items WHERE owner_id=? ORDER BY rank,id",
        [owner(p)],
    )?
    .iter()
    .map(|r| i(&r["id"]))
    .collect();
    let mut ids: Vec<_> = old.iter().copied().filter(|x| *x != tid).collect();
    let index = if let Some(n) = before.or(after) {
        if n == tid {
            return Err(bad_request("an item cannot be its own neighbor"));
        }
        get(c, p, n)?;
        ids.iter()
            .position(|x| *x == n)
            .ok_or_else(|| not_found("task not found"))?
            + usize::from(after.is_some())
    } else {
        ids.len()
    };
    ids.insert(index, tid);
    if ids != old {
        for (pos, id) in ids.into_iter().enumerate() {
            c.execute(
                "UPDATE task_items SET rank=? WHERE id=?",
                params![pos + 1, id],
            )?;
        }
        bump(c, p)?;
        audit(
            c,
            Some(p.id),
            "task.move",
            &format!("task:{tid}"),
            json!({"before_id":before,"after_id":after}),
            now,
        )?;
    }
    listing(c, p, true, "manual", "asc")
}
pub fn deliver_notice(c: &Connection, now: f64) -> Result<Option<Value>> {
    let Some(row) = one(
        c,
        "SELECT * FROM task_notices WHERE state='pending' AND due_at<=? ORDER BY due_at,id LIMIT 1",
        [now],
    )?
    else {
        return Ok(None);
    };
    let nid = i(&row["id"]);
    c.execute_batch("SAVEPOINT task_notice_delivery")?;
    let deliver = || -> Result<Option<Value>> {
        let a = current(c, i(&row["agent_id"]))?;
        let human = current(c, i(&row["owner_id"]))?;
        if a.is_human() || !human.is_human() || a.owner_id != Some(human.id) || !a.may_post() {
            return Err(forbidden("task notice is no longer authorized"));
        }
        let cid = i(&people::open_dm(c, &a, human.id, now)?["id"]);
        let n = i(&row["changes"]);
        let body = format!(
            "I updated your tasks ({n} change{}). [Open Tasks](#tasks)",
            if n == 1 { "" } else { "s" }
        );
        let (msg, new) = messages::post_message(
            c,
            &a,
            cid,
            &format!("#queue-notice:{nid}"),
            &json!({"body":body}),
            now,
        )?;
        c.execute(
            "UPDATE task_notices SET state='sent',message_id=? WHERE id=?",
            [i(&msg["id"]), nid],
        )?;
        Ok(new.then_some(msg))
    };
    match deliver() {
        Ok(msg) => {
            c.execute_batch("RELEASE task_notice_delivery")?;
            Ok(msg)
        }
        Err(err) => {
            c.execute_batch("ROLLBACK TO task_notice_delivery; RELEASE task_notice_delivery")?;
            if err.code == "channel_archived" {
                c.execute(
                    "UPDATE task_notices SET due_at=? WHERE id=?",
                    params![now + 5., nid],
                )?;
            } else if matches!(err.status, 401 | 403 | 404) {
                c.execute(
                    "UPDATE task_notices SET state='suppressed' WHERE id=?",
                    [nid],
                )?;
            } else {
                return Err(err);
            }
            Ok(None)
        }
    }
}
pub(super) fn dispatch(
    c: &Connection,
    p: &Principal,
    r: &Req,
    path: &[&str],
) -> Result<Option<Value>> {
    if r.method != "GET" && !p.is_human() && !p.may_post() {
        return Err(forbidden("read-only agents cannot change tasks"));
    }
    let v = match (r.method.as_str(), path) {
        ("GET", []) => listing(
            c,
            p,
            r.flag("archived"),
            r.q("sort").unwrap_or("manual"),
            r.q("direction").unwrap_or("asc"),
        )?,
        ("GET", ["items", tid]) => item(c, p, &get(c, p, id(tid)?)?)?,
        ("GET", ["unread"]) => unread(c, p)?,
        ("POST", ["read"]) => read(c, p, &r.body)?,
        ("PUT", ["items", "by-key", key]) => put(c, p, key, &r.body, r.now)?,
        ("POST", ["items", tid, "actions"]) => action(c, p, id(tid)?, r)?,
        ("POST", ["items", tid, "move"]) => move_item(c, p, id(tid)?, &r.body, r.now)?,
        _ => return Ok(None),
    };
    Ok(Some(v))
}
