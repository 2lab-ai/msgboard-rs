//! Channel creation, permissions and explicit memberships. DM agents are
//! additional participants, never the two permanent members of the DM.
use super::*;

fn row(c: &Connection, cid: i64) -> Result<Value> {
    one(c, "SELECT * FROM channels WHERE id=?", [cid])?
        .ok_or_else(|| not_found("channel not found"))
}
pub fn channel_json(c: &Connection, row: &Value) -> Result<Value> {
    let mut out = subset(
        row,
        &[
            "id",
            "name",
            "kind",
            "description",
            "edit_rev",
            "doc_version",
            "created_at",
        ],
    );
    out["archived"] = json!(truth(&row["archived"]));
    out["last_seq"] = json!(i(&row["next_seq"]) - 1);
    if row["kind"] == "public" {
        out["posting_mode"] = row["posting_mode"].clone();
    }
    if row["kind"] == "dm" {
        out["members"] = json!(
            all(
                c,
                "SELECT principal_id FROM channel_members WHERE channel_id=? ORDER BY principal_id",
                [i(&row["id"])]
            )?
            .iter()
            .map(|r| brief(c, i(&r["principal_id"])))
            .collect::<Result<Vec<_>>>()?
        );
    }
    Ok(out)
}

fn list(c: &Connection, p: &Principal, name: Option<&str>) -> Result<Value> {
    let visible = visible_channel_ids(c, p)?.map(|a| a.into_iter().collect::<HashSet<_>>());
    let rows: Vec<_> = all(
        c,
        "SELECT * FROM channels WHERE (?1 IS NULL OR name=?1) ORDER BY kind='dm',id",
        [name],
    )?
    .into_iter()
    .filter(|r| {
        visible
            .as_ref()
            .is_none_or(|ids| ids.contains(&i(&r["id"])))
    })
    .collect();
    if rows.is_empty() {
        return Ok(json!({"channels":[]}));
    }
    let mut counts = activity::channel_unread_counts(c, p, &rows)?;
    let mine = all(
        c,
        "SELECT channel_id FROM channel_members WHERE principal_id=?",
        [p.id],
    )?
    .iter()
    .map(|row| i(&row["channel_id"]))
    .collect::<HashSet<_>>();
    let prefs = get_prefs(c, p.id)?;
    let mut out = vec![];
    for r in rows {
        let cid = i(&r["id"]);
        let mut item = channel_json(c, &r)?;
        let member = mine.contains(&cid);
        item["member"] =
            json!(member || (r["kind"] == "dm" && !p.is_human() && is_dm_agent(c, cid, p.id)?));
        if r["kind"] == "dm" && member {
            item["hidden"] = json!(
                prefs["hidden_dms"]
                    .as_array()
                    .is_some_and(|a| a.contains(&r["id"]))
            );
        }
        merge(
            &mut item,
            counts
                .remove(&cid)
                .unwrap_or_else(|| json!({"last_read":0,"unread":0,"for_me":0,"threads_for_me":0})),
        );
        out.push(item);
    }
    Ok(json!({"channels":out}))
}
fn valid_mode(mode: &str) -> Result<()> {
    if !matches!(mode, "normal" | "human_only" | "admin_only" | "agent_only") {
        return Err(bad_request(
            "posting_mode must be one of: normal, human_only, admin_only, agent_only",
        ));
    }
    Ok(())
}
fn name(v: &Value) -> Result<&str> {
    let t = s(v);
    if !handle_ok(t, false) || t.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(bad_request("name must match ^[a-z0-9][a-z0-9_.-]{0,63}$"));
    }
    Ok(t)
}
fn description(v: &Value) -> Result<Option<&str>> {
    if !v.is_null() && (!v.is_string() || s(v).chars().count() > 1024) {
        return Err(bad_request(
            "description must be a string of at most 1024 characters",
        ));
    }
    Ok(v.as_str())
}
fn taken() -> Error {
    conflict("channel_exists", "a channel with this name already exists")
}
fn public_only() -> Error {
    bad_request("posting modes are only available for public channels")
}
fn log(
    c: &Connection,
    p: &Principal,
    cid: i64,
    action: &str,
    detail: Value,
    ts: f64,
) -> Result<()> {
    audit(c, Some(p.id), action, &format!("channel:{cid}"), detail, ts)
}
fn create(c: &Connection, p: &Principal, r: &Req, b: &Value) -> Result<Value> {
    if !p.may_create_channels() {
        return Err(forbidden("not allowed to create channels"));
    }
    let name = name(&b["name"])?;
    let desc = description(&b["description"])?;
    let private = b
        .get("private")
        .map(|v| required_bool(v, "private"))
        .transpose()?
        .unwrap_or(false);
    let mode = b.get("posting_mode").map(s).unwrap_or("normal");
    valid_mode(mode)?;
    if private && mode != "normal" {
        return Err(public_only());
    }
    if private && !truth(&get_settings(c)?["allow_private_channels"]) {
        return Err(forbidden("private channels are switched off on this board"));
    }
    let kind = if private { "private" } else { "public" };
    if let Some(existing) = one(c, "SELECT * FROM channels WHERE name=?", [name])? {
        if existing["created_by"] == p.id && existing["kind"] == kind {
            return channel_json(c, &existing);
        }
        return Err(taken());
    }
    c.execute("INSERT INTO channels(name,description,created_by,created_at,kind,posting_mode) VALUES (?,?,?,?,?,?)",
        params![name,desc,p.id,r.now,kind,mode])?;
    let cid = c.last_insert_rowid();
    c.execute(
        "INSERT INTO channel_members(channel_id,principal_id,added_by,added_at) VALUES (?,?,?,?)",
        params![cid, p.id, p.id, r.now],
    )?;
    if let Some(owner) = p.owner_id.filter(|id| *id != p.id) {
        c.execute("INSERT OR IGNORE INTO channel_members(channel_id,principal_id,added_by,added_at) SELECT ?,id,?,? FROM principals WHERE id=? AND disabled=0",
           params![cid,p.id,r.now,owner])?;
    }
    if name == "general" && !private {
        invites::join_general(c, r.now, None, Some(cid))?;
    }
    log(
        c,
        p,
        cid,
        "channel.create",
        json!({"name":name,"private":private,"posting_mode":mode}),
        r.now,
    )?;
    r.status(201);
    channel_json(c, &row(c, cid)?)
}
fn can_manage(p: &Principal, ch: &Value) -> bool {
    p.is_admin() || (ch["created_by"] == p.id && p.may_post())
}
fn archive(c: &Connection, p: &Principal, cid: i64, ts: f64) -> Result<Value> {
    if !can_manage(p, &row(c, cid)?) {
        return Err(forbidden(
            "only admins and the channel's creator can archive it",
        ));
    }
    c.execute("UPDATE channels SET archived=1 WHERE id=?", [cid])?;
    log(c, p, cid, "channel.archive", json!({}), ts)?;
    channel_json(c, &row(c, cid)?)
}
fn person_entries(
    c: &Connection,
    mut rows: Vec<Value>,
    key: &str,
    vis: Visibility,
) -> Result<Vec<Value>> {
    for entry in &mut rows {
        let person = summary(c, i(&entry[key]), vis)?;
        without(entry, key);
        merge(entry, person);
    }
    Ok(rows)
}
fn info(c: &Connection, p: &Principal, cid: i64, presence: bool) -> Result<Value> {
    let ch = channel_for(c, p, cid, "messages:read")?;
    let mut out = channel_json(c, &ch)?;
    let vis = directory_ids(c, p)?;
    let stats=one(c,"SELECT COUNT(DISTINCT thread_id) AS threads,MAX(created_at) AS last_message_at,
        (SELECT COUNT(*) FROM attachments WHERE channel_id=?1 AND published=1) AS files FROM messages WHERE channel_id=?1",[cid])?.unwrap_or_default();
    merge(&mut out, stats);
    out["created_by"] = summary(c, i(&ch["created_by"]), vis.as_ref())?;
    out["messages"] = out["last_seq"].clone();
    out["audience"] = json!(if ch["kind"] == "public" {
        "everyone"
    } else {
        "members"
    });
    let mut members = person_entries(
        c,
        all(
            c,
            "SELECT principal_id,added_at FROM channel_members WHERE channel_id=? ORDER BY added_at",
            [cid],
        )?,
        "principal_id",
        vis.as_ref(),
    )?;
    let mut posters=person_entries(c,all(c,"SELECT sender_id,COUNT(*) AS messages, MAX(created_at) AS last_at FROM messages WHERE channel_id=?
        GROUP BY sender_id ORDER BY COUNT(*) DESC LIMIT 50",[cid])?,"sender_id",vis.as_ref())?;
    if presence {
        attach_presence(c, p, &mut members)?;
        attach_presence(c, p, &mut posters)?;
    }
    out["members"] = json!(members);
    out["posters"] = json!(posters);
    let dm = ch["kind"] == "dm";
    out["can_edit"] = json!(!dm && can_manage(p, &ch));
    out["can_archive"] = out["can_edit"].clone();
    out["can_delete"] = json!(!dm && p.is_admin());
    if dm {
        let humans = dm_human_pair(c, cid)?;
        out["dm_agents"] = json!(person_entries(
            c,
            dm_agent_rows(c, cid)?,
            "agent_id",
            vis.as_ref()
        )?);
        out["can_add_dm_agents"] =
            json!(humans.contains(&p.id) && p.may_post() && !truth(&ch["archived"]));
        out["can_manage_dm_agents"] = json!(
            !humans.is_empty()
                && (p.is_admin() || humans.contains(&p.id))
                && !truth(&ch["archived"])
        );
    }
    Ok(out)
}
fn update(c: &Connection, p: &Principal, cid: i64, b: &Value, ts: f64) -> Result<Value> {
    let ch = channel_for(c, p, cid, "messages:read")?;
    if !truth(b) || !known(b, &["name", "description", "archived", "posting_mode"]) {
        return Err(bad_request(
            "supported fields: name, description, archived, posting_mode",
        ));
    }
    if ch["kind"] == "dm" {
        if b.get("posting_mode").is_some() {
            return Err(public_only());
        }
        return Err(bad_request("direct messages cannot be renamed or archived"));
    }
    let manage = can_manage(p, &ch);
    if !manage && (b.get("name").is_some() || b.get("description").is_some()) {
        return Err(forbidden(
            "only admins and the channel's creator can rename it",
        ));
    }
    if !manage && b.get("archived").is_some() {
        return Err(forbidden(
            "only admins and the channel's creator can archive it",
        ));
    }
    if let Some(v) = b.get("posting_mode") {
        if ch["kind"] != "public" {
            return Err(public_only());
        }
        if !manage {
            return Err(forbidden(
                "only admins and the channel's creator can change its posting mode",
            ));
        }
        valid_mode(s(v))?;
        c.execute(
            "UPDATE channels SET posting_mode=? WHERE id=?",
            params![s(v), cid],
        )?;
    }
    if let Some(v) = b.get("name") {
        let name = name(v)?;
        if exists(
            c,
            "SELECT id FROM channels WHERE name=? AND id!=?",
            params![name, cid],
        )? {
            return Err(taken());
        }
        c.execute("UPDATE channels SET name=? WHERE id=?", params![name, cid])?;
    }
    if let Some(v) = b.get("description") {
        let desc = description(v)?.map(str::trim).filter(|t| !t.is_empty());
        c.execute(
            "UPDATE channels SET description=? WHERE id=?",
            params![desc, cid],
        )?;
    }
    if let Some(v) = b.get("archived") {
        c.execute(
            "UPDATE channels SET archived=? WHERE id=?",
            params![required_bool(v, "archived")?, cid],
        )?;
    }
    log(
        c,
        p,
        cid,
        "channel.update",
        json!({"before":{"name":ch["name"]},"changes":b}),
        ts,
    )?;
    info(c, p, cid, false)
}
fn dm(c: &Connection, p: &Principal, other: Option<i64>, ts: f64) -> Result<(Value, bool)> {
    if !p.may_post() {
        return Err(forbidden("viewers cannot send direct messages"));
    }
    let other = other
        .filter(|v| *v != p.id)
        .ok_or_else(|| bad_request("with must be the id of another identity"))?;
    let t = principal_row(c, other)?;
    check_visible(c, p, other)?;
    if !active(&t) {
        return Err(conflict("identity_disabled", "this identity is disabled"));
    }
    let a = p.id.min(other);
    let b = p.id.max(other);
    let name = format!("dm:{a}:{b}");
    if let Some(existing) = one(c, "SELECT * FROM channels WHERE name=?", [&name])? {
        return Ok((channel_json(c, &existing)?, false));
    }
    c.execute(
        "INSERT INTO channels(name,created_by,created_at,kind) VALUES (?,?,?,'dm')",
        params![name, p.id, ts],
    )?;
    let cid = c.last_insert_rowid();
    for pid in [a, b] {
        c.execute("INSERT INTO channel_members(channel_id,principal_id,added_by,added_at) VALUES (?,?,?,?)",params![cid,pid,p.id,ts])?;
    }
    Ok((channel_json(c, &row(c, cid)?)?, true))
}
pub fn open_dm(c: &Connection, p: &Principal, other: i64, ts: f64) -> Result<Value> {
    Ok(dm(c, p, Some(other), ts)?.0)
}
fn members(c: &Connection, p: &Principal, cid: i64) -> Result<Value> {
    let ch = channel_for(c, p, cid, "messages:read")?;
    let vis = directory_ids(c, p)?;
    let mut out = person_entries(
        c,
        all(
            c,
            "SELECT principal_id,added_by,added_at FROM channel_members WHERE channel_id=? ORDER BY added_at",
            [cid],
        )?,
        "principal_id",
        vis.as_ref(),
    )?;
    if ch["kind"] == "dm" {
        for mut a in person_entries(c, dm_agent_rows(c, cid)?, "agent_id", vis.as_ref())? {
            a["dm_agent"] = json!(true);
            out.push(a);
        }
    }
    attach_presence(c, p, &mut out)?;
    Ok(json!({"members":out}))
}

fn candidates(c: &Connection, p: &Principal, cid: i64) -> Result<Value> {
    let ch = channel_for(c, p, cid, "messages:read")?;
    let vis = directory_ids(c, p)?;
    let mut members = all(
        c,
        "SELECT principal_id FROM channel_members WHERE channel_id=?",
        [cid],
    )?
    .iter()
    .map(|r| i(&r["principal_id"]))
    .collect::<HashSet<_>>();
    let dm = ch["kind"] == "dm";
    let can_add = dm && dm_human_pair(c, cid)?.contains(&p.id);
    if dm {
        members.extend(dm_agent_rows(c, cid)?.iter().map(|r| i(&r["agent_id"])));
    }
    let mut out = vec![];
    for t in all(
        c,
        "SELECT p.*,o.disabled AS o_disabled,o.role AS o_role FROM principals p LEFT JOIN principals o ON o.id=p.owner_id WHERE p.disabled=0",
        [],
    )? {
        let tid = i(&t["id"]);
        if tid == p.id || vis.as_ref().is_some_and(|ids| !ids.contains(&tid)) || !owner_ok(&t) {
            continue;
        }
        let member = members.contains(&tid);
        if dm {
            if !member && !(can_add && !human(&t) && t["owner_id"] == p.id) {
                continue;
            }
        } else if !can_see(c, &Principal::from_row(&t), &ch)? {
            continue;
        }
        let mut item = for_viewer(c, p, &t, vis.as_ref())?;
        item["member"] = json!(member);
        out.push(item);
    }
    out.sort_by_cached_key(|r| {
        (
            !truth(&r["member"]),
            r["display_name"]
                .as_str()
                .unwrap_or(s(&r["external_id"]))
                .to_lowercase(),
            i(&r["id"]),
        )
    });
    Ok(json!({"candidates":out}))
}
const DM_TWO: &str = "direct messages always have exactly two people";
pub(super) fn check_add(c: &Connection, p: &Principal, cid: i64) -> Result<()> {
    let ch = channel_for(c, p, cid, "members:write")?;
    if ch["kind"] == "dm" {
        return Err(bad_request(DM_TWO));
    }
    if ch["kind"] == "private" && !p.is_admin() && !is_channel_member(c, cid, p.id)? {
        return Err(forbidden(
            "only members of a private channel can add people to it",
        ));
    }
    Ok(())
}
fn add(c: &Connection, p: &Principal, cid: i64, target: &Value, ts: f64) -> Result<Value> {
    let ch = channel_for(c, p, cid, "members:write")?;
    let dm = ch["kind"] == "dm";
    if dm {
        let humans = dm_human_pair(c, cid)?;
        if humans.is_empty() {
            return Err(bad_request(DM_TWO));
        }
        if !humans.contains(&p.id) {
            return Err(forbidden(
                "only the people in this direct message can add their agents",
            ));
        }
    } else {
        check_add(c, p, cid)?;
    }
    let tid = target
        .as_i64()
        .ok_or_else(|| bad_request("principal_id must be an identity id"))?;
    let t=one(c,"SELECT p.*,o.disabled AS o_disabled,o.role AS o_role FROM principals p LEFT JOIN principals o ON o.id=p.owner_id WHERE p.id=?",[tid])?
        .ok_or_else(||not_found("identity not found"))?;
    check_visible(c, p, tid)?;
    if dm && human(&t) {
        return Err(bad_request(DM_TWO));
    }
    if dm && t["owner_id"] != p.id {
        return Err(forbidden(
            "you can only add your own agents to a direct message",
        ));
    }
    if !dm && p.role == "guest" && t["owner_id"] != p.id {
        return Err(forbidden(
            "guests can only add their own agents to a channel",
        ));
    }
    if !active(&t) {
        return Err(conflict("identity_disabled", "this identity is disabled"));
    }
    if dm && !owner_ok(&t) {
        return Err(forbidden(
            "this agent cannot be used under your current role",
        ));
    }
    let (sql, action) = if dm {
        (
            "INSERT OR IGNORE INTO dm_agents(channel_id,agent_id,added_by,added_at) VALUES (?,?,?,?)",
            "dm.add_agent",
        )
    } else {
        (
            "INSERT OR IGNORE INTO channel_members(channel_id,principal_id,added_by,added_at) VALUES (?,?,?,?)",
            "channel.add_member",
        )
    };
    if c.execute(sql, params![cid, tid, p.id, ts])? > 0 || !dm {
        log(c, p, cid, action, json!({"principal_id":tid}), ts)?;
    }
    members(c, p, cid)
}
fn remove(c: &Connection, p: &Principal, cid: i64, tid: i64, ts: f64) -> Result<Value> {
    let ch = channel_for(c, p, cid, "messages:read")?;
    let dm = ch["kind"] == "dm";
    if dm {
        if !exists(
            c,
            "SELECT 1 FROM dm_agents WHERE channel_id=? AND agent_id=?",
            [cid, tid],
        )? {
            if is_channel_member(c, cid, tid)? {
                return Err(bad_request("you cannot leave a direct message"));
            }
            return Err(not_found("not a member of this channel"));
        }
        if !p.is_admin() && p.id != tid && !dm_human_pair(c, cid)?.contains(&p.id) {
            return Err(forbidden(
                "you may not remove this agent from the direct message",
            ));
        }
        c.execute(
            "DELETE FROM dm_agents WHERE channel_id=? AND agent_id=?",
            [cid, tid],
        )?;
    } else {
        let t=one(c,"SELECT cm.added_by,t.owner_id,t.identity_type,t.role FROM channel_members cm JOIN principals t ON t.id=cm.principal_id
               WHERE cm.channel_id=? AND cm.principal_id=?",[cid,tid])?.ok_or_else(||not_found("not a member of this channel"))?;
        if !p.is_admin() && p.id != tid && t["added_by"] != p.id && t["owner_id"] != p.id {
            return Err(forbidden("you may not remove this member"));
        }
        c.execute(
            "DELETE FROM channel_members WHERE channel_id=? AND principal_id=?",
            [cid, tid],
        )?;
        if human(&t) && t["role"] == "guest" {
            c.execute("DELETE FROM channel_members WHERE channel_id=? AND principal_id IN (SELECT id FROM principals WHERE owner_id=?)",[cid,tid])?;
        }
    }
    log(
        c,
        p,
        cid,
        if dm {
            "dm.remove_agent"
        } else {
            "channel.remove_member"
        },
        json!({"principal_id":tid}),
        ts,
    )?;
    if p.id == tid && !can_see(c, p, &ch)? {
        return Ok(json!({"left":true}));
    }
    members(c, p, cid)
}

pub(super) fn dispatch(
    c: &Connection,
    p: &Principal,
    r: &Req,
    path: &[&str],
) -> Result<Option<Value>> {
    let result = match (r.method.as_str(), path) {
        ("GET", ["channels"]) => list(c, p, r.q("name"))?,
        ("POST", ["channels"]) => create(c, p, r, object(r)?)?,
        ("GET", ["channels", cid, "info"]) => info(c, p, id(cid)?, true)?,
        ("PATCH", ["channels", cid]) => update(c, p, id(cid)?, &r.body, r.now)?,
        ("POST", ["channels", cid, "archive"]) => archive(c, p, id(cid)?, r.now)?,
        ("GET", ["channels", cid, "members"]) => members(c, p, id(cid)?)?,
        ("GET", ["channels", cid, "mention-candidates"]) => candidates(c, p, id(cid)?)?,
        ("POST", ["channels", cid, "members"]) => {
            add(c, p, id(cid)?, &object(r)?["principal_id"], r.now)?
        }
        ("DELETE", ["channels", cid, "members", tid]) => remove(c, p, id(cid)?, id(tid)?, r.now)?,
        ("POST", ["dms"]) => {
            let (v, created) = dm(c, p, object(r)?["with"].as_i64(), r.now)?;
            if created {
                r.status(201);
            }
            v
        }
        ("PUT" | "DELETE", ["dms", cid, "hidden"]) => {
            prefs::hide_dm(c, p, id(cid)?, r.method == "PUT")?
        }
        _ => return Ok(None),
    };
    Ok(Some(result))
}
