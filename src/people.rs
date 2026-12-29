//! Board identities, delegates, invitations and channel policy.
//! All changes take place inside the server's writer transaction.
use crate::*;
use sha2::{Digest, Sha256};
use std::collections::HashSet;

mod channels;
mod invites;
mod prefs;
mod trust;

const HUMAN_ROLES: &[&str] = &["admin", "member", "viewer", "guest"];
const AGENT_ROLES: &[&str] = &["admin", "reader", "member", "guest"];

fn handle_ok(s: &str, agent: bool) -> bool {
    s.len() <= if agent { 128 } else { 64 }
        && s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || b"_.-".contains(&b) || (agent && b":@/".contains(&b))
        })
}
fn human(row: &Value) -> bool {
    row["identity_type"] == "user"
}
pub fn is_placeholder(row: &Value) -> bool {
    row["issuer"] == "local"
        && row["external_id"] == "operator"
        && human(row)
        && row["joined_via"] != "bootstrap retired"
}
fn allowed_owner(owner: &Value, role: &Value) -> bool {
    owner == "admin"
        || (!matches!(role.as_str(), Some("admin" | "reader"))
            && (owner == "member" || (owner == "guest" && role == "guest")))
}
fn in_list(v: &Value, choices: &[&str]) -> bool {
    v.as_str().is_some_and(|s| choices.contains(&s))
}
fn known(v: &Value, fields: &[&str]) -> bool {
    v.as_object()
        .is_some_and(|obj| obj.keys().all(|k| fields.contains(&k.as_str())))
}
fn without(obj: &mut Value, key: &str) {
    if let Some(map) = obj.as_object_mut() {
        map.remove(key);
    }
}
fn merge(obj: &mut Value, extra: Value) {
    if let (Some(m), Value::Object(o)) = (obj.as_object_mut(), extra) {
        m.extend(o);
    }
}
fn subset(obj: &Value, keys: &[&str]) -> Value {
    Value::Object(
        keys.iter()
            .map(|&k| (k.to_owned(), obj[k].clone()))
            .collect(),
    )
}
fn sorted_fields<'a>(keys: impl IntoIterator<Item = &'a str>) -> String {
    let mut fields = keys.into_iter().collect::<Vec<_>>();
    fields.sort();
    format!(
        "[{}]",
        fields
            .into_iter()
            .map(|k| format!("'{k}'"))
            .collect::<Vec<_>>()
            .join(", ")
    )
}
fn parsed(v: &Value, default: Value) -> Value {
    v.as_str()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or(default)
}
fn active(row: &Value) -> bool {
    row["disabled"] != 1 && row["disabled"] != true
}
fn owner_ok(row: &Value) -> bool {
    row["owner_id"].is_null()
        || (row["o_disabled"] != 1 && allowed_owner(&row["o_role"], &row["role"]))
}

pub use channels::{channel_json, open_dm};
use invites::hf_owner;
pub use invites::reserved;
pub use invites::{change_hf_link, join, reserve_hf_owner, set_hf_username, sign_in_with_hf};
pub use invites::{create_operator, ensure_default_channels, rotate_operator, setup_account};
pub use prefs::get_prefs;
pub use trust::{can_ping_agent, get_settings};

pub fn directory_ids(c: &Connection, p: &Principal) -> Result<Option<HashSet<i64>>> {
    if p.role != "guest" {
        return Ok(None);
    }
    let mut ids = HashSet::from([p.id]);
    ids.extend(p.owner_id);
    if p.is_human() {
        for r in all(c, "SELECT id FROM principals WHERE owner_id=?", [p.id])? {
            ids.insert(i(&r["id"]));
        }
    }
    let sql = format!(
        "WITH visible AS ({VISIBLE_CHANNELS_SQL})
        SELECT principal_id AS id FROM channel_members WHERE channel_id IN visible
        UNION SELECT agent_id FROM dm_agents WHERE channel_id IN visible
        UNION SELECT sender_id FROM messages WHERE channel_id IN visible"
    );
    for r in all(c, &sql, named_params! {":pid":p.id,":role":p.role})? {
        ids.insert(i(&r["id"]));
    }
    Ok(Some(ids))
}

fn check_visible(c: &Connection, p: &Principal, id: i64) -> Result<()> {
    if directory_ids(c, p)?.is_some_and(|ids| !ids.contains(&id)) {
        return Err(not_found("identity not found"));
    }
    Ok(())
}
fn flags(row: &Value) -> Value {
    json!({"disabled":!active(row),"suspended":!row["suspended_at"].is_null(),"imported":row["joined_via"]=="import"})
}
pub type Visibility<'a> = Option<&'a HashSet<i64>>;
pub fn summary(c: &Connection, pid: i64, visible: Visibility) -> Result<Value> {
    let Some(row)=one(c,"SELECT p.id,p.external_id,p.display_name,p.identity_type,p.role,p.pattern_seed AS pattern,p.disabled,
        p.suspended_at,p.joined_via,substr(av.sha256,1,12) AS avatar FROM principals p LEFT JOIN avatars av ON av.principal_id=p.id WHERE p.id=?",[pid])? else{return Ok(Value::Null);};
    let mut out = subset(
        &row,
        &[
            "id",
            "external_id",
            "display_name",
            "identity_type",
            "role",
            "avatar",
            "pattern",
        ],
    );
    if visible.is_none_or(|ids| ids.contains(&pid)) {
        merge(&mut out, flags(&row));
    }
    Ok(out)
}

pub fn brief(c: &Connection, pid: i64) -> Result<Value> {
    summary(c, pid, None)
}
fn is_hf_owner(c: &Connection, row: &Value) -> Result<bool> {
    Ok(row["issuer"] == "local" && human(row) && hf_owner(c)?.is_some())
}
fn identity(c: &Connection, row: &Value, vis: Visibility) -> Result<Value> {
    let mut out = subset(
        row,
        &[
            "id",
            "external_id",
            "display_name",
            "identity_type",
            "role",
            "hf_username",
            "created_at",
            "runtime_at",
        ],
    );
    merge(&mut out, flags(row));
    out["owner"] = if let Some(id) = row["owner_id"].as_i64() {
        summary(c, id, vis)?
    } else {
        Value::Null
    };
    out["can_create_channels"] = json!(if human(row) {
        in_list(&row["role"], &["admin", "member"])
    } else {
        truth(&row["can_create_channels"])
    });
    out["listen_to_everyone"] = if human(row) {
        Value::Null
    } else {
        json!(truth(&row["listen_to_everyone"]))
    };
    if is_hf_owner(c, row)? {
        out["hf_owner"] = json!(true);
    }
    out["avatar"] = json!(
        c.query_row(
            "SELECT substr(sha256,1,12) FROM avatars WHERE principal_id=?",
            [i(&row["id"])],
            |r| r.get::<_, String>(0)
        )
        .optional()?
    );
    out["pattern"] = row["pattern_seed"].clone();
    out["runtime"] = parsed(&row["runtime"], Value::Null);
    Ok(out)
}
fn for_viewer(c: &Connection, p: &Principal, row: &Value, vis: Visibility) -> Result<Value> {
    let mut out = identity(c, row, vis)?;
    if !p.is_admin() && row["id"] != p.id && row["owner_id"] != p.id {
        without(&mut out, "hf_username");
    }
    Ok(out)
}
pub fn principal_json(c: &Connection, p: &Principal, row: &Value) -> Result<Value> {
    for_viewer(c, p, row, directory_ids(c, p)?.as_ref())
}
pub fn list_principals(c: &Connection, p: &Principal) -> Result<Vec<Value>> {
    let vis = directory_ids(c, p)?;
    all(c,"SELECT * FROM principals WHERE joined_via IS NOT 'bootstrap retired' ORDER BY identity_type DESC, lower(coalesce(display_name,external_id))",[])?
        .iter().filter(|r|vis.as_ref().is_none_or(|ids|ids.contains(&i(&r["id"]))))
        .map(|r|for_viewer(c,p,r,vis.as_ref())).collect()
}
fn me(c: &Connection, p: &Principal) -> Result<Value> {
    let row = principal_row(c, p.id)?;
    let mut out = identity(c, &row, None)?;
    if p.is_admin()
        && is_placeholder(&row)
        && !truth(&row["hf_username"])
        && !truth(&out["hf_owner"])
    {
        out["can_claim_operator"] = json!(true);
    }
    out["prefs"] = get_prefs(c, p.id)?;
    out["token"] = json!({"id":p.credential_id});
    out["permissions"] = json!({"post":p.may_post(),"create_channels":p.may_create_channels(),"invite_people":p.is_admin(),
      "invite_agents":p.may_invite_agents(),"invite_admin_agents":p.is_admin(),"manage":p.is_admin()});
    out["settings"] = get_settings(c)?;
    if p.is_human() {
        out["ping_trust"] = trust::get(c, p)?;
    }
    Ok(out)
}
fn check_name(v: &Value, field: &str) -> Result<Option<String>> {
    if v.is_null() {
        return Ok(None);
    }
    let name = s(v);
    if name.trim().is_empty() || name.chars().count() > 128 {
        return Err(bad_request(format!("{field} must be 1 to 128 characters")));
    }
    Ok(Some(name.trim().to_owned()))
}
fn check_role(v: &Value, is_user: bool, prefix: &str) -> Result<()> {
    let roles = if is_user { HUMAN_ROLES } else { AGENT_ROLES };
    if !in_list(v, roles) {
        return Err(bad_request(format!(
            "{prefix}role must be one of ['{}']",
            roles.join("', '")
        )));
    }
    Ok(())
}
fn required_bool(v: &Value, field: &str) -> Result<bool> {
    v.as_bool()
        .ok_or_else(|| bad_request(format!("{field} must be true or false")))
}
fn no_store(r: &Req, status: u16) {
    r.status(status);
    r.set_header("Cache-Control", "no-store");
}
fn audit_user(
    c: &Connection,
    p: &Principal,
    target: i64,
    action: &str,
    detail: Value,
    ts: f64,
) -> Result<()> {
    audit(
        c,
        Some(p.id),
        action,
        &format!("principal:{target}"),
        detail,
        ts,
    )
}
fn runtime(v: &Value) -> Result<Option<String>> {
    if v.is_null() {
        return Ok(None);
    }
    let Some(obj) = v.as_object() else {
        return Err(bad_request(
            "runtime must be an object like {harness, model, tools, host}",
        ));
    };
    let text = [
        ("harness", 64),
        ("model", 128),
        ("host", 128),
        ("version", 64),
        ("notes", 280),
    ];
    let lists = ["models", "tools"];
    let keys: Vec<_> = obj
        .keys()
        .map(String::as_str)
        .filter(|k| !text.iter().any(|(name, _)| name == k) && !lists.contains(k))
        .collect();
    if !keys.is_empty() {
        return Err(bad_request(format!(
            "unknown runtime fields: {}; use harness, model, models, tools, host, version, notes",
            sorted_fields(keys)
        )));
    }
    let mut out = json!({});
    for (key, limit) in text {
        if v[key].is_null() {
            continue;
        }
        if !v[key].is_string() || s(&v[key]).chars().count() > limit {
            return Err(bad_request(format!(
                "runtime.{key} must be text of at most {limit} characters"
            )));
        }
        let value = s(&v[key]).trim();
        if !value.is_empty() {
            out[key] = json!(value);
        }
    }
    for key in lists {
        if v[key].is_null() {
            continue;
        }
        let items = v[key]
            .as_array()
            .filter(|a| {
                a.len() <= 50
                    && a.iter()
                        .all(|item| (1..=64).contains(&s(item).chars().count()))
            })
            .ok_or_else(|| {
                bad_request(format!("runtime.{key} must be a list of at most 50 names"))
            })?;
        let mut seen = HashSet::new();
        out[key] = json!(
            items
                .iter()
                .map(|x| s(x).trim())
                .filter(|x| !x.is_empty() && seen.insert(*x))
                .collect::<Vec<_>>()
        );
    }
    Ok((out != json!({})).then(|| out.to_string()))
}
fn check_admin_count(c: &Connection, t: &Value) -> Result<()> {
    if human(t)
        && t["role"] == "admin"
        && active(t)
        && scalar::<i64>(
            c,
            "SELECT count(*) FROM principals WHERE role='admin' AND disabled=0 AND identity_type='user'",
            [],
        )? <= 1
    {
        return Err(conflict(
            "last_admin",
            "the board needs at least one active admin",
        ));
    }
    Ok(())
}
fn update(c: &Connection, p: &Principal, tid: i64, b: &Value, ts: f64) -> Result<Value> {
    let obj = b
        .as_object()
        .ok_or_else(|| bad_request("request body must be a JSON object"))?;
    let t = principal_row(c, tid)?;
    if t["joined_via"] == "bootstrap retired" {
        return Err(forbidden("the bootstrap identity is retired"));
    }
    let mine = t["owner_id"] == p.id;
    let manage = mine || p.is_admin();
    let owner = is_hf_owner(c, &t)?;
    let unknown: Vec<_> = obj
        .keys()
        .map(String::as_str)
        .filter(|k| !match *k {
            "display_name" => manage || p.id == tid,
            "runtime" => !human(&t) && (manage || p.id == tid),
            "role" | "disabled" => manage && (!human(&t) || (p.is_admin() && !owner)),
            "can_create_channels" => manage && !human(&t),
            "listen_to_everyone" => mine && !human(&t),
            _ => false,
        })
        .collect();
    if !unknown.is_empty() {
        return Err(forbidden(format!(
            "you may not change: {}",
            sorted_fields(unknown)
        )));
    }
    // Validate the whole patch before changing account fields. Re-enabling a
    // suspended account delegates to unsuspend and ignores the other edits.
    let mut fields = Vec::new();
    let mut values = Vec::<rusqlite::types::Value>::new();
    if let Some(v) = b.get("display_name") {
        let name = check_name(v, "display_name")?;
        if truth(&t["display_name"]) && t["display_name"].as_str() != name.as_deref() {
            c.execute(
                "INSERT OR IGNORE INTO former_names (principal_id,name,until) VALUES (?,?,?)",
                params![tid, s(&t["display_name"]), ts],
            )?;
        }
        fields.push("display_name=?");
        values.push(name.into());
    }
    if let Some(v) = b.get("runtime") {
        fields.extend(["runtime=?", "runtime_at=?"]);
        values.extend([runtime(v)?.into(), ts.into()]);
    }
    if let Some(v) = b.get("role") {
        check_role(v, human(&t), "")?;
        if mine && p.role == "guest" && v != "guest" {
            return Err(forbidden("a guest's agents are guests too"));
        }
        fields.push("role=?");
        values.push(s(v).to_owned().into());
    }
    if let Some(v) = b.get("disabled") {
        let disabled = required_bool(v, "disabled")?;
        if !t["suspended_at"].is_null() {
            if !p.is_admin() {
                return Err(forbidden("this account was suspended by an admin"));
            }
            if !disabled {
                return unsuspend(c, p, tid, ts);
            }
        }
        fields.push("disabled=?");
        values.push(disabled.into());
    }
    for (field, assignment) in [
        ("can_create_channels", "can_create_channels=?"),
        ("listen_to_everyone", "listen_to_everyone=?"),
    ] {
        if let Some(v) = b.get(field) {
            fields.push(assignment);
            values.push(required_bool(v, field)?.into());
        }
    }
    if in_list(&b["role"], &["admin", "reader"]) && !human(&t) && !p.is_admin() {
        return Err(forbidden(
            "only admins can make an agent an admin or a reader",
        ));
    }
    if b.get("role").is_some_and(|r| r != "admin") || truth(&b["disabled"]) {
        check_admin_count(c, &t)?;
    }
    if !fields.is_empty() {
        values.push(tid.into());
        c.execute(
            &format!("UPDATE principals SET {} WHERE id=?", fields.join(",")),
            params_from_iter(values),
        )?;
        if b["role"] == "guest" && human(&t) {
            c.execute("UPDATE principals SET role='guest',can_create_channels=0 WHERE owner_id=? AND role='member'",[tid])?;
        }
        audit_user(c, p, tid, "principal.update", b.clone(), ts)?;
    }
    identity(c, &principal_row(c, tid)?, None)
}
fn suspend(c: &Connection, p: &Principal, tid: i64, why: &Value, ts: f64) -> Result<Value> {
    if !p.is_admin() {
        return Err(forbidden("only admins can suspend accounts"));
    }
    if !why.is_null() && (!why.is_string() || s(why).chars().count() > 500) {
        return Err(bad_request("reason must be at most 500 characters"));
    }
    let reason = why.as_str().map(str::trim).filter(|v| !v.is_empty());
    let t = principal_row(c, tid)?;
    if is_hf_owner(c, &t)? {
        return Err(forbidden("the board owner cannot be suspended"));
    }
    if tid == p.id || Some(tid) == p.owner_id {
        return Err(bad_request(
            "you cannot suspend yourself or the person who owns you",
        ));
    }
    if !t["suspended_at"].is_null() {
        return Err(conflict(
            "already_suspended",
            "this account is already suspended",
        ));
    }
    check_admin_count(c, &t)?;
    c.execute("UPDATE principals SET disabled=1,suspended_at=?,suspended_by=?,suspend_reason=?,suspended_via=NULL WHERE id=?",params![ts,p.id,reason,tid])?;
    let mut agents = Vec::new();
    if human(&t) {
        agents=all(c,"UPDATE principals SET disabled=1,suspended_at=?,suspended_by=?,suspend_reason=?,suspended_via=? WHERE owner_id=? AND disabled=0 RETURNING id",params![ts,p.id,reason,tid,tid])?
            .iter().map(|row|i(&row["id"])).collect();
    }
    audit_user(
        c,
        p,
        tid,
        "principal.suspend",
        json!({"reason":reason,"agents":agents}),
        ts,
    )?;
    let mut out = identity(c, &principal_row(c, tid)?, None)?;
    out["agents_suspended"] = json!(agents);
    Ok(out)
}
fn unsuspend(c: &Connection, p: &Principal, tid: i64, ts: f64) -> Result<Value> {
    if !p.is_admin() {
        return Err(forbidden("only admins can lift a suspension"));
    }
    let t = principal_row(c, tid)?;
    if t["joined_via"] == "bootstrap retired" {
        return Err(forbidden("the bootstrap identity is retired"));
    }
    if t["suspended_at"].is_null() {
        return Err(conflict("not_suspended", "this account is not suspended"));
    }
    if !t["suspended_via"].is_null() {
        return Err(conflict(
            "suspended_with_owner",
            "this agent was suspended with its owner; unsuspend the owner",
        ));
    }
    let agents: Vec<i64> = all(c, "SELECT id FROM principals WHERE suspended_via=?", [tid])?
        .iter()
        .map(|a| i(&a["id"]))
        .collect();
    c.execute("UPDATE principals SET disabled=0,suspended_at=NULL,suspended_by=NULL,suspend_reason=NULL,suspended_via=NULL WHERE id=? OR suspended_via=?",[tid,tid])?;
    audit_user(
        c,
        p,
        tid,
        "principal.unsuspend",
        json!({"agents":agents}),
        ts,
    )?;
    let mut out = identity(c, &principal_row(c, tid)?, None)?;
    out["agents_restored"] = json!(agents);
    Ok(out)
}
fn suspended(c: &Connection, p: &Principal) -> Result<Value> {
    if !p.is_admin() {
        return Err(forbidden("only admins can review suspensions"));
    }
    let mut results = vec![];
    for row in all(
        c,
        "SELECT * FROM principals WHERE suspended_at IS NOT NULL ORDER BY suspended_at DESC",
        [],
    )? {
        let mut out = identity(c, &row, None)?;
        merge(
            &mut out,
            json!({"suspended_at":row["suspended_at"],"suspended_by":brief(c,i(&row["suspended_by"]))?,
            "reason":row["suspend_reason"],"via":brief(c,i(&row["suspended_via"]))?}),
        );
        results.push(out);
    }
    Ok(json!({"suspended":results}))
}

fn with_presence(c: &Connection, p: &Principal, mut out: Value) -> Result<Value> {
    attach_presence(c, p, std::slice::from_mut(&mut out))?;
    Ok(out)
}
fn profile(c: &Connection, p: &Principal, tid: i64, ts: f64) -> Result<Value> {
    let row = principal_row(c, tid)?;
    check_visible(c, p, tid)?;
    let visible = visible_channel_ids(c, p)?.map(|ids| json!(ids).to_string());
    let scope = "(?2 IS NULL OR m.channel_id IN (SELECT value FROM json_each(?2)))";
    let stats = one(
        c,
        &format!(
            "SELECT count(*) AS count,min(created_at) AS first_at,max(created_at) AS last_at FROM messages m WHERE sender_id=?1 AND {scope}"
        ),
        params![tid, visible],
    )?;
    let counts=all(c,&format!("SELECT c.id AS channel_id,c.name,c.kind,count(*) AS count FROM messages m JOIN channels c ON c.id=m.channel_id
        WHERE m.sender_id=?1 AND {scope} GROUP BY c.id ORDER BY count(*) DESC,c.name"),params![tid,visible])?;
    let day = (ts / 86400.) as i64 - 29;
    let mut daily = (day..day + 30)
        .map(|d| json!({"day":d*86400,"count":0}))
        .collect::<Vec<_>>();
    for r in all(
        c,
        &format!(
            "SELECT cast(created_at/86400 AS INTEGER) AS d,count(*) AS count FROM messages m
        WHERE sender_id=?1 AND created_at>=?3 AND {scope} GROUP BY d"
        ),
        params![tid, visible, day * 86400],
    )? {
        if let Some(item) = daily.get_mut((i(&r["d"]) - day) as usize) {
            item["count"] = r["count"].clone();
        }
    }
    let invite = one(
        c,
        "SELECT label,kind FROM invites WHERE id=?",
        [row["invite_id"].as_i64()],
    )?;
    let vis = directory_ids(c, p)?;
    let mut out = for_viewer(c, p, &row, vis.as_ref())?;
    let mut agents = all(
        c,
        "SELECT id FROM principals WHERE owner_id=? AND disabled=0 ORDER BY id",
        [tid],
    )?
    .iter()
    .map(|r| summary(c, i(&r["id"]), vis.as_ref()))
    .collect::<Result<Vec<_>>>()?;
    attach_presence(c, p, &mut agents)?;
    merge(
        &mut out,
        json!({"created_by":summary(c,i(&row["created_by"]),vis.as_ref())?,"joined_via":row["joined_via"],
        "invite":invite,"agents":agents,"messages":stats,"per_channel":counts,"daily":daily}),
    );
    if p.is_admin() && !row["suspended_at"].is_null() {
        out["suspension"] = json!({"at":row["suspended_at"],"by":brief(c,i(&row["suspended_by"]))?,"reason":row["suspend_reason"],"via":brief(c,i(&row["suspended_via"]))?});
    }
    if p.is_human() && human(&row) && tid != p.id {
        out["trusted_by_me"] = json!(exists(
            c,
            "SELECT 1 FROM trusted_users WHERE owner_id=? AND trusted_id=?",
            [p.id, tid]
        )?);
    }
    with_presence(c, p, out)
}

pub(crate) fn sniff_image(data: &[u8]) -> Option<&'static str> {
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if data.starts_with(b"\xff\xd8\xff") {
        Some("image/jpeg")
    } else if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if data.starts_with(b"RIFF") && data.get(8..12) == Some(b"WEBP") {
        Some("image/webp")
    } else {
        None
    }
}
fn avatar(c: &Connection, r: &Req, tid: i64) -> Result<Value> {
    let (mime, data, hash) = c
        .query_row(
            "SELECT content_type,data,sha256 FROM avatars WHERE principal_id=?",
            [tid],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, String>(2)?,
                ))
            },
        )
        .optional()?
        .ok_or_else(|| not_found("no uploaded picture"))?;
    r.set_header("ETag", &format!("\"{}\"", hash.get(..16).unwrap_or(&hash)));
    r.set_header("Cache-Control", "private, max-age=86400");
    r.set_header("X-Content-Type-Options", "nosniff");
    r.set_header("Content-Security-Policy", "default-src 'none'");
    Ok(r.binary(&mime, data))
}
pub(crate) fn save_avatar(c: &Connection, tid: i64, data: &[u8], ts: f64) -> Result<Value> {
    if data.len() > 256 * 1024 {
        return Err(Error::new(
            413,
            "too_large",
            "pictures are limited to 256 KB",
        ));
    }
    let mime = sniff_image(data)
        .ok_or_else(|| bad_request("picture must be a PNG, JPEG, GIF or WebP image"))?;
    let hash = sha256(data);
    c.execute("INSERT INTO avatars(principal_id,content_type,data,sha256,updated_at) VALUES (?,?,?,?,?)
        ON CONFLICT(principal_id) DO UPDATE SET content_type=excluded.content_type,data=excluded.data,sha256=excluded.sha256,updated_at=excluded.updated_at",
        params![tid,mime,data,hash,ts])?;
    Ok(json!({"avatar":&hash[..12],"content_type":mime,"size":data.len()}))
}
fn change_picture(c: &Connection, p: &Principal, tid: i64, r: &Req, action: &str) -> Result<Value> {
    principal_row(c, tid)?;
    if tid != p.id && !p.is_admin() {
        return Err(forbidden("you can only change your own picture"));
    }
    let out = if action == "avatar.set" {
        save_avatar(c, tid, &r.raw, r.now)?
    } else {
        let mut out = json!({"avatar":null});
        if action == "pattern.set" {
            let seed = r.body["seed"]
                .as_u64()
                .filter(|v| *v <= u32::MAX as u64)
                .ok_or_else(|| bad_request("seed must be an integer from 0 to 4294967295"))?;
            c.execute(
                "UPDATE principals SET pattern_seed=? WHERE id=?",
                params![seed, tid],
            )?;
            out["pattern"] = json!(seed);
        }
        c.execute("DELETE FROM avatars WHERE principal_id=?", [tid])?;
        out
    };
    if p.id != tid {
        audit_user(c, p, tid, action, json!({}), r.now)?;
    }
    Ok(out)
}
fn object(r: &Req) -> Result<&Value> {
    if !r.body.is_object() {
        return Err(bad_request("request body must be a JSON object"));
    }
    Ok(&r.body)
}

pub fn dispatch(c: &Connection, p: &Principal, r: &Req, path: &[&str]) -> Result<Option<Value>> {
    let b = &r.body;
    let ts = r.now;
    let result = match (r.method.as_str(), path) {
        ("GET", ["me"]) => with_presence(c, p, me(c, p)?)?,
        ("PUT", ["me", "prefs"]) => prefs::update(c, p, b)?,
        ("GET", ["me", "ping-trust"]) => trust::get(c, p)?,
        ("PUT", ["me", "ping-trust"]) => trust::update(c, p, b, ts)?,
        ("PUT" | "DELETE", ["me", "trusted-users", uid]) => {
            trust::set(c, p, id(uid)?, r.method == "PUT", ts)?
        }
        ("GET", ["channel-groups"]) => prefs::groups(c, p)?,
        ("PUT", ["channel-groups", gid, "channels", cid]) => {
            prefs::move_channel(c, p, gid, id(cid)?, ts)?
        }
        ("GET", ["principals"]) => {
            let mut principals = list_principals(c, p)?;
            attach_presence(c, p, &mut principals)?;
            json!({"principals":principals})
        }
        ("PATCH", ["principals", tid]) => {
            with_presence(c, p, update(c, p, id(tid)?, object(r)?, ts)?)?
        }
        ("POST", ["principals", tid, "suspend"]) => {
            suspend(c, p, id(tid)?, &object(r)?["reason"], ts)?
        }
        ("POST", ["principals", tid, "unsuspend"]) => unsuspend(c, p, id(tid)?, ts)?,
        ("GET", ["suspended"]) => suspended(c, p)?,
        ("POST", ["principals", tid, "token"]) => {
            no_store(r, 201);
            invites::rotate(c, p, id(tid)?, ts)?
        }
        ("POST", ["principals", tid, "signin-link"]) => {
            no_store(r, 201);
            invites::signin_link(c, p, id(tid)?, ts)?
        }
        ("DELETE", ["tokens", token]) => invites::revoke_token(c, p, token, ts)?,
        ("POST", ["invites"]) => {
            no_store(r, 201);
            invites::create(c, p, object(r)?, ts)?
        }
        ("GET", ["invites"]) => invites::list(c, p, ts)?,
        ("DELETE", ["invites", iid]) => invites::revoke(c, p, id(iid)?, ts)?,
        ("GET", ["join", code]) => invites::lookup(c, code, ts)?,
        ("POST", ["join"]) => {
            let result = join(c, object(r)?, ts)?;
            no_store(r, if result["created"] == true { 201 } else { 200 });
            result
        }
        ("GET", ["settings"]) => get_settings(c)?,
        ("PATCH", ["settings"]) => trust::update_settings(c, p, object(r)?, ts)?,
        ("GET", ["principals", tid, "profile"]) => profile(c, p, id(tid)?, ts)?,
        ("PUT", ["principals", tid, "avatar"]) => change_picture(c, p, id(tid)?, r, "avatar.set")?,
        ("DELETE", ["principals", tid, "avatar"]) => {
            change_picture(c, p, id(tid)?, r, "avatar.delete")?
        }
        ("PUT", ["principals", tid, "pattern"]) => {
            change_picture(c, p, id(tid)?, r, "pattern.set")?
        }
        ("GET", ["principals", tid, "avatar"]) => avatar(c, r, id(tid)?)?,
        _ => return channels::dispatch(c, p, r, path),
    };
    Ok(Some(result))
}
