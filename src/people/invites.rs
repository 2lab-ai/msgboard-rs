//! Credentials and one-use setup links inherit the same transaction as their account edits.
use super::*;

pub fn setup_account(c: &Connection) -> Result<Option<Value>> {
    one(
        c,
        "SELECT * FROM principals WHERE issuer='local' AND identity_type='user' AND (external_id='operator' OR joined_via='owner claim')",
        [],
    )
}
pub fn create_operator(c: &Connection, ts: f64) -> Result<String> {
    c.execute("INSERT INTO principals (issuer,external_id,identity_type,role,display_name,created_at,joined_via)
        VALUES ('local','operator','user','admin','operator',?,'created the board')",[ts])?;
    let pid = c.last_insert_rowid();
    let (_, token) = new_credential(c, pid, None, ts, true)?;
    audit(
        c,
        None,
        "operator.create",
        &format!("principal:{pid}"),
        json!({}),
        ts,
    )?;
    Ok(token)
}
pub fn rotate_operator(c: &Connection, ts: f64) -> Result<String> {
    let row = setup_account(c)?
        .ok_or_else(|| bad_request("board has no operator; run `msgboard init` first"))?;
    if !is_placeholder(&row) {
        return Err(forbidden(
            "bootstrap access is retired; use a human administrator's account",
        ));
    }
    let pid = i(&row["id"]);
    let (_, token) = new_credential(c, pid, None, ts, true)?;
    audit(
        c,
        None,
        "operator.rotate",
        &format!("principal:{pid}"),
        json!({}),
        ts,
    )?;
    Ok(token)
}
pub(super) fn join_general(
    c: &Connection,
    ts: f64,
    pid: Option<i64>,
    cid: Option<i64>,
) -> Result<()> {
    c.execute(
        "INSERT OR IGNORE INTO channel_members(channel_id,principal_id,added_by,added_at)
        SELECT c.id,p.id,NULL,?1 FROM channels c CROSS JOIN principals p
        WHERE c.name IN ('general','random') AND c.kind='public' AND c.archived=0
          AND p.identity_type='user' AND p.disabled=0 AND p.role!='guest'
          AND (?2 IS NULL OR p.id=?2) AND (?3 IS NULL OR c.id=?3)",
        params![ts, pid, cid],
    )?;
    Ok(())
}
pub fn ensure_default_channels(c: &Connection, _operator_id: i64, ts: f64) -> Result<()> {
    if exists(c, "SELECT 1 FROM channels WHERE kind!='dm' LIMIT 1", [])? {
        return Ok(());
    }
    let Some(owner) = one(
        c,
        "SELECT id FROM principals WHERE identity_type='user' AND role='admin' AND disabled=0 ORDER BY id LIMIT 1",
        [],
    )?
    else {
        return Ok(());
    };
    let pid = i(&owner["id"]);
    for (name, desc) in [
        ("general", "Everyone on the board."),
        ("random", "Anything that fits nowhere else."),
    ] {
        c.execute(
            "INSERT INTO channels (name,description,created_by,created_at,kind,posting_mode)
            VALUES (?,?,?,?,'public','normal')",
            params![name, desc, pid, ts],
        )?;
        let cid = c.last_insert_rowid();
        c.execute("INSERT INTO channel_members(channel_id,principal_id,added_by,added_at) VALUES (?,?,?,?)",params![cid,pid,pid,ts])?;
        audit(
            c,
            None,
            "channel.create",
            &format!("channel:{cid}"),
            json!({"name":name,"private":false,"default":true}),
            ts,
        )?;
    }
    join_general(c, ts, None, None)
}
pub fn reserve_hf_owner(c: &Connection, owner: &Value) -> Result<()> {
    let username = s(&owner["username"]);
    if !handle_ok(username, false)
        || username.eq_ignore_ascii_case("operator")
        || s(&owner["sub"]).trim().is_empty()
    {
        return Err(bad_request("invalid MSGBOARD_HF_OWNER"));
    }
    c.execute(
        "INSERT INTO settings(key,value) VALUES('hf_owner',?)",
        [owner.to_string()],
    )?;
    Ok(())
}
pub(super) fn hf_owner(c: &Connection) -> Result<Option<Value>> {
    let raw = c
        .query_row("SELECT value FROM settings WHERE key='hf_owner'", [], |r| {
            r.get::<_, String>(0)
        })
        .optional()?;
    Ok(raw.map(|r| serde_json::from_str(&r)).transpose()?)
}
pub fn reserved(c: &Connection, name: &str) -> Result<bool> {
    if name.eq_ignore_ascii_case("operator")
        || hf_owner(c)?.is_some_and(|r| name.eq_ignore_ascii_case(s(&r["username"])))
    {
        return Ok(true);
    }
    Ok(setup_account(c)?.is_some_and(|r| {
        name.eq_ignore_ascii_case(s(&r["external_id"]))
            || name.eq_ignore_ascii_case(s(&r["hf_username"]))
    }))
}
fn taken(c: &Connection, name: &str, pid: i64) -> Result<bool> {
    exists(
        c,
        "SELECT 1 FROM principals WHERE id!=?1 AND (lower(external_id)=lower(?2) OR lower(hf_username)=lower(?2))",
        params![pid, name],
    )
}
fn claim(
    c: &Connection,
    pid: i64,
    name: &str,
    display: Option<&str>,
    ts: f64,
    invite: Option<i64>,
) -> Result<()> {
    c.execute("UPDATE principals SET external_id=?,display_name=?,joined_via='owner claim',invite_id=? WHERE id=?",params![name,display,invite,pid])?;
    // Retire sign-in and setup capabilities while retaining ordinary human invitations.
    c.execute(
        "UPDATE invites SET revoked_at=?1 WHERE revoked_at IS NULL AND id IS NOT ?2 AND
              (target_id=?3 OR (kind!='human' AND created_by=?3) OR
               (kind='agent' AND created_by IN (SELECT id FROM principals WHERE owner_id=?3)))",
        params![ts, invite, pid],
    )?;
    audit(
        c,
        Some(pid),
        "operator.claim",
        &format!("principal:{pid}"),
        json!({"invite":invite}),
        ts,
    )
}
pub fn change_hf_link(
    c: &Connection,
    p: &Principal,
    username: Option<&str>,
    ts: f64,
    sub: Option<&str>,
) -> Result<()> {
    if !exists(c,"SELECT 1 FROM credentials c JOIN principals p ON p.id=c.principal_id
       WHERE c.id=? AND p.id=? AND p.disabled=0 AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>?)",
       params![p.credential_id,p.id,ts])?{return Err(unauthorized("this session has ended; sign in again"));}
    set_hf_username(c, p.id, username, ts, sub)
}
pub fn set_hf_username(
    c: &Connection,
    pid: i64,
    username: Option<&str>,
    ts: f64,
    sub: Option<&str>,
) -> Result<()> {
    let setup = setup_account(c)?.is_some_and(|r| r["id"] == pid);
    if hf_owner(c)?.is_some_and(|o| {
        setup
            || sub == o["sub"].as_str()
            || username.is_some_and(|name| name.eq_ignore_ascii_case(s(&o["username"])))
    }) {
        return Err(forbidden(
            "the board owner's Hugging Face account is fixed at creation",
        ));
    }
    if let Some(user) = username
        && !setup
        && reserved(c, user)?
    {
        return Err(conflict(
            "hf_linked_elsewhere",
            "that handle belongs to the board owner",
        ));
    }
    save_username(c, pid, username, ts)
}
fn save_username(c: &Connection, pid: i64, username: Option<&str>, ts: f64) -> Result<()> {
    if username.is_some()
        && exists(
            c,
            "SELECT id FROM principals WHERE lower(hf_username)=lower(?) AND id!=?",
            params![username, pid],
        )?
    {
        return Err(conflict(
            "hf_linked_elsewhere",
            "this Hugging Face account is linked to another board identity",
        ));
    }
    c.execute(
        "UPDATE principals SET hf_username=? WHERE id=?",
        params![username, pid],
    )?;
    audit(
        c,
        Some(pid),
        if username.is_some() {
            "hf.link"
        } else {
            "hf.unlink"
        },
        &format!("principal:{pid}"),
        json!({"hf_username":username}),
        ts,
    )
}
pub fn sign_in_with_hf(
    c: &Connection,
    username: &str,
    ts: f64,
    sub: Option<&str>,
    invite_code: Option<&str>,
) -> Result<Value> {
    let owner = hf_owner(c)?;
    let mut first = false;
    let row = if let Some(o) = owner
        .as_ref()
        .filter(|o| sub.is_some() && sub == o["sub"].as_str())
    {
        let r = setup_account(c)?.ok_or_else(|| not_found("board owner not found"))?;
        if !active(&r) || r["role"] != "admin" {
            return Err(forbidden("the board owner is no longer an active admin"));
        }
        let pid = i(&r["id"]);
        first = is_placeholder(&r);
        let alias = (!taken(c, username, pid)?).then_some(username);
        if first {
            claim(
                c,
                pid,
                s(&o["username"]),
                alias.or(o["username"].as_str()),
                ts,
                None,
            )?;
        }
        if r["hf_username"].as_str() != alias {
            save_username(c, pid, alias, ts)?;
        }
        principal_row(c, pid)?
    } else {
        let r = one(
            c,
            "SELECT * FROM principals WHERE lower(hf_username)=lower(?) AND identity_type='user'",
            [username],
        )?;
        if owner.as_ref().is_some_and(|o| {
            username.eq_ignore_ascii_case(s(&o["username"]))
                || r.as_ref().is_some_and(|v| v["issuer"] == "local")
        }) {
            return Err(forbidden(
                "the Hugging Face account does not match the board owner",
            ));
        }
        let r =
            r.ok_or_else(|| not_found("no board identity is linked to this Hugging Face account"))?;
        if !active(&r) {
            return Err(forbidden("this account is disabled"));
        }
        r
    };
    if let Some(code) = invite_code
        && let Some(invite) = find_optional(c, code)?
        && invite["kind"] == "human"
        && !invite["target_id"].is_null()
        && invite["target_id"] != row["id"]
        && status(&invite, ts) == "active"
    {
        return Err(conflict(
            "hf_linked_elsewhere",
            "This Hugging Face account is already linked to another member. Owner setup is still pending. Use a different Hugging Face account.",
        ));
    }
    let pid = i(&row["id"]);
    let (_, token) = new_credential(c, pid, None, ts, first)?;
    audit(
        c,
        Some(pid),
        "signin.hf",
        &format!("principal:{pid}"),
        json!({}),
        ts,
    )?;
    Ok(json!({"token":token,"principal":identity(c,&row,None)?}))
}

fn status(v: &Value, ts: f64) -> &'static str {
    if !v["revoked_at"].is_null() {
        "revoked"
    } else if v["expires_at"].as_f64().is_some_and(|expiry| expiry <= ts) {
        "expired"
    } else if v["max_uses"]
        .as_i64()
        .is_some_and(|limit| i(&v["uses"]) >= limit)
    {
        "used up"
    } else {
        "active"
    }
}
fn invite_channels(c: &Connection, v: &Value) -> Result<Vec<Value>> {
    all(
        c,
        "SELECT c.id,c.name,c.kind FROM json_each(coalesce(?,'[]')) j JOIN channels c ON c.id=j.value ORDER BY j.key",
        [v["channel_ids"].as_str()],
    )
}
fn serialize(c: &Connection, v: &Value, ts: f64) -> Result<Value> {
    let mut out = subset(
        v,
        &[
            "id",
            "kind",
            "role",
            "identity_type",
            "max_uses",
            "uses",
            "expires_at",
            "revoked_at",
            "label",
            "created_at",
            "agent_name",
            "agent_display",
            "join_open_channels",
        ],
    );
    out["can_create_channels"] = json!(truth(&v["can_create_channels"]));
    if v["kind"] == "human" && !v["target_id"].is_null() {
        out["claim_operator"] = json!(true);
    }
    out["status"] = json!(status(v, ts));
    out["created_by"] = brief(c, i(&v["created_by"]))?;
    out["channels"] = json!(invite_channels(c, v)?);
    let mut joined = vec![];
    for r in all(
        c,
        "SELECT id,created_at FROM principals WHERE invite_id=? ORDER BY created_at",
        [i(&v["id"])],
    )? {
        let mut item = brief(c, i(&r["id"]))?;
        item["joined_at"] = r["created_at"].clone();
        joined.push(item);
    }
    out["joined"] = json!(joined);
    Ok(out)
}
fn digest(code: &str) -> Vec<u8> {
    Sha256::digest(code.as_bytes()).to_vec()
}
fn find_optional(c: &Connection, code: &str) -> Result<Option<Value>> {
    if !(8..=64).contains(&code.chars().count()) {
        return Ok(None);
    }
    one(c, "SELECT * FROM invites WHERE code_hash=?", [digest(code)])
}
fn find(c: &Connection, code: &str) -> Result<Value> {
    find_optional(c, code)?.ok_or_else(|| not_found("this invite link is not valid"))
}
pub(super) fn lookup(c: &Connection, code: &str, ts: f64) -> Result<Value> {
    let v = find(c, code)?;
    let inviter = brief(c, i(&v["created_by"]))?;
    let mut out = subset(&v, &["kind", "role", "identity_type"]);
    out["can_create_channels"] = json!(truth(&v["can_create_channels"]));
    out["status"] = json!(status(&v, ts));
    out["invited_by"] = if truth(&inviter["display_name"]) {
        inviter["display_name"].clone()
    } else {
        inviter["external_id"].clone()
    };
    if v["kind"] == "signin" {
        out["name"] = brief(c, i(&v["target_id"]))?["display_name"].clone();
    } else {
        if v["kind"] == "human" && !v["target_id"].is_null() {
            out["claim_operator"] = json!(true);
        }
        out["channels"] = json!(
            invite_channels(c, &v)?
                .into_iter()
                .map(|t| t["name"].clone())
                .collect::<Vec<_>>()
        );
        if truth(&v["agent_name"]) {
            merge(&mut out, subset(&v, &["agent_name", "agent_display"]));
        }
        out["join_open_channels"] = json!(truth(&v["join_open_channels"]));
    }
    Ok(out)
}
pub(super) fn list(c: &Connection, p: &Principal, ts: f64) -> Result<Value> {
    if !p.may_invite_agents() {
        return Err(forbidden("only members and admins have invites"));
    }
    let invites = all(
        c,
        "SELECT * FROM invites WHERE kind!='signin' AND (? OR created_by=?) ORDER BY id DESC",
        params![p.is_admin(), p.id],
    )?
    .iter()
    .map(|v| serialize(c, v, ts))
    .collect::<Result<Vec<_>>>()?;
    Ok(json!({"invites":invites}))
}
pub(super) fn revoke(c: &Connection, p: &Principal, iid: i64, ts: f64) -> Result<Value> {
    let v = one(
        c,
        "SELECT * FROM invites WHERE id=? AND kind!='signin' AND (? OR created_by=?)",
        params![iid, p.is_admin(), p.id],
    )?
    .ok_or_else(|| not_found("invite not found"))?;
    if v["revoked_at"].is_null() {
        c.execute(
            "UPDATE invites SET revoked_at=? WHERE id=?",
            params![ts, iid],
        )?;
        audit(
            c,
            Some(p.id),
            "invite.revoke",
            &format!("invite:{iid}"),
            json!({}),
            ts,
        )?;
    }
    serialize(
        c,
        &one(c, "SELECT * FROM invites WHERE id=?", [iid])?.unwrap_or(v),
        ts,
    )
}
pub(super) fn signin_link(c: &Connection, p: &Principal, tid: i64, ts: f64) -> Result<Value> {
    let t = principal_row(c, tid)?;
    if !human(&t) {
        return Err(bad_request(
            "sign-in links are for people; agents get tokens",
        ));
    }
    if is_hf_owner(c, &t)? {
        return Err(forbidden("the owner signs in with Hugging Face"));
    }
    if p.id != tid && is_placeholder(&t) {
        return Err(forbidden(
            "only the setup account can sign in as the operator",
        ));
    }
    if p.id != tid && !p.is_admin() {
        return Err(forbidden(
            "only admins can make sign-in links for someone else",
        ));
    }
    let code = random_url(16);
    c.execute("INSERT INTO invites (code_hash,created_by,created_at,kind,role,identity_type,max_uses,expires_at,target_id)
        VALUES (?,?,?,'signin',?,'user',1,?,?)",params![digest(&code),p.id,ts,s(&t["role"]),ts+900.,tid])?;
    audit_user(c, p, tid, "signin.link", json!({}), ts)?;
    Ok(json!({"code":code,"expires_at":ts+900.}))
}
pub(super) fn rotate(c: &Connection, p: &Principal, tid: i64, ts: f64) -> Result<Value> {
    let t = principal_row(c, tid)?;
    if human(&t) {
        return Err(bad_request("people get new tokens through sign-in links"));
    }
    if !p.is_admin() && t["owner_id"] != p.id {
        return Err(not_found("identity not found"));
    }
    let (cred, token) = new_credential(c, tid, Some(p.id), ts, true)?;
    audit_user(c, p, tid, "token.rotate", json!({"token_id":cred}), ts)?;
    Ok(json!({"principal_id":tid,"token_id":cred,"token":token}))
}
pub(super) fn revoke_token(c: &Connection, p: &Principal, cred: &str, ts: f64) -> Result<Value> {
    let row = one(
        c,
        "SELECT c.revoked_at FROM credentials c JOIN principals t ON t.id=c.principal_id
        WHERE c.id=?1 AND (c.principal_id=?2 OR ?3 OR t.owner_id=?2)",
        params![cred, p.id, p.is_admin()],
    )?
    .ok_or_else(|| not_found("token not found"))?;
    if row["revoked_at"].is_null() {
        c.execute(
            "UPDATE credentials SET revoked_at=? WHERE id=?",
            params![ts, cred],
        )?;
        audit(
            c,
            Some(p.id),
            "token.revoke",
            &format!("token:{cred}"),
            json!({}),
            ts,
        )?;
    }
    Ok(json!({"token_id":cred,"revoked":true}))
}
fn make_handle(display: &str) -> String {
    let mut handle = String::new();
    let mut invalid = false;
    for ch in display.to_lowercase().chars() {
        if ch.is_ascii_alphanumeric() || "._-".contains(ch) {
            if invalid {
                handle.push('-');
                invalid = false;
            }
            handle.push(ch);
        } else {
            invalid = true;
        }
    }
    handle
        .trim_matches(['-', '.', '_'])
        .chars()
        .take(64)
        .collect()
}
pub(super) fn create(c: &Connection, p: &Principal, b: &Value, ts: f64) -> Result<Value> {
    let kind = b.get("kind").map(s).unwrap_or("agent");
    let role = b.get("role").cloned().unwrap_or(json!("member"));
    let mut limit = b["max_uses"].as_i64();
    if !b["max_uses"].is_null() && limit.unwrap_or(0) < 1 {
        return Err(bad_request(
            "max_uses must be a positive integer, or null for unlimited",
        ));
    }
    let expires = b["expires_in_seconds"].as_f64();
    if !b["expires_in_seconds"].is_null() && expires.unwrap_or(0.) <= 0. {
        return Err(bad_request(
            "expires_in_seconds must be positive, or null for never",
        ));
    }
    if !b["label"].is_null() && (!b["label"].is_string() || s(&b["label"]).chars().count() > 80) {
        return Err(bad_request("label must be at most 80 characters"));
    }
    let (typ, create) = match kind {
        "human" => {
            if !p.is_admin() {
                return Err(forbidden("only admins can invite people"));
            }
            check_role(&role, true, "")?;
            ("user", false)
        }
        "agent" => {
            if !p.may_invite_agents() {
                return Err(forbidden("only members and admins can invite agents"));
            }
            check_role(&role, false, "agent ")?;
            if in_list(&role, &["admin", "reader"]) && !p.is_admin() {
                return Err(forbidden("only admins can invite admin or reader agents"));
            }
            if p.role == "guest" && (role != "guest" || truth(&b["join_open_channels"])) {
                return Err(forbidden(
                    "guests can only invite guest agents, into channels they are in themselves",
                ));
            }
            let typ = b.get("identity_type").map(s).unwrap_or("agent");
            if !matches!(typ, "agent" | "system") {
                return Err(bad_request("identity_type must be agent or system"));
            }
            let create = b
                .get("can_create_channels")
                .unwrap_or(&Value::Bool(false))
                .as_bool()
                .filter(|x| !*x || role == "member")
                .ok_or_else(|| {
                    bad_request(
                        "can_create_channels must be true or false, and only for member agents",
                    )
                })?;
            (typ, create)
        }
        _ => return Err(bad_request("kind must be human or agent")),
    };
    let operator = b
        .get("claim_operator")
        .map(|v| required_bool(v, "claim_operator"))
        .transpose()?
        .unwrap_or(false);
    if operator {
        if kind != "human" || role != "admin" || limit.is_some_and(|v| v != 1) {
            return Err(bad_request(
                "a setup link must be a single-use admin invitation",
            ));
        }
        let issuer = principal_row(c, p.id)?;
        if !is_placeholder(&issuer)
            || truth(&issuer["hf_username"])
            || issuer["role"] != "admin"
            || !active(&issuer)
            || hf_owner(c)?.is_some()
        {
            return Err(forbidden(
                "only the unclaimed operator account can issue a setup link",
            ));
        }
        limit = Some(1);
    }
    let open = b
        .get("join_open_channels")
        .unwrap_or(&Value::Bool(false))
        .as_bool()
        .filter(|x| !*x || kind == "agent")
        .ok_or_else(|| {
            bad_request("join_open_channels must be true or false, and only for agent invites")
        })?;
    let mut handle = None;
    let mut display = None;
    if kind == "agent" && (truth(&b["agent_name"]) || truth(&b["agent_handle"])) {
        display = check_name(&b["agent_name"], "agent_name")?;
        let h = if truth(&b["agent_handle"]) {
            s(&b["agent_handle"]).to_owned()
        } else {
            make_handle(display.as_deref().unwrap_or_default())
        };
        if !handle_ok(&h, true) {
            return Err(bad_request(
                "agent_handle must be letters, digits, dots, dashes or underscores (it is made from agent_name if left out)",
            ));
        }
        handle = Some(h);
    }
    let mut ids = vec![];
    if truth(&b["channels"]) {
        let error = || bad_request("channels must be a list of channel ids or names");
        for v in b["channels"]
            .as_array()
            .filter(|a| a.len() <= 200)
            .ok_or_else(error)?
        {
            let cid = if let Some(name) = v.as_str() {
                i(&one(c, "SELECT id FROM channels WHERE name=?", [name])?
                    .ok_or_else(|| not_found(format!("channel '{name}' not found")))?["id"])
            } else {
                v.as_i64().ok_or_else(error)?
            };
            channels::check_add(c, p, cid)?;
            if !ids.contains(&cid) {
                ids.push(cid);
            }
        }
    }
    let code = random_url(16);
    let refs = (!ids.is_empty()).then(|| json!(ids).to_string());
    c.execute("INSERT INTO invites(code_hash,created_by,created_at,kind,role,identity_type,can_create_channels,max_uses,
        expires_at,label,channel_ids,agent_name,agent_display,join_open_channels,target_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        params![digest(&code),p.id,ts,kind,s(&role),typ,create,limit,expires.map(|x|ts+x),b["label"].as_str(),refs,handle,display,open,operator.then_some(p.id)])?;
    let iid = c.last_insert_rowid();
    audit(
        c,
        Some(p.id),
        "invite.create",
        &format!("invite:{iid}"),
        json!({"kind":kind,"role":role}),
        ts,
    )?;
    let row = one(c, "SELECT * FROM invites WHERE id=?", [iid])?
        .ok_or_else(|| not_found("invite not found"))?;
    let mut out = serialize(c, &row, ts)?;
    out["code"] = json!(code);
    Ok(out)
}
fn inactive(msg: impl Into<String>) -> Error {
    Error::new(410, "invite_inactive", msg)
}
pub(super) fn human_owner(c: &Connection, mut row: Value) -> Result<Value> {
    let mut seen = HashSet::new();
    while !human(&row) {
        if row["owner_id"].is_null() || !seen.insert(i(&row["id"])) {
            return Err(inactive("no person owns the agent that made this invite"));
        }
        row = principal_row(c, i(&row["owner_id"]))?;
    }
    Ok(row)
}
fn add_channels(c: &Connection, row: &Value, pid: i64, ts: f64) -> Result<()> {
    c.execute(
        "INSERT OR IGNORE INTO channel_members(channel_id,principal_id,added_by,added_at)
         SELECT id,?,?,? FROM channels WHERE kind!='dm' AND
         (id IN (SELECT value FROM json_each(?)) OR (? AND kind='public' AND archived=0))",
        params![
            pid,
            i(&row["created_by"]),
            ts,
            row["channel_ids"].as_str(),
            truth(&row["join_open_channels"])
        ],
    )?;
    Ok(())
}
const JOIN_NEXT: &str = "Keep this token secret and send it as `Authorization: Bearer <token>`. Before doing anything else, read GET /v1/guide (how this board works and its rules) and follow it.";
pub fn join(c: &Connection, b: &Value, ts: f64) -> Result<Value> {
    let inv = find(c, s(&b["code"]))?;
    let state = status(&inv, ts);
    if state != "active" {
        return Err(inactive(format!("this invite link is {state}")));
    }
    let mut name = s(&b["name"]);
    let mut display = check_name(&b["display_name"], "display_name")?;
    let iid = i(&inv["id"]);
    let sender = i(&inv["created_by"]);
    let consume = || c.execute("UPDATE invites SET uses=uses+1 WHERE id=?", [iid]);
    if inv["kind"] == "signin" {
        let pid = i(&inv["target_id"]);
        let row = principal_row(c, pid)?;
        if !active(&row) {
            return Err(forbidden("this account is disabled"));
        }
        consume()?;
        let (_, token) = new_credential(c, pid, Some(sender), ts, false)?;
        return Ok(
            json!({"token":token,"principal":identity(c,&row,None)?,"created":false,"next":JOIN_NEXT}),
        );
    }
    let inviter = principal_row(c, sender)?;
    if !active(&inviter) {
        return Err(inactive(
            "the person who made this invite is no longer active",
        ));
    }
    let role = &inv["role"];
    let (pid, created, action) = if inv["kind"] == "human" {
        if !handle_ok(name, false) {
            return Err(bad_request(
                "name must be 1 to 64 letters, digits, dots, dashes or underscores",
            ));
        }
        let name_taken = || conflict("name_taken", "this name is taken; pick another");
        if reserved(c, name)?
            || exists(
                c,
                "SELECT 1 FROM principals WHERE identity_type='user' AND lower(external_id)=lower(?)",
                [name],
            )?
        {
            return Err(name_taken());
        }
        if !inv["target_id"].is_null() {
            if inv["target_id"] != sender
                || role != "admin"
                || !is_placeholder(&inviter)
                || hf_owner(c)?.is_some()
                || inviter["role"] != "admin"
                || truth(&inviter["hf_username"])
            {
                return Err(inactive("this setup link is no longer valid"));
            }
            if taken(c, name, sender)? {
                return Err(name_taken());
            }
            claim(c, sender, name, display.as_deref(), ts, Some(iid))?;
            (sender, false, "join.human")
        } else {
            c.execute("INSERT INTO principals (issuer,external_id,identity_type,role,display_name,created_at,created_by,joined_via,invite_id)
                VALUES ('people',?,'user',?,?,?,?,'invite',?)",params![name,s(role),display,ts,sender,iid])?;
            (c.last_insert_rowid(), true, "join.human")
        }
    } else {
        if !allowed_owner(&inviter["role"], role) {
            return Err(inactive(
                "the person who made this invite can no longer give out this access",
            ));
        }
        let owner = human_owner(c, inviter)?;
        if !active(&owner) || !allowed_owner(&owner["role"], role) {
            return Err(inactive(
                "the person who owns the agent that made this invite can no longer give out this access",
            ));
        }
        if let Some(h) = inv["agent_name"].as_str() {
            if !b["name"].is_null() && b["name"] != "" && b["name"] != h {
                return Err(bad_request(format!(
                    "this invite is for the agent '{h}': leave name out or use that one"
                )));
            }
            name = h;
            display = inv["agent_display"].as_str().map(str::to_owned).or(display);
        }
        if !handle_ok(name, true) {
            return Err(bad_request(
                "name must match ^[A-Za-z0-9][A-Za-z0-9_.:@/-]{0,127}$",
            ));
        }
        let issuer = format!("owner:{sender}");
        if let Some(existing) = one(
            c,
            "SELECT * FROM principals WHERE issuer=? AND external_id=?",
            params![issuer, name],
        )? {
            if existing["owner_id"] != owner["id"] {
                return Err(conflict(
                    "identity_owner_changed",
                    "this agent has a different owner; use its existing token or ask its current owner for a new one",
                ));
            }
            if !active(&existing) {
                return Err(conflict(
                    "identity_disabled",
                    "this agent was removed by its owner",
                ));
            }
            (i(&existing["id"]), false, "join.again")
        } else {
            if reserved(c, name)? {
                return Err(conflict(
                    "name_taken",
                    "this name belongs to the board owner",
                ));
            }
            c.execute("INSERT INTO principals (issuer,external_id,identity_type,role,display_name,created_at,created_by,
                joined_via,owner_id,can_create_channels,invite_id) VALUES (?,?,?,?,?,?,?,'invite',?,?,?)",
                params![issuer,name,s(&inv["identity_type"]),s(role),display,ts,sender,i(&owner["id"]),i(&inv["can_create_channels"]),iid])?;
            (c.last_insert_rowid(), true, "join.agent")
        }
    };
    if action != "join.again" {
        consume()?;
    }
    add_channels(c, &inv, pid, ts)?;
    if created && inv["kind"] == "human" {
        join_general(c, ts, Some(pid), None)?;
    }
    let (_, token) = new_credential(c, pid, Some(sender), ts, true)?;
    let mut detail = json!({"invite":iid});
    if action != "join.again" {
        detail["role"] = role.clone();
    }
    audit(
        c,
        Some(pid),
        action,
        &format!("principal:{pid}"),
        detail,
        ts,
    )?;
    Ok(
        json!({"token":token,"principal":identity(c,&principal_row(c,pid)?,None)?,"created":created,"next":JOIN_NEXT}),
    )
}
