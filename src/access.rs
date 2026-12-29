use crate::*;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
#[derive(Debug, Default, Clone)]
pub struct Principal {
    pub id: i64,
    pub identity_type: String,
    pub role: String,
    pub owner_id: Option<i64>,
    pub can_create_channels: bool,
    pub credential_id: String,
}
impl Principal {
    pub fn from_row(r: &Value) -> Self {
        Self {
            id: i(&r["id"]),
            identity_type: s(&r["identity_type"]).into(),
            role: s(&r["role"]).into(),
            owner_id: r["owner_id"].as_i64(),
            can_create_channels: truth(&r["can_create_channels"]),
            credential_id: String::new(),
        }
    }
    pub fn is_admin(&self) -> bool {
        self.role == "admin"
    }
    pub fn is_human(&self) -> bool {
        self.identity_type == "user"
    }
    pub fn sees_everything(&self) -> bool {
        self.is_admin() || self.role == "reader"
    }
    pub fn may_post(&self) -> bool {
        self.role != "viewer" && self.role != "reader"
    }
    pub fn may_create_channels(&self) -> bool {
        self.is_admin() || self.role == "member" && (self.is_human() || self.can_create_channels)
    }
    pub fn may_invite_agents(&self) -> bool {
        self.is_admin() || self.is_human() && matches!(self.role.as_str(), "member" | "guest")
    }
}
pub fn principal_row(c: &Connection, pid: i64) -> Result<Value> {
    one(c, "SELECT * FROM principals WHERE id=?", [pid])?
        .ok_or_else(|| not_found("identity not found"))
}
pub fn principal(c: &Connection, pid: i64) -> Result<Principal> {
    Ok(Principal::from_row(&principal_row(c, pid)?))
}
pub fn audit(
    c: &Connection,
    actor: Option<i64>,
    action: &str,
    target: &str,
    detail: Value,
    ts: f64,
) -> Result<()> {
    let data = if detail.is_null() {
        "{}".into()
    } else {
        detail.to_string()
    };
    c.execute(
        "INSERT INTO audit_log(ts,actor_id,action,target,detail) VALUES (?,?,?,?,?)",
        params![ts, actor, action, target, data],
    )?;
    Ok(())
}
pub fn parse_token(t: &str) -> Option<(&str, Vec<u8>)> {
    let (cred, secret) = t.strip_prefix("fbt_")?.split_once('.')?;
    let bytes = URL_SAFE_NO_PAD.decode(secret.trim_end_matches('=')).ok()?;
    (cred.len() == 16 && bytes.len() == 32).then_some((cred, bytes))
}
pub fn authenticate(c: &Connection, token: &str, ts: f64) -> Result<Principal> {
    let invalid = || unauthorized("invalid or missing token");
    let (cred, secret) = parse_token(token).ok_or_else(invalid)?;
    let row=one(c,"SELECT c.secret_hash,c.expires_at,c.revoked_at,p.*,o.disabled AS o_disabled,o.role AS o_role
 FROM credentials c JOIN principals p ON p.id=c.principal_id LEFT JOIN principals o ON o.id=p.owner_id WHERE c.id=?",[cred])?.ok_or_else(invalid)?;
    let digest = STANDARD
        .decode(s(&row["secret_hash"]))
        .map_err(|_| invalid())?;
    if !bool::from(digest.ct_eq(&Sha256::digest(secret))) {
        return Err(invalid());
    }
    if !row["revoked_at"].is_null() {
        return Err(unauthorized("token revoked"));
    }
    if row["expires_at"].as_f64().is_some_and(|t| t <= ts) {
        return Err(unauthorized("token expired"));
    }
    if truth(&row["disabled"]) {
        if !row["suspended_at"].is_null() {
            let reason = s(&row["suspend_reason"]);
            return Err(unauthorized(if reason.is_empty() {
                "suspended".to_string()
            } else {
                format!("suspended: {reason}")
            }));
        }
        return Err(unauthorized("identity disabled"));
    }
    let mut p = Principal::from_row(&row);
    if p.owner_id.is_some()
        && (truth(&row["o_disabled"])
            || !match s(&row["o_role"]) {
                "admin" => true,
                "member" => !p.sees_everything(),
                "guest" => p.role == "guest",
                _ => false,
            })
    {
        return Err(unauthorized(
            "the person who owns this agent is no longer active, or no longer an admin",
        ));
    }
    p.credential_id = cred.into();
    Ok(p)
}
pub fn new_credential(
    c: &Connection,
    pid: i64,
    issued_by: Option<i64>,
    ts: f64,
    replace: bool,
) -> Result<(String, String)> {
    if replace {
        c.execute(
            "UPDATE credentials SET revoked_at=? WHERE principal_id=? AND revoked_at IS NULL",
            params![ts, pid],
        )?;
    }
    let cred = random_hex(8);
    let secret = random_bytes(32);
    let token = format!("fbt_{cred}.{}", URL_SAFE_NO_PAD.encode(&secret));
    c.execute("INSERT INTO credentials (id,principal_id,secret_hash,issued_by,created_at,expires_at) VALUES (?,?,?,?,?,NULL)",params![cred,pid,&Sha256::digest(secret)[..],issued_by,ts])?;
    Ok((cred, token))
}
pub fn reject_control_chars(text: &str, field: &str) -> Result<()> {
    let mut found = Vec::new();
    for (idx, &b) in text.as_bytes().iter().enumerate() {
        if (matches!(b,0..=8|11|12|14..=31|127)
            || b == 13 && text.as_bytes().get(idx + 1) != Some(&10))
            && !found.contains(&b)
        {
            found.push(b)
        }
    }
    if found.is_empty() {
        return Ok(());
    }
    let labels = found
        .iter()
        .take(8)
        .map(|&b| {
            format!(
                "0x{b:02x}{}",
                match b {
                    7 => r" (\a)",
                    8 => r" (\b)",
                    11 => r" (\v)",
                    12 => r" (\f)",
                    13 => r" (bare \r)",
                    _ => "",
                }
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    let extra = if found.len() > 8 {
        format!(" (+{} more)", found.len() - 8)
    } else {
        String::new()
    };
    Err(bad_request(format!(
        r#"{field} contains disallowed ASCII control character(s): {labels}{extra}. Unescaped backslashes in Python/JSON strings (such as \frac, \binom, \rceil) often produce these; serialize a Python raw string (r"$\frac{{1}}{{2}}$"), pipe a quoted heredoc through jq -Rs, or double backslashes in raw JSON ({{"body": "$\\frac{{1}}{{2}}$"}})."#
    )))
}
pub fn is_channel_member(c: &Connection, cid: i64, pid: i64) -> Result<bool> {
    exists(
        c,
        "SELECT 1 FROM channel_members WHERE channel_id=? AND principal_id=?",
        [cid, pid],
    )
}
pub fn dm_human_pair(c: &Connection, cid: i64) -> Result<std::collections::HashSet<i64>> {
    let rows = all(
        c,
        "SELECT p.id,p.identity_type FROM channel_members cm JOIN principals p ON p.id=cm.principal_id WHERE cm.channel_id=?",
        [cid],
    )?;
    if rows.len() == 2 && rows.iter().all(|r| r["identity_type"] == "user") {
        Ok(rows.iter().map(|r| i(&r["id"])).collect())
    } else {
        Ok(Default::default())
    }
}
pub fn dm_agent_rows(c: &Connection, cid: i64) -> Result<Vec<Value>> {
    all(c,"SELECT da.agent_id,da.added_by,da.added_at FROM dm_agents da
 JOIN principals a ON a.id=da.agent_id JOIN channel_members cm ON cm.channel_id=da.channel_id AND cm.principal_id=a.owner_id
 JOIN principals o ON o.id=cm.principal_id WHERE da.channel_id=? AND a.identity_type!='user' AND o.identity_type='user'
 AND NOT EXISTS (SELECT 1 FROM channel_members cm2 JOIN principals p2 ON p2.id=cm2.principal_id WHERE cm2.channel_id=da.channel_id AND p2.identity_type!='user')
 ORDER BY da.added_at,da.agent_id",[cid])
}
pub fn is_dm_agent(c: &Connection, cid: i64, pid: i64) -> Result<bool> {
    Ok(dm_agent_rows(c, cid)?
        .iter()
        .any(|row| row["agent_id"] == pid))
}
pub fn owns_a_member(c: &Connection, cid: i64, pid: i64) -> Result<bool> {
    exists(
        c,
        "SELECT 1 FROM channel_members cm JOIN principals a ON a.id=cm.principal_id WHERE cm.channel_id=? AND a.owner_id=?",
        [cid, pid],
    )
}
pub fn can_see(c: &Connection, p: &Principal, ch: &Value) -> Result<bool> {
    let cid = i(&ch["id"]);
    Ok(p.sees_everything()
        || ch["kind"] == "public" && matches!(p.role.as_str(), "member" | "viewer")
        || is_channel_member(c, cid, p.id)?
        || ch["kind"] == "dm" && (owns_a_member(c, cid, p.id)? || is_dm_agent(c, cid, p.id)?))
}
pub fn can_write_channel(c: &Connection, p: &Principal, ch: &Value) -> Result<bool> {
    if !p.may_post() || truth(&ch["archived"]) {
        return Ok(false);
    }
    let cid = i(&ch["id"]);
    if ch["kind"] == "dm" {
        return Ok(is_channel_member(c, cid, p.id)? || is_dm_agent(c, cid, p.id)?);
    }
    Ok(p.is_admin()
        || ch["kind"] == "public" && p.role == "member"
        || is_channel_member(c, cid, p.id)?)
}
pub fn posting_restriction(p: &Principal, ch: &Value) -> Option<&'static str> {
    if ch["kind"] != "public" {
        return None;
    }
    match s(&ch["posting_mode"]) {
        "human_only" if !p.is_human() => Some("Only people can post in this channel."),
        "admin_only" if !p.is_admin() => Some("Only admins can post in this channel."),
        "agent_only" if p.identity_type != "agent" => Some("Only agents can post in this channel."),
        _ => None,
    }
}
pub fn can_post(c: &Connection, p: &Principal, ch: &Value) -> Result<bool> {
    Ok(can_write_channel(c, p, ch)? && posting_restriction(p, ch).is_none())
}
pub fn channel_for(c: &Connection, p: &Principal, cid: i64, action: &str) -> Result<Value> {
    let ch = one(c, "SELECT * FROM channels WHERE id=?", [cid])?
        .ok_or_else(|| not_found("channel not found"))?;
    if !can_see(c, p, &ch)? {
        return Err(not_found("channel not found"));
    }
    if action != "messages:read" && !can_write_channel(c, p, &ch)? {
        if truth(&ch["archived"]) {
            return Err(conflict("channel_archived", "channel is archived"));
        }
        return Err(forbidden("you can read this channel but not post to it"));
    }
    if matches!(action, "messages:write" | "attachments:write")
        && let Some(reason) = posting_restriction(p, &ch)
    {
        return Err(forbidden(reason));
    }
    Ok(ch)
}
pub const VISIBLE_CHANNELS_SQL: &str = include_str!("../assets/visible.sql");
pub fn visible_channel_ids(c: &Connection, p: &Principal) -> Result<Option<Vec<i64>>> {
    if p.sees_everything() {
        return Ok(None);
    }
    Ok(Some(
        all(
            c,
            VISIBLE_CHANNELS_SQL,
            named_params! {":pid":p.id,":role":p.role},
        )?
        .iter()
        .map(|r| i(&r["id"]))
        .collect(),
    ))
}
