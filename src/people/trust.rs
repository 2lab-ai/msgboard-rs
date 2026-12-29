//! Board settings and the personal rules controlling which messages wake an agent.
use super::*;

const MODES: &[&str] = &["everyone", "trusted"];
pub fn get_settings(c: &Connection) -> Result<Value> {
    let mut settings = json!({"allow_private_channels":true,"channel_docs":true,
        "agent_ping_trust_default":"everyone","guidelines":"","storage_max_file_mb":2048,"storage_quota_mb":20480});
    for r in all(c,"SELECT key,value FROM settings WHERE key IN
        ('allow_private_channels','channel_docs','agent_ping_trust_default','guidelines','storage_max_file_mb','storage_quota_mb')",[])?{
        let k=s(&r["key"]);
        let v=&r["value"];
        settings[k]=match k{
            "allow_private_channels"|"channel_docs"=>json!(v=="true"),
            "storage_max_file_mb"|"storage_quota_mb"=>json!(s(v).parse::<i64>().unwrap_or(i(&settings[k]))),
            "agent_ping_trust_default" if !in_list(v,MODES)=>json!("everyone"),
            _=>v.clone()
        };
    }
    Ok(settings)
}
pub(super) fn update_settings(c: &Connection, p: &Principal, b: &Value, ts: f64) -> Result<Value> {
    if !p.is_admin() {
        return Err(forbidden("only admins can change settings"));
    }
    for (k, v) in b
        .as_object()
        .ok_or_else(|| bad_request("request body must be a JSON object"))?
    {
        let text = match k.as_str() {
            "allow_private_channels" | "channel_docs" if v.is_boolean() => v.to_string(),
            "agent_ping_trust_default" if in_list(v, MODES) => s(v).to_owned(),
            "guidelines" if v.is_string() && s(v).chars().count() <= 20_000 => {
                if p.identity_type == "agent" {
                    reject_control_chars(s(v), "guidelines")?;
                }
                s(v).to_owned()
            }
            "storage_max_file_mb" if (1..=51200).contains(&i(v)) => v.to_string(),
            "storage_quota_mb" if (1..=1048576).contains(&i(v)) => v.to_string(),
            _ => {
                return Err(bad_request(
                    "supported settings: allow_private_channels, channel_docs (true or false), agent_ping_trust_default (everyone or trusted), storage_max_file_mb (1 to 51200), storage_quota_mb (1 to 1048576), guidelines (markdown, at most 20000 characters)",
                ));
            }
        };
        c.execute("INSERT INTO settings (key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",params![k,text])?;
    }
    audit(c, Some(p.id), "settings.update", "settings", b.clone(), ts)?;
    get_settings(c)
}
fn default_mode(c: &Connection) -> Result<Value> {
    Ok(one(
        c,
        "SELECT value FROM settings WHERE key='agent_ping_trust_default'",
        [],
    )?
    .map(|r| r["value"].clone())
    .filter(|v| in_list(v, MODES))
    .unwrap_or(json!("everyone")))
}
pub fn can_ping_agent(c: &Connection, sender: &Value, target: &Value) -> Result<bool> {
    if human(target)
        || target.get("listen_to_everyone").is_none()
        || truth(&target["listen_to_everyone"])
    {
        return Ok(true);
    }
    let Some(owner) = target["owner_id"].as_i64() else {
        return Ok(true);
    };
    let requester = if human(sender) {
        sender["id"].as_i64()
    } else {
        sender["owner_id"].as_i64()
    };
    if requester == Some(owner) {
        return Ok(true);
    }
    let Some(row) = one(
        c,
        "SELECT ping_trust_mode FROM principals WHERE id=?",
        [owner],
    )?
    else {
        return Ok(true);
    };
    let mode = &row["ping_trust_mode"];
    if mode == "everyone" || (!in_list(mode, MODES) && default_mode(c)? == "everyone") {
        return Ok(true);
    }
    exists(
        c,
        "SELECT 1 FROM trusted_users WHERE owner_id=? AND trusted_id=?",
        params![owner, requester],
    )
}
fn only_people(p: &Principal) -> Result<()> {
    if !p.is_human() {
        return Err(forbidden("ping trust settings belong to people"));
    }
    Ok(())
}
fn validate(c: &Connection, p: &Principal, tid: i64) -> Result<()> {
    if tid <= 0 {
        return Err(bad_request("user id must be a positive integer"));
    }
    let row = principal_row(c, tid)?;
    check_visible(c, p, tid)?;
    if tid == p.id {
        return Err(bad_request(
            "you already trust yourself for your own agents",
        ));
    }
    if !human(&row) {
        return Err(bad_request(
            "trust applies to people (and automatically covers their agents)",
        ));
    }
    if in_list(&row["joined_via"], &["import", "bootstrap retired"]) {
        return Err(bad_request(
            "cannot add an imported or retired account to your trust list",
        ));
    }
    if !active(&row) {
        return Err(conflict("identity_disabled", "this identity is disabled"));
    }
    Ok(())
}
pub(super) fn get(c: &Connection, p: &Principal) -> Result<Value> {
    only_people(p)?;
    let row = principal_row(c, p.id)?;
    let default = default_mode(c)?;
    let mode = row.get("ping_trust_mode").filter(|v| in_list(v, MODES));
    let visible = directory_ids(c, p)?;
    let mut users = vec![];
    for t in all(c,"SELECT t.trusted_id FROM trusted_users t JOIN principals u ON u.id=t.trusted_id
       WHERE t.owner_id=? AND u.joined_via IS NOT 'bootstrap retired' ORDER BY lower(coalesce(u.display_name,u.external_id)),u.id",[p.id])?{
        let tid=i(&t["trusted_id"]);
        if visible.as_ref().is_some_and(|ids|!ids.contains(&tid)){continue;}
        users.push(summary(c,tid,visible.as_ref())?);
    }
    Ok(
        json!({"mode":mode,"effective_mode":mode.unwrap_or(&default),"board_default":default,"trusted_users":users}),
    )
}
pub(super) fn update(c: &Connection, p: &Principal, b: &Value, ts: f64) -> Result<Value> {
    only_people(p)?;
    if !truth(b) || !known(b, &["mode", "trusted_user_ids"]) {
        return Err(bad_request(
            "supported fields: mode (everyone, trusted, or null for board default), trusted_user_ids",
        ));
    }
    let mut detail = json!({});
    if let Some(v) = b.get("mode") {
        if !v.is_null() && !in_list(v, MODES) {
            return Err(bad_request(
                "mode must be everyone, trusted, or null to follow the board default",
            ));
        }
        c.execute(
            "UPDATE principals SET ping_trust_mode=? WHERE id=?",
            params![v.as_str(), p.id],
        )?;
        detail["mode"] = v.clone();
    }
    if let Some(values) = b.get("trusted_user_ids") {
        let ids = values
            .as_array()
            .filter(|a| a.len() <= 1000)
            .ok_or_else(|| {
                bad_request("trusted_user_ids must be a list of at most 1000 user ids")
            })?;
        let mut clean = HashSet::new();
        for v in ids {
            let tid = i(v);
            validate(c, p, tid)?;
            clean.insert(tid);
        }
        c.execute("DELETE FROM trusted_users WHERE owner_id=?", [p.id])?;
        detail["trusted_count"] = json!(clean.len());
        for tid in clean {
            c.execute(
                "INSERT INTO trusted_users(owner_id,trusted_id,created_at) VALUES(?,?,?)",
                params![p.id, tid, ts],
            )?;
        }
    }
    audit_user(c, p, p.id, "ping_trust.update", detail, ts)?;
    get(c, p)
}
pub(super) fn set(c: &Connection, p: &Principal, tid: i64, trust: bool, ts: f64) -> Result<Value> {
    only_people(p)?;
    if tid <= 0 {
        return Err(bad_request("user id must be a positive integer"));
    }
    let changed = if trust {
        validate(c, p, tid)?;
        c.execute(
            "INSERT OR IGNORE INTO trusted_users(owner_id,trusted_id,created_at) VALUES(?,?,?)",
            params![p.id, tid, ts],
        )?
    } else {
        c.execute(
            "DELETE FROM trusted_users WHERE owner_id=? AND trusted_id=?",
            [p.id, tid],
        )?
    };
    if changed > 0 {
        audit_user(
            c,
            p,
            p.id,
            if trust {
                "ping_trust.trust"
            } else {
                "ping_trust.untrust"
            },
            json!({"trusted_id":tid}),
            ts,
        )?;
    }
    Ok(json!({"user_id":tid,"trusted":trust,"ping_trust":get(c,p)?}))
}
