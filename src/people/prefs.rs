//! Personal sidebar layouts are revisioned independently for channels and DMs.
use super::*;
const TAB_COLORS: &[&str] = &[
    "#dc2626", "#ea580c", "#ca8a04", "#16a34a", "#0d9488", "#2563eb", "#7c3aed", "#db2777",
];
const THEMES: &[&str] = &[
    "swiss",
    "ledger",
    "terminal",
    "messenger",
    "paper",
    "grid",
    "ruled",
    "cards",
];
const COLORS: &[&str] = &["ink", "green", "blue", "rust", "violet", "amber"];
const FIELDS: &[&str] = &[
    "channel_order",
    "channel_groups",
    "channel_groups_rev",
    "dm_order",
    "dm_groups",
    "dm_groups_rev",
    "show_private",
    "hide_archived",
    "hidden_dms",
    "tab_color",
    "theme",
    "theme_colors",
    "line_limit",
    "appearance",
    "hide_unjoined",
    "boards",
    "summary_agent_id",
    "summary_prompt",
];
pub fn get_prefs(c: &Connection, pid: i64) -> Result<Value> {
    Ok(one(c, "SELECT prefs FROM principals WHERE id=?", [pid])?
        .map(|r| parsed(&r["prefs"], json!({})))
        .unwrap_or(json!({})))
}
fn save(c: &Connection, pid: i64, prefs: &Value) -> Result<()> {
    c.execute(
        "UPDATE principals SET prefs=? WHERE id=?",
        params![truth(prefs).then(|| prefs.to_string()), pid],
    )?;
    Ok(())
}
fn store(prefs: &mut Value, key: &str, v: Value) {
    if truth(&v) {
        prefs[key] = v;
    } else {
        without(prefs, key);
    }
}
fn bump(prefs: &mut Value, key: &str) {
    prefs[key] = json!(i(&prefs[key]) + 1);
}
fn boards(v: &Value) -> Result<Value> {
    if v.is_null() {
        return Ok(Value::Null);
    }
    let rows = v.as_array().filter(|a| a.len() <= 12).ok_or_else(|| {
        bad_request("boards must be a list of at most 12 {url, label} entries, or null")
    })?;
    let mut entries = vec![];
    for row in rows {
        let url = s(&row["url"]);
        let label = s(&row["label"]).trim();
        let safe = url::Url::parse(url).is_ok_and(|u| {
            u.has_host()
                && u.username().is_empty()
                && u.password().is_none()
                && (u.scheme() == "https"
                    || (u.scheme() == "http"
                        && matches!(u.host_str(), Some("localhost" | "127.0.0.1"))))
        });
        if !known(row, &["url", "label"])
            || !safe
            || url.chars().count() > 300
            || !(1..=40).contains(&label.chars().count())
        {
            return Err(bad_request(
                "each board needs an https:// url (at most 300 characters) and a label of 1 to 40 characters",
            ));
        }
        entries.push(json!({"url":url,"label":label}));
    }
    Ok(json!(entries))
}
fn clean_groups(v: &Value, key: &str, noun: &str) -> Result<Value> {
    let groups = v
        .as_array()
        .filter(|a| a.len() <= 50)
        .ok_or_else(|| bad_request(format!("{key} must be a list of at most 50 groups")))?;
    let mut gids = HashSet::new();
    let mut cids = HashSet::new();
    let mut results = vec![];
    for group in groups {
        if !known(group, &["id", "name", "channels", "collapsed"]) {
            return Err(bad_request(format!(
                "a {noun} group has id, name, channels and collapsed fields"
            )));
        }
        let gid = s(&group["id"]);
        let name = s(&group["name"]);
        if !(1..=64).contains(&gid.len())
            || !gid
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
            || !gids.insert(gid)
        {
            return Err(bad_request(
                "group ids must be unique, using 1-64 letters, digits, - or _",
            ));
        }
        if !(1..=80).contains(&name.trim().chars().count()) || name.bytes().any(|b| b < 32) {
            return Err(bad_request(
                "group names must be 1-80 characters without control characters",
            ));
        }
        let ids = group.get("channels").cloned().unwrap_or_else(|| json!([]));
        let ids = ids
            .as_array()
            .filter(|a| a.iter().all(|x| i(x) > 0))
            .ok_or_else(|| bad_request("group channels must be a list of positive channel ids"))?;
        let collapsed = group
            .get("collapsed")
            .map(|v| required_bool(v, "group collapsed"))
            .transpose()?
            .unwrap_or(false);
        if ids.iter().any(|id| !cids.insert(i(id))) {
            return Err(bad_request(format!(
                "a {noun} can only belong to one group"
            )));
        }
        if cids.len() > 1000 {
            return Err(bad_request(format!(
                "{key} may contain at most 1000 channel ids"
            )));
        }
        results.push(json!({"id":gid,"name":name.trim(),"channels":ids,"collapsed":collapsed}));
    }
    Ok(json!(results))
}
pub(super) fn update(c: &Connection, p: &Principal, b: &Value) -> Result<Value> {
    if !known(b, FIELDS) {
        return Err(bad_request(format!(
            "supported preferences: {}",
            FIELDS.join(", ")
        )));
    }
    let mut prefs = get_prefs(c, p.id)?;
    for (field, noun) in [
        ("channel_groups", "channel groups"),
        ("dm_groups", "direct message groups"),
    ] {
        let rev = format!("{field}_rev");
        if let Some(base) = b.get(&rev) {
            if !(b.get(field).is_some() || field == "dm_groups" && b.get("dm_order").is_some())
                || !base.is_i64()
            {
                let required = if field == "dm_groups" {
                    "dm_groups or dm_order"
                } else {
                    field
                };
                return Err(bad_request(format!(
                    "{rev} must be an integer sent with {required}"
                )));
            }
            let cur = i(&prefs[&rev]);
            if base != cur {
                return Err(conflict(
                    "groups_changed",
                    format!("your {noun} changed since you loaded them; reload and retry"),
                )
                .details(json!({(rev):cur})));
            }
        }
    }
    if b.get("summary_agent_id").is_some() || b.get("summary_prompt").is_some() {
        if !p.is_human() {
            return Err(forbidden("summary settings belong to people"));
        }
        if let Some(v) = b.get("summary_agent_id") {
            if !v.is_null() {
                if v.is_u64() && !v.is_i64() {
                    return Err(bad_request("summary_agent_id is too large"));
                }
                let aid = v
                    .as_i64()
                    .filter(|n| *n > 0)
                    .ok_or_else(|| bad_request("summary_agent_id must be a positive integer"))?;
                activity::summaries::agent(c, p, aid, None)?;
            }
            store(&mut prefs, "summary_agent_id", v.clone());
        }
        if let Some(v) = b.get("summary_prompt") {
            if !v.is_string() || s(v).chars().count() > 2000 {
                return Err(bad_request(
                    "summary_prompt must be at most 2000 characters",
                ));
            }
            reject_control_chars(s(v), "summary_prompt")?;
            prefs["summary_prompt"] = v.clone();
        }
    }
    for (key, choices, msg) in [
        (
            "tab_color",
            TAB_COLORS,
            format!(
                "tab_color must be one of {}, or null for the default",
                TAB_COLORS.join(", ")
            ),
        ),
        (
            "theme",
            THEMES,
            format!(
                "theme must be one of {}, or null for the standard look",
                THEMES.join(", ")
            ),
        ),
        (
            "appearance",
            &["light", "dark"][..],
            "appearance must be light, dark, or null to follow the device".to_owned(),
        ),
    ] {
        if let Some(v) = b.get(key) {
            if !v.is_null() && !in_list(v, choices) {
                return Err(bad_request(msg));
            }
            store(&mut prefs, key, v.clone());
        }
    }
    if let Some(v) = b.get("boards") {
        store(&mut prefs, "boards", boards(v)?);
    }
    if let Some(v) = b.get("theme_colors") {
        if !v.is_null()
            && (!known(v, THEMES)
                || v.as_object()
                    .is_none_or(|map| map.values().any(|color| !in_list(color, COLORS))))
        {
            return Err(bad_request(format!(
                "theme_colors must map themes ({}) to one of {}, or be null for the defaults",
                THEMES.join(", "),
                COLORS.join(", ")
            )));
        }
        store(&mut prefs, "theme_colors", v.clone());
    }
    for field in [
        "line_limit",
        "hide_archived",
        "show_private",
        "hide_unjoined",
    ] {
        if let Some(v) = b.get(field) {
            if required_bool(v, field)? || field == "hide_unjoined" {
                prefs[field] = v.clone();
            } else {
                without(&mut prefs, field);
            }
        }
    }
    for field in ["channel_order", "dm_order", "hidden_dms"] {
        if let Some(v) = b.get(field) {
            if !v.is_null() {
                let ids = v
                    .as_array()
                    .filter(|ids| {
                        ids.len() <= 1000
                            && ids.iter().all(|id| {
                                if field == "channel_order" {
                                    id.is_i64()
                                } else {
                                    i(id) > 0
                                }
                            })
                    })
                    .ok_or_else(|| {
                        bad_request(if field == "channel_order" {
                            "channel_order must be a list of channel ids".to_owned()
                        } else {
                            format!("{field} must be a list of at most 1000 positive channel ids")
                        })
                    })?;
                let mut seen = HashSet::new();
                let values = ids
                    .iter()
                    .filter(|id| seen.insert(i(id)))
                    .collect::<Vec<_>>();
                store(&mut prefs, field, json!(values));
            } else {
                without(&mut prefs, field);
            }
            if field == "dm_order" && b.get("dm_groups").is_none() {
                bump(&mut prefs, "dm_groups_rev");
            }
        }
    }
    for (field, noun) in [
        ("channel_groups", "channel"),
        ("dm_groups", "direct message"),
    ] {
        if let Some(v) = b.get(field) {
            store(&mut prefs, field, clean_groups(v, field, noun)?);
            bump(&mut prefs, &format!("{field}_rev"));
        }
    }
    save(c, p.id, &prefs)?;
    Ok(prefs)
}
fn owner(c: &Connection, p: &Principal) -> Result<Principal> {
    if p.is_human() {
        return Ok(p.clone());
    }
    let agent = principal_row(c, p.id)?;
    let owner = invites::human_owner(c, agent.clone()).map_err(|_| {
        forbidden("only an agent with a human owner can arrange that person's channel groups")
    })?;
    if !active(&owner) || !allowed_owner(&owner["role"], &agent["role"]) {
        return Err(forbidden("this agent's owner is no longer active"));
    }
    Ok(Principal::from_row(&owner))
}
pub(super) fn groups(c: &Connection, p: &Principal) -> Result<Value> {
    let owner = owner(c, p)?;
    let prefs = get_prefs(c, owner.id)?;
    let groups = prefs["channel_groups"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|g| subset(g, &["id", "name"]))
        .collect::<Vec<_>>();
    Ok(json!({"owner_id":owner.id,"groups":groups}))
}
pub(super) fn move_channel(
    c: &Connection,
    p: &Principal,
    gid: &str,
    cid: i64,
    ts: f64,
) -> Result<Value> {
    let owner = owner(c, p)?;
    if !p.is_human() && !p.may_post() {
        return Err(forbidden("read-only agents cannot arrange channel groups"));
    }
    let ch = channel_for(c, p, cid, "messages:read")?;
    if ch["kind"] == "dm" {
        return Err(bad_request("direct messages stay out of channel groups"));
    }
    if !can_see(c, &owner, &ch)? {
        return Err(forbidden(
            "the owner of these groups cannot read this channel",
        ));
    }
    let mut prefs = get_prefs(c, owner.id)?;
    let groups = prefs["channel_groups"]
        .as_array_mut()
        .ok_or_else(|| not_found("group not found"))?;
    let idx = groups
        .iter()
        .position(|g| g["id"] == gid)
        .ok_or_else(|| not_found("group not found"))?;
    let label = groups[idx]["name"].clone();
    let moved = !groups[idx]["channels"]
        .as_array()
        .is_some_and(|a| a.contains(&json!(cid)));
    if moved {
        let mut total = 0;
        for g in groups {
            let target = g["id"] == gid;
            let channels = g["channels"]
                .as_array_mut()
                .ok_or_else(|| bad_request("invalid group"))?;
            channels.retain(|ch| ch != cid);
            if target {
                channels.push(json!(cid));
            }
            total += channels.len();
        }
        if total > 1000 {
            return Err(bad_request(
                "channel_groups may contain at most 1000 channel ids",
            ));
        }
        bump(&mut prefs, "channel_groups_rev");
        save(c, owner.id, &prefs)?;
        audit_user(
            c,
            p,
            owner.id,
            "channel_groups.move",
            json!({"channel_id":cid,"group_id":gid}),
            ts,
        )?;
    }
    Ok(json!({"channel_id":cid,"group_id":gid,"group_name":label,"moved":moved}))
}
pub(super) fn hide_dm(c: &Connection, p: &Principal, cid: i64, hidden: bool) -> Result<Value> {
    let ch = channel_for(c, p, cid, "messages:read")?;
    if ch["kind"] != "dm" {
        return Err(bad_request("only direct messages can be hidden"));
    }
    if !is_channel_member(c, cid, p.id)? {
        return Err(forbidden(
            "you can only hide direct messages you are part of",
        ));
    }
    let mut prefs = get_prefs(c, p.id)?;
    let mut ids = prefs["hidden_dms"].as_array().cloned().unwrap_or_default();
    if hidden {
        if !ids.contains(&json!(cid)) {
            if ids.len() >= 1000 {
                return Err(bad_request(
                    "hidden_dms may contain at most 1000 channel ids",
                ));
            }
            ids.push(json!(cid));
        }
    } else {
        ids.retain(|id| id != cid);
    }
    store(&mut prefs, "hidden_dms", json!(ids));
    save(c, p.id, &prefs)?;
    Ok(json!({"channel_id":cid,"hidden":hidden,"hidden_dms":ids}))
}
