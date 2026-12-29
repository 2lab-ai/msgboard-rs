//! Per-principal reads, follows, notifications, tasks, and search.
//! All operations use the transaction held by the request handler.
use crate::*;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;
mod analytics;
mod docs;
mod search;
pub mod summaries;
pub mod tasks;

pub fn dispatch(c: &Connection, p: &Principal, r: &Req, path: &[&str]) -> Result<Option<Value>> {
    let v = match (r.method.as_str(), path) {
        ("GET", ["analytics"]) => analytics::report(c, p, r)?,
        ("GET", ["search"]) => search::search(c, p, r)?,
        ("GET", ["activity"]) => feed(c, p, r)?,
        ("POST", ["me", "read-all"]) => mark_all(c, p, r.now)?,
        ("GET", ["me", "threads"]) => pinned(c, p, r)?,
        ("GET", ["me", "pin-delegates"]) => delegates(c, p)?,
        (m @ ("PUT" | "DELETE"), ["me", "pin-delegates", a]) => {
            delegate(c, p, id(a)?, m == "PUT", r.now)?
        }
        ("GET", ["channels", cid, "thread-subscriptions"]) => {
            let roots = r.q("roots").ok_or_else(|| bad_request("roots required"))?;
            let ids = roots
                .split(',')
                .map(|x| {
                    x.trim()
                        .parse()
                        .map_err(|_| bad_request("roots must be comma-separated message ids"))
                })
                .collect::<Result<Vec<i64>>>()?;
            let items = subscriptions(c, p, id(cid)?, &ids)?;
            json!({"subscriptions":items})
        }
        ("GET", ["channels", cid, "threads", tid, "subscription"]) => {
            subscription(c, p, id(cid)?, id(tid)?)?
        }
        ("PUT", ["channels", cid, "threads", tid, "subscription"]) => {
            subscribe(c, p, id(cid)?, id(tid)?, r)?
        }
        ("PUT" | "DELETE", ["channels", cid, "threads", tid, "pin"]) => {
            pin(c, p, pin_id(cid)?, pin_id(tid)?, r)?
        }
        ("POST", ["channels", cid, "read"]) => mark(c, p, id(cid)?, None, r)?,
        ("POST", ["channels", cid, "threads", tid, "read"]) => {
            mark(c, p, id(cid)?, Some(id(tid)?), r)?
        }
        (_, ["channels", cid, "doc", rest @ ..]) => return docs::dispatch(c, p, r, id(cid)?, rest),
        (_, ["tasks", rest @ ..]) => return tasks::dispatch(c, p, r, rest),
        _ => return summaries::dispatch(c, p, r, path),
    };
    Ok(Some(v))
}

fn f(v: &Value) -> f64 {
    v.as_f64().unwrap_or_default()
}
fn ids(numbers: impl IntoIterator<Item = i64>) -> String {
    numbers
        .into_iter()
        .map(|x| x.to_string())
        .collect::<Vec<_>>()
        .join(",")
}
fn merge(mut a: Value, b: Value) -> Value {
    if let (Some(dst), Value::Object(src)) = (a.as_object_mut(), b) {
        dst.extend(src)
    }
    a
}
fn bounded(r: &Req, key: &str, default: i64, min: i64, max: i64) -> Result<i64> {
    let n = r.int(key, default)?;
    if !(min..=max).contains(&n) {
        return Err(Error::new(
            422,
            "validation_error",
            format!("{key} must be between {min} and {max}"),
        ));
    }
    Ok(n)
}
use people::{brief, summary as brief_for};
fn label(c: &Connection, cid: i64) -> Result<Value> {
    let row = one(c, "SELECT * FROM channels WHERE id=?", [cid])?
        .ok_or_else(|| not_found("channel not found"))?;
    let mut ch = json!({"id":row["id"],"name":row["name"],"kind":row["kind"]});
    if row["kind"] == "dm" {
        ch["members"] = people::channel_json(c, &row)?["members"].take()
    }
    Ok(ch)
}

const PARTICIPATED:&str="(SELECT id FROM messages WHERE sender_id = :me AND thread_id IS NULL
                          UNION SELECT thread_id FROM messages WHERE sender_id = :me AND thread_id IS NOT NULL)";
const OVERRIDES: &str = "(SELECT thread_id FROM thread_subscriptions WHERE principal_id = :me)";
fn followed() -> String {
    format!("(m.thread_id IN (SELECT * FROM {PARTICIPATED} EXCEPT SELECT * FROM {OVERRIDES}) OR m.thread_id IN (
    SELECT thread_id FROM thread_subscriptions WHERE principal_id = :me AND subscribed = 1 AND m.seq > after_seq))")
}
fn direct(dm: &str, trust: &str) -> String {
    format!("({dm}=1 AND {trust} AND (m.thread_id IS NULL OR m.thread_id NOT IN {OVERRIDES}))")
}
fn addressed(dm: &str, trust: &str) -> String {
    format!(
        "({} OR mm.principal_id IS NOT NULL OR ({} AND {trust}))",
        direct(dm, trust),
        followed()
    )
}
fn trust_sql(c: &Connection, p: &Principal) -> Result<String> {
    if p.is_human() || p.owner_id.is_none() {
        return Ok("1".into());
    }
    let owner = p.owner_id.unwrap();
    let row = principal_row(c, p.id)?;
    let owner_row = principal_row(c, owner)?;
    let default = people::get_settings(c)?;
    let mode = owner_row["ping_trust_mode"]
        .as_str()
        .unwrap_or(s(&default["agent_ping_trust_default"]));
    if mode != "trusted" || truth(&row["listen_to_everyone"]) {
        return Ok("1".into());
    }
    Ok(format!(
        "EXISTS (SELECT 1 FROM principals sender WHERE sender.id=m.sender_id AND
            (CASE WHEN sender.identity_type='user' THEN sender.id ELSE sender.owner_id END)
            IN (SELECT {owner} UNION SELECT trusted_id FROM trusted_users WHERE owner_id={owner}))"
    ))
}
fn baseline(c: &Connection, p: &Principal) -> Result<f64> {
    scalar(
        c,
        "SELECT max(created_at, coalesce((SELECT CAST(value AS REAL) FROM settings WHERE key='reads_since'),0.0)) FROM principals WHERE id=?",
        [p.id],
    )
}

pub fn attach_thread_subscriptions(
    c: &Connection,
    p: &Principal,
    messages: &mut [Value],
) -> Result<()> {
    let roots = ids(messages
        .iter()
        .filter(|m| m["thread_id"].is_null())
        .map(|m| i(&m["id"])));
    if roots.is_empty() {
        return Ok(());
    }
    let mut states = HashMap::new();
    for row in all(c,&format!("SELECT m.id, s.subscribed, s.after_seq,
                   (m.id IN {PARTICIPATED} OR (ch.kind = 'dm' AND cm.principal_id IS NOT NULL)) AS automatic,
                   tp.thread_id IS NOT NULL AS pinned
            FROM messages m JOIN channels ch ON ch.id = m.channel_id
            LEFT JOIN channel_members cm ON cm.channel_id = ch.id AND cm.principal_id = :me
            LEFT JOIN thread_subscriptions s ON s.thread_id = m.id AND s.principal_id = :me
            LEFT JOIN personal_thread_pins tp ON tp.thread_id = m.id AND tp.principal_id = :me
            WHERE m.id IN ({roots})"),named_params!{":me":p.id})?{
        let explicit=&row["subscribed"];
        let (mode,on)=if explicit.is_null(){("auto",truth(&row["automatic"]))}else if truth(explicit){("subscribed",true)}else{("unsubscribed",false)};
        states.insert(i(&row["id"]),json!({"thread_id":row["id"],"mode":mode,"subscribed":on,
            "after_seq":i(&row["after_seq"]),"pinned":truth(&row["pinned"])}));
    }
    for m in messages {
        if let Some(v) = states.remove(&i(&m["id"])) {
            m["subscription"] = v;
        }
    }
    Ok(())
}

pub fn threads_for_me(
    c: &Connection,
    p: &Principal,
    messages: &[Value],
) -> Result<HashMap<i64, i64>> {
    let roots = ids(messages
        .iter()
        .filter(|m| m["thread_id"].is_null())
        .map(|m| i(&m["id"])));
    if roots.is_empty() {
        return Ok(HashMap::new());
    }
    let addressed = addressed(
        "(ch.kind='dm' AND cm.principal_id IS NOT NULL)",
        &trust_sql(c, p)?,
    );
    let data = all(
        c,
        &format!(
            "SELECT m.thread_id, COUNT(*) AS n FROM messages m
        JOIN channels ch ON ch.id=m.channel_id
        LEFT JOIN channel_members cm ON cm.principal_id=:me AND cm.channel_id=m.channel_id
        LEFT JOIN channel_reads cr ON cr.principal_id=:me AND cr.channel_id=m.channel_id
        LEFT JOIN message_mentions mm ON mm.message_id=m.id AND mm.principal_id=:me
        LEFT JOIN thread_reads tr ON tr.principal_id=:me AND tr.thread_id=m.thread_id
        WHERE m.imported=0 AND m.thread_id IN ({roots}) AND m.sender_id!=:me AND {addressed}
        AND m.seq > max(coalesce(tr.last_read_seq,0),coalesce(cr.thread_floor,0))
        AND (cr.principal_id IS NOT NULL OR m.created_at>:baseline)
        GROUP BY m.thread_id"
        ),
        named_params! {":me":p.id,":baseline":baseline(c,p)?},
    )?;
    Ok(data
        .iter()
        .map(|r| (i(&r["thread_id"]), i(&r["n"])))
        .collect())
}
fn subscriptions(c: &Connection, p: &Principal, cid: i64, roots: &[i64]) -> Result<Vec<Value>> {
    channel_for(c, p, cid, "messages:read")?;
    if !(1..=200).contains(&roots.len()) || roots.iter().any(|n| *n <= 0) {
        return Err(bad_request(
            "roots must contain between 1 and 200 positive message ids",
        ));
    }
    let marks = ids(roots.iter().copied());
    let mut messages = all(
        c,
        &format!(
            "SELECT id,channel_id,thread_id FROM messages WHERE channel_id=? AND thread_id IS NULL AND id IN ({marks})"
        ),
        [cid],
    )?;
    attach_thread_subscriptions(c, p, &mut messages)?;
    let counts = threads_for_me(c, p, &messages)?;
    Ok(messages
        .into_iter()
        .map(|mut m| {
            let mut v = m["subscription"].take();
            v["for_me_unread"] = json!(counts.get(&i(&m["id"])).copied().unwrap_or_default());
            v
        })
        .collect())
}
fn subscription(c: &Connection, p: &Principal, cid: i64, tid: i64) -> Result<Value> {
    subscriptions(c, p, cid, &[tid])?
        .pop()
        .ok_or_else(|| not_found("no such thread in this channel"))
}
fn subscribe(c: &Connection, p: &Principal, cid: i64, tid: i64, r: &Req) -> Result<Value> {
    let old = subscription(c, p, cid, tid)?;
    let on = r.body["subscribed"]
        .as_bool()
        .filter(|_| r.body.as_object().is_some_and(|v| v.len() == 1))
        .ok_or_else(|| bad_request(r#"request body must be {"subscribed": true|false}"#))?;
    if old["mode"] == if on { "subscribed" } else { "unsubscribed" } {
        return Ok(old);
    }
    let after = if old["mode"] == "auto" && old["subscribed"] == true && on {
        0
    } else {
        scalar(c, "SELECT next_seq-1 FROM channels WHERE id=?", [cid])?
    };
    c.execute("INSERT INTO thread_subscriptions (principal_id,thread_id,subscribed,after_seq,updated_at)
         VALUES (?,?,?,?,?) ON CONFLICT(principal_id,thread_id) DO UPDATE SET subscribed=excluded.subscribed,
         after_seq=excluded.after_seq,updated_at=excluded.updated_at",params![p.id,tid,on,after,r.now])?;
    subscription(c, p, cid, tid)
}

pub fn channel_unread_counts(
    c: &Connection,
    p: &Principal,
    channels: &[Value],
) -> Result<HashMap<i64, Value>> {
    if channels.is_empty() {
        return Ok(HashMap::new());
    }
    let marks = ids(channels.iter().map(|ch| i(&ch["id"])));
    let addressed = addressed("s.dm", &trust_sql(c, p)?);
    let unread = "m.seq>max(coalesce(tr.last_read_seq,0),s.floor)";
    let rows=all(c,&format!("WITH state AS (
            SELECT c.id AS cid, COALESCE(cr.last_read_seq,0) AS lr, COALESCE(cr.thread_floor,0) AS floor,
            cr.principal_id IS NOT NULL AS has_row, (c.kind='dm' AND cm.principal_id IS NOT NULL) AS dm
            FROM channels c
            LEFT JOIN channel_reads cr ON cr.principal_id=:me AND cr.channel_id=c.id
            LEFT JOIN channel_members cm ON cm.principal_id=:me AND cm.channel_id=c.id
            WHERE c.id IN ({marks})
        )
        SELECT s.cid,s.lr AS last_read,
            count(CASE WHEN m.thread_id IS NULL AND m.seq>s.lr THEN 1 END) AS unread,
            count(CASE WHEN {addressed} AND ((m.thread_id IS NULL AND m.seq>s.lr)
                  OR (m.thread_id IS NOT NULL AND {unread})) THEN 1 END) AS for_me,
            count(DISTINCT CASE WHEN m.thread_id IS NOT NULL AND {addressed} AND {unread} THEN m.thread_id END) AS threads_for_me
        FROM state s
        LEFT JOIN messages m ON m.channel_id=s.cid AND m.imported=0 AND m.sender_id!=:me
          AND (m.seq>s.lr OR (m.thread_id IS NOT NULL AND m.seq>s.floor))
          AND (s.has_row=1 OR m.created_at>:baseline)
        LEFT JOIN message_mentions mm ON mm.message_id=m.id AND mm.principal_id=:me
        LEFT JOIN thread_reads tr ON tr.principal_id=:me AND tr.thread_id=m.thread_id
        GROUP BY s.cid"),named_params!{":me":p.id,":baseline":baseline(c,p)?})?;
    Ok(rows
        .into_iter()
        .map(|mut r| {
            let cid = i(&r["cid"]);
            r.as_object_mut().unwrap().remove("cid");
            (cid, r)
        })
        .collect())
}
pub fn unread_counts(c: &Connection, p: &Principal, ch: &Value) -> Result<Value> {
    Ok(channel_unread_counts(c, p, std::slice::from_ref(ch))?
        .remove(&i(&ch["id"]))
        .unwrap_or_default())
}
fn mark(c: &Connection, p: &Principal, cid: i64, tid: Option<i64>, r: &Req) -> Result<Value> {
    let ch = channel_for(c, p, cid, "messages:read")?;
    let (table, key, target) = if let Some(tid) = tid {
        if !exists(
            c,
            "SELECT 1 FROM messages WHERE id=? AND channel_id=? AND thread_id IS NULL",
            [tid, cid],
        )? {
            return Err(not_found("no such thread in this channel"));
        }
        ("thread_reads", "thread_id", tid)
    } else {
        ("channel_reads", "channel_id", cid)
    };
    let seq = r.body["seq"]
        .as_i64()
        .filter(|n| *n >= 0)
        .ok_or_else(|| bad_request("seq must be a message sequence number"))?
        .min(i(&ch["next_seq"]) - 1);
    c.execute(&format!("INSERT INTO {table}(principal_id,{key},last_read_seq,updated_at) VALUES (?,?,?,?)
        ON CONFLICT(principal_id,{key}) DO UPDATE SET last_read_seq=max(last_read_seq,excluded.last_read_seq),updated_at=excluded.updated_at"),params![p.id,target,seq,r.now])?;
    unread_counts(c, p, &ch)
}
fn scope(c: &Connection, p: &Principal, col: &str) -> Result<String> {
    Ok(match visible_channel_ids(c, p)? {
        None => String::new(),
        Some(ch) if ch.is_empty() => " AND 0".into(),
        Some(ch) => format!(" AND {col} IN ({})", ids(ch)),
    })
}
fn mark_all(c: &Connection, p: &Principal, now: f64) -> Result<Value> {
    let count=c.execute(&format!("INSERT INTO channel_reads(principal_id,channel_id,last_read_seq,thread_floor,updated_at)
        SELECT ?,id,next_seq-1,next_seq-1,? FROM channels WHERE 1 {}
        ON CONFLICT(principal_id,channel_id) DO UPDATE SET last_read_seq=max(last_read_seq,excluded.last_read_seq),
        thread_floor=max(thread_floor,excluded.thread_floor),updated_at=excluded.updated_at",scope(c,p,"id")?),params![p.id,now])?;
    Ok(json!({"channels":count}))
}

fn pin_id(raw: &str) -> Result<i64> {
    match raw.parse::<i64>() {
        Ok(n) => Ok(n),
        Err(_)
            if raw
                .trim_start_matches(['+', '-'])
                .bytes()
                .all(|b| b.is_ascii_digit()) =>
        {
            Err(bad_request(
                "channel and thread ids must be positive message-board ids",
            ))
        }
        _ => id(raw),
    }
}
fn pin(c: &Connection, p: &Principal, cid: i64, tid: i64, r: &Req) -> Result<Value> {
    if cid <= 0 || tid <= 0 {
        return Err(bad_request(
            "channel and thread ids must be positive message-board ids",
        ));
    }
    let on = r.method == "PUT";
    let owner = if let Some(reference) = r.q("for") {
        if p.is_human() {
            return Err(forbidden(
                "people pin their own threads; only agents pin for someone else",
            ));
        }
        let denied = || forbidden("you are not allowed to pin threads for this person");
        let pid = if reference.trim().is_empty() {
            return Err(bad_request("for must be a person's id or username"));
        } else if reference.bytes().all(|n| n.is_ascii_digit()) {
            reference.parse::<i64>().map_err(|_| denied())?
        } else {
            let rows = all(
                c,
                "SELECT id FROM principals WHERE identity_type='user' AND external_id=?",
                [reference.trim().trim_start_matches('@')],
            )?;
            if rows.len() != 1 {
                return Err(denied());
            }
            i(&rows[0]["id"])
        };
        if !exists(
            c,
            "SELECT 1 FROM thread_pin_delegates d JOIN principals p ON p.id=d.owner_id WHERE d.owner_id=? AND d.agent_id=? AND p.identity_type='user' AND p.disabled=0",
            [pid, p.id],
        )? {
            return Err(denied());
        }
        principal(c, pid)?
    } else {
        principal(c, p.id)?
    };
    subscription(c, p, cid, tid)?;
    let delegated = p.id != owner.id;
    if delegated {
        subscription(c, &owner, cid, tid)
            .map_err(|_| not_found("no such thread in this channel"))?;
    }
    let changed = if on {
        c.execute("INSERT OR IGNORE INTO personal_thread_pins(principal_id,thread_id,pinned_at,pinned_by) VALUES (?,?,?,?)",params![owner.id,tid,r.now,delegated.then_some(p.id)])?
    } else {
        c.execute(
            "DELETE FROM personal_thread_pins WHERE principal_id=? AND thread_id=?",
            [owner.id, tid],
        )?
    };
    if !delegated {
        return subscription(c, p, cid, tid);
    }
    if changed > 0 {
        audit(
            c,
            Some(p.id),
            if on {
                "thread_pin.pin_for"
            } else {
                "thread_pin.unpin_for"
            },
            &format!("principal:{}", owner.id),
            json!({"channel_id":cid,"thread_id":tid}),
            r.now,
        )?
    }
    let row = one(
        c,
        "SELECT pinned_by FROM personal_thread_pins WHERE principal_id=? AND thread_id=?",
        [owner.id, tid],
    )?;
    Ok(
        json!({"channel_id":cid,"thread_id":tid,"for_id":owner.id,"pinned":row.is_some(),"pinned_by":row.map(|v|v["pinned_by"].clone())}),
    )
}
fn delegates(c: &Connection, p: &Principal) -> Result<Value> {
    if !p.is_human() {
        return Err(forbidden("pin delegates belong to people"));
    }
    let vis = people::directory_ids(c, p)?;
    let agents = all(
        c,
        "SELECT d.agent_id FROM thread_pin_delegates d JOIN principals a ON a.id=d.agent_id
        WHERE d.owner_id=? ORDER BY lower(coalesce(a.display_name,a.external_id)),a.id",
        [p.id],
    )?
    .iter()
    .map(|e| brief_for(c, i(&e["agent_id"]), vis.as_ref()))
    .collect::<Result<Vec<_>>>()?;
    Ok(json!({"agents":agents}))
}
fn delegate(c: &Connection, p: &Principal, aid: i64, on: bool, now: f64) -> Result<Value> {
    if !p.is_human() {
        return Err(forbidden("pin delegates belong to people"));
    }
    if aid <= 0 {
        return Err(bad_request("agent id must be a positive integer"));
    }
    let changed = if on {
        let row = principal_row(c, aid)?;
        if people::directory_ids(c, p)?.is_some_and(|v| !v.contains(&aid)) {
            return Err(not_found("identity not found"));
        }
        if row["identity_type"] != "agent" {
            return Err(bad_request("only agents can pin threads for you"));
        }
        if matches!(s(&row["joined_via"]), "import" | "bootstrap retired") {
            return Err(bad_request("cannot allow an imported or retired agent"));
        }
        if truth(&row["disabled"]) {
            return Err(conflict("identity_disabled", "this identity is disabled"));
        }
        c.execute("INSERT OR IGNORE INTO thread_pin_delegates(owner_id,agent_id,created_at) VALUES(?,?,?)",params![p.id,aid,now])?
    } else {
        c.execute(
            "DELETE FROM thread_pin_delegates WHERE owner_id=? AND agent_id=?",
            [p.id, aid],
        )?
    };
    if changed > 0 {
        audit(
            c,
            Some(p.id),
            if on {
                "thread_pin.delegate"
            } else {
                "thread_pin.undelegate"
            },
            &format!("principal:{}", p.id),
            json!({"agent_id":aid}),
            now,
        )?
    }
    Ok(merge(
        delegates(c, p)?,
        json!({"agent_id":aid,"allowed":on}),
    ))
}
fn pinned(c: &Connection, p: &Principal, r: &Req) -> Result<Value> {
    let limit = bounded(r, "limit", 100, 1, 200)? as usize;
    let before = bounded(r, "before", i64::MAX, 1, i64::MAX)?;
    let vis = scope(c, p, "m.channel_id")?;
    let start = baseline(c, p)?;
    if r.flag("summary") {
        let count: i64 = scalar(
            c,
            &format!(
                "SELECT count(*) FROM messages m JOIN personal_thread_pins tp ON tp.thread_id=m.id WHERE tp.principal_id=? {vis}"
            ),
            [p.id],
        )?;
        let unread:i64=scalar(c,&format!("SELECT count(*) FROM messages m JOIN personal_thread_pins tp ON tp.thread_id=m.thread_id AND tp.principal_id=?1
            LEFT JOIN thread_reads tr ON tr.principal_id=?1 AND tr.thread_id=m.thread_id
            LEFT JOIN channel_reads cr ON cr.principal_id=?1 AND cr.channel_id=m.channel_id
            WHERE m.sender_id!=?1 AND m.imported=0 AND m.created_at>?2 AND m.seq>max(coalesce(tr.last_read_seq,0),coalesce(cr.thread_floor,0)) {vis}"),params![p.id,start])?;
        return Ok(json!({"count":count,"unread":unread}));
    }
    let rows = all(
        c,
        &format!(
            "{} JOIN personal_thread_pins tp ON tp.thread_id=m.id WHERE tp.principal_id=? {vis} AND m.id<? ORDER BY m.id DESC LIMIT ?",
            messages::MESSAGE_SELECT
        ),
        params![p.id, before, limit + 1],
    )?;
    let mut messages = Vec::new();
    let mut size = 0;
    for row in rows.iter().take(limit) {
        size += s(&row["body"]).len() + 256;
        if !messages.is_empty() && size > 4 * 1024 * 1024 {
            break;
        }
        messages.push(messages::message_json(row));
    }
    messages::enrich(c, p, &mut messages)?;
    let visible = people::directory_ids(c, p)?;
    for m in &mut messages {
        let tid = i(&m["id"]);
        m["channel"] = one(
            c,
            "SELECT id,name,kind FROM channels WHERE id=?",
            [i(&m["channel_id"])],
        )?
        .unwrap_or_default();
        let who: Option<i64> = scalar(
            c,
            "SELECT pinned_by FROM personal_thread_pins WHERE thread_id=? AND principal_id=?",
            [tid, p.id],
        )?;
        m["pinned_by"] = who
            .map(|pid| brief_for(c, pid, visible.as_ref()))
            .transpose()?
            .unwrap_or_default();
        let row=one(c,"SELECT MAX(m.seq) AS cursor,count(CASE WHEN m.sender_id!=?1 AND m.imported=0
            AND m.seq>max(coalesce(tr.last_read_seq,0),coalesce(cr.thread_floor,0)) AND m.created_at>?2 THEN 1 END) AS unread FROM messages m
            LEFT JOIN thread_reads tr ON tr.principal_id=?1 AND tr.thread_id=m.thread_id
            LEFT JOIN channel_reads cr ON cr.principal_id=?1 AND cr.channel_id=m.channel_id WHERE m.thread_id=?3",params![p.id,start,tid])?.unwrap_or_default();
        m["pinned_unread"] = row["unread"].clone();
        m["pinned_reply_cursor"] = json!(row["cursor"].as_i64().unwrap_or(i(&m["seq"])));
    }
    Ok(
        json!({"messages":messages,"next_cursor":messages.last().map(|m|&m["id"]),"has_more":messages.len()<rows.len()}),
    )
}

pub fn follow(c: &Connection, p: &Principal, r: &Req) -> Result<(bool, Vec<i64>)> {
    let mut joined = false;
    let mut channels = Vec::new();
    for part in r
        .q("channels")
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|x| !x.is_empty())
    {
        if part == "joined" {
            joined = true
        } else {
            let cid = part.parse().map_err(|_| {
                bad_request("channels must be comma-separated channel ids, or `joined`")
            })?;
            channel_for(c, p, cid, "messages:read")?;
            channels.push(cid)
        }
    }
    if joined {
        for row in all(
            c,
            "SELECT c.* FROM channels c JOIN channel_members cm ON cm.channel_id=c.id WHERE cm.principal_id=? AND c.kind!='dm' AND c.archived=0",
            [p.id],
        )? {
            if can_see(c, p, &row)? {
                channels.push(i(&row["id"]))
            }
        }
    }
    if channels.len() > 100 {
        return Err(bad_request("follow at most 100 channels"));
    }
    Ok((joined, channels))
}

fn feed(c: &Connection, p: &Principal, r: &Req) -> Result<Value> {
    let limit = bounded(r, "limit", 50, 1, 200)? as usize;
    let after = r
        .q("after")
        .map(|_| bounded(r, "after", 0, 0, i64::MAX))
        .transpose()?;
    let (_, channels) = follow(c, p, r)?;
    let unread = r.flag("unread");
    if unread && after.is_some() {
        return Err(bad_request(
            "unread lists what you have not read yet: it takes no `after` cursor",
        ));
    }
    if r.wait > 0. && after.is_none() {
        return Err(bad_request(
            "wait needs a cursor: pass `after` (start from the next_cursor of a plain read)",
        ));
    }
    let vis = scope(c, p, "+m.channel_id")?;
    let follows = if channels.is_empty() {
        String::new()
    } else {
        format!(" OR +m.channel_id IN ({})", ids(channels))
    };
    let through: i64 = scalar(c, "SELECT coalesce(max(id),0) FROM messages", [])?;
    let trust = trust_sql(c, p)?;
    let follow_reply = followed();
    let dm = direct(
        "(m.channel_id IN (SELECT c.id FROM channels c JOIN channel_members cm ON cm.channel_id=c.id WHERE c.kind='dm' AND cm.principal_id=:me))",
        &trust,
    );
    let sort = if after.is_some() { "ASC" } else { "DESC" };
    let select = format!(
        "{} WHERE m.imported=0 AND m.sender_id!=:me AND m.id>:after AND m.id<=:through {vis} AND (
                m.id IN (SELECT message_id FROM message_mentions WHERE principal_id=:me)
                OR ({follow_reply} AND {trust})
                OR {dm}{follows})
            ORDER BY m.id {sort} LIMIT :limit",
        messages::MESSAGE_SELECT
    );
    let mut upto = through;
    let mut scanned = 0;
    let mut result = Vec::new();
    let n = if unread { 200 } else { limit + 1 };
    let more = loop {
        let rows = all(
            c,
            &select,
            named_params! {":me":p.id,":after":after.unwrap_or(0),":through":upto,":limit":n},
        )?;
        scanned += rows.len();
        let mut page = rows.iter().map(messages::message_json).collect::<Vec<_>>();
        if let Some(last) = page.last() {
            upto = i(&last["id"]) - 1;
        }
        messages::attach_mentions(c, p, &mut page)?;
        annotate(c, p, &mut page, &trust)?;
        result.extend(page.into_iter().filter(|m| !unread || truth(&m["unread"])));
        if result.len() > limit {
            result.truncate(limit);
            break true;
        }
        if !unread || rows.len() < n || scanned >= 20_000 {
            break unread && rows.len() == n;
        }
    };
    suggest(c, p, &mut result)?;
    messages::attach_reactions(c, p, &mut result)?;
    messages::attach_pins(c, p, &mut result)?;
    let cursor = if more && after.is_some() {
        i(&result.last().unwrap()["id"])
    } else {
        through.max(after.unwrap_or_default())
    };
    let mut out = json!({"messages":result,"next_cursor":cursor,"has_more":more});
    if r.flag("reactions") && !unread && after.is_none() {
        out["reactions"] = reactions(c, p, &vis, limit)?
    }
    Ok(out)
}
fn annotate(c: &Connection, p: &Principal, messages: &mut [Value], trust: &str) -> Result<()> {
    if messages.is_empty() {
        return Ok(());
    }
    let marks = ids(messages.iter().map(|m| i(&m["id"])));
    let sql=format!("SELECT m.id, ({trust}) AS trusted,({}) AS followed,
        (ch.kind='dm' AND cm.principal_id IS NOT NULL AND m.thread_id NOT IN {OVERRIDES}) AS dm_reply,
        (ch.kind='dm' AND cm.principal_id IS NOT NULL) AS dm,
        (m.seq > CASE WHEN m.thread_id IS NULL THEN coalesce(cr.last_read_seq,0)
            ELSE max(coalesce(tr.last_read_seq,0),coalesce(cr.thread_floor,0)) END
            AND (cr.principal_id IS NOT NULL OR m.created_at>:baseline)) AS unread
        FROM messages m JOIN channels ch ON ch.id=m.channel_id
        LEFT JOIN channel_members cm ON cm.channel_id=m.channel_id AND cm.principal_id=:me
        LEFT JOIN channel_reads cr ON cr.channel_id=m.channel_id AND cr.principal_id=:me
        LEFT JOIN thread_reads tr ON tr.thread_id=m.thread_id AND tr.principal_id=:me
        WHERE m.id IN ({marks})",followed());
    let states: HashMap<_, _> = all(
        c,
        &sql,
        named_params! {":me":p.id,":baseline":baseline(c,p)?},
    )?
    .into_iter()
    .map(|r| (i(&r["id"]), r))
    .collect();
    let mut labels = HashMap::new();
    for m in messages {
        let cid = i(&m["channel_id"]);
        if let std::collections::hash_map::Entry::Vacant(entry) = labels.entry(cid) {
            entry.insert(label(c, cid)?);
        }
        m["channel"] = labels[&cid].clone();
        let row = &states[&i(&m["id"])];
        let trusted = truth(&row["trusted"]);
        let reply = trusted && truth(&row["followed"]);
        let mention = m["mentions"]
            .as_array()
            .is_some_and(|xs| xs.iter().any(|x| x["id"] == p.id));
        let dm = trusted
            && truth(&row["dm"])
            && (m["thread_id"].is_null() || truth(&row["dm_reply"]) || reply || mention);
        m["reason"] = json!(if dm {
            "dm"
        } else if mention {
            "mention"
        } else if reply {
            "reply"
        } else {
            "channel"
        });
        m["unread"] = json!(truth(&row["unread"]));
    }
    Ok(())
}
fn reactions(c: &Connection, p: &Principal, scope: &str, limit: usize) -> Result<Value> {
    let vis = people::directory_ids(c, p)?;
    let mut groups: Vec<Value> = Vec::new();
    for row in all(c,&format!("SELECT r.message_id,r.emoji,r.created_at,r.principal_id FROM message_reactions r JOIN messages m ON m.id=r.message_id
        WHERE m.imported=0 AND m.sender_id=?1 AND r.principal_id!=?1 {scope} ORDER BY r.created_at DESC LIMIT 500"),[p.id])?{
        let mid=i(&row["message_id"]);
        let idx=if let Some(idx)=groups.iter().position(|g|g["message_id"]==mid){idx}else{
            if groups.len()>=limit{continue}
            let Some(raw)=one(c,&format!("{} WHERE m.id=?",messages::MESSAGE_SELECT),[mid])? else{continue};
            let mut m=messages::message_json(&raw);
            messages::attach_mentions(c,p,std::slice::from_mut(&mut m))?;
            m["channel"]=label(c,i(&m["channel_id"]))?;
            groups.push(json!({"message_id":mid,"last_at":row["created_at"],"message":m,"reactions":[]}));
            groups.len()-1
        };
        groups[idx]["reactions"].as_array_mut().unwrap().push(json!({"emoji":row["emoji"],"at":row["created_at"],"by":brief_for(c,i(&row["principal_id"]),vis.as_ref())?}))
    }
    Ok(Value::Array(groups))
}

// Keep the nearest eligible responder lookup in SQL, so the index can stop at the first match.
const RESPONDER:&str="a.identity_type!='user' AND a.disabled=0 AND a.suspended_at IS NULL
    AND (a.owner_id IS NULL OR (o.disabled=0 AND (o.role='admin' OR (o.role='member' AND a.role NOT IN ('reader','admin')) OR (o.role='guest' AND a.role='guest'))))
    AND a.role NOT IN ('viewer','reader') AND c.archived=0
    AND (c.posting_mode='normal' OR (c.posting_mode='admin_only' AND a.role='admin')
         OR (c.posting_mode='agent_only' AND a.identity_type='agent'))
    AND ((c.kind!='dm' AND (a.role='admin' OR (c.kind='public' AND a.role='member')))
         OR EXISTS (SELECT 1 FROM channel_members cm WHERE cm.channel_id=c.id AND cm.principal_id=a.id)
         OR EXISTS (SELECT 1 FROM dm_agents da
                    JOIN channel_members cm ON cm.channel_id=da.channel_id AND cm.principal_id=a.owner_id
                    JOIN principals cm_o ON cm_o.id=cm.principal_id WHERE da.channel_id=c.id AND da.agent_id=a.id AND cm_o.identity_type='user'
                      AND NOT EXISTS (SELECT 1 FROM channel_members cm2 JOIN principals p2 ON p2.id=cm2.principal_id
                                      WHERE cm2.channel_id=da.channel_id AND p2.identity_type!='user')))";
fn suggest(c: &Connection, p: &Principal, messages: &mut [Value]) -> Result<()> {
    if p.is_human() || messages.is_empty() {
        return Ok(());
    }
    let visible = people::directory_ids(c, p)?;
    let target = principal_row(c, p.id)?;
    let default = people::get_settings(c)?;
    let poster = format!(
        "SELECT m.sender_id FROM messages m JOIN channels c ON c.id=m.channel_id JOIN principals a ON a.id=m.sender_id LEFT JOIN principals o ON o.id=a.owner_id WHERE {RESPONDER} AND "
    );
    let trust="(a.owner_id IS NULL OR a.owner_id=?1 OR a.listen_to_everyone=1 OR coalesce(o.ping_trust_mode,?2)='everyone'
       OR EXISTS (SELECT 1 FROM trusted_users tu WHERE tu.owner_id=a.owner_id AND tu.trusted_id=?1))";
    for m in messages {
        m["suggested_responder"] = json!(false);
        if m["thread_id"].is_null() || m["sender"]["identity_type"] != "user" || m["reason"] == "dm"
        {
            continue;
        }
        let cid = i(&m["channel_id"]);
        let sid = i(&m["sender"]["id"]);
        if !exists(
            c,
            &format!(
                "SELECT 1 FROM channels c JOIN principals a ON a.id=? LEFT JOIN principals o ON o.id=a.owner_id WHERE c.id=? AND {RESPONDER}"
            ),
            [p.id, cid],
        )? || !people::can_ping_agent(c, &principal_row(c, sid)?, &target)?
        {
            continue;
        }
        let body = s(&m["body"]);
        let mut named = false;
        let mut me = false;
        let mut tagged = false;
        for mm in all(
            c,
            "SELECT principal_id,mentioned_as FROM message_mentions WHERE message_id=?",
            [i(&m["id"])],
        )? {
            if matches!(
                s(&mm["mentioned_as"]),
                "all" | "agents" | "myagents" | "humans" | "people" | "everyone"
            ) {
                tagged |= mm["principal_id"] == p.id
            } else {
                named = true;
                me |= mm["principal_id"] == p.id
            }
        }
        let suggested = if named {
            me
        } else if body.contains('@')
            && messages::find_mention_spans(c, body, true)?
                .iter()
                .any(|(row, _)| visible.as_ref().is_none_or(|v| v.contains(&i(&row["id"]))))
        {
            false
        } else if !messages::group_mentions(body).is_empty() {
            tagged
        } else {
            let tid = i(&m["thread_id"]);
            let explicit: Option<i64> = c
                .query_row(
                    &format!("{poster}m.id=? AND m.thread_id IS NOT NULL"),
                    [i(&m["reply_to"])],
                    |x| x.get(0),
                )
                .optional()?;
            let chosen = if let Some(a) = explicit {
                Some(a)
            } else {
                scalar(
                    c,
                    &format!(
                        "SELECT coalesce(({poster} {trust} AND m.thread_id=?3 AND m.seq<?4 ORDER BY m.seq DESC LIMIT 1),({poster} {trust} AND m.id=?3))"
                    ),
                    params![
                        sid,
                        s(&default["agent_ping_trust_default"]),
                        tid,
                        i(&m["seq"])
                    ],
                )?
            };
            chosen == Some(p.id)
        };
        m["suggested_responder"] = json!(suggested);
    }
    Ok(())
}
