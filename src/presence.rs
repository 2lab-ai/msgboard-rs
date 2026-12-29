//! Presence is ephemeral until the periodic flush. Never wait for an agent poll
//! while holding a database transaction or a presence lock.
use crate::*;
use std::{
    collections::{HashMap, HashSet},
    sync::{LazyLock, Mutex},
};
#[derive(Default)]
struct Records {
    rows: HashMap<i64, Value>,
    dirty: HashSet<i64>,
}
static BOARDS: LazyLock<Mutex<HashMap<String, Records>>> = LazyLock::new(Default::default);
fn with<T>(c: &Connection, f: impl FnOnce(&mut Records) -> T) -> T {
    let mut cache = BOARDS.lock().unwrap_or_else(|e| e.into_inner());
    f(cache
        .entry(c.path().unwrap_or_default().into())
        .or_default())
}
fn unknown() -> Value {
    json!({"last_seen_at":null,"last_poll_at":null,"listens":null,"cursor":null,"cursor_since":null,"waiting":null,"waiting_since":null})
}
pub fn load(c: &Connection) -> Result<()> {
    let mut records = Records::default();
    for mut row in all(c, "SELECT * FROM principal_presence", [])? {
        let pid = i(&row["principal_id"]);
        row.as_object_mut().unwrap().remove("principal_id");
        if let Some(x) = row["listens"].as_str() {
            row["listens"] = serde_json::from_str(x)?
        }
        if !row["waiting"].is_null() {
            row["waiting"] = truth(&row["waiting"]).into()
        }
        records.rows.insert(pid, row);
    }
    with(c, |v| *v = records);
    Ok(())
}
pub fn seen(c: &Connection, p: &Principal, ts: f64) {
    if !p.is_human() {
        with(c, |v| {
            let rec = v.rows.entry(p.id).or_insert_with(unknown);
            rec["last_seen_at"] = ts
                .max(rec["last_seen_at"].as_f64().unwrap_or_default())
                .into();
            v.dirty.insert(p.id);
        })
    }
}
pub fn poll(c: &Connection, p: &Principal, r: &Req, waiting: bool) -> Result<()> {
    if p.is_human() {
        return Ok(());
    }
    let (joined, mut follow) = activity::follow(c, p, r)?;
    follow.sort_unstable();
    follow.dedup();
    let mode = if joined {
        "joined"
    } else if follow.is_empty() {
        "addressed"
    } else {
        "channels"
    };
    let listens = json!({"mode":mode,"channel_ids":follow});
    let cursor = r.q("after").and_then(|x| x.parse::<i64>().ok());
    let ts = r.now;
    with(c, |v| {
        let rec = v.rows.entry(p.id).or_insert_with(unknown);
        let prior = rec["last_poll_at"].as_f64().unwrap_or_default();
        if prior > ts {
            return;
        }
        if prior != ts {
            if rec["cursor"] != json!(cursor) || rec["listens"] != listens {
                rec["cursor_since"] = json!(cursor.map(|_| ts));
                rec["waiting_since"] = Value::Null;
            }
            if ts - prior > 60. {
                rec["waiting_since"] = Value::Null
            }
            rec["cursor"] = json!(cursor);
            rec["listens"] = listens;
            rec["last_poll_at"] = ts.into();
        }
        rec["waiting"] = json!(cursor.map(|_| waiting));
        if cursor.is_none() || !waiting {
            rec["waiting_since"] = Value::Null
        } else if rec["waiting_since"].is_null() {
            rec["waiting_since"] = now().into()
        }
        v.dirty.insert(p.id);
    });
    Ok(())
}
pub fn listening(c: &Connection) -> usize {
    let ts = now();
    with(c, |v| {
        v.rows
            .values()
            .filter(|r| {
                r["last_poll_at"]
                    .as_f64()
                    .is_some_and(|t| (0.0..=60.).contains(&(ts - t)))
            })
            .count()
    })
}
pub fn flush(c: &mut Connection) -> Result<()> {
    let ts = now();
    let minute = ts as i64 / 60 * 60;
    let count = listening(c);
    let tx = c.transaction()?;
    tx.execute(
        "INSERT OR IGNORE INTO presence_history(minute,sampled_at,agents) VALUES(?,?,?)",
        params![minute, ts, count],
    )?;
    let snapshot = with(&tx, |v| {
        v.dirty
            .iter()
            .map(|pid| (*pid, v.rows[pid].clone()))
            .collect::<HashMap<_, _>>()
    });
    for (pid, x) in &snapshot {
        tx.execute("INSERT OR REPLACE INTO principal_presence(principal_id,last_seen_at,last_poll_at,listens,cursor,cursor_since,waiting,waiting_since) VALUES(?,?,?,?,?,?,?,?)",
         params![pid,x["last_seen_at"].as_f64(),x["last_poll_at"].as_f64(),x["listens"].as_object().map(|_|x["listens"].to_string()),x["cursor"].as_i64(),x["cursor_since"].as_f64(),x["waiting"].as_bool(),x["waiting_since"].as_f64()])?;
    }

    tx.commit()?;
    with(c, |v| v.dirty.retain(|k| v.rows.get(k) != snapshot.get(k)));
    Ok(())
}
pub fn attach_presence(c: &Connection, p: &Principal, items: &mut [Value]) -> Result<()> {
    let allowed = visible_channel_ids(c, p)?;
    with(c, |v| {
        for x in items {
            let mut live = if x["identity_type"] == "user" {
                Value::Null
            } else {
                v.rows.get(&i(&x["id"])).cloned().unwrap_or_else(unknown)
            };
            if let Some(ids) = &allowed
                && !live["listens"].is_null()
                && let Some(a) = live["listens"]["channel_ids"].as_array_mut()
            {
                a.retain(|cid| ids.contains(&i(cid)))
            }
            x["presence"] = live;
        }
    });
    Ok(())
}
pub fn list(c: &Connection, p: &Principal) -> Result<Value> {
    let mut items = people::list_principals(c, p)?;
    items.retain(|x| {
        x["identity_type"] != "user"
            && (p.is_admin() || x["id"] == p.id || x["owner"]["id"] == p.id)
    });
    attach_presence(c, p, &mut items)?;
    let t = |x: &Value| x["presence"]["last_poll_at"].as_f64().unwrap_or_default();
    items.sort_by(|a, b| t(b).total_cmp(&t(a)).then(i(&a["id"]).cmp(&i(&b["id"]))));
    Ok(json!({"principals":items}))
}
