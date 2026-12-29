//! Live progress is separate from the message body. Only the edit cursor
//! advances on an update, so heartbeats do not create activity or unread posts.
use super::*;

const MAX_BYTES: usize = 8192;
const MAX_LOG: usize = 20;
const MAX_STEPS: usize = 20;
const MAX_SECONDS: i64 = 86400 * 30;

fn encode(fields: &mut Value) -> Result<String> {
    fields.sort_all_objects();
    let mut encoded = compact(fields)?;
    while encoded.len() > MAX_BYTES {
        if let Some(log) = fields
            .get_mut("log")
            .and_then(Value::as_array_mut)
            .filter(|v| v.len() > 1)
        {
            log.remove(0);
            encoded = compact(fields)?;
        } else {
            return Err(Error::new(
                413,
                "too_large",
                format!("progress payload exceeds {MAX_BYTES} bytes"),
            ));
        }
    }
    Ok(encoded)
}

pub(super) fn stored(row: &Value) -> Result<Value> {
    let mut fields: Value = serde_json::from_str(row["payload_json"].as_str().unwrap_or("{}"))?;
    // Before the single-measure rule, the UI preferred steps over percent,
    // then percent over current/total. Preserve only that visible measure.
    let steps = truth(&fields["steps"]);
    let map = fields
        .as_object_mut()
        .ok_or_else(|| internal("invalid message progress"))?;
    if steps {
        map.remove("percent");
    }
    if steps || map.contains_key("percent") {
        map.remove("current");
        map.remove("total");
    }
    Ok(fields)
}

fn one_measure(fields: &Value) -> Result<()> {
    let mut measures = vec![];
    if truth(&fields["steps"]) {
        measures.push("steps");
    }
    if fields.get("percent").is_some() {
        measures.push("percent");
    }
    if fields.get("current").is_some() || fields.get("total").is_some() {
        measures.push("current/total");
    }
    if measures.len() > 1 {
        return Err(bad_request(format!(
            "progress tracks one measure, got {}: send only one of steps, percent or current/total (clear another with null); expected_seconds or eta_seconds may come alongside",
            measures.join(" and ")
        )));
    }
    Ok(())
}

fn number(val: &Value, name: &str, positive: bool, max: Option<i64>) -> Result<Value> {
    let num = val
        .as_f64()
        .filter(|n| n.is_finite())
        .ok_or_else(|| bad_request(format!("progress.{name} must be a finite number")))?;
    if positive && num <= 0.0 {
        return Err(bad_request(format!("progress.{name} must be > 0")));
    }
    if num < 0.0 || max.is_some_and(|m| num > m as f64) {
        let bounds = max
            .map(|n| format!("0..{n}"))
            .unwrap_or_else(|| ">= 0".into());
        return Err(bad_request(format!("progress.{name} must be in {bounds}")));
    }
    Ok(val.clone())
}

fn checked_text<'a>(v: &'a Value, max: usize, error: &str) -> Result<&'a str> {
    let val = s(v);
    let result = val.trim();
    if result.is_empty() || result.chars().count() > max {
        return Err(bad_request(error));
    }
    reject_control_chars(val, "body")?;
    Ok(result)
}

fn text_field(fields: &mut Value, data: &Value, key: &str, max: usize, prefix: &str) -> Result<()> {
    if data[key].is_null() {
        return Ok(());
    }
    let val = s(&data[key]);
    let measured = if key == "text" { val } else { val.trim() };
    if !data[key].is_string() || measured.chars().count() > max {
        return Err(bad_request(format!(
            "{prefix}{key} must be a string of at most {max} characters"
        )));
    }
    reject_control_chars(val, "body")?;
    if !val.trim().is_empty() {
        fields[key] = json!(val.trim());
    }
    Ok(())
}

fn state<'a>(data: &'a Value, default: &'a str, prefix: &str) -> Result<&'a str> {
    let val = data.get("state").map(s).unwrap_or(default);
    if !matches!(val, "running" | "done" | "failed" | "cancelled") {
        return Err(bad_request(format!(
            "{prefix}state must be one of ['running', 'done', 'failed', 'cancelled']"
        )));
    }
    Ok(val)
}

pub(super) fn normalize(data: &Value, ts: Option<f64>) -> Result<Value> {
    if !data.is_object() {
        return Err(bad_request("progress must be a JSON object"));
    }
    keys(
        data,
        &[
            "state",
            "label",
            "detail",
            "percent",
            "current",
            "total",
            "expected_seconds",
            "eta_seconds",
            "steps",
            "text",
            "log",
        ],
        "progress ",
    )?;
    let status = state(data, "running", "progress.")?;
    let mut fields = json!({});
    for (key, max) in [("label", 120), ("detail", 200), ("text", 2000)] {
        text_field(&mut fields, data, key, max, "progress.")?;
    }
    for (key, positive, max) in [
        ("percent", false, Some(100)),
        ("current", false, None),
        ("total", true, None),
        ("expected_seconds", true, Some(MAX_SECONDS)),
        ("eta_seconds", false, Some(MAX_SECONDS)),
    ] {
        if !data[key].is_null() {
            fields[key] = number(&data[key], key, positive, max)?;
        }
    }
    if !data["steps"].is_null() {
        let steps = data["steps"]
            .as_array()
            .filter(|v| v.len() <= MAX_STEPS)
            .ok_or_else(|| bad_request("progress.steps must be a list of at most 20 items"))?;
        let mut cleaned = vec![];
        for item in steps {
            if !item.is_object() {
                return Err(bad_request("each progress step must be an object"));
            }
            keys(item, &["label", "status", "duration_s"], "progress step ")?;
            let label = checked_text(
                &item["label"],
                120,
                "each progress step needs a non-empty label of at most 120 characters",
            )?;
            let phase = item.get("status").map(s).unwrap_or("pending");
            if !matches!(phase, "done" | "active" | "pending") {
                return Err(bad_request(
                    "progress step status must be one of ['done', 'active', 'pending']",
                ));
            }
            let mut step = json!({"label":label,"status":phase});
            if !item["duration_s"].is_null() {
                step["duration_s"] = number(
                    &item["duration_s"],
                    "steps[].duration_s",
                    false,
                    Some(MAX_SECONDS),
                )?;
            }
            cleaned.push(step);
        }
        if !cleaned.is_empty() {
            fields["steps"] = Value::Array(cleaned);
        }
    }
    if !data["log"].is_null() {
        let entries = data["log"]
            .as_array()
            .filter(|v| v.len() <= MAX_LOG)
            .ok_or_else(|| bad_request("progress.log must be a list of at most 20 items"))?;
        let mut cleaned = vec![];
        for entry in entries {
            let (text, at) = if entry.is_string() {
                (entry, json!(ts))
            } else if entry.is_object() {
                keys(entry, &["text", "at"], "progress log ")?;
                let at = match entry.get("at") {
                    Some(Value::Null) => Value::Null,
                    None => json!(ts),
                    Some(val) => number(val, "log[].at", false, None)?,
                };
                (&entry["text"], at)
            } else {
                return Err(bad_request(
                    "each progress log item must be a string or {text, at?}",
                ));
            };
            let text = checked_text(
                text,
                240,
                "each progress log entry needs text of 1..240 characters",
            )?;
            cleaned.push(json!({"text":text,"at":at}));
        }
        if !cleaned.is_empty() {
            fields["log"] = Value::Array(cleaned);
        }
    }
    one_measure(&fields)?;
    encode(&mut fields)?;
    Ok(json!({"state":status,"fields":fields}))
}

pub(super) fn insert(c: &Connection, mid: i64, progress: &Value, ts: f64) -> Result<()> {
    let status = s(&progress["state"]);
    let mut fields = progress["fields"].clone();
    if let Some(log) = fields.get_mut("log").and_then(Value::as_array_mut) {
        for item in log {
            if item["at"].is_null() {
                item["at"] = json!(ts);
            }
        }
    }
    let completed = (status != "running").then_some(ts);
    c.execute("INSERT INTO message_progress(message_id,state,payload_json,started_at,updated_at,completed_at) VALUES(?,?,?,?,?,?)",
        params![mid,status,encode(&mut fields)?,ts,ts,completed])?;
    Ok(())
}

pub(super) fn complete_earlier(
    c: &Connection,
    cid: i64,
    mid: i64,
    sender: i64,
    tid: i64,
    ts: f64,
) -> Result<()> {
    let rows=all(c,"SELECT mp.message_id FROM message_progress mp JOIN messages m ON m.id=mp.message_id
        WHERE m.channel_id=? AND m.sender_id=? AND m.id<>? AND (m.id=? OR m.thread_id=?) AND mp.state='running'",
        [cid,sender,mid,tid,tid])?;
    if rows.is_empty() {
        return Ok(());
    }
    let mut earlier = vec![];
    let mut update = c.prepare_cached(
        "UPDATE message_progress SET state='done',updated_at=?,completed_at=? WHERE message_id=?",
    )?;
    for row in rows {
        let entry = i(&row["message_id"]);
        update.execute(params![ts, ts, entry])?;
        earlier.push(entry);
    }
    bump_edit_rev(c, cid, &earlier)
}

fn append(data: &Value, old: &Value, ts: f64) -> Result<(String, Value)> {
    keys(data, &["text", "label", "state"], "")?;
    let text = checked_text(
        &data["text"],
        240,
        "text must be a non-empty string of at most 240 characters",
    )?;
    let mut fields = stored(old)?;
    let status = state(data, old["state"].as_str().unwrap_or("running"), "")?;
    text_field(&mut fields, data, "label", 120, "")?;
    let mut log = fields["log"].take().as_array().cloned().unwrap_or_default();
    log.push(json!({"text":text,"at":ts}));
    log.drain(..log.len().saturating_sub(MAX_LOG));
    fields["log"] = Value::Array(log);
    Ok((status.to_owned(), fields))
}

fn merge(data: &Value, old: &Value, ts: f64) -> Result<(String, Value)> {
    let mut proposed = normalize(data, Some(ts))?;
    let status = s(&proposed["state"]).to_owned();
    let mut fields = proposed["fields"].take();
    if !old.is_null() && (status != "running" || old["state"] == "running") {
        let mut prev = stored(old)?;
        let entries = prev.as_object_mut().unwrap();
        for (key, val) in data.as_object().unwrap() {
            if val.is_null() && key != "state" {
                entries.remove(key);
            }
        }
        entries.append(fields.as_object_mut().unwrap());
        fields = prev;
        one_measure(&fields)?;
    }
    Ok((status, fields))
}

pub(super) fn update(c: &Connection, p: &Principal, r: &Req, cid: i64, mid: i64) -> Result<Value> {
    let msg = checked(c, p, cid, mid, "messages:write")?;
    let clear = r.method == "DELETE";
    let log = r.method == "POST";
    if msg["sender_id"] != p.id {
        return Err(forbidden(if clear {
            "only the message author can clear its progress"
        } else {
            "only the message author can update its progress"
        }));
    }
    let changed = if clear {
        c.execute("DELETE FROM message_progress WHERE message_id=?", [mid])? > 0
    } else {
        size_check(r.raw.len(), if log { MAX_BYTES } else { MAX_BYTES * 4 })?;
        let old = one(
            c,
            "SELECT * FROM message_progress WHERE message_id=?",
            [mid],
        )?
        .unwrap_or(Value::Null);
        let (status, mut fields) = if log {
            append(&r.body, &old, r.now)?
        } else {
            merge(&r.body, &old, r.now)?
        };
        let encoded = encode(&mut fields)?;
        let completed = if status == "running" {
            None
        } else if old["state"] == status {
            Some(old["completed_at"].as_f64().unwrap_or(r.now))
        } else {
            Some(r.now)
        };
        c.execute("INSERT INTO message_progress(message_id,state,payload_json,started_at,updated_at,completed_at) VALUES(?,?,?,?,?,?)
            ON CONFLICT(message_id) DO UPDATE SET state=excluded.state,payload_json=excluded.payload_json,
            updated_at=excluded.updated_at,completed_at=excluded.completed_at",
            params![mid,status,encoded,r.now,r.now,completed])?;
        log || status == "running" || old["state"] != status || old["payload_json"] != encoded
    };
    if changed {
        bump_edit_rev(c, cid, &[mid])?;
    }
    read::updated(c, p, mid)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn explicit_null_switches_measures() {
        let old = json!({"state":"running","payload_json":r#"{"percent":15,"label":"job"}"#});
        assert!(merge(&json!({"total":4}), &old, 1.).is_err());
        let (_, fields) = merge(&json!({"percent":null,"total":4}), &old, 1.).unwrap();
        assert_eq!(fields, json!({"label":"job","total":4}));
    }
    #[test]
    fn drop_oldest_lines_by_utf8_size() {
        let lines = (0..20)
            .map(|n| format!("{n:02}{}", "가".repeat(238)))
            .collect::<Vec<_>>();
        let progress = normalize(&json!({"log":lines}), Some(42.)).unwrap();
        let kept = progress["fields"]["log"].as_array().unwrap();
        assert!(kept.len() < 20);
        assert_eq!(kept.last().unwrap()["text"], lines[19]);
        assert!(progress["fields"].to_string().len() <= MAX_BYTES);
    }
}
