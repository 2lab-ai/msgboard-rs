//! Prefix and phrase search over FTS5, scoped to readable channels.
use super::*;
use rusqlite::types::Value as SqlValue;
static TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?P<op>[A-Za-z]+):(?P<val>"[^"]*"|\S+)|"(?P<phrase>[^"]*)"|(?P<word>\S+)"#)
        .unwrap()
});
static WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[\p{L}\p{N}_]+").unwrap());
static SEPARATOR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[-_.]+").unwrap());
static RELATIVE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(\d+)([hdw])$").unwrap());
static DATE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\d{4}-\d{1,2}-\d{1,2}$").unwrap());
#[derive(Default)]
struct Query {
    words: Vec<String>,
    phrases: Vec<String>,
    filters: Vec<(String, String)>,
}
impl Query {
    fn parse(text: &str) -> Self {
        let mut q = Self::default();
        for m in TOKEN.captures_iter(text) {
            let op = m
                .name("op")
                .map(|v| v.as_str().to_ascii_lowercase())
                .unwrap_or_default();
            if matches!(
                op.as_str(),
                "from" | "in" | "before" | "after" | "on" | "has" | "is" | "by" | "to" | "mentions"
            ) {
                let val = m["val"].trim_matches('"').to_owned();
                q.filters
                    .push((if op == "mentions" { "to".into() } else { op }, val))
            } else if let Some(phrase) = m.name("phrase") {
                let phrase = phrase.as_str().trim();
                if !phrase.is_empty() {
                    q.phrases.push(phrase.into())
                }
            } else {
                q.words.push(m[0].to_owned())
            }
        }
        q
    }
    fn fts(&self) -> String {
        let mut terms = Vec::new();
        for (values, marker) in [(&self.words, "*"), (&self.phrases, "")] {
            for v in values {
                let tokens = WORD
                    .find_iter(v)
                    .map(|m| m.as_str())
                    .collect::<Vec<_>>()
                    .join(" ");
                if !tokens.is_empty() {
                    terms.push(format!("\"{tokens}\"{marker}"))
                }
            }
        }
        terms.join(" AND ")
    }
}
fn search_date(value: &str, now: f64, end: bool) -> Result<f64> {
    let v = value.to_ascii_lowercase();
    if let Some(parts) = RELATIVE.captures(&v) {
        let n = parts[1]
            .parse::<f64>()
            .map_err(|_| bad_request("invalid age"))?;
        let scale = match &parts[2] {
            "h" => 3600.,
            "d" => 86400.,
            _ => 604800.,
        };
        return Ok(now - n * scale);
    }
    let today = (now / 86400.).floor() * 86400.;
    let start = match v.as_str() {
        "today" => today,
        "yesterday" => today - 86400.,
        _ if DATE.is_match(&v) => chrono::NaiveDate::parse_from_str(&v, "%Y-%m-%d")
            .map_err(|_| bad_request(format!("not a date: '{value}'")))?
            .and_hms_opt(0, 0, 0)
            .unwrap()
            .and_utc()
            .timestamp() as f64,
        _ => {
            return Err(bad_request(format!(
                "dates look like 2026-10-13, today, yesterday or 7d (got '{value}')"
            )));
        }
    };
    Ok(if end { start + 86400. } else { start })
}
fn names(row: &Value) -> [String; 5] {
    let external = s(&row["external_id"]);
    let handle = external.strip_prefix("hf:").unwrap_or(external);
    [
        s(&row["display_name"]),
        external,
        s(&row["hf_username"]),
        handle,
        &SEPARATOR.replace_all(handle, " "),
    ]
    .map(|n| n.trim().to_lowercase())
}
fn resolve(c: &Connection, p: &Principal, val: &str) -> Result<Vec<i64>> {
    if matches!(val.to_lowercase().as_str(), "me" | "@me") {
        return Ok(vec![p.id]);
    }
    let name = val.trim_start_matches('@').trim().to_lowercase();
    let matches: Vec<_> = all(c, "SELECT * FROM principals", [])?
        .iter()
        .filter(|r| !name.is_empty() && names(r).contains(&name))
        .map(|r| i(&r["id"]))
        .collect();
    if matches.is_empty() {
        return Err(bad_request(format!("nobody called '{val}'")));
    }
    Ok(matches)
}
fn filter(op: &str, val: &str) -> Result<&'static str> {
    let val = val.to_lowercase();
    Ok(match (op, val.as_str()) {
        ("has", "file" | "files" | "attachment") => "m.attachments IS NOT NULL",
        ("has", "replies" | "thread") => "EXISTS (SELECT 1 FROM messages r WHERE r.thread_id=m.id)",
        ("has", "mention" | "mentions") => {
            "EXISTS (SELECT 1 FROM message_mentions mm WHERE mm.message_id=m.id)"
        }
        ("has", "link" | "links") => "(m.body LIKE '%http://%' OR m.body LIKE '%https://%')",
        ("has", _) => return Err(bad_request("has: takes file, replies, mention or link")),
        ("is", "reply" | "replies") => "m.thread_id IS NOT NULL",
        ("is", "root" | "top" | "toplevel") => "m.thread_id IS NULL",
        ("is", "edited") => "m.edited_at IS NOT NULL",
        ("is", _) => return Err(bad_request("is: takes reply, root or edited")),
        ("by", kind) => match kind.trim_end_matches('s') {
            "agent" | "bot" => {
                "m.sender_id IN (SELECT id FROM principals WHERE identity_type IN ('agent','system'))"
            }
            "person" | "people" | "human" | "user" => {
                "m.sender_id IN (SELECT id FROM principals WHERE identity_type='user')"
            }
            "service" => "m.sender_id IN (SELECT id FROM principals WHERE identity_type='system')",
            _ => return Err(bad_request("by: takes agent, person or service")),
        },
        _ => return Err(bad_request("unknown search filter")),
    })
}
pub(super) fn search(c: &Connection, p: &Principal, r: &Req) -> Result<Value> {
    let raw = r.q("q").unwrap_or_default();
    if raw.chars().count() > 500 {
        return Err(bad_request("q is at most 500 characters"));
    }
    let limit = bounded(r, "limit", 20, 1, 100)?;
    let offset = bounded(r, "offset", 0, 0, 10000)?;
    let sort = r.q("sort").unwrap_or("newest");
    if !matches!(sort, "newest" | "oldest" | "relevance") {
        return Err(bad_request("sort must be newest, oldest or relevance"));
    }
    let empty =
        json!({"messages":[],"channels":[],"people":[],"total":0,"next_offset":null,"filters":[]});
    let mut q = Query::parse(raw);
    let fts = q.fts();
    let text = q
        .words
        .iter()
        .chain(&q.phrases)
        .cloned()
        .collect::<Vec<_>>()
        .join(" ")
        .trim()
        .to_lowercase();
    let mut clauses = Vec::<String>::new();
    let mut args = Vec::<SqlValue>::new();
    let mut applied = Vec::new();
    let visible = visible_channel_ids(c, p)?;
    if visible.as_ref().is_some_and(Vec::is_empty) {
        return Ok(empty);
    }
    if let Some(v) = r.q("channel") {
        let cid = id(v)?;
        channel_for(c, p, cid, "messages:read")?;
        clauses.push("m.channel_id=?".into());
        args.push(cid.into());
    }
    if let Some(v) = r.q("sender") {
        clauses.push("m.sender_id=?".into());
        args.push(id(v)?.into());
    }
    for op in ["after", "before"] {
        if let Some(v) = r.q(op).filter(|x| !x.is_empty()) {
            q.filters.push((op.into(), v.into()))
        }
    }
    for (op, val) in q.filters {
        match op.as_str() {
            "from" | "to" => {
                let marks = ids(resolve(c, p, &val)?);
                clauses.push(if op=="from"{format!("m.sender_id IN ({marks})")}else{format!("m.id IN (SELECT message_id FROM message_mentions WHERE principal_id IN ({marks}))")});
            }
            "in" => {
                let name = val.trim_start_matches('#').to_lowercase();
                let denied = || bad_request(format!("no channel #{name} that you can read"));
                let ch =
                    one(c, "SELECT * FROM channels WHERE name=?", [&name])?.ok_or_else(denied)?;
                if !can_see(c, p, &ch)? {
                    return Err(denied());
                }
                clauses.push("m.channel_id=?".into());
                args.push(i(&ch["id"]).into());
            }
            "after" | "before" | "on" => {
                if op != "before" {
                    clauses.push("m.created_at >= ?".into());
                    args.push(search_date(&val, r.now, false)?.into())
                }
                if op != "after" {
                    clauses.push("m.created_at < ?".into());
                    args.push(search_date(&val, r.now, op == "on")?.into())
                }
            }
            _ => clauses.push(filter(&op, &val)?.into()),
        }
        applied.push(json!({"op":op,"value":val}))
    }
    if fts.is_empty() && clauses.is_empty() {
        return Ok(empty);
    }
    if let Some(v) = visible {
        clauses.push(format!("m.channel_id IN ({})", ids(v)))
    }
    let mut from = "FROM messages m".to_string();
    let mut snippet = "NULL";
    if !fts.is_empty() {
        // Force SQLite to drive prefix queries from FTS instead of scanning each channel.
        from.push_str(" JOIN messages_fts ON messages_fts.rowid=m.id");
        for clause in &mut clauses {
            *clause = clause
                .replace("m.channel_id", "+m.channel_id")
                .replace("m.sender_id", "+m.sender_id")
        }
        clauses.push("messages_fts MATCH ?".into());
        args.push(fts.clone().into());
        snippet = "snippet(messages_fts,0,char(2),char(3),'…',24)";
    }
    let order = match sort {
        "oldest" => "m.id ASC",
        "relevance" if !fts.is_empty() => "bm25(messages_fts),m.id DESC",
        _ => "m.id DESC",
    };
    let sql = format!("{from} WHERE {}", clauses.join(" AND "));
    let total: i64 = scalar(
        c,
        &format!("SELECT count(*) FROM (SELECT 1 {sql} LIMIT 1000)"),
        params_from_iter(&args),
    )?;
    args.extend([SqlValue::Integer(limit), SqlValue::Integer(offset)]);
    let rows = all(
        c,
        &format!("SELECT m.id,{snippet} AS snippet {sql} ORDER BY {order} LIMIT ? OFFSET ?"),
        params_from_iter(&args),
    )?;
    let mut msgs = Vec::new();
    if !rows.is_empty() {
        let marks = ids(rows.iter().map(|r| i(&r["id"])));
        let mut full: HashMap<_, _> = all(
            c,
            &format!("{} WHERE m.id IN ({marks})", messages::MESSAGE_SELECT),
            [],
        )?
        .iter()
        .map(|r| (i(&r["id"]), messages::message_json(r)))
        .collect();
        for row in rows {
            if let Some(mut m) = full.remove(&i(&row["id"])) {
                m["channel"] = label(c, i(&m["channel_id"]))?;
                m["snippet"] = row["snippet"].clone();
                msgs.push(m)
            }
        }
        messages::enrich_search(c, p, &mut msgs)?;
    }
    let mut channels = Vec::new();
    let mut people = Vec::new();
    if !text.is_empty() && offset == 0 {
        for row in all(
            c,
            "SELECT * FROM channels WHERE kind!='dm' ORDER BY archived,name",
            [],
        )? {
            if (s(&row["name"]).contains(&text)
                || s(&row["description"]).to_lowercase().contains(&text))
                && can_see(c, p, &row)?
            {
                channels.push(people::channel_json(c, &row)?);
                if channels.len() == 8 {
                    break;
                }
            }
        }
        let allowed = people::directory_ids(c, p)?;
        for row in all(
            c,
            "SELECT * FROM principals WHERE disabled=0 ORDER BY identity_type='user' DESC,display_name",
            [],
        )? {
            let pid = i(&row["id"]);
            if allowed.as_ref().is_none_or(|a| a.contains(&pid))
                && names(&row).iter().any(|n| n.contains(&text))
            {
                people.push(brief(c, pid)?);
                if people.len() == 8 {
                    break;
                }
            }
        }
    }
    let next = offset + msgs.len() as i64;
    Ok(
        json!({"messages":msgs,"channels":channels,"people":people,"total":total,"total_capped":total>=1000,
        "next_offset":(next<total).then_some(next),"filters":applied}),
    )
}
