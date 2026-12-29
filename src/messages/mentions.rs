//! Preserve the exact spelling of mentions including historic aliases.
//! Group pings never grant access to a private channel or DM.
use super::*;
use pulldown_cmark::{CodeBlockKind, Event, Parser, Tag};
use std::borrow::Cow;

const GROUPS: [&str; 6] = ["myagents", "humans", "people", "agents", "all", "everyone"];

fn group_matches(group: &str, kind: &str) -> bool {
    match group {
        "all" | "everyone" => true,
        "humans" | "people" => kind == "user",
        "myagents" | "agents" => matches!(kind, "agent" | "system"),
        _ => false,
    }
}

// Preserve the source between code spans. This keeps a username split over
// words intact, and prevents emails or Markdown link paths becoming mentions.
fn mention_text(body: &str) -> Cow<'_, str> {
    if !body.contains('@') || (!body.contains('`') && !body.contains("~~~")) {
        return Cow::Borrowed(body);
    }
    let mut text = String::new();
    let mut end = 0;
    for (event, span) in Parser::new(body).into_offset_iter() {
        if span.start < end {
            continue;
        }
        if matches!(
            event,
            Event::Code(_) | Event::Start(Tag::CodeBlock(CodeBlockKind::Fenced(_)))
        ) {
            text.push_str(&body[end..span.start]);
            text.push('\n');
            end = span.end;
        }
    }
    text.push_str(&body[end..]);
    Cow::Owned(text)
}

fn mentions_in(body: &str) -> impl Iterator<Item = &str> {
    body.match_indices('@').filter_map(|(at, _)| {
        if body[..at]
            .chars()
            .next_back()
            .is_some_and(|ch| ch.is_alphanumeric() || "@/_".contains(ch))
        {
            return None;
        }
        Some(&body[at + 1..])
    })
}

pub fn group_mentions(body: &str) -> HashSet<String> {
    let text = mention_text(body);
    let mut groups = HashSet::new();
    for tail in mentions_in(&text) {
        for group in GROUPS {
            if tail
                .get(..group.len())
                .is_some_and(|name| name.eq_ignore_ascii_case(group))
                && !tail[group.len()..]
                    .chars()
                    .next()
                    .is_some_and(|ch| ch.is_alphanumeric() || ch == '_' || ch == '-')
            {
                groups.insert(group.to_owned());
            }
        }
    }
    groups
}

pub fn find_mention_spans(
    c: &Connection,
    body: &str,
    include_disabled: bool,
) -> Result<Vec<(Value, String)>> {
    if !body.contains('@') {
        return Ok(vec![]);
    }
    let text = mention_text(body);
    if !text.contains('@') {
        return Ok(vec![]);
    }
    let mut former: HashMap<i64, Vec<String>> = HashMap::new();
    for row in all(c, "SELECT principal_id,name FROM former_names", [])? {
        former
            .entry(i(&row["principal_id"]))
            .or_default()
            .push(s(&row["name"]).to_owned());
    }
    let rows = all(
        c,
        "SELECT * FROM principals WHERE disabled=0 OR ? ORDER BY id",
        [include_disabled],
    )?;
    let mut aliases = vec![];
    for row in &rows {
        let external = s(&row["external_id"]);
        let handle = external.strip_prefix("hf:").unwrap_or(external);
        let words = handle
            .split(['-', '_', '.'])
            .filter(|word| !word.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        let names = [
            external,
            handle,
            &words,
            s(&row["display_name"]),
            s(&row["hf_username"]),
        ];
        let previous = former
            .get(&i(&row["id"]))
            .into_iter()
            .flatten()
            .map(String::as_str);
        let mut seen = HashSet::new();
        for name in names.into_iter().chain(previous) {
            let name = name.trim().to_lowercase();
            if name.is_empty() || GROUPS.contains(&name.as_str()) || !seen.insert(name.clone()) {
                continue;
            }
            let len = name.chars().count();
            aliases.push((len, name, row));
        }
    }
    aliases.sort_by_key(|(len, _, _)| std::cmp::Reverse(*len));
    let mut found = vec![];
    let mut seen = HashSet::new();
    for tail in mentions_in(&text) {
        let mut best = None;
        let prefix: String = tail
            .chars()
            .take(aliases.first().map_or(0, |a| a.0))
            .collect();
        let lower = prefix.to_lowercase();
        for (len, name, row) in &aliases {
            if best.is_some_and(|n| n > *len) {
                break;
            }
            if !lower.starts_with(name) {
                continue;
            }
            let mut chars = tail.chars();
            let written: String = chars.by_ref().take(*len).collect();
            if chars
                .next()
                .is_some_and(|ch| ch.is_alphanumeric() || ch == '_')
            {
                continue;
            }
            best = Some(*len);
            if seen.insert(i(&row["id"])) {
                found.push(((*row).clone(), written));
            }
        }
        if found.len() >= 50 {
            break;
        }
    }
    Ok(found)
}

fn can_add(sender: &Value, target: &Value) -> bool {
    if target["identity_type"] == "user"
        || target["owner_id"] != sender["id"]
        || truth(&target["disabled"])
        || !target["suspended_at"].is_null()
        || truth(&sender["disabled"])
    {
        return false;
    }
    match s(&sender["role"]) {
        "admin" => true,
        "member" => !matches!(s(&target["role"]), "admin" | "reader"),
        "guest" => target["role"] == "guest",
        _ => false,
    }
}

pub(super) fn record(
    c: &Connection,
    ch: &Value,
    mid: i64,
    body: &str,
    sender_id: i64,
    ts: Option<f64>,
) -> Result<()> {
    if !body.contains('@') {
        return Ok(());
    }
    let groups = group_mentions(body);
    let spans = find_mention_spans(c, body, false)?;
    if spans.is_empty() && groups.is_empty() {
        return Ok(());
    }
    let sender = principal_row(c, sender_id)?;
    let dm = ch["kind"] == "dm";
    let cid = i(&ch["id"]);
    let can_add_agent = dm && ts.is_some() && dm_human_pair(c, cid)?.contains(&sender_id);
    let mut insert = c.prepare_cached("INSERT OR IGNORE INTO message_mentions(message_id,principal_id,mentioned_as) VALUES(?,?,?)")?;
    for (row, name) in spans {
        let pid = i(&row["id"]);
        if pid == sender_id {
            continue;
        }
        if dm {
            if can_add_agent && can_add(&sender,&row)
                && c.execute("INSERT OR IGNORE INTO dm_agents(channel_id,agent_id,added_by,added_at) VALUES(?,?,?,?)",
                    params![cid,pid,sender_id,ts])? > 0 {
                audit(c,Some(sender_id),"dm.add_agent",&format!("channel:{cid}"),json!({"principal_id":pid}),ts.unwrap())?;
            }
            if !is_channel_member(c, cid, pid)?
                && !is_dm_agent(c, cid, pid)?
                && !owns_a_member(c, cid, pid)?
            {
                continue;
            }
        } else if !can_see(c, &Principal::from_row(&row), ch)? {
            continue;
        }
        if people::can_ping_agent(c, &sender, &row)? {
            insert.execute(params![mid, pid, name])?;
        }
    }
    if !dm && !groups.is_empty() {
        for row in all(
            c,
            "SELECT p.* FROM principals p JOIN channel_members cm ON cm.principal_id=p.id
            WHERE cm.channel_id=? AND p.disabled=0 AND p.id<>?",
            [cid, sender_id],
        )? {
            let pid = i(&row["id"]);
            let Some(group) = GROUPS.iter().copied().find(|g| {
                groups.contains(*g)
                    && group_matches(g, s(&row["identity_type"]))
                    && (*g != "myagents" || row["owner_id"] == sender_id)
            }) else {
                continue;
            };
            if can_see(c, &Principal::from_row(&row), ch)?
                && people::can_ping_agent(c, &sender, &row)?
            {
                insert.execute(params![mid, pid, group])?;
            }
        }
    }
    Ok(())
}

pub fn backfill_mentions(c: &Connection) -> Result<()> {
    if !exists(c, "SELECT 1 FROM settings WHERE key='mentions_v2'", [])? {
        for row in all(
            c,
            "SELECT id,channel_id,sender_id,body FROM messages WHERE imported=0 AND body LIKE '%@%'",
            [],
        )? {
            if let Some(ch) = one(
                c,
                "SELECT * FROM channels WHERE id=?",
                [i(&row["channel_id"])],
            )? {
                record(
                    c,
                    &ch,
                    i(&row["id"]),
                    s(&row["body"]),
                    i(&row["sender_id"]),
                    None,
                )?;
            }
        }
        c.execute(
            "INSERT INTO settings(key,value) VALUES ('mentions_v2','done')",
            [],
        )?;
    }
    if !exists(c, "SELECT 1 FROM settings WHERE key='mentions_v3'", [])? {
        let mut last = None;
        let mut spans = HashMap::new();
        let mut groups = vec![];
        for row in all(
            c,
            "SELECT mm.message_id,mm.principal_id,m.body,p.identity_type FROM message_mentions mm
            JOIN messages m ON m.id=mm.message_id JOIN principals p ON p.id=mm.principal_id
            WHERE mm.mentioned_as IS NULL ORDER BY mm.message_id",
            [],
        )? {
            let mid = i(&row["message_id"]);
            let pid = i(&row["principal_id"]);
            if last != Some(mid) {
                spans = find_mention_spans(c, s(&row["body"]), false)?
                    .into_iter()
                    .map(|(r, v)| (i(&r["id"]), v))
                    .collect();
                groups = group_mentions(s(&row["body"])).into_iter().collect();
                groups.sort();
                last = Some(mid);
            }
            if let Some(name) = spans.get(&pid).or_else(|| {
                groups
                    .iter()
                    .find(|g| group_matches(g, s(&row["identity_type"])))
            }) {
                c.execute("UPDATE message_mentions SET mentioned_as=? WHERE message_id=? AND principal_id=?",params![name,mid,pid])?;
            }
        }
        c.execute(
            "INSERT INTO settings(key,value) VALUES ('mentions_v3','done')",
            [],
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn group_boundaries() {
        assert_eq!(
            group_mentions("`@all`@humans\n~~~md\n@everyone\n~~~\n@MYAGENTS @all-dev /@agents"),
            HashSet::from(["humans".to_owned(), "myagents".to_owned()])
        );
    }
}
