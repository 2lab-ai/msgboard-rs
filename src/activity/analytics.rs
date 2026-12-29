//! Read-only analytics over a UTC half-open time interval.
use super::*;
use std::cmp::Reverse;
use std::collections::BTreeMap;
const DAY: f64 = 86400.;
const MAX_TIME: f64 = 253402300800.;
static WORD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\p{L}\p{N}_]+(?:['’][\p{L}\p{N}_]+)*").unwrap());
const CHANNELS: &str = r#"SELECT c.id, c.name, c.kind, c.archived,
                                    (SELECT COUNT(*) FROM messages m WHERE m.channel_id = c.id) AS total,
                                    (SELECT COUNT(*) FROM messages m WHERE m.channel_id = c.id AND m.created_at >= :d0 AND m.created_at < :end) AS recent,
                                    (SELECT COUNT(DISTINCT m.sender_id) FROM messages m WHERE m.channel_id = c.id AND m.created_at >= :d0 AND m.created_at < :end) AS posters,
                                    (SELECT MAX(m.created_at) FROM messages m WHERE m.channel_id = c.id) AS last_at
                             FROM channels c"#;
const POSTERS: &str = r#"SELECT p.id, p.display_name, p.external_id, p.identity_type, p.role, p.owner_id, p.pattern_seed,
                                    p.disabled, p.suspended_at, p.joined_via, substr(av.sha256, 1, 12) AS avatar, COUNT(m.id) AS n,
                                    MAX(m.created_at) AS last_at, COUNT(DISTINCT m.channel_id) AS nchannels
                             FROM principals p JOIN messages m ON m.sender_id = p.id AND m.created_at >= ? AND m.created_at < ?
                             LEFT JOIN avatars av ON av.principal_id = p.id
                             GROUP BY p.id ORDER BY n DESC, p.id"#;
const FILES: &str = r#"SELECT uploader_id, COUNT(*) AS count, COALESCE(SUM(size), 0) AS bytes
                           FROM attachments WHERE published = 1 AND created_at >= ? AND created_at < ?
                           GROUP BY uploader_id ORDER BY bytes DESC, uploader_id"#;
const RESPONSES: &str = r#"WITH requests AS (
        SELECT m.id, mm.principal_id AS target, m.channel_id, COALESCE(m.thread_id, m.id) AS thread,
               m.created_at, c.kind
        FROM messages m JOIN message_mentions mm ON mm.message_id = m.id
        JOIN principals p ON p.id = mm.principal_id JOIN channels c ON c.id = m.channel_id
        WHERE m.created_at >= :start AND m.created_at < :end AND p.identity_type != 'user'
              AND mm.principal_id != m.sender_id
        UNION
        SELECT m.id, cm.principal_id, m.channel_id, COALESCE(m.thread_id, m.id), m.created_at, c.kind
        FROM messages m JOIN channels c ON c.id = m.channel_id
        JOIN channel_members cm ON cm.channel_id = c.id JOIN principals p ON p.id = cm.principal_id
        WHERE c.kind = 'dm' AND m.created_at >= :start AND m.created_at < :end
              AND p.identity_type != 'user' AND cm.principal_id != m.sender_id
    ) SELECT q.target, q.created_at,
        CASE WHEN q.kind = 'dm' THEN (
            SELECT r.created_at FROM messages r WHERE r.channel_id = q.channel_id AND r.sender_id = q.target
                AND r.created_at >= q.created_at AND r.created_at < :end AND r.id > q.id
            ORDER BY r.created_at, r.id LIMIT 1)
        ELSE (
            SELECT r.created_at FROM messages r WHERE r.sender_id = q.target AND r.thread_id = q.thread
                AND r.created_at >= q.created_at AND r.created_at < :end AND r.id > q.id
            ORDER BY r.created_at, r.id LIMIT 1)
        END AS answered_at FROM requests q"#;
const EVENTS: &str = r#"WITH events AS (
        SELECT m.id, m.sender_id AS source, cm.principal_id AS target, 0 AS priority
        FROM messages m JOIN channels c ON c.id = m.channel_id
        JOIN channel_members cm ON cm.channel_id = m.channel_id
        WHERE c.kind = 'dm' AND m.created_at >= :start AND m.created_at < :end AND cm.principal_id != m.sender_id
        UNION ALL
        SELECT m.id, m.sender_id, parent.sender_id, 1
        FROM messages m JOIN messages parent ON parent.id = m.reply_to JOIN channels c ON c.id = m.channel_id
        WHERE c.kind != 'dm' AND m.created_at >= :start AND m.created_at < :end
        UNION ALL
        SELECT m.id, m.sender_id, mm.principal_id, 2
        FROM messages m JOIN message_mentions mm ON mm.message_id = m.id JOIN channels c ON c.id = m.channel_id
        WHERE c.kind != 'dm' AND m.created_at >= :start AND m.created_at < :end
    ), pairs AS (
        SELECT e.id, min(source, target) AS a, max(source, target) AS b, min(priority) AS priority
        FROM events e JOIN principals s ON s.id = e.source JOIN principals t ON t.id = e.target
        WHERE (s.identity_type = 'user') != (t.identity_type = 'user') GROUP BY e.id, a, b
    ) SELECT a, b, priority, COUNT(*) AS count FROM pairs GROUP BY a, b, priority"#;

fn bounds(r: &Req) -> Result<(f64, f64)> {
    let days = bounded(r, "days", 7, 1, 365)? as f64;
    let number = |k: &str, d: f64| -> Result<f64> {
        r.q(k).map_or(Ok(d), |v| {
            v.parse()
                .map_err(|_| bad_request(format!("{k} must be a number")))
        })
    };
    let end = number("to", r.now)?;
    if !end.is_finite() || end <= 0. || end > MAX_TIME {
        return Err(bad_request(
            "to must be a finite positive Unix timestamp through UTC year 9999",
        ));
    }
    let start = number("from", ((end / DAY).ceil() - days).max(0.) * DAY)?;
    if !start.is_finite() || start < 0. || start >= end {
        return Err(bad_request(
            "from must be a finite nonnegative Unix timestamp before to",
        ));
    }
    if end - start > 365. * DAY {
        return Err(bad_request("choose at most 365 days"));
    }
    Ok((start, end))
}
#[derive(Default)]
struct Counts {
    people: usize,
    agents: usize,
    words: usize,
    chars: usize,
}
impl Counts {
    fn stats(&self) -> Value {
        let n = self.people + self.agents;
        json!({"messages":n,"words":self.words,"characters":self.chars,
               "average_length":(n>0).then_some(self.chars as f64/n as f64)})
    }
    fn add(&mut self, d: &Counts) {
        self.people += d.people;
        self.agents += d.agents;
        self.words += d.words;
        self.chars += d.chars
    }
}
fn aggregate_messages(
    c: &Connection,
    start: f64,
    end: f64,
) -> Result<(Value, Vec<Value>, Vec<Value>)> {
    let from = (start / DAY).floor() as i64;
    let to = (end / DAY).ceil() as i64;
    let mut days = std::iter::repeat_with(Counts::default)
        .take((to - from) as usize)
        .collect::<Vec<_>>();
    let mut by_pid = HashMap::new();
    // Stream bodies to keep peak memory independent of the total messages in the time window.
    let mut stmt = c.prepare_cached(
        "SELECT m.sender_id,m.created_at,m.body,p.identity_type FROM messages m
           JOIN principals p ON p.id=m.sender_id WHERE m.created_at>=? AND m.created_at<?",
    )?;
    let mut rows = stmt.query([start, end])?;
    while let Some(row) = rows.next()? {
        let pid = row.get::<_, i64>(0)?;
        let day = ((row.get::<_, f64>(1)? / DAY).floor() as i64 - from) as usize;
        let body = row.get::<_, String>(2)?;
        let data = &mut days[day];
        if row.get::<_, String>(3)? == "user" {
            data.people += 1
        } else {
            data.agents += 1
        }
        data.chars += body.chars().count();
        data.words += WORD.find_iter(&body).count();
        by_pid.entry(pid).or_insert_with(|| vec![0; days.len()])[day] += 1;
    }
    let mut total = Counts::default();
    let mut series = Vec::new();
    let mut daily = Vec::new();
    for (offset, d) in days.iter().enumerate() {
        total.add(d);
        let point = json!({"day":(from+offset as i64)*86400,"people":d.people,"agents":d.agents});
        daily.push(merge(d.stats(), point.clone()));
        series.push(point)
    }
    let mut stats = total.stats();
    stats["daily"] = Value::Array(daily);
    let mut posters = Vec::new();
    for row in all(c, POSTERS, [start, end])? {
        let pid = i(&row["id"]);
        let mut entry = brief(c, pid)?;
        entry["owner"] = brief(c, i(&row["owner_id"]))?;
        entry["messages"] = row["n"].clone();
        entry["last_at"] = row["last_at"].clone();
        entry["channels"] = row["nchannels"].clone();
        entry["daily"] = json!(by_pid.remove(&pid));
        posters.push(entry)
    }
    Ok((stats, series, posters))
}
fn channels(c: &Connection, start: f64, end: f64) -> Result<Vec<Value>> {
    let mut channels = Vec::new();
    let mut dm = json!({"id":null,"name":"direct messages","kind":"dm","archived":false,"total":0,"messages":0,"posters":0,"last_at":null});
    let mut any_dm = false;
    for mut row in all(c, CHANNELS, named_params! {":d0":start,":end":end})? {
        let recent = row.as_object_mut().unwrap().remove("recent").unwrap();
        row["messages"] = recent;
        row["archived"] = json!(truth(&row["archived"]));
        if row["kind"] == "dm" {
            any_dm = true;
            for k in ["total", "messages", "posters"] {
                dm[k] = json!(i(&dm[k]) + i(&row[k]))
            }
            if f(&row["last_at"]) > f(&dm["last_at"]) {
                dm["last_at"] = row["last_at"].clone()
            }
        } else {
            channels.push(row)
        }
    }
    if any_dm {
        channels.push(dm)
    }
    channels.sort_by_key(|x| {
        (
            Reverse(i(&x["messages"])),
            Reverse(i(&x["total"])),
            s(&x["name"]).to_owned(),
        )
    });
    Ok(channels)
}
fn files(c: &Connection, start: f64, end: f64) -> Result<Value> {
    let (mut count, mut bytes, mut entries) = (0, 0, Vec::new());
    for row in all(c, FILES, [start, end])? {
        count += i(&row["count"]);
        bytes += i(&row["bytes"]);
        entries.push(merge(
            brief(c, i(&row["uploader_id"]))?,
            json!({"count":row["count"],"bytes":row["bytes"]}),
        ))
    }
    Ok(json!({"count":count,"bytes":bytes,"by_principal":entries}))
}
#[derive(Default)]
struct Responses {
    requests: usize,
    latencies: Vec<f64>,
}
impl Responses {
    fn observe(&mut self, row: &Value) {
        self.requests += 1;
        if let Some(t) = row["answered_at"].as_f64() {
            self.latencies.push(t - f(&row["created_at"]))
        }
    }
    fn summary(&mut self) -> Value {
        self.latencies.sort_by(f64::total_cmp);
        let n = self.latencies.len();
        let percentile = |fraction: f64| -> Option<f64> {
            if n == 0 {
                return None;
            }
            let rank = (n - 1) as f64 * fraction;
            let a = self.latencies[rank.floor() as usize];
            Some(a + (self.latencies[rank.ceil() as usize] - a) * rank.fract())
        };
        json!({"requests":self.requests,"answered":n,"unanswered":self.requests-n,
              "median_seconds":percentile(0.5),"p90_seconds":percentile(0.9)})
    }
}
fn responses(c: &Connection, start: f64, end: f64) -> Result<Value> {
    let mut total = Responses::default();
    let mut groups: HashMap<i64, Responses> = HashMap::new();
    for row in all(c, RESPONSES, named_params! {":start":start,":end":end})? {
        total.observe(&row);
        groups.entry(i(&row["target"])).or_default().observe(&row);
    }
    let mut agents = vec![];
    for (pid, mut data) in groups {
        agents.push(merge(brief(c, pid)?, data.summary()))
    }
    agents.sort_by_key(|a| (Reverse(i(&a["requests"])), i(&a["id"])));
    let mut out = total.summary();
    let mut bins = Vec::new();
    let thresholds = [0, 60, 300, 900, 3600, 14400, 86400];
    let mut lo = 0;
    for (idx, start) in thresholds.iter().enumerate() {
        let end = thresholds.get(idx + 1);
        let hi = end.map_or(total.latencies.len(), |end| {
            total.latencies.partition_point(|x| *x < *end as f64)
        });
        bins.push(json!({"from_seconds":start,"to_seconds":end,"count":hi-lo}));
        lo = hi
    }
    out["histogram"] = Value::Array(bins);
    out["agents"] = Value::Array(agents);
    out["rule"] = json!(
        "Mention or DM to an agent -> its first later message in that thread or DM, before the range ends. Reactions do not count."
    );
    Ok(out)
}
fn interactions(c: &Connection, start: f64, end: f64, top: usize) -> Result<Value> {
    let events = all(c, EVENTS, named_params! {":start":start,":end":end})?;
    let mut weights: HashMap<i64, i64> = HashMap::new();
    let mut total = 0;
    for row in &events {
        let n = i(&row["count"]);
        total += n;
        for k in ["a", "b"] {
            *weights.entry(i(&row[k])).or_default() += n
        }
    }
    let mut ranked: Vec<_> = weights.into_iter().collect();
    ranked.sort_by_key(|&(pid, n)| (Reverse(n), pid));
    let mut nodes = vec![];
    let mut selected = HashSet::new();
    for &(pid, n) in ranked.iter().take(top) {
        selected.insert(pid);
        nodes.push(merge(brief(c, pid)?, json!({"total":n,"members":1})));
    }
    if ranked.len() > top {
        let n: i64 = ranked[top..].iter().map(|x| x.1).sum();
        nodes.push(json!({"id":"other","display_name":"Other","external_id":"other","identity_type":"other","total":n,"members":ranked.len()-top}))
    }
    let mut links = BTreeMap::new();
    for row in events {
        let mut pair = [i(&row["a"]), i(&row["b"])].map(|pid| {
            if selected.contains(&pid) {
                pid.to_string()
            } else {
                "other".into()
            }
        });
        pair.sort();
        let link = links.entry(pair).or_insert([0i64; 3]);
        link[i(&row["priority"]) as usize] += i(&row["count"]);
    }
    let node = |n: &str| {
        n.parse::<i64>()
            .map_or_else(|_| json!("other"), Value::from)
    };
    let mut edges = vec![];
    let mut other =
        json!({"source":"other","target":"other","total":0,"dms":0,"replies":0,"mentions":0});
    for ([a, b], [dms, replies, mentions]) in links {
        let link = json!({"source":node(&a),"target":node(&b),"total":dms+replies+mentions,"dms":dms,"replies":replies,"mentions":mentions});
        if a == "other" && b == "other" {
            other = link.clone()
        }
        edges.push(link)
    }
    edges.sort_by_key(|e| Reverse(i(&e["total"])));
    Ok(json!({"nodes":nodes,"links":edges,"total":total,"other_internal":other,"top_k":top}))
}
fn listening(c: &Connection, start: f64, end: f64) -> Result<Value> {
    let started: Option<f64> = scalar(
        c,
        "SELECT (SELECT sampled_at FROM presence_history ORDER BY minute LIMIT 1)",
        [],
    )?;
    let width = (((end - start) / 90000.).ceil() as i64).max(1) * 60;
    let from = (start / width as f64).floor() as i64;
    let to = (end / width as f64).ceil() as i64;
    let mut samples = vec![Vec::new(); (to - from) as usize];
    for row in all(
        c,
        "SELECT minute,agents FROM presence_history WHERE minute>=? AND minute<? AND sampled_at>=? AND sampled_at<?",
        params![(start / 60.).floor() * 60., end, start, end],
    )? {
        let idx = i(&row["minute"]) / width - from;
        if let Some(bucket) = samples.get_mut(idx as usize) {
            bucket.push(i(&row["agents"]))
        }
    }
    let mut series = vec![];
    for (idx, data) in samples.into_iter().enumerate() {
        let at = (from + idx as i64) * width;
        let count = (!data.is_empty()).then(|| data.iter().sum::<i64>() as f64 / data.len() as f64);
        let lo = (at as f64).max(start);
        let hi = ((at + width) as f64).min(end);
        let expected = ((hi / 60.).ceil() - (lo / 60.).floor()) as i64;
        series.push(json!({"at":at,"count":count,"min":data.iter().min(),"max":data.iter().max(),"samples":data.len(),"expected_samples":expected}))
    }
    Ok(json!({"sample_seconds":60,"bucket_seconds":width,"started_at":started,"series":series}))
}
pub(super) fn report(c: &Connection, p: &Principal, r: &Req) -> Result<Value> {
    if !p.sees_everything() {
        return Err(forbidden("only admins and readers can see analytics"));
    }
    let (start, end) = bounds(r)?;
    let top = bounded(r, "top_k", 10, 1, 100)? as usize;
    let (stats, daily, posters) = aggregate_messages(c, start, end)?;
    let files = files(c, start, end)?;
    let totals=one(c,"SELECT (SELECT count(*) FROM messages) AS messages,
        (SELECT count(*) FROM principals WHERE identity_type='user' AND disabled=0) AS people,
        (SELECT count(*) FROM principals WHERE identity_type!='user' AND disabled=0) AS agents,
        (SELECT count(*) FROM channels WHERE kind!='dm' AND archived=0) AS channels,
        (SELECT count(DISTINCT thread_id) FROM messages WHERE thread_id IS NOT NULL AND created_at>=?1 AND created_at<?2) AS threads_window,
        count(DISTINCT CASE WHEN p.identity_type='user' THEN m.sender_id END) AS active_people_7d,
        count(DISTINCT CASE WHEN p.identity_type!='user' THEN m.sender_id END) AS active_agents_7d
        FROM messages m JOIN principals p ON p.id=m.sender_id WHERE m.created_at>=?3 AND m.created_at<?4",[start,end,r.now-7.*DAY,r.now])?.unwrap_or_default();
    let totals = merge(
        totals,
        json!({"messages_window":stats["messages"],"attachments_window":files["count"]}),
    );
    Ok(
        json!({"days":daily.len(),"since":start,"generated_at":r.now,"totals":totals,"daily":daily,"channels":channels(c,start,end)?,
        "posters":posters,"range":{"from":start,"to":end,"bucket_seconds":86400},"message_stats":stats,
        "response_times":responses(c,start,r.now.min(end))?,"interactions":interactions(c,start,end,top)?,"files":files,
        "listening":listening(c,start,end)?}),
    )
}
