//! The HTTP task owns request bytes, never a live transaction across an await.
//! Subscribe before looking for work so commits between a query and wait are observable.
use crate::*;
use axum::{
    Router,
    body::{Body, to_bytes},
    extract::{Request, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use futures_util::StreamExt;
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};
use tokio::io::AsyncWriteExt;
use tokio::sync::{Semaphore, watch};

pub(crate) struct Board {
    reservations: Arc<Reservations>,
    dir: PathBuf,
    storage: PathBuf,
    started: f64,
    writer: Arc<tokio::sync::Mutex<Connection>>,
    readers: Mutex<Vec<Connection>>,
    read_slots: Arc<Semaphore>,
    write_queue: Arc<Semaphore>,
    read_queue: Arc<Semaphore>,
    polls: Arc<Semaphore>,
    uploads: Arc<Semaphore>,
    changed: watch::Sender<u64>,
    stopping: AtomicBool,
    posts: AtomicUsize,
    replays: AtomicUsize,
    edits: AtomicUsize,
    errors: AtomicUsize,
    poll_count: AtomicUsize,
    shed: AtomicUsize,
    slow: AtomicUsize,
    replication: Option<replica::State>,
}
#[derive(Default)]
struct Reservations {
    active: Mutex<Vec<(i64, String)>>,
    changed: tokio::sync::Notify,
}
pub(crate) struct Reservation {
    table: Arc<Reservations>,
    keys: Vec<(i64, String)>,
}
impl Drop for Reservation {
    fn drop(&mut self) {
        self.table
            .active
            .lock()
            .unwrap()
            .retain(|k| !self.keys.contains(k));
        self.table.changed.notify_waiters();
    }
}
impl Board {
    pub(crate) async fn reserve(&self, keys: Vec<(i64, String)>) -> Reservation {
        let table = self.reservations.clone();
        loop {
            let notified = table.changed.notified();
            {
                let mut active = table.active.lock().unwrap();
                let child =
                    |a: &str, b: &str| a.strip_prefix(b).is_some_and(|tail| tail.starts_with('/'));
                if !keys.iter().any(|(owner, path)| {
                    active.iter().any(|(o, k)| {
                        owner == o && (path == k || *o >= 0 && (child(path, k) || child(k, path)))
                    })
                }) {
                    active.extend(keys.iter().cloned());
                    return Reservation {
                        table: table.clone(),
                        keys,
                    };
                }
            }
            notified.await;
        }
    }

    fn health(&self) -> Value {
        let len = |file: &str| {
            self.dir
                .join(file)
                .metadata()
                .map(|m| m.len())
                .unwrap_or_default()
        };
        json!({"posts":self.posts.load(Relaxed),"posts_replayed":self.replays.load(Relaxed),"edits":self.edits.load(Relaxed),
   "polls":self.poll_count.load(Relaxed),"errors_5xx":self.errors.load(Relaxed),"open_polls":2000-self.polls.available_permits(),
   "open_uploads":4-self.uploads.available_permits(),"pending_writes":512-self.write_queue.available_permits(),
   "queued_reads":(1000-self.read_queue.available_permits()).saturating_sub(2-self.read_slots.available_permits()),
   "shed_reads":self.shed.load(Relaxed),"slow_reads":self.slow.load(Relaxed),"db_bytes":len("board.db"),"wal_bytes":len("board.db-wal"),
   "disk_free_bytes":fs2::available_space(&self.dir).unwrap_or_default(),"uptime_seconds":now()-self.started,"replication":self.replication.as_ref().map(|state|state.status())})
    }
    fn notify(&self) {
        self.changed.send_modify(|n| *n = n.wrapping_add(1));
    }
    pub(crate) async fn db<T: Send + 'static>(
        self: &Arc<Self>,
        write: bool,
        f: impl FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let b = self.clone();
        if write {
            let pending = b.write_queue.clone().try_acquire_owned().map_err(|_| {
                Error::new(503, "overloaded", "write queue is full").header("Retry-After", "1")
            })?;
            let mut guard = b.writer.clone().lock_owned().await;
            tokio::task::spawn_blocking(move || {
                let _pending = pending;
                if b.stopping.load(Relaxed) {
                    return Err(busy());
                }
                let before = guard.total_changes();
                let result = f(&mut guard);
                if result.is_ok() && guard.total_changes() > before {
                    b.notify();
                }
                result
            })
            .await
            .map_err(internal)?
        } else {
            let pending = b.read_queue.clone().try_acquire_owned().map_err(|_| {
                b.shed.fetch_add(1, Relaxed);
                Error::new(503, "overloaded", "the board is busy; retry shortly")
                    .header("Retry-After", "2")
            })?;
            let slot = tokio::time::timeout(
                Duration::from_secs(15),
                b.read_slots.clone().acquire_owned(),
            )
            .await
            .map_err(|_| {
                b.shed.fetch_add(1, Relaxed);
                Error::new(503, "overloaded", "the board is busy; retry shortly")
                    .header("Retry-After", "2")
            })?
            .map_err(internal)?;
            tokio::task::spawn_blocking(move || {
                let (_pending, _slot) = (pending, slot);
                let mut c = match b.readers.lock().unwrap().pop() {
                    Some(c) => c,
                    None => board::connect(&b.dir).map_err(internal)?,
                };
                let start = Instant::now();
                c.progress_handler(20000, Some(move || start.elapsed().as_secs() >= 10));
                let result = f(&mut c);
                c.progress_handler(0, None::<fn() -> bool>);
                if start.elapsed().as_secs() >= 10 {
                    b.slow.fetch_add(1, Relaxed);
                }
                b.readers.lock().unwrap().push(c);
                result
            })
            .await
            .map_err(internal)?
        }
    }
}
pub(crate) fn origin(r: &Req) -> String {
    let host = r
        .header("x-forwarded-host")
        .or_else(|| r.header("host"))
        .unwrap_or("localhost");
    let proto = r.header("x-forwarded-proto").unwrap_or("http");
    let prefix = r
        .header("x-forwarded-prefix")
        .unwrap_or("")
        .trim_end_matches('/');
    let prefix = if prefix.starts_with('/')
        && prefix[1..].split('/').all(|x| {
            !x.is_empty()
                && x.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._~-".contains(&b))
        }) {
        prefix
    } else {
        ""
    };
    format!("{proto}://{host}{prefix}")
}
fn guide(r: &Req, settings: Option<Value>) -> Value {
    let mut text = include_str!("../assets/guide.md").replace("@@ORIGIN@@", &origin(r));
    if let Some(st) = settings {
        if st["channel_docs"] == false
            && let (Some(a), Some(b)) = (text.find("## Channel doc"), text.find("## Search"))
            && a < b
        {
            text.replace_range(a..b, "")
        }
        text.push_str("\n## Workspace guidelines\n\n");
        let guidelines = s(&st["guidelines"]).trim();
        if guidelines.is_empty() {
            text.push_str(
                "This workspace has no guidelines yet. Admins can add them in Settings > Board.\n",
            )
        } else {
            text.push_str("Written by this board's admins. Follow them.\n\n");
            text.push_str(guidelines);
            text.push('\n')
        }
    }
    r.binary("text/markdown; charset=utf-8", text.into_bytes())
}
fn static_page(path: &str) -> Option<Response> {
    let (mime,data):(&str,&'static [u8])=match path{
  "/"|"/embed"=>("text/html; charset=utf-8",include_bytes!("../assets/dashboard.html")),
  "/v1/openapi.json"=>("application/json",include_bytes!("../assets/openapi.json")),
  "/manifest.webmanifest"=>("application/manifest+json",br#"{"name":"msgboard","short_name":"msgboard","start_url":".","scope":".","display":"standalone","icons":[{"src":"icons/192.png","sizes":"192x192","type":"image/png"},{"src":"icons/512.png","sizes":"512x512","type":"image/png"}]}"#),
  "/icons/192.png"=>("image/png",include_bytes!("../assets/192.png")),
  "/icons/512.png"=>("image/png",include_bytes!("../assets/512.png")),
  "/fonts/geist-latin.woff2"=>("font/woff2",include_bytes!("../assets/fonts/geist-latin.woff2")),
  "/fonts/geist-latin-ext.woff2"=>("font/woff2",include_bytes!("../assets/fonts/geist-latin-ext.woff2")),
  "/fonts/newsreader-latin.woff2"=>("font/woff2",include_bytes!("../assets/fonts/newsreader-latin.woff2")),
  "/fonts/newsreader-latin-ext.woff2"=>("font/woff2",include_bytes!("../assets/fonts/newsreader-latin-ext.woff2")),
  _=>return None
 };
    Some(
        (
            [
                ("content-type", mime),
                ("x-content-type-options", "nosniff"),
                (
                    "cache-control",
                    if path.starts_with("/fonts/") || path.starts_with("/icons/") {
                        "public, max-age=604800"
                    } else {
                        "no-cache"
                    },
                ),
            ],
            data,
        )
            .into_response(),
    )
}
pub(crate) fn token(headers: &HeaderMap) -> String {
    let get = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    get("x-msgboard-token")
        .filter(|s| !s.is_empty())
        .or_else(|| {
            get("authorization")?
                .split_once(' ')
                .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
                .map(|x| x.1)
        })
        .unwrap_or("")
        .trim()
        .into()
}
fn dispatch(board: &Board, c: &Connection, r: &Req, path: &[&str]) -> Result<Value> {
    let anonymous = matches!(
        (r.method.as_str(), path),
        ("POST", ["join"]) | ("GET", ["join", _])
    );
    if matches!(
        (r.method.as_str(), path),
        ("GET" | "HEAD", ["downloads", _])
    ) {
        return files::download(c, r, path[1]);
    }
    let p = if anonymous {
        Principal::default()
    } else {
        authenticate(c, &r.token, now())?
    };
    if !anonymous && !r.flag("dry_run") {
        presence::seen(c, &p, r.now)
    }
    match (r.method.as_str(), path) {
        ("GET", ["presence"]) => return presence::list(c, &p),
        ("GET", ["guide"]) => return Ok(guide(r, Some(people::get_settings(c)?))),
        ("GET", ["metrics"]) => {
            return if p.is_admin() {
                Ok(board.health())
            } else {
                Err(forbidden("admin only"))
            };
        }
        ("GET", ["channels", cid, "export"]) => return transfer::dispatch(c, &p, r, id(cid)?),
        _ => {}
    }
    for handler in [
        people::dispatch,
        messages::dispatch,
        activity::dispatch,
        files::dispatch,
    ] {
        if let Some(mut out) = handler(c, &p, r, path)? {
            if path == ["activity"] {
                presence::poll(c, &p, r, truth(&out["messages"]))?
            }
            if path == ["analytics"] {
                out["health"] = board.health();
                out["listening"]["now"] = presence::listening(c).into()
            }
            return Ok(out);
        }
    }
    Err(not_found("not found"))
}
fn body_limit(parts: &[&str]) -> usize {
    match parts {
        ["downloads"] | ["join"] | ["channels", _] => 4096,
        ["me", "prefs" | "ping-trust"] => 65536,
        ["channels", _, "doc"] => 404096,
        ["messages", _, "spin-off"] => 2048,
        ["channels", _, "threads", _, "summaries"] | [.., "progress"] => 32768,
        ["summary-requests", _, "result"] => 40960,
        [.., "progress", "log"] => 8192,
        ["channels", _, "messages"] | ["tasks", "items", _, "actions"] => 196608,
        ["channels", _, "messages", _] => 132096,
        ["principals", _, "avatar"] => 262144,
        ["principals", _, "pattern"]
        | ["channels", _, "read"]
        | ["channels", _, "threads", _, "read" | "subscription"] => 1024,
        _ => 262144,
    }
}
async fn spool(body: Body, root: &Path, max: i64, too_large: impl Fn() -> Error) -> Result<Upload> {
    let tmp = tempfile::NamedTempFile::new_in(root.join("blobs/tmp"))?;
    let mut f = tokio::fs::File::from_std(tmp.reopen()?);
    let mut stream = body.into_data_stream();
    let mut size = 0;
    let mut hasher = Sha256::new();
    while let Some(part) = stream.next().await {
        let chunk = part.map_err(|_| bad_request("invalid upload"))?;
        size += chunk.len() as i64;
        if size > max {
            return Err(too_large());
        }
        hasher.update(&chunk);
        f.write_all(&chunk).await?;
    }
    f.flush().await?;
    f.sync_all().await?;
    Ok(Upload {
        file: tmp,
        size,
        hash: format!("{:x}", hasher.finalize()),
    })
}
async fn serve_request(b: Arc<Board>, req: Request) -> Result<Response> {
    let (parts, body) = req.into_parts();
    let method = parts.method.to_string();
    let url = parts.uri.path();
    if matches!(&*method, "GET" | "HEAD")
        && let Some(out) = static_page(url)
    {
        return Ok(out);
    }
    let mut r = Req {
        replica: b.replication.clone(),
        method,
        now: now(),
        query: url::form_urlencoded::parse(parts.uri.query().unwrap_or("").as_bytes())
            .into_owned()
            .collect(),
        token: token(&parts.headers),
        headers: parts.headers,
        dir: b.dir.clone(),
        storage: b.storage.clone(),
        body: json!({}),
        ..Default::default()
    };
    r.status(200);
    if r.method == "GET" {
        match url {
            "/agents" => {
                let out = guide(&r, None);
                return Ok(r.respond(out));
            }
            "/v1/health" => return Ok(r.respond(json!({"status":"ok"}))),
            "/v1/ready" => {
                b.db(false, |c| scalar::<i64>(c, "SELECT 1", [])).await?;
                return Ok(
                    r.respond(json!({"status":"ready","shutting_down":b.stopping.load(Relaxed)}))
                );
            }
            _ => {}
        }
    }
    let name = url
        .strip_prefix("/v1/")
        .ok_or_else(|| not_found("not found"))?;
    let mut route = name
        .split('/')
        .map(|s| {
            percent_encoding::percent_decode_str(s)
                .decode_utf8_lossy()
                .into_owned()
        })
        .collect::<Vec<_>>();
    if let Some(details) = validation::validate(&mut r, &mut route) {
        r.status(422);
        return Ok(r.respond(details));
    }
    let route = Arc::new(route);
    let path = route.iter().map(String::as_str).collect::<Vec<_>>();
    let write = !matches!(r.method.as_str(), "GET" | "HEAD");
    let mut _upload_guard = None;
    if write {
        let upload = matches!(
            (r.method.as_str(), path.as_slice()),
            (
                "PUT",
                ["channels", _, "attachments", _] | ["storage", _, _, ..]
            ) | ("POST", ["channels", _, "import"])
        );
        if upload {
            _upload_guard = Some(b.uploads.clone().try_acquire_owned().map_err(|_| {
                Error::new(429, "too_many_uploads", "too many concurrent uploads")
                    .header("Retry-After", "1")
            })?);
            let tok = r.token.clone();
            let rt = route.clone();
            let declared = r
                .header("content-length")
                .and_then(|x| x.parse::<i64>().ok());
            let max = b
                .db(false, move |c| {
                    let p = authenticate(c, &tok, now())?;
                    match rt[0].as_str() {
                        "storage" => files::preflight(c, &p, &rt[1], &rt[2..].join("/"), declared),
                        _ if rt[2] == "import" => {
                            transfer::public(c, &p, id(&rt[1])?)?;
                            Ok(512 * 1024 * 1024)
                        }
                        _ => {
                            channel_for(c, &p, id(&rt[1])?, "attachments:write")?;
                            Ok(50 * 1024 * 1024)
                        }
                    }
                })
                .await?;
            let limit_error = || {
                Error::new(
                    413,
                    "too_large",
                    if path[0] == "storage" {
                        files::file_limit(max)
                    } else if path[2] == "import" {
                        "channel bundle exceeds 512 MiB".into()
                    } else {
                        format!("uploads are limited to {max} bytes")
                    },
                )
            };
            if declared.is_some_and(|n| n > max) {
                return Err(limit_error());
            }
            let u = spool(body, &r.dir, max, limit_error).await?;
            if r.header("x-checksum-sha256")
                .is_some_and(|v| !v.is_empty() && !v.eq_ignore_ascii_case(&u.hash))
            {
                return Err(bad_request(
                    "X-Checksum-Sha256 does not match the uploaded content",
                ));
            }
            if path[0] == "channels" && path[2] == "import" {
                let file = u.file.reopen()?;
                let dir = r.dir.clone();
                r.transfer = Some(
                    tokio::task::spawn_blocking(move || transfer::read_bundle(file, &dir))
                        .await
                        .map_err(internal)??,
                );
            }
            r.upload = Some(u);
        } else {
            r.raw = to_bytes(body, body_limit(&path))
                .await
                .map_err(|_| Error::new(413, "too_large", "request body too large"))?;
            if !r.raw.is_empty() && !matches!(path.as_slice(), ["principals", _, "avatar"]) {
                r.body = serde_json::from_slice(&r.raw)
                    .map_err(|_| bad_request("request body is not valid JSON"))?;
                if !r.body.is_object() {
                    return Err(bad_request("request body must be a JSON object"));
                }
            }
        }
    }
    let _file_guard = match (r.method.as_str(), path.as_slice()) {
        ("POST", ["channels", cid, "import"]) => {
            return tokio::spawn(transfer::import_request(b, r, id(cid)?))
                .await
                .map_err(internal)?;
        }
        ("PUT" | "DELETE", ["storage", handle, rest @ ..]) if !rest.is_empty() => {
            return tokio::spawn(files::storage_write(
                b,
                r,
                handle.to_string(),
                rest.join("/"),
            ))
            .await
            .map_err(internal)?;
        }
        ("GET", ["storage", handle, rest @ ..])
            if !rest.is_empty() && !rest.last().unwrap().is_empty() =>
        {
            files::reserve_read(&b, handle.to_string(), rest.join("/")).await?
        }
        _ => None,
    };
    let pollable = !write && matches!(path.as_slice(), ["activity"] | ["channels", _, "messages"]);
    if pollable {
        r.wait = r
            .q("wait")
            .unwrap_or("0")
            .parse::<f64>()
            .ok()
            .filter(|v| (0.0..=30.0).contains(v))
            .ok_or_else(|| Error::new(422, "validation_error", "invalid wait"))?
    }
    let mut rx = b.changed.subscribe();
    let deadline = Instant::now() + Duration::from_secs_f64(r.wait);
    let _poll_guard = if r.wait > 0. {
        b.poll_count.fetch_add(1, Relaxed);
        Some(b.polls.clone().try_acquire_owned().map_err(|_| {
            Error::new(429, "too_many_polls", "too many open long-polls").header("Retry-After", "1")
        })?)
    } else {
        None
    };
    loop {
        let rt = route.clone();
        let board = b.clone();
        let (rr, out) = b
            .db(write, move |conn| {
                let path = rt.iter().map(String::as_str).collect::<Vec<_>>();
                let tx = conn.transaction_with_behavior(if write {
                    rusqlite::TransactionBehavior::Immediate
                } else {
                    rusqlite::TransactionBehavior::Deferred
                })?;
                let out = dispatch(&board, &tx, &r, &path)?;
                tx.commit()?;
                r.commit_files();
                if matches!(path.as_slice(), ["channels", _, "messages"]) && r.method == "POST" {
                    if r.status.get() == 201 {
                        board.posts.fetch_add(1, Relaxed);
                    } else {
                        board.replays.fetch_add(1, Relaxed);
                    }
                }
                if matches!(path.as_slice(), ["channels", _, "messages", _]) && r.method == "PATCH"
                {
                    board.edits.fetch_add(1, Relaxed);
                }
                Ok((r, out))
            })
            .await?;
        r = rr;
        if r.wait == 0.
            || truth(&out["messages"])
            || truth(&out["edits"])
            || b.stopping.load(Relaxed)
            || Instant::now() >= deadline
        {
            return Ok(r.respond(out));
        }
        let woke = tokio::time::timeout_at(deadline.into(), rx.changed())
            .await
            .is_ok();
        if woke && path == ["activity"] && !b.stopping.load(Relaxed) {
            let jitter = Duration::from_millis(1125 + u64::from(rand::random::<u16>()) % 750);
            tokio::time::sleep_until((Instant::now() + jitter).min(deadline).into()).await;
            rx.borrow_and_update();
            if let Some(cursor) = out["next_cursor"].as_i64() {
                r.query.retain(|(k, _)| k != "after");
                r.query.push(("after".into(), cursor.to_string()))
            }
        }
    }
}
async fn handler(State(b): State<Arc<Board>>, req: Request) -> Response {
    match serve_request(b.clone(), req).await {
        Ok(v) => v,
        Err(e) => {
            if e.status >= 500 {
                b.errors.fetch_add(1, Relaxed);
            }
            e.into_response()
        }
    }
}
async fn maintenance(b: Arc<Board>) {
    let mut last = Instant::now();
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        if b.stopping.load(Relaxed) {
            break;
        }
        let flush = last.elapsed().as_secs() >= 30;
        if flush {
            last = Instant::now()
        }
        let result = b
            .db(true, move |c| {
                if flush {
                    presence::flush(c)?
                }
                if !exists(
                    c,
                    "SELECT 1 FROM task_notices WHERE state='pending' AND due_at<=?",
                    [now()],
                )? {
                    return Ok(false);
                }
                let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                let sent = activity::tasks::deliver_notice(&tx, now())?.is_some();
                tx.commit()?;
                Ok(sent)
            })
            .await;
        match result {
            Ok(true) => {
                b.posts.fetch_add(1, Relaxed);
            }
            Err(e) => eprintln!("maintenance: {e}"),
            _ => {}
        }
    }
}
pub async fn serve(
    dir: &Path,
    host: &str,
    port: u16,
    replica: Option<replica::State>,
    space: bool,
    stop: impl Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind((host, port)).await?;
    serve_listener(dir, listener, replica, space, stop, None).await
}
pub(crate) async fn serve_listener(
    dir: &Path,
    listener: tokio::net::TcpListener,
    replica: Option<replica::State>,
    space: bool,
    stop: impl Future<Output = ()> + Send + 'static,
    ready: Option<std::sync::mpsc::Sender<String>>,
) -> anyhow::Result<()> {
    let _lock = board::lock(dir)?;
    if space {
        space::ensure_board(dir)?
    }
    let mut writer = board::check(dir)?;
    {
        let tx = writer.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        messages::backfill_mentions(&tx)?;
        tx.commit()?;
    }
    for path in ["blobs/tmp", "blobs/objects", "storage-cache"] {
        std::fs::create_dir_all(dir.join(path))?
    }
    presence::load(&writer)?;
    presence::flush(&mut writer)?;
    let storage = replica
        .as_ref()
        .map(|x| x.root.clone())
        .unwrap_or_else(|| dir.into());
    let board = Arc::new(Board {
        reservations: Default::default(),
        dir: dir.into(),
        storage,
        started: now(),
        writer: Arc::new(tokio::sync::Mutex::new(writer)),
        readers: Mutex::new(vec![board::connect(dir)?, board::connect(dir)?]),
        read_slots: Arc::new(Semaphore::new(2)),
        read_queue: Arc::new(Semaphore::new(1000)),
        write_queue: Arc::new(Semaphore::new(512)),
        polls: Arc::new(Semaphore::new(2000)),
        uploads: Arc::new(Semaphore::new(4)),
        changed: watch::channel(0).0,
        stopping: AtomicBool::new(false),
        posts: 0.into(),
        replays: 0.into(),
        edits: 0.into(),
        poll_count: 0.into(),
        errors: 0.into(),
        shed: 0.into(),
        slow: 0.into(),
        replication: replica,
    });
    let app = Router::new().fallback(handler).with_state(board.clone());
    let app = if space {
        app.merge(space::router(board.clone(), listener.local_addr()?.port())?)
    } else {
        app
    };
    let worker = tokio::spawn(maintenance(board.clone()));
    if let Some(r) = &board.replication {
        r.start(board.changed.subscribe()).await?
    }
    let b = board.clone();
    let url = format!("http://{}", listener.local_addr()?);
    if let Some(channel) = ready {
        let _ = channel.send(url);
    } else {
        println!("{url}");
    }
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            stop.await;
            b.stopping.store(true, Relaxed);
            b.notify()
        })
        .await?;
    worker.abort();
    {
        let mut c = board.writer.lock().await;
        if let Err(e) = presence::flush(&mut c) {
            eprintln!("presence flush: {e}")
        }
    }
    if let Some(r) = &board.replication {
        r.stop().await?
    }
    Ok(())
}
