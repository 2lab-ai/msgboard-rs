//! Optional Space benchmark controller. The worker can only contact this Space.
//! Never accept a command, URL, filesystem path or credential in job parameters.
use crate::*;
use axum::{
    Json, Router,
    body::to_bytes,
    extract::{Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use std::{
    collections::HashMap,
    env, fs,
    path::PathBuf,
    process::Stdio,
    sync::{Arc, Mutex},
    time::Duration,
};

struct Controller {
    board: Arc<server::Board>,
    port: u16,
    enabled: bool,
    jobs: Mutex<Jobs>,
}
#[derive(Default)]
struct Jobs {
    active: Option<String>,
    all: HashMap<String, Value>,
}

pub(super) fn router(board: Arc<server::Board>, port: u16) -> Router {
    Router::new()
        .route("/_bench/system", get(handle))
        .route("/_bench/jobs", post(handle))
        .route("/_bench/jobs/{id}", get(handle))
        .with_state(Arc::new(Controller {
            board,
            port,
            enabled: env::var("MSGBOARD_BENCH_ENABLE").as_deref() == Ok("1"),
            jobs: Mutex::default(),
        }))
}

// Linux process totals include all Tokio and SQLite worker threads. The
// kernel exposes its clock rate as AT_CLKTCK in the native auxiliary vector.
fn cpu_seconds() -> Option<f64> {
    const WORD: usize = std::mem::size_of::<usize>();
    const AT_CLKTCK: usize = 17;
    let rate = fs::read("/proc/self/auxv")
        .ok()?
        .as_chunks::<{ WORD * 2 }>()
        .0
        .iter()
        .find_map(|entry| {
            let key = usize::from_ne_bytes(entry[..WORD].try_into().ok()?);
            let value = usize::from_ne_bytes(entry[WORD..].try_into().ok()?);
            (key == AT_CLKTCK && value > 0).then_some(value)
        })?;
    let stat = fs::read_to_string("/proc/self/stat").ok()?;
    // The executable name (field 2) may contain spaces and parentheses.
    let mut fields = stat.rsplit_once(')')?.1.split_whitespace();
    let user = fields.nth(11)?.parse::<u64>().ok()?;
    let system = fields.next()?.parse::<u64>().ok()?;
    Some((user + system) as f64 / rate as f64)
}

fn system(enabled: bool) -> Value {
    let mut status = json!({});
    for line in fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
    {
        if let Some((key @ ("VmRSS" | "VmHWM" | "Threads"), value)) = line.split_once(':') {
            status[key] = json!(value.trim());
        }
    }
    let max_rss = s(&status["VmHWM"])
        .split_whitespace()
        .next()
        .and_then(|n| n.parse::<u64>().ok());
    let mut cgroup = json!({});
    for key in [
        "cpu.max",
        "cpu.stat",
        "memory.current",
        "memory.max",
        "memory.events",
    ] {
        if let Ok(value) = fs::read_to_string(format!("/sys/fs/cgroup/{key}")) {
            cgroup[key] = json!(value.trim());
        }
    }
    let cpu_seconds = cpu_seconds();
    let mut deps = json!({});
    for package in include_str!("../../Cargo.lock").split("[[package]]") {
        let mut lines = package.trim().lines();
        if let Some(name) = lines
            .next()
            .and_then(|s| s.strip_prefix("name = "))
            .map(|s| s.trim_matches('"'))
            && matches!(name, "axum" | "tokio" | "reqwest" | "rusqlite")
            && let Some(version) = lines.next().and_then(|v| v.strip_prefix("version = "))
        {
            deps[name] = json!(version.trim_matches('"'));
        }
    }
    let limits = json!({
        "max_body_bytes":65536,"max_attachments_per_message":16,"max_page_size":500,"default_page_size":100,
        "max_page_bytes":4*1024*1024,"max_wait_seconds":30.0,"max_open_polls":2000,"max_pending_writes":512,
        "reader_threads":2,"max_queued_reads":1000,"read_queue_timeout":15.0,"max_read_seconds":10.0,
        "max_upload_bytes":50*1024*1024,"max_avatar_bytes":256*1024,"max_concurrent_uploads":4,
        "max_storage_file_bytes":2_i64<<30,"max_storage_bytes":20_i64<<30,"storage_cache_bytes":5_i64<<30,
        "default_token_ttl":86400,"max_admin_token_ttl":365*86400
    });
    json!({
        "time":now(),"pid":std::process::id(),"runtime":"rust","sqlite":rusqlite::version(),
        "cpu_count":std::thread::available_parallelism().ok().map(|n|n.get()),"cpu_seconds":cpu_seconds,
        "max_rss_kib":max_rss,"process":status,"cgroup":cgroup,"dependencies":deps,
        "limits":limits,"bench_enabled":enabled
    })
}

fn valid_scenario(v: &Value) -> bool {
    v.as_object().is_some_and(|object| {
        object.iter().all(|(key, value)| match key.as_str() {
            "name" => value
                .as_str()
                .is_some_and(|s| s.len() <= 200 && !s.contains("://")),
            "poll_capacity" => value.is_boolean(),
            "concurrency" | "size" | "duration" | "channel_count" | "write_fraction"
            | "read_limit" | "after" | "rate" | "readers" | "total_requests" => {
                value.is_number() || value.is_null()
            }
            _ => false,
        })
    })
}
fn valid_config(v: &Value) -> bool {
    v.as_object().is_some_and(|object| {
        object.iter().all(|(key, value)| match key.as_str() {
            "suite" => true,
            "driver" => matches!(s(value), "httpx" | "aiohttp" | "reqwest"),
            "duration" | "reuse_channel_id" => value.is_number(),
            "rates" | "readers" => value
                .as_array()
                .is_some_and(|values| values.iter().all(Value::is_number)),
            "scenarios" => value
                .as_array()
                .is_some_and(|values| values.iter().all(valid_scenario)),
            _ => false,
        })
    })
}

fn result_path(id: &str) -> PathBuf {
    super::data_dir().join(format!("bench-{id}.json"))
}

async fn handle(State(controller): State<Arc<Controller>>, req: Request) -> Result<Response> {
    let token = server::token(req.headers());
    let auth = token.clone();
    let principal = controller
        .board
        .db(false, move |db| authenticate(db, &auth, now()))
        .await?;
    if !principal.is_admin() {
        return Err(forbidden("operator only"));
    }
    match req.uri().path() {
        "/_bench/system" => Ok(Json(system(controller.enabled)).into_response()),
        "/_bench/jobs" => {
            if !controller.enabled {
                return Err(forbidden("benchmark controls disabled"));
            }
            let input = to_bytes(req.into_body(), 65536)
                .await
                .map_err(|_| bad_request("benchmark configuration too large"))?;
            let mut config: Value =
                serde_json::from_slice(&input).map_err(|_| bad_request("invalid configuration"))?;
            let suite = s(&config["suite"]);
            if !matches!(
                suite,
                "smoke"
                    | "matrix"
                    | "volume"
                    | "fanout"
                    | "limits"
                    | "rate"
                    | "scenario"
                    | "attachments"
                    | "unicode"
            ) {
                return Ok((
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error":"unknown benchmark suite"})),
                )
                    .into_response());
            }
            if !valid_config(&config) {
                return Err(bad_request("invalid benchmark parameters"));
            }
            if matches!(suite, "attachments" | "unicode") {
                config["driver"] = json!("aiohttp");
            }
            let id = random_hex(16);
            {
                let mut jobs = controller.jobs.lock().unwrap();
                if let Some(active) = &jobs.active {
                    return Ok((
                        StatusCode::CONFLICT,
                        Json(json!({"error":"benchmark already running","job_id":active})),
                    )
                        .into_response());
                }
                jobs.all.insert(
                    id.clone(),
                    json!({"id":id,"status":"running","started_at":now(),"configuration":config}),
                );
                jobs.active = Some(id.clone());
            }
            tokio::spawn(run(controller, id.clone(), config, token));
            Ok((StatusCode::ACCEPTED, Json(json!({"job_id":id}))).into_response())
        }
        path => {
            let id = path.trim_start_matches("/_bench/jobs/");
            let Some(mut report) = controller.jobs.lock().unwrap().all.get(id).cloned() else {
                return Ok(
                    (StatusCode::NOT_FOUND, Json(json!({"error":"unknown job"}))).into_response(),
                );
            };
            if let Ok(raw) = tokio::fs::read(result_path(id)).await
                && let Ok(result) = serde_json::from_slice(&raw)
            {
                report["result"] = result;
            }
            Ok(Json(report).into_response())
        }
    }
}

async fn worker(
    controller: &Controller,
    id: &str,
    config: Value,
    token: &str,
) -> anyhow::Result<Value> {
    let scratch = tempfile::tempdir()?;
    let credentials = scratch.path().join("operator.token");
    board::secret(&credentials, token)?;
    let parameters = scratch.path().join("configuration.json");
    tokio::fs::write(&parameters, serde_json::to_vec(&config)?).await?;
    let executable =
        env::current_exe()?.with_file_name(format!("loadtest{}", env::consts::EXE_SUFFIX));
    let child = tokio::process::Command::new(executable)
        .env_clear()
        .kill_on_drop(true)
        .arg("--url")
        .arg(format!("http://127.0.0.1:{}", controller.port))
        .arg("--token-file")
        .arg(credentials)
        .arg("--config")
        .arg(parameters)
        .arg("--output")
        .arg(result_path(id))
        .arg("--data-dir")
        .arg(super::data_dir())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    controller.jobs.lock().unwrap().all.get_mut(id).unwrap()["pid"] = json!(child.id());
    let Ok(output) =
        tokio::time::timeout(Duration::from_secs(1500), child.wait_with_output()).await
    else {
        return Ok(json!({"status":"failed","error":"test exceeded 25 minute limit"}));
    };
    let output = output?;
    let tail = |bytes: &[u8], length: usize| {
        let text = String::from_utf8_lossy(bytes).replace(token, "[redacted]");
        let skip = text.chars().count().saturating_sub(length);
        text.chars().skip(skip).collect::<String>()
    };
    Ok(
        json!({"status":if output.status.success(){"complete"}else{"failed"},
        "returncode":output.status.code(),"stdout":tail(&output.stdout,1000),"stderr":tail(&output.stderr,2000)}),
    )
}

async fn run(controller: Arc<Controller>, id: String, config: Value, token: String) {
    let finished = worker(&controller, &id, config, &token)
        .await
        .unwrap_or_else(|_| json!({"status":"failed","error":"benchmark worker failed"}));
    let mut jobs = controller.jobs.lock().unwrap();
    if let Some(job) = jobs.all.get_mut(&id) {
        job.as_object_mut()
            .unwrap()
            .extend(finished.as_object().unwrap().clone());
        job["finished_at"] = json!(now());
    }
    jobs.active = None;
}
