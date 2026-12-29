//! Native load driver. Use only on an isolated board dedicated to benchmarking.
#[path = "loadtest/boundaries.rs"]
mod boundaries;
#[path = "loadtest/samples.rs"]
mod samples;
#[path = "loadtest/suites.rs"]
mod suites;
use anyhow::{Context, Result, ensure};
use clap::Parser;
use reqwest::{
    Client, Method, RequestBuilder,
    header::{AUTHORIZATION, HeaderMap},
};
use samples::Samples;
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    task::JoinSet,
    time::{Instant, sleep, sleep_until},
};
use uuid::Uuid;
#[derive(Parser)]
#[command(
    about = "Run load tests on a disposable msgboard. Creates real channels, accounts and messages."
)]
struct Args {
    #[arg(long)]
    url: String,
    #[arg(long)]
    token_file: PathBuf,
    #[arg(long)]
    config: PathBuf,
    #[arg(long)]
    output: PathBuf,
    #[arg(long)]
    data_dir: Option<PathBuf>,
    #[arg(long)]
    hf_auth: bool,
}
fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}
fn save(dest: &Path, result: &Value) -> Result<()> {
    let dir = dest
        .parent()
        .filter(|x| !x.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(dir)?;
    let file = tempfile::NamedTempFile::new_in(dir)?;
    serde_json::to_writer_pretty(file.as_file(), result)?;
    file.persist(dest)?;
    Ok(())
}
fn authorization(token: &str, hf: Option<&str>) -> Result<HeaderMap> {
    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        format!("Bearer {}", hf.unwrap_or(token)).parse()?,
    );
    if hf.is_some() {
        headers.insert("x-msgboard-token", token.parse()?);
    }
    for value in headers.values_mut() {
        value.set_sensitive(true);
    }
    Ok(headers)
}
struct Target {
    http: Client,
    url: String,
    admin: HeaderMap,
    writers: Vec<HeaderMap>,
    channels: Vec<i64>,
}
impl Target {
    fn request(&self, m: Method, p: &str, h: &HeaderMap) -> RequestBuilder {
        self.http
            .request(m, format!("{}{p}", self.url))
            .headers(h.clone())
    }
    async fn get(&self, p: &str) -> Result<Value> {
        Ok(self
            .request(Method::GET, p, &self.admin)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?)
    }
    async fn post(&self, p: &str, body: Value) -> Result<Value> {
        Ok(self
            .request(Method::POST, p, &self.admin)
            .json(&body)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?)
    }
}
#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let config: Value = serde_json::from_slice(&fs::read(&args.config)?)?;
    let url = args.url.trim_end_matches('/').to_owned();
    let parsed = url::Url::parse(&url)?;
    ensure!(
        matches!(parsed.scheme(), "http" | "https")
            && parsed.username().is_empty()
            && parsed.password().is_none()
            && parsed.query().is_none()
            && parsed.fragment().is_none(),
        "use a board URL without credentials or query"
    );
    let token = fs::read_to_string(&args.token_file)?;
    let token = token.trim();
    let hf = args
        .hf_auth
        .then(|| std::env::var("HF_TOKEN"))
        .transpose()?;
    let hf = hf.as_deref();
    let mut target = Target {
        http: Client::builder()
            .timeout(Duration::from_secs(45))
            .connect_timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .build()?,
        url,
        admin: authorization(token, hf)?,
        writers: vec![],
        channels: vec![],
    };
    let plan = match config["suite"].as_str() {
        Some("attachments") => return boundaries::attachments(&target, &args).await,
        Some("unicode") => return boundaries::unicode(&target, &args).await,
        _ => suites::scenarios(&config)?,
    };
    let system = target.get("/_bench/system").await.ok();
    let mut output = json!({"target":target.url,"started_at":now(),"driver":"reqwest","configuration":config,"system":system,
      "transport":if args.hf_auth{"external_https"}else{"loopback_shared_cpu"},"scenarios":[],"seeding":[]});
    save(&args.output, &output)?;
    let prefix = format!("load-{}", &Uuid::new_v4().simple().to_string()[..10]);
    let reuse = config["reuse_channel_id"].as_i64();
    if config["suite"] == "volume" {
        ensure!(
            reuse.is_none() && args.data_dir.is_some(),
            "volume requires --data-dir and a fresh fixture"
        );
    }
    if let Some(id) = reuse {
        target.channels.push(id);
    } else {
        for n in 0..32 {
            let c = target
                .post("/v1/channels", json!({"name":format!("{prefix}-{n}")}))
                .await?;
            target
                .channels
                .push(c["id"].as_i64().context("missing channel ID")?);
        }
    }
    let invite = target
        .post(
            "/v1/invites",
            json!({"kind":"agent","label":format!("{prefix} writers")}),
        )
        .await?;
    for n in 0..32 {
        let writer = target
            .post(
                "/v1/join",
                json!({"code":invite["code"],"name":format!("{prefix}-writer-{n}")}),
            )
            .await?;
        target.writers.push(authorization(
            writer["token"].as_str().context("missing writer token")?,
            hf,
        )?);
    }
    let target = Arc::new(target);
    let cid = target.channels[0];
    if config["suite"] == "limits" {
        output["boundary_checks"] =
            suites::boundaries(&target.http, &target.url, target.writers[0].clone(), cid).await?;
        save(&args.output, &output)?;
    }
    for spec in plan {
        if let Some(count) = spec["seed_target"].as_i64() {
            ensure!(config["suite"] == "volume", "unexpected seed operation");
            let start = Instant::now();
            let mut record = msgboard::board::seed_benchmark(
                args.data_dir.as_deref().context("--data-dir")?,
                token,
                cid,
                &format!("{prefix}-0"),
                count,
            )?;
            record["duration_seconds"] = json!(start.elapsed().as_secs_f64());
            output["seeding"].as_array_mut().unwrap().push(record);
        }
        let result = scenario(target.clone(), &spec, system.is_some()).await?;
        println!(
            "{}",
            json!({"name":result["name"],"rps":result["successful_requests_per_second"],"p95_ms":result["success_latency_ms"]["p95"],"statuses":result["statuses"]})
        );
        output["scenarios"].as_array_mut().unwrap().push(result);
        save(&args.output, &output)?;
    }
    output["finished_at"] = json!(now());
    output["final_metrics"] = json!(target.get("/v1/metrics").await.ok());
    save(&args.output, &output)
}
async fn scenario(target: Arc<Target>, spec: &Value, telemetry: bool) -> Result<Value> {
    let n = |key: &str, default: u64| spec[key].as_u64().unwrap_or(default) as usize;
    let concurrency = n("concurrency", 32).clamp(1, 1500);
    let readers = n("readers", 0).min(2100);
    let channels = n("channel_count", 1).clamp(1, target.channels.len());
    let size = n("size", 1024).min(65537);
    let duration = spec["duration"].as_f64().unwrap_or(10.).clamp(1., 45.);
    let fraction = spec["write_fraction"].as_f64().unwrap_or(1.).clamp(0., 1.);
    let after = n("after", 0);
    let limit = n("read_limit", 100);
    let capacity = spec["poll_capacity"].as_bool().unwrap_or(false);
    let rate = spec["rate"].as_f64();
    ensure!(
        rate.is_none_or(|r| r.is_finite() && r > 0. && r <= 1_000_000.),
        "invalid offered rate"
    );
    let total = spec["total_requests"].as_u64().unwrap_or(u64::MAX);
    let body = serde_json::to_string(
        &json!({"body":rand::Rng::sample_iter(rand::thread_rng(),rand::distributions::Alphanumeric).take(size).map(char::from).collect::<String>()}),
    )?;
    let visible = if readers > 0 {
        target.get("/v1/channels").await?
    } else {
        Value::Null
    };
    let before = if telemetry {
        target.get("/_bench/system").await.ok()
    } else {
        None
    };
    let samples = Arc::new(Mutex::new(Samples::default()));
    let issued = Arc::new(AtomicU64::new(0));
    let start = Instant::now();
    let end = start + Duration::from_secs_f64(duration);
    let mut tasks = JoinSet::new();
    let mut observers = JoinSet::new();
    let observed = Arc::new(Mutex::new(Vec::new()));
    if telemetry {
        let tgt = target.clone();
        let obs = observed.clone();
        observers.spawn(async move {
            loop {
                let system = tgt.get("/_bench/system").await.ok();
                let metrics = tgt.get("/v1/metrics").await.ok();
                obs.lock()
                    .unwrap()
                    .push(json!({"system":system,"metrics":metrics}));
                sleep(Duration::from_secs(1)).await;
            }
        });
    }
    let prefix = Uuid::new_v4();
    for worker in 0..readers + if capacity { 0 } else { concurrency } {
        let poll = worker < readers;
        let index = if poll { worker } else { worker - readers };
        let cid = target.channels[index % channels];
        let mut cursor = visible["channels"]
            .as_array()
            .and_then(|v| v.iter().find(|v| v["id"] == cid))
            .and_then(|c| c["last_seq"].as_i64())
            .unwrap_or(0);
        let target = target.clone();
        let issued = issued.clone();
        let samples = samples.clone();
        let body = body.clone();
        tasks.spawn(async move {
            let headers = &target.writers[index % target.writers.len()];
            let path = format!("/v1/channels/{cid}/messages");
            while Instant::now() < end && !samples.lock().unwrap().ingress {
                let k = if poll {
                    0
                } else {
                    issued.fetch_add(1, Relaxed)
                };
                if k >= total && !poll {
                    break;
                }
                let mut planned = None;
                if let Some(r) = rate
                    && !poll
                {
                    let at = k as f64 / r;
                    if at >= duration {
                        break;
                    }
                    let scheduled = start + Duration::from_secs_f64(at);
                    sleep_until(scheduled).await;
                    let lag = scheduled.elapsed().as_secs_f64() * 1000.;
                    let mut s = samples.lock().unwrap();
                    s.scheduler.push(lag);
                    if lag > concurrency as f64 * 1000. / r {
                        s.dropped += 1;
                        continue;
                    }
                    planned = Some(scheduled);
                }
                let (op, req) = if poll {
                    (
                        "poll",
                        target.request(Method::GET, &path, headers).query(&[
                            ("after", cursor),
                            ("limit", 100),
                            ("wait", if capacity { 10 } else { 2 }),
                        ]),
                    )
                } else if rand::random::<f64>() < fraction {
                    (
                        "post",
                        target
                            .request(Method::POST, &path, headers)
                            .header("Idempotency-Key", format!("{prefix}-{k}"))
                            .header("Content-Type", "application/json")
                            .body(body.clone()),
                    )
                } else {
                    (
                        "read",
                        target
                            .request(Method::GET, &path, headers)
                            .query(&[("after", after), ("limit", limit)]),
                    )
                };
                let t = planned.unwrap_or_else(Instant::now);
                let response = samples::execute(req).await;
                let elapsed = t.elapsed().as_secs_f64() * 1000.;
                let next = samples
                    .lock()
                    .unwrap()
                    .record(response, elapsed, op, cid, size);
                if capacity {
                    break;
                }
                if poll {
                    if let Some(n) = next {
                        cursor = n;
                    } else {
                        sleep(Duration::from_millis(250)).await;
                    }
                }
            }
        });
    }
    while let Some(task) = tasks.join_next().await {
        task?;
    }
    observers.shutdown().await;
    let seconds = start.elapsed().as_secs_f64();
    let mut entry = samples.lock().unwrap().summary(seconds);
    entry["name"] = spec["name"].clone();
    entry["parameters"] = json!({"concurrency":concurrency,"body_bytes":size,"duration":duration,"channels":channels,"write_fraction":fraction,"read_limit":limit,"after":after,"offered_posts_per_second":rate,"readers":readers,"poll_capacity":capacity,"total_requests":spec["total_requests"]});
    let after = if telemetry {
        target.get("/_bench/system").await.ok()
    } else {
        None
    };
    entry["server_cpu_cores"] = json!(
        before
            .as_ref()
            .and_then(|v| v["cpu_seconds"].as_f64())
            .zip(after.as_ref().and_then(|v| v["cpu_seconds"].as_f64()))
            .map(|(a, b)| (b - a) / seconds)
    );
    entry["system_before"] = json!(before);
    entry["system_after"] = json!(after);
    entry["metrics_after"] = json!(target.get("/v1/metrics").await.ok());
    entry["observations"] = json!(*observed.lock().unwrap());
    Ok(entry)
}
