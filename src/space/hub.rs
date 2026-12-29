//! Provision and update tagged Docker Spaces. Validate ownership, the replica
//! location and bucket privacy before making any change on the Hub.
use crate::*;
use anyhow::{Context, bail, ensure};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use reqwest::Client;
use std::{collections::BTreeMap, env, fs, path::PathBuf, time::Duration};
use tokio::time::Instant;

const SOURCES: &[(&str, &[u8])] = include!(concat!(env!("OUT_DIR"), "/space_files.rs"));
#[derive(clap::Args, Default)]
pub struct DeployArgs {
    /// Space name or namespace/name.
    pub space_id: String,
    /// Private snapshot bucket (defaults to the current one or a fresh name).
    #[arg(long)]
    pub bucket: Option<String>,
    /// Make a new Space private.
    #[arg(long, conflicts_with = "public")]
    pub private: bool,
    /// Make a new Space public.
    #[arg(long)]
    pub public: bool,
    #[arg(long)]
    pub title: Option<String>,
    /// Reserve a new board's setup account for a verified Hugging Face user.
    #[arg(long, value_name = "HF_USERNAME")]
    pub owner: Option<String>,
    /// Read or create a mode-0600 operator token file.
    #[arg(long)]
    pub token_file: Option<PathBuf>,
    /// Wait for the deployed board to accept the token (default 600 seconds).
    #[arg(long,num_args=0..=1,default_missing_value="600",value_name="SECONDS")]
    pub wait: Option<f64>,
}
#[derive(Debug)]
pub struct Deployment {
    pub space_id: String,
    pub bucket_id: String,
    pub url: String,
    pub created: bool,
    pub private: bool,
    pub commit: String,
    pub token_file: PathBuf,
}

fn files(title: &str) -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    for &(path, bytes) in SOURCES {
        if path.ends_with(".woff2") || path.ends_with(".png") {
            files.insert(format!("{path}.b64"), STANDARD.encode(bytes).into_bytes());
        } else {
            files.insert(path.into(), bytes.to_vec());
        }
    }
    let mut quoted = String::new();
    for ch in json!(title).to_string().chars() {
        if matches!(ch, '\u{7f}'..='\u{9f}' | '\u{2028}' | '\u{2029}') {
            quoted.push_str(&format!("\\u{:04x}", ch as u32));
        } else {
            quoted.push(ch);
        }
    }
    let card = include_str!("../../space/README.md").replacen(
        "title: msgboard\n",
        &format!("title: {quoted}\n"),
        1,
    );
    files.insert("README.md".into(), card.into_bytes());
    files.insert(
        "Dockerfile".into(),
        include_bytes!("../../space/Dockerfile").to_vec(),
    );
    files
}
fn home() -> anyhow::Result<PathBuf> {
    Ok(env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .context("cannot locate home directory")?
        .into())
}
fn hf_token() -> anyhow::Result<String> {
    let direct = env::var("HF_TOKEN")
        .ok()
        .or_else(|| env::var("HUGGING_FACE_HUB_TOKEN").ok());
    let token = direct.or_else(|| {
        let cache = env::var_os("HF_HOME").map(PathBuf::from).or_else(|| {
            Some(
                env::var_os("XDG_CACHE_HOME")
                    .map(PathBuf::from)
                    .unwrap_or(home().ok()?.join(".cache"))
                    .join("huggingface"),
            )
        })?;
        let path = env::var_os("HF_TOKEN_PATH")
            .map(PathBuf::from)
            .unwrap_or(cache.join("token"));
        fs::read_to_string(path).ok()
    });
    token
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .context("no Hugging Face token: log in with `hf auth login` or set HF_TOKEN")
}
fn valid_segment(name: &str) -> bool {
    (1..=96).contains(&name.len())
        && !name.starts_with(['.', '-'])
        && !name.ends_with(['.', '-'])
        && !name.contains("..")
        && !name.contains("--")
        && !name.ends_with(".git")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
}
fn validate(id: &str) -> anyhow::Result<()> {
    ensure!(
        id.split_once('/')
            .is_some_and(|(ns, name)| valid_segment(ns) && valid_segment(name)),
        "invalid Hub identifier {id:?}"
    );
    Ok(())
}
struct Hub {
    http: Client,
    base: String,
    token: String,
    namespace: Option<String>,
}
impl Hub {
    async fn get(&self, path: &str) -> anyhow::Result<Option<Value>> {
        let res = self
            .http
            .get(format!("{}/api/{path}", self.base))
            .bearer_auth(&self.token)
            .send()
            .await?;
        if res.status() == 404 {
            return Ok(None);
        }
        ensure!(
            res.status().is_success(),
            "Hub GET {path} failed with HTTP {}",
            res.status()
        );
        Ok(Some(res.json().await?))
    }
    async fn post(&self, path: &str, body: &Value) -> anyhow::Result<Value> {
        let res = self
            .http
            .post(format!("{}/api/{path}", self.base))
            .bearer_auth(&self.token)
            .json(body)
            .send()
            .await?;
        ensure!(
            res.status().is_success(),
            "Hub POST {path} failed with HTTP {}",
            res.status()
        );
        let bytes = res.bytes().await?;
        Ok(serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }
    async fn full(&mut self, name: &str) -> anyhow::Result<String> {
        let id = if name.contains('/') {
            name.to_owned()
        } else {
            if self.namespace.is_none() {
                let user = self
                    .get("whoami-v2")
                    .await?
                    .context("Hugging Face account not found")?;
                self.namespace = user["name"].as_str().map(str::to_owned);
            }
            format!(
                "{}/{name}",
                self.namespace
                    .as_ref()
                    .context("missing Hugging Face username")?
            )
        };
        validate(&id)?;
        Ok(id)
    }
    async fn owner(&self, handle: &str) -> anyhow::Result<String> {
        let name = handle.strip_prefix('@').unwrap_or(handle);
        ensure!(
            name.len() <= 64
                && name
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                && !name.eq_ignore_ascii_case("operator"),
            "owner must be a Hugging Face username other than the reserved name 'operator'"
        );
        let info = self
            .http
            .get(format!("{}/api/users/{name}/overview", self.base))
            .send()
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?;
        let user = info["user"].as_str().unwrap_or(s(&info["username"]));
        ensure!(
            info["type"] == "user"
                && name.eq_ignore_ascii_case(user)
                && !s(&info["_id"]).trim().is_empty(),
            "could not verify Hugging Face user @{name}"
        );
        Ok(json!({"username":user,"sub":info["_id"]}).to_string())
    }
    async fn snapshot_bucket(
        &self,
        id: &str,
        requested: Option<String>,
        reuse: bool,
    ) -> anyhow::Result<(String, bool, Value)> {
        let mut vars = Value::Null;
        let bucket = if reuse {
            vars = self
                .get(&format!("spaces/{id}/variables"))
                .await?
                .context("missing Space variables")?;
            let current = s(&vars["MSGBOARD_REPLICA"]["value"])
                .strip_prefix("hf://buckets/")
                .filter(|v| validate(v).is_ok())
                .context("expected MSGBOARD_REPLICA=hf://buckets/<namespace>/<bucket>")?;
            if let Some(wanted) = requested {
                ensure!(
                    current == wanted,
                    "{id} keeps its board in bucket {current}, not {wanted}"
                );
            }
            current.to_owned()
        } else if let Some(wanted) = requested {
            wanted
        } else {
            let mut candidate = format!("{id}-bucket");
            let mut suffix = 2;
            validate(&candidate)?;
            while self.get(&format!("buckets/{candidate}")).await?.is_some() {
                candidate = format!("{id}-bucket-{suffix}");
                suffix += 1;
                validate(&candidate)?;
            }
            candidate
        };
        let info = self.get(&format!("buckets/{bucket}")).await?;
        ensure!(
            !reuse || info.is_some(),
            "{id} is a deployed board and its bucket {bucket} was not found. Refusing to start with an empty bucket."
        );
        if let Some(found) = &info {
            ensure!(
                found["private"] == true,
                "bucket {bucket} is public or its privacy could not be verified. Board snapshots must be private."
            );
        }
        Ok((bucket, info.is_some(), vars))
    }
    async fn commit(
        &self,
        id: &str,
        files: &BTreeMap<String, Vec<u8>>,
        parent: Option<&str>,
    ) -> anyhow::Result<String> {
        let tree = self
            .get(&format!(
                "spaces/{id}/tree/main?recursive=true&expand=false"
            ))
            .await?
            .context("cannot list Space repository")?;
        let tree = tree.as_array().context("invalid repository tree")?;
        let card = std::str::from_utf8(&files["README.md"])?;
        let validation = self
            .post("validate-yaml", &json!({"content":card,"repoType":"space"}))
            .await?;
        ensure!(!truth(&validation["errors"]), "invalid Space card");
        let mut header = json!({"summary":format!("Deploy msgboard {}",env!("CARGO_PKG_VERSION")),"description":""});
        if let Some(sha) = parent {
            header["parentCommit"] = json!(sha);
        }
        let mut ndjson = json!({"key":"header","value":header}).to_string();
        let mut operations = 0;
        let source = files.iter().collect::<Vec<_>>();
        for chunk in source.chunks(256) {
            let samples=chunk.iter().map(|(path,data)|json!({"path":path,"size":data.len(),"sample":STANDARD.encode(&data[..data.len().min(512)])})).collect::<Vec<_>>();
            let modes = self
                .post(
                    &format!("spaces/{id}/preupload/main"),
                    &json!({"files":samples}),
                )
                .await?;
            let modes = modes["files"]
                .as_array()
                .context("missing preupload response")?;
            for &(name, bytes) in chunk {
                let mode = modes
                    .iter()
                    .find(|m| m["path"] == name.as_str())
                    .context("incomplete preupload response")?;
                ensure!(
                    mode["uploadMode"] == "regular" && mode["shouldIgnore"] != true,
                    "Hub refused source file {name}"
                );
                ndjson.push('\n');
                ndjson.push_str(&json!({"key":"file","value":{"path":name,"content":STANDARD.encode(bytes),"encoding":"base64"}}).to_string());
                operations += 1;
            }
        }
        let mut stale = tree
            .iter()
            .filter(|v| v["type"] == "file")
            .filter_map(|v| v["path"].as_str())
            .filter(|p| *p != ".gitattributes" && !files.contains_key(*p))
            .collect::<Vec<_>>();
        stale.sort();
        for name in stale {
            ndjson.push('\n');
            ndjson.push_str(&json!({"key":"deletedFile","value":{"path":name}}).to_string());
            operations += 1;
        }
        if operations == 0 {
            return Ok(parent.unwrap_or_default().to_owned());
        }
        let res = self
            .http
            .post(format!("{}/api/spaces/{id}/commit/main", self.base))
            .bearer_auth(&self.token)
            .header("Content-Type", "application/x-ndjson")
            .body(ndjson)
            .send()
            .await?;
        ensure!(
            res.status().is_success(),
            "Space source commit failed with HTTP {}",
            res.status()
        );
        let data = res.json::<Value>().await?;
        Ok(data["commitOid"]
            .as_str()
            .context("missing Space commit ID")?
            .to_owned())
    }
}

fn token_path(args: &DeployArgs, id: &str) -> anyhow::Result<PathBuf> {
    if let Some(path) = args.token_file.as_ref() {
        if let Ok(rel) = path.strip_prefix("~") {
            return Ok(home()?.join(rel));
        }
        return Ok(path.to_owned());
    }
    Ok(home()?
        .join(".config/msgboard/spaces")
        .join(id)
        .join("operator.token"))
}
fn save_token(path: &std::path::Path, token: &str) -> anyhow::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let mut dir = fs::DirBuilder::new();
        dir.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            dir.mode(0o700);
        }
        dir.create(parent)?;
    }
    board::secret(path, token)
}
async fn wait(
    http: &Client,
    space: &Deployment,
    seconds: f64,
    operator: &str,
    token: &str,
) -> anyhow::Result<()> {
    let deadline = Instant::now() + Duration::try_from_secs_f64(seconds)?;
    let gate = env::var("MSGBOARD_HF_TOKEN").unwrap_or_else(|_| token.to_owned());
    let board_token = env::var("MSGBOARD_TOKEN").unwrap_or_else(|_| operator.to_owned());
    loop {
        let url = format!("{}/v1/me", space.url);
        let req = http.get(url).timeout(Duration::from_secs(15));
        let req = if space.private {
            req.bearer_auth(&gate)
                .header("X-Msgboard-Token", &board_token)
        } else {
            req.bearer_auth(&board_token)
        };
        let status = match tokio::time::timeout_at(deadline, req.send()).await {
            Ok(Ok(resp)) if resp.status() == 200 => return Ok(()),
            Ok(Ok(resp)) => format!("/v1/me answered {}", resp.status()),
            _ => "connection timed out".to_owned(),
        };
        if Instant::now() >= deadline {
            bail!("board did not become ready: {status}");
        }
        tokio::time::sleep_until((Instant::now() + Duration::from_secs(2)).min(deadline)).await;
    }
}

pub async fn deploy_board(args: &DeployArgs) -> anyhow::Result<Deployment> {
    ensure!(
        !args.private || !args.public,
        "choose either --private or --public"
    );
    if let Some(seconds) = args.wait {
        ensure!(
            seconds.is_finite() && (0.0..=31536000.).contains(&seconds),
            "invalid --wait interval"
        );
    }
    let mut hub = Hub {
        http: Client::builder()
            .timeout(Duration::from_secs(90))
            .redirect(reqwest::redirect::Policy::none())
            .build()?,
        base: env::var("HF_ENDPOINT")
            .unwrap_or_else(|_| "https://huggingface.co".to_owned())
            .trim_end_matches('/')
            .to_owned(),
        token: hf_token()?,
        namespace: None,
    };
    let id = hub.full(&args.space_id).await?;
    let path = token_path(args, &id)?;
    let saved = path.try_exists()?;
    let operator = if saved {
        fs::read_to_string(&path)?.trim().to_owned()
    } else {
        format!(
            "fbt_{}.{}",
            random_hex(8),
            URL_SAFE_NO_PAD.encode(random_bytes(32))
        )
    };
    ensure!(
        parse_token(&operator).is_some(),
        "operator_token is not a board token"
    );
    let bucket = match &args.bucket {
        Some(b) => Some(hub.full(b).await?),
        None => None,
    };
    let info = hub.get(&format!("spaces/{id}")).await?;
    if let Some(existing) = info.as_ref() {
        ensure!(
            args.owner.is_none(),
            "owner is only set when creating a board. Omit owner to update an existing Space."
        );
        ensure!(
            existing["tags"]
                .as_array()
                .is_some_and(|tags| tags.iter().any(|v| v == "msgboard")),
            "{id} exists but is not a msgboard board"
        );
    }
    let (bucket, bucket_exists, variables) =
        hub.snapshot_bucket(&id, bucket, info.is_some()).await?;
    let mut secrets = vec![
        json!({"key":"MSGBOARD_OPERATOR_TOKEN","value":operator}),
        json!({"key":"HF_TOKEN","value":hub.token}),
    ];
    if let Some(owner) = args.owner.as_deref() {
        ensure!(
            !bucket_exists,
            "a board with a new owner needs a new bucket to avoid restoring an existing board"
        );
        secrets.push(json!({"key":"MSGBOARD_HF_OWNER","value":hub.owner(owner).await?}));
    }
    let wanted = [
        json!({"key":"MSGBOARD_REPLICA","value":format!("hf://buckets/{bucket}")}),
        json!({"key":"MSGBOARD_SNAPSHOT_INTERVAL","value":"15"}),
    ];
    let (ns, name) = id.split_once('/').context("invalid space identifier")?;
    let files = files(
        args.title
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(name),
    );
    if !saved {
        save_token(&path, &operator)?;
    }
    if info.is_none() {
        let mut body = json!({"organization":ns,"name":name,"type":"space","sdk":"docker","hardware":"cpu-basic","secrets":secrets,"variables":wanted});
        if args.private || args.public {
            body["visibility"] = json!(if args.private { "private" } else { "public" });
        }
        hub.post("repos/create", &body).await?;
    }
    if !bucket_exists {
        hub.post(
            &format!("buckets/{bucket}"),
            &json!({"visibility":"private"}),
        )
        .await?;
    }
    if info.is_some() {
        for secret in &secrets {
            hub.post(&format!("spaces/{id}/secrets"), secret).await?;
        }
        for var in &wanted {
            if variables[s(&var["key"])]["value"] != var["value"] {
                hub.post(&format!("spaces/{id}/variables"), var).await?;
            }
        }
    }
    let commit = hub
        .commit(&id, &files, info.as_ref().and_then(|v| v["sha"].as_str()))
        .await?;
    let updated = hub
        .get(&format!("spaces/{id}"))
        .await?
        .context("Space not visible after commit")?;
    let url = updated["host"]
        .as_str()
        .map(|url| url.trim_end_matches('/').to_owned())
        .unwrap_or_else(|| format!("https://{}.hf.space", s(&updated["subdomain"])));
    let origin = url::Url::parse(&url)?;
    if hub.base == "https://huggingface.co" {
        ensure!(
            origin.scheme() == "https"
                && origin.host_str().is_some_and(|h| h.ends_with(".hf.space")),
            "unrecognized Space host"
        );
    }
    let out = Deployment {
        space_id: id,
        bucket_id: bucket,
        url,
        created: info.is_none(),
        private: updated["private"] == true,
        commit,
        token_file: path,
    };
    if let Some(seconds) = args.wait {
        wait(&hub.http, &out, seconds, &operator, &hub.token).await?;
    }
    Ok(out)
}
pub async fn deploy(args: DeployArgs) -> anyhow::Result<()> {
    let space = deploy_board(&args).await?;
    println!(
        "{} the {} Space {} at {}",
        if space.created { "Created" } else { "Updated" },
        if space.private { "private" } else { "public" },
        space.space_id,
        space.url
    );
    println!("Snapshots go to the private bucket {}.", space.bucket_id);
    println!(
        "Bootstrap token in {} (mode 0600). It expires when the owner claims the account.",
        space.token_file.display()
    );
    if let Some(owner) = args.owner {
        println!(
            "Owner @{} can sign in with Hugging Face without an invitation.",
            owner.trim_start_matches('@')
        );
    }
    if args.wait.is_some() {
        println!("Board ready at {}", space.url);
    } else {
        println!("The Space is building. Check it in a few minutes.");
    }
    Ok(())
}
