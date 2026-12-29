//! End-to-end Space tests with a real Rust server and loopback-only Hub / OAuth.
//! No live credentials or external resources are needed.
use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    body::{Bytes, to_bytes},
    extract::{Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use reqwest::{Client, redirect::Policy};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
};
use tokio::net::TcpListener;

const BIN: &str = env!("CARGO_BIN_EXE_msgboard");
const ORIGIN: &str = "https://test-board.hf.space";
struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
async fn local_server(router: Router) -> Result<String> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    Ok(format!("http://{addr}"))
}
fn cookie(response: &reqwest::Response, prefix: &str) -> String {
    response
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with(prefix))
        .expect("cookie")
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}
fn operator_token() -> String {
    format!(
        "fbt_{:016x}.{}",
        rand::random::<u64>(),
        URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
    )
}
fn space(dir: &std::path::Path, operator: &str, provider: &str) -> Result<(Process, String)> {
    space_options(dir, operator, provider, false, false)
}
fn space_options(
    dir: &std::path::Path,
    operator: &str,
    provider: &str,
    demo: bool,
    benchmark: bool,
) -> Result<(Process, String)> {
    let mut child = Process(
        Command::new(BIN)
            .arg("space")
            .env("MSGBOARD_BENCH_ENABLE", if benchmark { "1" } else { "0" })
            .env("MSGBOARD_DEMO_BOTS", if demo { "1" } else { "0" })
            .env("MSGBOARD_DATA_DIR", dir)
            .env("PORT", "0")
            .env("MSGBOARD_REPLICA", "")
            .env("MSGBOARD_OPERATOR_TOKEN", operator)
            .env("MSGBOARD_INVITE_CODE", "shared-test-code")
            .env_remove("MSGBOARD_HF_OWNER")
            .env("SPACE_HOST", "test-board.hf.space")
            .env("OAUTH_CLIENT_ID", "test-id")
            .env("OAUTH_CLIENT_SECRET", "test-secret")
            .env("OPENID_PROVIDER_URL", provider)
            .env("MSGBOARD_HF_API", provider)
            .env("NO_PROXY", "127.0.0.1")
            .env("no_proxy", "127.0.0.1")
            .stdout(Stdio::piped())
            .spawn()?,
    );
    let mut url = String::new();
    BufReader::new(child.0.stdout.take().unwrap()).read_line(&mut url)?;
    ensure!(url.starts_with("http://"), "server did not start");
    Ok((child, url.trim().replace("0.0.0.0", "127.0.0.1")))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn browser_bound_handoff_grants_one_session_and_retires_setup() -> Result<()> {
    let provider = local_server(
        Router::new()
            .route(
                "/oauth/token",
                post(|| async { Json(json!({"access_token":"accepted"})) }),
            )
            .route(
                "/oauth/userinfo",
                get(|| async { Json(json!({"preferred_username":"alice","name":"Alice A"})) }),
            )
            .route(
                "/api/users/alice/overview",
                get(|| async { Json(json!({"avatarUrl":"/alice.png"})) }),
            )
            .route(
                "/alice.png",
                get(|| async { Bytes::from_static(include_bytes!("../assets/192.png")) }),
            ),
    )
    .await?;
    let dir = tempfile::tempdir()?;
    let operator = operator_token();
    let (server, url) = space(dir.path(), &operator, &provider)?;
    let client = Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .build()?;
    let shared = client
        .get(format!("{url}/v1/join/shared-test-code"))
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert_eq!(shared["role"], "member");
    let invite = client
        .post(format!("{url}/v1/invites"))
        .header("X-Msgboard-Token", &operator)
        .json(&json!({"kind":"human","role":"admin","claim_operator":true}))
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    let start = client
        .post(format!("{url}/login/handoff"))
        .header("Origin", ORIGIN)
        .json(&json!({"invite":invite["code"]}))
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    let confirm = start["url"]
        .as_str()
        .context("confirmation URL")?
        .replace(ORIGIN, &url);
    let page = client.get(&confirm).send().await?.error_for_status()?;
    let proof = cookie(&page, "__Host-msgboard-confirm-");
    assert_eq!(page.headers()["x-frame-options"], "DENY");
    let text = page.text().await?;
    assert!(text.contains(start["user_code"].as_str().unwrap()));
    assert!(!text.contains(start["capability"].as_str().unwrap()));
    let csrf = text
        .split("name=\"csrf\" value=\"")
        .nth(1)
        .context("missing confirmation proof")?
        .split('"')
        .next()
        .unwrap();
    let form = [("csrf", csrf)];
    assert_eq!(
        client.post(&confirm).form(&form).send().await?.status(),
        403
    );
    let authorized = client
        .post(&confirm)
        .header("cookie", proof)
        .form(&form)
        .send()
        .await?;
    assert_eq!(authorized.status(), 303);
    let browser = cookie(&authorized, "__Host-msgboard-login-");
    let location = url::Url::parse(authorized.headers()["location"].to_str()?)?;
    let state = location
        .query_pairs()
        .find(|(k, _)| k == "state")
        .context("oauth state")?
        .1
        .to_string();
    let callback = format!("{url}/login/callback?state={state}&code=accepted");
    assert_eq!(client.get(&callback).send().await?.status(), 403);
    let ok = client
        .get(&callback)
        .header("Cookie", &browser)
        .send()
        .await?;
    assert_eq!(ok.status(), 200);
    assert!(!ok.text().await?.contains("localStorage"));
    assert_eq!(
        client
            .get(&callback)
            .header("Cookie", &browser)
            .send()
            .await?
            .status(),
        400
    );
    let poll = || {
        client
            .post(format!("{url}/login/embed/result"))
            .header("Origin", ORIGIN)
            .json(&json!({"capability":start["capability"]}))
    };
    let done = poll()
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert_eq!(done["status"], "done");
    assert_eq!(poll().send().await?.status(), 410);
    let token = done["result"]["token"].as_str().context("board token")?;
    let me = client
        .get(format!("{url}/v1/me"))
        .bearer_auth(token)
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert_eq!(me["role"], "admin");
    assert_eq!(me["hf_username"], "alice");
    assert!(me["avatar"].is_string());
    assert_eq!(
        client
            .get(format!("{url}/v1/me"))
            .bearer_auth(&operator)
            .send()
            .await?
            .status(),
        401
    );
    drop(server);
    let replacement = operator_token();
    let (_server, url) = space(dir.path(), &replacement, &provider)?;
    assert_eq!(
        client
            .get(format!("{url}/v1/me"))
            .bearer_auth(replacement)
            .send()
            .await?
            .status(),
        401
    );
    assert_eq!(
        client
            .get(format!("{url}/v1/me"))
            .bearer_auth(token)
            .send()
            .await?
            .status(),
        200
    );
    Ok(())
}

#[derive(Default)]
struct HubState {
    created: bool,
    posts: Vec<String>,
    setup: Option<Value>,
    files: BTreeMap<String, Vec<u8>>,
    deleted: Vec<String>,
}
async fn mock_hub(State(state): State<Arc<Mutex<HubState>>>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let raw = to_bytes(body, 16 * 1024 * 1024).await.unwrap();
    let b = serde_json::from_slice::<Value>(&raw).unwrap_or_default();
    let mut st = state.lock().unwrap();
    let path = parts.uri.path();
    if parts.method == "POST" {
        st.posts.push(path.to_owned());
    }
    let response = match (parts.method.as_str(), path) {
        ("GET", "/api/spaces/test/other") => json!({"tags":["unrelated"]}),
        ("GET", "/api/spaces/test/board") if st.created => {
            json!({"tags":["msgboard"],"private":true,"host":"https://test-board.hf.space","sha":"revision"})
        }
        ("GET", "/api/spaces/test/board/variables") => {
            json!({"MSGBOARD_REPLICA":{"value":"hf://buckets/test/board-bucket"},"MSGBOARD_SNAPSHOT_INTERVAL":{"value":"15"}})
        }
        ("GET", "/api/buckets/test/public") => json!({"private":false}),
        ("GET", "/api/buckets/test/board-bucket") if st.created => json!({"private":true}),
        ("GET", "/api/users/alice/overview") => {
            json!({"user":"alice","_id":"owner-subject","type":"user"})
        }
        ("GET", "/api/spaces/test/board/tree/main") => {
            json!([{"type":"file","path":".gitattributes"},{"type":"file","path":"stale.txt"}])
        }
        ("POST", "/api/repos/create") => {
            st.created = true;
            st.setup = Some(b);
            json!({})
        }
        ("POST", "/api/buckets/test/board-bucket") if b["visibility"] == "private" => json!({}),
        ("POST", "/api/validate-yaml") => json!({"errors":[]}),
        ("POST", "/api/spaces/test/board/preupload/main") => {
            let items = b["files"]
                .as_array()
                .unwrap()
                .iter()
                .map(|f| json!({"path":f["path"],"uploadMode":"regular","shouldIgnore":false}))
                .collect::<Vec<_>>();
            json!({"files":items})
        }
        ("POST", "/api/spaces/test/board/commit/main") => {
            for line in raw.split(|b| *b == b'\n') {
                let row = serde_json::from_slice::<Value>(line).unwrap();
                let v = &row["value"];
                match row["key"].as_str().unwrap() {
                    "file" => {
                        st.files.insert(
                            v["path"].as_str().unwrap().to_owned(),
                            STANDARD.decode(v["content"].as_str().unwrap()).unwrap(),
                        );
                    }
                    "deletedFile" => st.deleted.push(v["path"].as_str().unwrap().to_owned()),
                    "header" => {}
                    _ => panic!("unexpected commit operation"),
                }
            }
            json!({"commitOid":"committed"})
        }
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    Json(response).into_response()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deploy_validates_remote_resources_and_uploads_the_running_revision() -> Result<()> {
    let state = Arc::new(Mutex::new(HubState::default()));
    let url = local_server(Router::new().fallback(mock_hub).with_state(state.clone())).await?;
    let home = tempfile::tempdir()?;
    let command = |args: &[&str]| {
        Command::new(BIN)
            .arg("deploy-space")
            .args(args)
            .env("HF_TOKEN", "test-api-token")
            .env("HF_ENDPOINT", &url)
            .env("HOME", home.path())
            .env("NO_PROXY", "127.0.0.1")
            .env("no_proxy", "127.0.0.1")
            .output()
    };
    assert!(!command(&["test/other"])?.status.success());
    assert!(
        !command(&["test/board", "--bucket", "test/public"])?
            .status
            .success()
    );
    assert!(state.lock().unwrap().posts.is_empty());

    let output = command(&[
        "test/board",
        "--private",
        "--owner",
        "@alice",
        "--title",
        "Team 😀: #1\u{85}\u{2028}",
    ])?;
    ensure!(
        output.status.success(),
        "deploy failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let path = home
        .path()
        .join(".config/msgboard/spaces/test/board/operator.token");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path)?.permissions().mode() & 0o777,
            0o600
        );
    }
    let token = std::fs::read_to_string(path)?;
    assert!(!String::from_utf8_lossy(&output.stdout).contains(token.trim()));
    {
        let st = state.lock().unwrap();
        let setup = st.setup.as_ref().unwrap();
        assert_eq!(setup["visibility"], "private");
        assert_eq!(setup["hardware"], "cpu-basic");
        let secret = |name: &str| {
            setup["secrets"]
                .as_array()
                .unwrap()
                .iter()
                .find(|v| v["key"] == name)
                .unwrap()["value"]
                .as_str()
                .unwrap()
        };
        assert!(secret("MSGBOARD_OPERATOR_TOKEN") == token.trim());
        assert_eq!(
            serde_json::from_str::<Value>(secret("MSGBOARD_HF_OWNER"))?["sub"],
            "owner-subject"
        );
        assert_eq!(st.deleted, ["stale.txt"]);
        assert_eq!(
            st.files["src/main.rs"],
            include_bytes!("../src/main.rs").as_slice()
        );
        assert_eq!(
            st.files["Cargo.lock"],
            include_bytes!("../Cargo.lock").as_slice()
        );
        assert_eq!(
            STANDARD.decode(&st.files["assets/192.png.b64"])?,
            include_bytes!("../assets/192.png").as_slice()
        );
        assert!(
            std::str::from_utf8(&st.files["README.md"])?
                .contains("title: \"Team 😀: #1\\u0085\\u2028\"")
        );
        assert!(
            st.files
                .keys()
                .all(|p| !p.ends_with(".token") && !p.ends_with(".db"))
        );
    }
    let posts = state.lock().unwrap().posts.len();
    assert!(!command(&["test/board", "--owner", "bob"])?.status.success());
    assert!(
        !command(&["test/board", "--bucket", "test/different"])?
            .status
            .success()
    );
    assert_eq!(state.lock().unwrap().posts.len(), posts);
    Ok(())
}

#[tokio::test]
async fn benchmark_controls_require_an_admin_and_explicit_opt_in() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let token = operator_token();
    let (_server, url) = space(dir.path(), &token, "http://127.0.0.1")?;
    let client = Client::builder().no_proxy().build()?;
    let system = format!("{url}/_bench/system");
    assert_eq!(client.get(&system).send().await?.status(), 401);
    let status = client
        .get(&system)
        .bearer_auth("other-space-credential")
        .header("X-Msgboard-Token", &token)
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert_eq!(status["bench_enabled"], false);
    assert_eq!(status["limits"]["max_page_size"], 500);
    assert_eq!(
        client
            .post(format!("{url}/_bench/jobs"))
            .bearer_auth(&token)
            .json(&json!({"suite":"smoke"}))
            .send()
            .await?
            .status(),
        403
    );
    let invite = client
        .post(format!("{url}/v1/invites"))
        .bearer_auth(&token)
        .json(&json!({"kind":"agent"}))
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    let agent = client
        .post(format!("{url}/v1/join"))
        .json(&json!({"code":invite["code"],"name":"worker"}))
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert_eq!(
        client
            .get(&system)
            .bearer_auth(agent["token"].as_str().unwrap())
            .send()
            .await?
            .status(),
        403
    );
    Ok(())
}

#[tokio::test]
async fn demo_creates_invited_agents_and_restricts_load_test_targets() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let token = operator_token();
    let (_server, url) = space_options(dir.path(), &token, "http://127.0.0.1", true, true)?;
    let client = Client::builder().no_proxy().build()?;
    let jobs = format!("{url}/_bench/jobs");
    for invalid in [
        json!({"suite":"bad"}),
        json!({"suite":"smoke","url":"http://example.invalid"}),
        json!({"suite":"scenario","scenarios":[{"name":"test","token_file":"custom"}]}),
    ] {
        assert_eq!(
            client
                .post(&jobs)
                .bearer_auth(&token)
                .json(&invalid)
                .send()
                .await?
                .status(),
            400
        );
    }
    assert_eq!(
        client
            .get(format!("{jobs}/notfound"))
            .bearer_auth(&token)
            .send()
            .await?
            .status(),
        404
    );
    let mut ready = false;
    for _ in 0..80 {
        let visible = client
            .get(format!("{url}/v1/principals"))
            .bearer_auth(&token)
            .send()
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?;
        let list = visible["principals"].as_array().context("principals")?;
        if let Some(ci) = list.iter().find(|p| p["external_id"] == "ci") {
            assert_eq!(ci["role"], "guest");
            assert_eq!(ci["identity_type"], "system");
            assert!(list.iter().any(|p| p["external_id"] == "builder"));
            assert!(list.iter().any(|p| p["external_id"] == "scout"));
            ready = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    ensure!(ready, "demo identities were not created");
    Ok(())
}

#[tokio::test]
async fn load_test_runs_against_the_local_space_and_returns_a_report() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let token = operator_token();
    let (_server, url) = space_options(dir.path(), &token, "http://127.0.0.1", false, true)?;
    let client = Client::builder().no_proxy().build()?;
    let jobs = format!("{url}/_bench/jobs");
    let config = json!({"suite":"scenario","scenarios":[{
        "name":"local","concurrency":1,"duration":1,"total_requests":2
    }]});
    let start = client
        .post(&jobs)
        .bearer_auth(&token)
        .json(&config)
        .send()
        .await?;
    assert_eq!(start.status(), 202);
    let job = start.json::<Value>().await?;
    let id = job["job_id"].as_str().context("job ID")?;
    let result = tokio::time::timeout(std::time::Duration::from_secs(60), async {
        loop {
            let report = client
                .get(format!("{jobs}/{id}"))
                .bearer_auth(&token)
                .send()
                .await?
                .error_for_status()?
                .json::<Value>()
                .await?;
            assert!(!report.to_string().contains(&token));
            if report["status"] != "running" {
                return Ok::<_, anyhow::Error>(report);
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await??;
    assert_eq!(result["status"], "complete", "{}", result["stderr"]);
    assert_eq!(result["returncode"], 0);
    assert_eq!(result["result"]["target"], url);
    assert_eq!(result["result"]["scenarios"][0]["name"], "local");
    assert_eq!(result["result"]["final_metrics"]["posts"], 2);
    Ok(())
}
