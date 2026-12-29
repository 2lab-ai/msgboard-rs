//! The launcher owns the bootstrap token. Each subprocess receives just its
//! own agent credentials and the starting sequence for this conversation.
use anyhow::{Context, Result, ensure};
use msgboard::{board, client::Client, local::ThreadedServer};
use serde_json::json;
use std::{env, fs, path::PathBuf, time::Duration};
use tokio::process::Command;

#[derive(Clone, Copy, clap::ValueEnum)]
pub enum Mode {
    Ping,
    Pong,
}
pub fn agent(mode: Mode, rounds: usize) -> Result<()> {
    let client = Client::from_env()?;
    let me = client.me()?;
    let id = me["id"].as_i64().context("no agent id")?;
    let name = me["external_id"].as_str().context("no agent handle")?;
    let cid = client.channel_id(&env::var("MSGBOARD_CHANNEL")?)?;
    match mode {
        Mode::Ping => {
            let blocked = client
                .create_channel("not-allowed", None, false, "normal")
                .err()
                .context("agent unexpectedly allowed to create a channel")?;
            ensure!(blocked.status == 403, "channel creation error {blocked}");
            let blocked = client
                .rotate_token(id)
                .err()
                .context("agent unexpectedly allowed to issue credentials")?;
            ensure!(blocked.status == 404, "credential rotation error {blocked}");
            println!("[{name}] creating a channel and issuing a new token were both denied.");
            for n in 1..=rounds {
                let sent =
                    client.post(cid, &format!("ping {n}"), Some(&format!("{name}-ping-{n}")))?;
                for message in client.follow(cid, sent["seq"].as_i64().context("missing seq")?, 10.)
                {
                    let reply = message?;
                    if reply["reply_to"] == sent["id"] {
                        ensure!(reply["body"] == format!("pong {n}"), "unexpected reply");
                        println!("[{name}] ping {n} → pong {n} (seq {})", reply["seq"]);
                        break;
                    }
                }
            }
        }
        Mode::Pong => {
            let start = env::var("MSGBOARD_AFTER")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let mut answered = 0;
            for msg in client.follow(cid, start, 10.) {
                let msg = msg?;
                if msg["sender"]["id"] == id {
                    continue;
                }
                if let Some(n) = msg["body"].as_str().and_then(|s| s.strip_prefix("ping ")) {
                    let body = format!("pong {n}");
                    client.post_message(
                        cid,
                        json!({"body":body,"reply_to":msg["id"]}),
                        Some(&format!("{name}-reply-{}", msg["id"])),
                    )?;
                    answered += 1;
                    if answered == rounds {
                        break;
                    }
                }
            }
        }
    }
    Ok(())
}
pub async fn run(dir: Option<PathBuf>, port: u16) -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let dir = dir.unwrap_or_else(|| tmp.path().to_owned());
    let (mut server, cursor, alice, bob) = tokio::task::spawn_blocking(move || -> Result<_> {
        board::init(&dir, false)?;
        let server = ThreadedServer::bind(&dir, "127.0.0.1", port, None)?;
        let token = fs::read_to_string(dir.join("operator.token"))?;
        let admin = Client::new(&server.url, token.trim())?;
        let cursor = match admin.channel_id("demo") {
            Ok(cid) => admin.channel_info(cid)?["last_seq"]
                .as_i64()
                .unwrap_or_default(),
            Err(e) if e.status == 404 => {
                admin.create_channel("demo", Some("two-agent demo"), false, "normal")?;
                0
            }
            Err(e) => return Err(e.into()),
        };
        let invite = admin.create_invite(
            json!({"kind":"agent","role":"member","max_uses":2,"label":"demo launcher"}),
        )?;
        let code = invite["code"].as_str().context("missing invite code")?;
        let run = uuid::Uuid::new_v4().simple().to_string();
        let join = |name: &str| {
            Client::join(
                &server.url,
                code,
                Some(&format!("{name}-{}", &run[..8])),
                Some(name),
            )
            .map(|c| c.token)
        };
        let alice = join("Alice")?;
        let bob = join("Bob")?;
        Ok((server, cursor, alice, bob))
    })
    .await??;
    println!("Board running at {}", server.url);
    let child = |token: &str, mode: &str| -> Result<_> {
        let mut c = Command::new(env::current_exe()?);
        c.env_clear()
            .env("MSGBOARD_URL", &server.url)
            .env("MSGBOARD_CHANNEL", "demo")
            .env("MSGBOARD_TOKEN", token)
            .env("MSGBOARD_AFTER", cursor.to_string())
            .args(["demo-agent", "--mode", mode])
            .kill_on_drop(true);
        Ok(c.spawn()?)
    };
    let pong = child(&bob, "pong")?;
    let ping = child(&alice, "ping")?;
    let result = tokio::time::timeout(Duration::from_secs(120), async {
        let wait = |mut p: tokio::process::Child| async move {
            ensure!(p.wait().await?.success(), "demo agent failed");
            Ok::<(), anyhow::Error>(())
        };
        tokio::try_join!(wait(ping), wait(pong))
    })
    .await;
    tokio::task::spawn_blocking(move || server.stop()).await??;
    result??;
    Ok(())
}
