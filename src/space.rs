//! A Space accepts probes while waiting for the previous writer's snapshot.
//! OAuth and deployment run in Rust. Only the Docker build needs the hub feature.
use crate::*;
use anyhow::{Context, ensure};
use axum::{
    Json, Router,
    extract::Request,
    response::{Html, IntoResponse, Response},
};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    path::{Path, PathBuf},
};
mod accounts;
mod bench;
mod demo;
mod hub;

pub(crate) fn router(board: std::sync::Arc<server::Board>, port: u16) -> anyhow::Result<Router> {
    let routes = accounts::router(board.clone())?.merge(bench::router(board.clone(), port));
    if env::var("MSGBOARD_DEMO_BOTS").as_deref() == Ok("1") {
        demo::start(port, std::sync::Arc::downgrade(&board))?;
    }
    Ok(routes)
}

fn data_dir() -> PathBuf {
    PathBuf::from(
        env::var_os("MSGBOARD_DATA_DIR").unwrap_or_else(|| "/home/user/board-data".into()),
    )
}
pub use hub::{DeployArgs, Deployment, deploy, deploy_board};

/// Honor an owner reservation exactly once. Restoring an already claimed board
/// must not make a stale Space setup secret a valid administrator credential.
pub fn ensure_board(dir: &Path) -> anyhow::Result<()> {
    let token = env::var("MSGBOARD_OPERATOR_TOKEN").context("missing MSGBOARD_OPERATOR_TOKEN")?;
    let token = token.trim();
    let (cred, secret) =
        parse_token(token).context("MSGBOARD_OPERATOR_TOKEN is not a valid board token")?;
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    let mut db = board::connect(dir)?;
    board::migrate(&mut db, dir)?;
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let ts = now();
    if people::setup_account(&tx)?.is_none() {
        people::create_operator(&tx, ts)?;
        if let Ok(raw) = env::var("MSGBOARD_HF_OWNER") {
            people::reserve_hf_owner(&tx, &serde_json::from_str(&raw)?)?;
        }
    }
    let account = people::setup_account(&tx)?.context("board setup missing")?;
    if people::is_placeholder(&account) {
        let pid = i(&account["id"]);
        if !exists(
            &tx,
            "SELECT 1 FROM credentials WHERE principal_id=? AND id=? AND revoked_at IS NULL",
            params![pid, cred],
        )? {
            ensure!(
                !exists(
                    &tx,
                    "SELECT 1 FROM credentials WHERE id=? AND principal_id!=?",
                    params![cred, pid]
                )?,
                "setup token id belongs to another principal"
            );
            tx.execute(
                "UPDATE credentials SET revoked_at=? WHERE principal_id=? AND revoked_at IS NULL",
                params![ts, pid],
            )?;
            tx.execute("DELETE FROM credentials WHERE id=?", [cred])?;
            tx.execute(
                "INSERT INTO credentials (id,principal_id,secret_hash,created_at) VALUES (?,?,?,?)",
                params![cred, pid, &Sha256::digest(secret)[..], ts],
            )?;
        }
    }
    if let Ok(code) = env::var("MSGBOARD_INVITE_CODE")
        && !code.trim().is_empty()
    {
        let hash = Sha256::digest(code.trim().as_bytes());
        if !exists(&tx, "SELECT 1 FROM invites WHERE code_hash=?", [&hash[..]])? {
            let admin=one(&tx,"SELECT id FROM principals WHERE identity_type='user' AND role='admin' AND disabled=0
                AND NOT (issuer='local' AND external_id='operator') ORDER BY created_at,id LIMIT 1",[])?;
            let pid = match admin {
                Some(a) => i(&a["id"]),
                None => authenticate(&tx, token, ts)?.id,
            };
            tx.execute("INSERT INTO invites(code_hash,created_by,created_at,kind,role,identity_type,label)
                        VALUES (?,?,?,'human','member','user','shared link (MSGBOARD_INVITE_CODE)')",params![&hash[..],pid,ts])?;
        }
    }
    tx.commit()?;
    Ok(())
}

async fn starting(req: Request) -> Response {
    let out = match req.uri().path() {
        "/" => Html(include_str!("../assets/dashboard.html")).into_response(),
        "/v1/health" => Json(json!({"status":"starting","error":null})).into_response(),
        _ => Error::new(503, "starting", "board is starting; retry shortly")
            .header("Retry-After", "2")
            .into_response(),
    };
    (
        [("cache-control", "no-cache"), ("connection", "close")],
        out,
    )
        .into_response()
}
pub async fn run(stop: impl Future<Output = ()> + Send + 'static) -> anyhow::Result<()> {
    let dir = data_dir();
    let port = env::var("PORT")
        .unwrap_or_else(|_| "7860".to_owned())
        .parse::<u16>()?;
    let host = "0.0.0.0";
    let mut stop = Box::pin(stop);
    fs::create_dir_all(&dir)?;
    let replica = if let Ok(url) = env::var("MSGBOARD_REPLICA")
        && !url.trim().is_empty()
    {
        let interval = env::var("MSGBOARD_SNAPSHOT_INTERVAL")
            .unwrap_or_else(|_| "15".to_owned())
            .parse()?;
        let listener = tokio::net::TcpListener::bind((host, port)).await?;
        let warmup =
            tokio::spawn(
                async move { axum::serve(listener, Router::new().fallback(starting)).await },
            );
        let prepared = tokio::select! {
            _=&mut stop=>{warmup.abort();return Ok(());},
            result=replica::State::prepare(&dir,&url,interval)=>result,
        };
        warmup.abort();
        let _ = warmup.await;
        Some(prepared?)
    } else {
        eprintln!(
            "MSGBOARD_REPLICA not set. Restarting a Space without a replica can lose all board data."
        );
        None
    };
    server::serve(&dir, host, port, replica, true, stop).await
}
