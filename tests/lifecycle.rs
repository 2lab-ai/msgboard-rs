//! Exercise actual child processes, SQLite WAL backups, crash fences and replica handover.
use anyhow::{Result, ensure};
use msgboard::{board, client::Client};
use rusqlite::Connection;
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader},
    path::Path,
    process::{Child, Command, Stdio},
    time::Duration,
};
const BIN: &str = env!("CARGO_BIN_EXE_msgboard");
fn cli(action: &str, dir: &Path) -> Command {
    let mut command = Command::new(BIN);
    command.arg(action).arg("--data-dir").arg(dir);
    command
}
fn initialize(dir: &Path) -> Result<String> {
    let result = cli("init", dir).output()?;
    ensure!(result.status.success(), "init failed");
    let token = fs::read_to_string(dir.join("operator.token"))?
        .trim()
        .to_owned();
    assert!(!String::from_utf8_lossy(&result.stdout).contains(&token));
    assert!(!String::from_utf8_lossy(&result.stderr).contains(&token));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(dir.metadata()?.permissions().mode() & 0o777, 0o700);
        assert_eq!(
            dir.join("operator.token").metadata()?.permissions().mode() & 0o777,
            0o600
        );
    }
    Ok(token)
}
struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
impl Process {
    fn start(dir: &Path, replica: Option<&Path>, token: &str) -> Result<(Self, Client)> {
        let mut cmd = cli("serve", dir);
        cmd.args(["--port", "0", "--snapshot-interval", "3600"]);
        if let Some(path) = replica {
            cmd.arg("--replica").arg(path);
        }
        let mut proc = Self(cmd.stdout(Stdio::piped()).spawn()?);
        let mut line = String::new();
        BufReader::new(proc.0.stdout.take().unwrap()).read_line(&mut line)?;
        ensure!(line.starts_with("http://"), "missing listening address");
        let client = Client::new(line.trim(), token)?;
        client.wait_ready(Duration::from_secs(5), Duration::from_millis(10))?;
        Ok((proc, client))
    }
    #[cfg(unix)]
    fn stop(mut self) -> Result<()> {
        ensure!(
            Command::new("kill")
                .arg("-TERM")
                .arg(self.0.id().to_string())
                .status()?
                .success()
        );
        ensure!(self.0.wait()?.success());
        Ok(())
    }
}
#[test]
fn init_rotate_lock_backup() -> Result<()> {
    let root = tempfile::tempdir()?;
    let dir = root.path().join("data");
    let original = initialize(&dir)?;
    assert_eq!(original, initialize(&dir)?);
    let (server, client) = Process::start(&dir, None, &original)?;
    assert_eq!(client.me()?["role"], "admin");
    let cid = client.channel_id("general")?;
    client.post(cid, "persisted before backup", Some("backup"))?;
    assert!(
        !cli("serve", &dir)
            .args(["--port", "0"])
            .output()?
            .status
            .success()
    );
    let snapshot = root.path().join("copy.db");
    let backup = || cli("backup", &dir).arg("--out").arg(&snapshot).output();
    assert!(backup()?.status.success());
    assert!(!backup()?.status.success());
    assert_eq!(
        Connection::open(&snapshot)?
            .query_row("SELECT body FROM messages", [], |r| r.get::<_, String>(0))?,
        "persisted before backup"
    );
    assert!(
        cli("rotate-operator-token", &dir)
            .output()?
            .status
            .success()
    );
    let new = fs::read_to_string(dir.join("operator.token"))?;
    assert_ne!(original, new.trim());
    assert_eq!(client.me().unwrap_err().status, 401);
    assert_eq!(
        Client::new(client.base_url(), new.trim())?.me()?["role"],
        "admin"
    );
    drop(server);
    Ok(())
}
#[test]
fn migration_saves_a_copy_and_rejects_future_schema() -> Result<()> {
    let root = tempfile::tempdir()?;
    let dir = root.path();
    let c = board::connect(dir)?;
    c.pragma_update(None, "foreign_keys", false)?;
    for sql in include_str!("../assets/schema.sql")
        .split("\n-- MIGRATION --\n")
        .take(26)
    {
        c.execute_batch(sql)?
    }
    c.pragma_update(None, "user_version", 26)?;
    drop(c);
    initialize(dir)?;
    let c = board::check(dir)?;
    assert_eq!(
        c.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))?,
        43
    );
    let backup = fs::read_dir(dir)?
        .flatten()
        .find(|p| p.file_name().to_string_lossy().contains(".pre-v43-"))
        .unwrap();
    assert_eq!(
        Connection::open(backup.path())?
            .query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))?,
        26
    );
    c.pragma_update(None, "user_version", 44)?;
    drop(c);
    assert!(!cli("init", dir).output()?.status.success());
    Ok(())
}
#[cfg(unix)]
#[test]
fn graceful_final_snapshot_restore_and_fencing() -> Result<()> {
    let root = tempfile::tempdir()?;
    let dir = root.path().join("source");
    let remote = root.path().join("bucket");
    let token = initialize(&dir)?;
    let (server, client) = Process::start(&dir, Some(&remote), &token)?;
    let cid = client.channel_id("general")?;
    let att = client.upload(cid, "attachment", Some("file"), Some("a.txt"), None)?;
    client.storage_put("hello.txt", "local bucket", Some("operator"), None)?;
    let data = json!({"body":"보존할 메시지","attachments":[att["id"]]});
    let sent = client.post_message(cid, data.clone(), Some("retry-me"))?;
    server.stop()?;
    let read = |file: &str| -> Result<Value> {
        Ok(serde_json::from_slice(&fs::read(remote.join(file))?)?)
    };
    assert_eq!(read("LEASE.json")?["released"], true);
    let manifest = read("LATEST.json")?;
    ensure!(
        remote
            .join(manifest["snapshot"].as_str().unwrap())
            .is_file()
    );
    let clean = root.path().join("clean");
    assert!(
        cli("restore", &clean)
            .arg("--replica")
            .arg(&remote)
            .output()?
            .status
            .success()
    );
    assert!(
        !cli("restore", &clean)
            .arg("--replica")
            .arg(&remote)
            .output()?
            .status
            .success()
    );
    let (next, new) = Process::start(&clean, Some(&remote), &token)?;
    assert_eq!(
        new.read(cid, 0, 100, 0.)?["messages"][0]["body"],
        sent["body"]
    );
    assert_eq!(
        new.post_message(cid, data, Some("retry-me"))?["id"],
        sent["id"]
    );
    assert_eq!(new.download(att["id"].as_str().unwrap())?, "attachment");
    assert_eq!(
        new.storage_get("hello.txt", Some("operator"))?,
        "local bucket"
    );
    new.post(cid, "newer copy", None)?;
    next.stop()?;
    let divergent = cli("serve", &dir).arg("--replica").arg(&remote).output()?;
    assert_eq!(divergent.status.code(), Some(3));
    let latest = read("LATEST.json")?;
    fs::write(remote.join(latest["snapshot"].as_str().unwrap()), "corrupt")?;
    let broken = root.path().join("invalid");
    assert!(
        !cli("restore", &broken)
            .arg("--replica")
            .arg(&remote)
            .output()?
            .status
            .success()
    );
    assert!(!broken.join("board.db").exists());
    Ok(())
}
#[test]
fn concurrent_same_key_commits_once_and_cursor_drains() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let token = initialize(dir.path())?;
    let (_server, client) = Process::start(dir.path(), None, &token)?;
    let cid = client.channel_id("general")?;
    let start = std::sync::Barrier::new(12);
    std::thread::scope(|scope| -> Result<()> {
        let mut handles = Vec::new();
        for _ in 0..12 {
            handles.push(scope.spawn(|| {
                start.wait();
                client.post(cid, "exactly once", Some("same-id"))
            }));
        }
        let mut ids = std::collections::HashSet::new();
        for worker in handles {
            ids.insert(worker.join().unwrap()?["id"].as_i64().unwrap());
        }
        assert_eq!(ids.len(), 1);
        Ok(())
    })?;
    assert_eq!(
        client
            .post(cid, "conflict", Some("same-id"))
            .unwrap_err()
            .status,
        409
    );
    let page = client.read(cid, 0, 100, 0.)?;
    assert_eq!(page["messages"].as_array().unwrap().len(), 1);
    let cursor = client.activity_page(Some(0), 0., &cid.to_string(), 1)?["next_cursor"]
        .as_i64()
        .unwrap();
    // Activity intentionally excludes the requesting principal's own posts.
    let invite = client.create_invite(json!({"label": "cursor-test"}))?;
    let peer = Client::join(
        client.base_url(),
        invite["code"].as_str().unwrap(),
        Some("peer"),
        None,
    )?;
    let next = peer.post(cid, "follow-up", None)?;
    assert_eq!(
        client.activity_page(Some(cursor), 0., &cid.to_string(), 1)?["messages"][0]["id"],
        next["id"]
    );
    Ok(())
}

#[test]
fn demo_restarts_with_fresh_agent_credentials_and_resumes_history() -> Result<()> {
    let dir = tempfile::tempdir()?;
    for n in 1..=2 {
        let result = cli("demo", dir.path()).output()?;
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let db = board::connect(dir.path())?;
        let messages: i64 = db.query_row("SELECT count(*) FROM messages", [], |r| r.get(0))?;
        assert_eq!(messages, 6 * n);
        let token = fs::read_to_string(dir.path().join("operator.token"))?;
        assert!(!String::from_utf8_lossy(&result.stdout).contains(token.trim()));
    }
    Ok(())
}
