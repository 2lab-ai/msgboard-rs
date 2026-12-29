//! On-disk format, startup checks and transactional account initialization.
use crate::*;
use anyhow::{Context, ensure};
use rusqlite::TransactionBehavior::Immediate;
use std::{
    fs::{self, File},
    io::Write,
    path::Path,
};
pub const VERSION: i64 = 43;
pub fn connect(dir: &Path) -> anyhow::Result<Connection> {
    let c = Connection::open(dir.join("board.db"))?;
    c.execute_batch("PRAGMA busy_timeout=10000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;")?;
    c.set_prepared_statement_cache_capacity(128);
    Ok(c)
}
pub fn backup(c: &Connection, out: &Path) -> anyhow::Result<()> {
    let destination = out
        .parent()
        .filter(|x| !x.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let tmp = tempfile::NamedTempFile::new_in(destination)?;
    c.backup("main", tmp.path(), None)?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(out)
        .context("cannot replace an existing backup")?;
    Ok(())
}
pub fn lock(dir: &Path) -> anyhow::Result<File> {
    let lock = File::options()
        .create(true)
        .append(true)
        .open(dir.join("server.lock"))?;
    fs2::FileExt::try_lock_exclusive(&lock)
        .context("another server is already using this board")?;
    Ok(lock)
}
pub(crate) fn migrate(c: &mut Connection, dir: &Path) -> anyhow::Result<()> {
    let old: i64 = scalar(c, "PRAGMA user_version", [])?;
    ensure!(
        (0..=VERSION).contains(&old),
        "database schema version {old} is newer than this software ({VERSION}); refusing to run"
    );
    if old == VERSION {
        return Ok(());
    }
    if old > 0 {
        backup(
            c,
            &dir.join(format!("board.db.pre-v{VERSION}-{}.bak", now() as u64)),
        )?
    }
    c.pragma_update(None, "foreign_keys", false)?;
    let migrations = include_str!("../assets/schema.sql").split("\n-- MIGRATION --\n");
    for (j, sql) in migrations.enumerate().skip(old as usize) {
        let tx = c.transaction_with_behavior(Immediate)?;
        tx.execute_batch(sql)
            .with_context(|| format!("applying migration {}", j + 1))?;
        ensure!(
            !exists(&tx, "PRAGMA foreign_key_check", [])?,
            "foreign key check failed in migration {}",
            j + 1
        );
        tx.pragma_update(None, "user_version", j + 1)?;
        tx.commit()?;
    }
    c.pragma_update(None, "foreign_keys", true)?;
    Ok(())
}
pub fn check(dir: &Path) -> anyhow::Result<Connection> {
    ensure!(
        dir.join("board.db").is_file(),
        "no board at {}, run msgboard init",
        dir.display()
    );
    let c = connect(dir)?;
    ensure!(
        scalar::<i64>(&c, "PRAGMA user_version", [])? == VERSION,
        "incompatible database schema, run msgboard init to migrate"
    );
    ensure!(
        people::setup_account(&c)?.is_some(),
        "board has no operator, run msgboard init"
    );
    Ok(c)
}
pub fn secret(path: &Path, token: &str) -> anyhow::Result<()> {
    let mut f = File::options();
    f.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        f.mode(0o600);
    }
    let mut f = f.open(path)?;
    writeln!(f, "{token}")?;
    f.sync_all()?;
    Ok(())
}
pub fn init(dir: &Path, defaults: bool) -> anyhow::Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    let _guard = lock(dir)?;
    let mut c = connect(dir)?;
    migrate(&mut c, dir)?;
    let path = dir.join("operator.token");
    let tmp = dir.join("operator.token.tmp");
    if let Some(row) = people::setup_account(&c)? {
        println!(
            "Board already initialized in {} (schema v{VERSION}).",
            dir.display()
        );
        if !people::is_placeholder(&row) {
            println!("Bootstrap access is retired; sign in with a human administrator's account.");
            return Ok(());
        }
        if !path.exists()
            && tmp.exists()
            && authenticate(&c, fs::read_to_string(&tmp)?.trim(), now()).is_ok()
        {
            fs::hard_link(&tmp, &path)?;
            fs::remove_file(tmp)?
        }
        if !path.exists() {
            println!(
                "Operator token file is missing; existing credentials were left untouched. Run msgboard rotate-operator-token to issue a new one."
            )
        }
        return Ok(());
    }
    ensure!(
        !path.exists(),
        "operator.token exists but the database has no operator; refusing to overwrite it"
    );
    if tmp.exists() {
        fs::remove_file(&tmp)?
    }
    let tx = c.transaction_with_behavior(Immediate)?;
    let token = people::create_operator(&tx, now())?;
    let pid = authenticate(&tx, &token, now())?.id;
    if defaults {
        people::ensure_default_channels(&tx, pid, now())?
    }
    secret(&tmp, &token)?;
    tx.commit()?;
    fs::hard_link(&tmp, &path)?;
    fs::remove_file(tmp)?;
    println!(
        "Created board in {} (schema v{VERSION}).\nOperator token saved to {} (mode 0600). Keep it secret.",
        dir.display(),
        path.display()
    );
    Ok(())
}
pub fn rotate(dir: &Path, allow_admin: bool) -> anyhow::Result<()> {
    let mut c = check(dir)?;
    let tx = c.transaction_with_behavior(Immediate)?;
    let row = people::setup_account(&tx)?.context("no setup account")?;
    let token = if !people::is_placeholder(&row) && allow_admin {
        let pid:i64=scalar(&tx,"SELECT id FROM principals WHERE identity_type='user' AND role='admin' AND disabled=0 AND NOT (issuer='local' AND external_id='operator') ORDER BY created_at,id LIMIT 1",[]).context("no active human admin")?;
        let (_, token) = new_credential(&tx, pid, None, now(), false)?;
        audit(
            &tx,
            None,
            "operator.rotate",
            &format!("principal:{pid}"),
            json!({"fallback_admin":true}),
            now(),
        )?;
        token
    } else {
        people::rotate_operator(&tx, now())?
    };
    let tmp = dir.join("operator.token.new");
    if tmp.exists() {
        fs::remove_file(&tmp)?
    }
    secret(&tmp, &token)?;
    tx.commit()?;
    fs::rename(tmp, dir.join("operator.token"))?;
    println!("New token saved to {}/operator.token.", dir.display());
    Ok(())
}

/// Populate only a dedicated load-test channel. Returns the number of inserted
/// rows, which must never count toward measured HTTP throughput.
pub fn seed_benchmark(
    dir: &Path,
    token: &str,
    channel: i64,
    name: &str,
    target: i64,
) -> anyhow::Result<Value> {
    ensure!(
        name.starts_with("load-") && (1..=1_000_000).contains(&target),
        "invalid benchmark target"
    );
    let mut c = connect(dir)?;
    let body = random_hex(1024);
    let (_, digest) = messages::normalize_payload(channel, &json!({"body":body}))?;
    let mut added = 0;
    loop {
        let tx = c.transaction_with_behavior(Immediate)?;
        let user = authenticate(&tx, token, now())?;
        ensure!(user.is_admin(), "benchmark needs an administrator");
        let seq: i64 = scalar(
            &tx,
            "SELECT next_seq FROM channels WHERE id=? AND name=?",
            params![channel, name],
        )?;
        if seq > target {
            break;
        }
        let end = (seq + 2000).min(target + 1);
        {
            let mut stmt=tx.prepare_cached("INSERT INTO messages(channel_id,seq,sender_id,body,request_id,payload_hash,created_at) VALUES(?,?,?,?,?,?,?)")?;
            for index in seq..end {
                stmt.execute(params![
                    channel,
                    index,
                    user.id,
                    body,
                    format!("seed-{channel}-{index}"),
                    digest,
                    now()
                ])?;
            }
        }
        tx.execute(
            "UPDATE channels SET next_seq=? WHERE id=?",
            params![end, channel],
        )?;
        tx.commit()?;
        added += end - seq;
    }
    c.execute_batch("PRAGMA wal_checkpoint(PASSIVE)")?;
    let count: i64 = scalar(
        &c,
        "SELECT count(*) FROM messages WHERE channel_id=?",
        [channel],
    )?;
    Ok(
        json!({"method":"direct_SQL_in_2000_row_transactions_not_API_throughput","target":target,"added":added,"count":count,"body_bytes":body.len()}),
    )
}
