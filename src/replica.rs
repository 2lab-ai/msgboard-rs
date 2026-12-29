//! Publish a consistent database after its immutable attachments. A local base
//! record protects an old disk from overwriting snapshots made by another instance.
use crate::{Connection, Value, all, board, files, i, json, now, random_hex, s, scalar, truth};
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::HashSet,
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{sync::watch, task::spawn_blocking};

#[derive(Debug)]
pub struct Diverged;
impl std::fmt::Display for Diverged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the replica moved on since this database last matched it. Both copies are kept. Restore into an empty directory to use the newer snapshot."
        )
    }
}
impl std::error::Error for Diverged {}
fn save(path: &Path, data: &[u8]) -> Result<()> {
    let parent = path.parent().context("missing parent")?;
    fs::create_dir_all(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(data)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)?;
    #[cfg(unix)]
    File::open(parent)?.sync_all()?;
    Ok(())
}
fn copy(src: &Path, dest: &Path) -> Result<()> {
    let dir = dest.parent().context("missing parent")?;
    fs::create_dir_all(dir)?;
    let tmp = tempfile::NamedTempFile::new_in(dir)?;
    fs::copy(src, tmp.path())?;
    tmp.as_file().sync_all()?;
    tmp.persist(dest)?;
    Ok(())
}
#[derive(Clone)]
enum Store {
    Directory(PathBuf),
    #[cfg(feature = "hub")]
    Hub {
        bucket: hf_hub::HFBucket,
        prefix: String,
    },
}
impl Store {
    fn new(url: &str) -> Result<Self> {
        if let Some(bucket) = url.strip_prefix("hf://buckets/") {
            let mut path = bucket.trim_matches('/').splitn(3, '/');
            let org = path.next().unwrap_or_default();
            let name = path.next().unwrap_or_default();
            let prefix = path.next().unwrap_or("");
            ensure!(
                !org.is_empty() && !name.is_empty() && files::safe_key(bucket.trim_matches('/')),
                "expected hf://buckets/<namespace>/<bucket>[/<prefix>]"
            );
            #[cfg(feature = "hub")]
            {
                let client = hf_hub::HFClient::builder().build()?;
                return Ok(Self::Hub {
                    bucket: client.bucket(org, name),
                    prefix: if prefix.is_empty() {
                        String::new()
                    } else {
                        format!("{prefix}/")
                    },
                });
            }
            #[cfg(not(feature = "hub"))]
            {
                let _ = prefix;
                bail!("rebuild msgboard with --features hub to use an HF bucket")
            }
        }
        ensure!(
            !url.is_empty() && !url.contains("://"),
            "expected a directory or hf://buckets/..."
        );
        fs::create_dir_all(url)?;
        Ok(Self::Directory(url.into()))
    }
    fn put(&self, key: &str, src: &Path) -> Result<()> {
        ensure!(files::safe_key(key), "invalid replica key");
        match self {
            Self::Directory(dir) => copy(src, &dir.join(key)),
            #[cfg(feature = "hub")]
            Self::Hub { bucket, prefix } => {
                use hf_hub::buckets::BucketUpload;
                tokio::runtime::Handle::current().block_on(
                    bucket
                        .upload_files()
                        .files(vec![BucketUpload::new(src, format!("{prefix}{key}"))])
                        .send(),
                )?;
                Ok(())
            }
        }
    }
    fn get(&self, key: &str, dest: &Path) -> Result<bool> {
        ensure!(files::safe_key(key), "invalid replica key");
        match self {
            Self::Directory(root) => {
                let path = root.join(key);
                if !path.try_exists()? {
                    return Ok(false);
                }
                copy(&path, dest)?
            }
            #[cfg(feature = "hub")]
            Self::Hub { bucket, prefix } => {
                use hf_hub::buckets::BucketDownload;
                let key = format!("{prefix}{key}");
                let handle = tokio::runtime::Handle::current();
                if handle
                    .block_on(bucket.get_paths_info().paths(vec![key.clone()]).send())?
                    .is_empty()
                {
                    return Ok(false);
                }
                let dir = dest.parent().context("missing parent")?;
                fs::create_dir_all(dir)?;
                let tmp = tempfile::NamedTempFile::new_in(dir)?;
                handle.block_on(
                    bucket
                        .download_files()
                        .files(vec![BucketDownload::new(key, tmp.path())])
                        .send(),
                )?;
                tmp.persist(dest)?;
            }
        }
        Ok(true)
    }
    fn delete(&self, keys: Vec<String>) -> Result<()> {
        if keys.is_empty() {
            return Ok(());
        }
        ensure!(
            keys.iter().all(|k| files::safe_key(k)),
            "invalid replica key"
        );
        match self {
            Self::Directory(root) => {
                for k in keys {
                    let p = root.join(k);
                    if p.exists() {
                        fs::remove_file(p)?
                    }
                }
            }
            #[cfg(feature = "hub")]
            Self::Hub { bucket, prefix } => {
                tokio::runtime::Handle::current().block_on(
                    bucket
                        .delete_files()
                        .paths(keys.iter().map(|k| format!("{prefix}{k}")).collect())
                        .send(),
                )?;
            }
        }
        Ok(())
    }
    fn snapshots(&self) -> Result<Vec<String>> {
        let mut out = vec![];
        match self {
            Self::Directory(root) => {
                for e in fs::read_dir(root.join("snapshots"))? {
                    let f = e?.file_name().to_string_lossy().into_owned();
                    if f.ends_with(".db") {
                        out.push(format!("snapshots/{f}"))
                    }
                }
            }
            #[cfg(feature = "hub")]
            Self::Hub { bucket, prefix } => {
                use futures_util::StreamExt;
                tokio::runtime::Handle::current().block_on(async {
                    let stream = bucket
                        .list_tree()
                        .prefix(format!("{prefix}snapshots"))
                        .send()?;
                    tokio::pin!(stream);
                    while let Some(e) = stream.next().await {
                        if let hf_hub::buckets::BucketTreeEntry::File { path, .. } = e?
                            && let Some(k) = path
                                .strip_prefix(prefix.as_str())
                                .filter(|k| k.starts_with("snapshots/") && k.ends_with(".db"))
                        {
                            out.push(k.to_owned())
                        }
                    }
                    Ok::<_, anyhow::Error>(())
                })?;
            }
        }
        out.sort();
        Ok(out)
    }
    fn read(&self, key: &str) -> Result<Value> {
        let tmp = tempfile::NamedTempFile::new()?;
        if !self.get(key, tmp.path())? {
            return Ok(Value::Null);
        }
        Ok(serde_json::from_reader(File::open(tmp.path())?)?)
    }
    fn write(&self, key: &str, v: Value) -> Result<()> {
        let mut tmp = tempfile::NamedTempFile::new()?;
        serde_json::to_writer(&mut tmp, &v)?;
        tmp.flush()?;
        self.put(key, tmp.path())
    }
    fn wait(&self) -> Result<()> {
        let timeout = std::env::var("MSGBOARD_LEASE_STALE_AFTER")
            .ok()
            .and_then(|x| x.parse::<f64>().ok())
            .unwrap_or(120.);
        loop {
            let lease = self.read("LEASE.json")?;
            if lease.is_null()
                || truth(&lease["released"])
                || now()
                    - lease["heartbeat"]
                        .as_f64()
                        .or_else(|| lease["since"].as_f64())
                        .unwrap_or_default()
                    > timeout
            {
                return Ok(());
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    }
    fn restore(&self, dir: &Path) -> Result<Option<Value>> {
        ensure!(
            !dir.join("board.db").try_exists()?,
            "board.db exists; refusing to overwrite it with a restore"
        );
        let latest = self.read("LATEST.json")?;
        if latest.is_null() {
            return Ok(None);
        }
        fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?
        }
        let tmp = tempfile::NamedTempFile::new_in(dir)?.into_temp_path();
        let name = s(&latest["snapshot"]);
        ensure!(
            name.starts_with("snapshots/") && self.get(name, &tmp)?,
            "snapshot is missing"
        );
        ensure!(
            files::digest(&tmp)? == latest["sha256"],
            "snapshot checksum mismatch"
        );
        {
            let c = Connection::open_with_flags(&tmp, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            ensure!(
                scalar::<String>(&c, "PRAGMA integrity_check", [])? == "ok",
                "snapshot failed integrity_check"
            );
            for row in all(
                &c,
                "SELECT storage_key,sha256 FROM attachments WHERE state='ready'",
                [],
            )? {
                let key = s(&row["storage_key"]);
                ensure!(files::safe_key(key), "invalid attachment key");
                let dest = dir.join("blobs/objects").join(key);
                ensure!(
                    self.get(&format!("blobs/{key}"), &dest)?,
                    "missing attachment: {key}"
                );
                ensure!(
                    files::digest(&dest)? == row["sha256"],
                    "attachment checksum mismatch: {key}"
                );
            }
        }
        tmp.persist_noclobber(dir.join("board.db"))?;
        save_base(dir, latest["snapshot"].clone(), Value::Null)?;
        Ok(Some(latest))
    }
    fn check(&self, dir: &Path) -> Result<()> {
        if !dir.join("board.db").exists() {
            return Ok(());
        }
        let base = read_base(dir)?;
        if base.is_null() {
            return Ok(());
        }
        let latest = self.read("LATEST.json")?;
        if !latest.is_null()
            && latest["snapshot"] != base["snapshot"]
            && latest["snapshot"] != base["pending"]
        {
            return Err(Diverged.into());
        }
        Ok(())
    }
}
fn read_base(dir: &Path) -> Result<Value> {
    let path = dir.join("replica-base.json");
    if !path.try_exists()? {
        return Ok(Value::Null);
    }
    Ok(serde_json::from_reader(File::open(path)?)?)
}
fn save_base(dir: &Path, snapshot: Value, pending: Value) -> Result<()> {
    save(
        &dir.join("replica-base.json"),
        &serde_json::to_vec(&json!({"snapshot":snapshot,"pending":pending}))?,
    )
}
pub async fn restore(dir: &Path, url: &str) -> Result<Value> {
    let dir = dir.to_owned();
    let store = Store::new(url)?;
    spawn_blocking(move || {
        store.wait()?;
        store.restore(&dir)?.context("replica has no snapshot")
    })
    .await?
}

#[derive(Clone)]
pub struct State {
    pub(crate) root: PathBuf,
    dir: PathBuf,
    instance: String,
    store: Store,
    interval: Duration,
    status: Arc<Mutex<Value>>,
    stop: watch::Sender<bool>,
    worker: Arc<Mutex<Option<tokio::task::JoinHandle<Result<()>>>>>,
}
impl State {
    pub fn status(&self) -> Value {
        self.status.lock().unwrap().clone()
    }
    pub async fn prepare(dir: &Path, url: &str, interval: f64) -> Result<Self> {
        let interval =
            Duration::try_from_secs_f64(interval).context("invalid snapshot interval")?;
        ensure!(!interval.is_zero(), "snapshot interval must be positive");
        let store = Store::new(url)?;
        let dir = dir.to_owned();
        spawn_blocking(move || {
            store.wait()?;
            store.check(&dir)?;
            if !dir.join("board.db").exists() {
                store.restore(&dir)?;
            }
            let root = match &store {
                Store::Directory(r) => r.clone(),
                #[cfg(feature = "hub")]
                Store::Hub { .. } => dir.join("bucket-cache"),
            };
            let instance = random_hex(6);
            let status = Arc::new(Mutex::new(json!({
                "instance":instance,"last_push_at":null,"last_push_seconds":null,
                "last_snapshot":null,"last_error":null,"pushes":0,"fenced":false
            })));
            Ok(Self {
                root,
                dir,
                instance,
                store,
                interval,
                status,
                stop: watch::channel(false).0,
                worker: Default::default(),
            })
        })
        .await?
    }
    pub(crate) fn is_hub(&self) -> bool {
        !matches!(self.store, Store::Directory(_))
    }
    pub(crate) fn upload(&self, key: &str, src: &Path) -> Result<()> {
        self.store.put(key, src)
    }
    pub(crate) fn remove(&self, key: &str) -> Result<()> {
        self.store.delete(vec![key.into()])
    }
    pub(crate) fn fetch(&self, key: &str, expected: &str) -> Result<()> {
        if !self.is_hub() {
            return Ok(());
        }
        ensure!(
            files::safe_key(key) && key.starts_with("storage/"),
            "invalid storage key"
        );
        let dest = self.root.join(key);
        if dest.exists() && files::digest(&dest)? == expected {
            return Ok(());
        }
        let parent = dest.parent().context("missing parent")?;
        fs::create_dir_all(parent)?;
        let tmp = tempfile::NamedTempFile::new_in(parent)?.into_temp_path();
        ensure!(self.store.get(key, &tmp)?, "storage object unavailable");
        ensure!(
            files::digest(&tmp)? == expected,
            "storage checksum mismatch"
        );
        tmp.persist(dest)?;
        Ok(())
    }
    fn lease(&self, released: bool) -> Result<()> {
        self.store.write("LEASE.json",json!({"instance":self.instance,"released":released,"heartbeat":now(),"snapshot":self.status()["last_snapshot"]}))
    }
    fn owns(&self) -> Result<bool> {
        let lease = self.store.read("LEASE.json")?;
        let owns = lease.is_null() || lease["instance"] == self.instance;
        if !owns {
            self.status.lock().unwrap()["fenced"] = true.into();
        }
        Ok(owns)
    }
    fn push(&self, generation: u64, sent: &mut HashSet<String>) -> Result<()> {
        let start = now();
        ensure!(self.owns()?, "replica belongs to a different instance");
        let scratch = tempfile::tempdir_in(&self.dir)?;
        let db = scratch.path().join("snapshot.db");
        board::backup(&board::connect(&self.dir)?, &db)?;
        let c = Connection::open(&db)?;
        for row in all(
            &c,
            "SELECT storage_key,sha256 FROM attachments WHERE state='ready'",
            [],
        )? {
            let key = s(&row["storage_key"]);
            ensure!(files::safe_key(key), "invalid attachment key");
            if sent.contains(key) {
                continue;
            }
            let file = self.dir.join("blobs/objects").join(key);
            ensure!(
                files::digest(&file)? == row["sha256"],
                "attachment checksum mismatch: {key}"
            );
            self.store.put(&format!("blobs/{key}"), &file)?;
            sent.insert(key.into());
        }
        drop(c);
        let stamp = chrono::Utc::now().format("%Y%m%dT%H%M%S%6f");
        let name = format!("snapshots/{stamp}-{}-{generation}.db", self.instance);
        let manifest = json!({"snapshot":name,"sha256":files::digest(&db)?,"size":db.metadata()?.len(),"created_at":now(),"instance":self.instance,"generation":generation});
        self.store.put(&name, &db)?;
        ensure!(self.owns()?, "replica lease lost during upload");
        save_base(
            &self.dir,
            read_base(&self.dir)?["snapshot"].clone(),
            json!(name),
        )?;
        self.store.write("LATEST.json", manifest)?;
        save_base(&self.dir, json!(name), Value::Null)?;
        {
            let mut status = self.status.lock().unwrap();
            status["last_snapshot"] = json!(name);
            status["last_push_at"] = now().into();
            status["last_push_seconds"] = (now() - start).into();
            status["last_error"] = Value::Null;
            status["pushes"] = (i(&status["pushes"]) + 1).into();
        }
        let mut list = self.store.snapshots()?;
        list.retain(|s| s != &name);
        if list.len() > 4 {
            list.truncate(list.len() - 4);
            self.store.delete(list)?
        }
        Ok(())
    }
    pub(crate) async fn start(&self, rx: watch::Receiver<u64>) -> Result<()> {
        let this = self.clone();
        spawn_blocking(move || {
            this.lease(false)?;
            if let Err(e) = this.store.check(&this.dir) {
                let _ = this.lease(true);
                return Err(e);
            }
            Ok(())
        })
        .await??;
        let mut stop = self.stop.subscribe();
        let state = self.clone();
        let task = tokio::spawn(async move {
            let mut sent = HashSet::new();
            let mut last = None;
            let mut snapshot = std::time::Instant::now();
            let mut beat = snapshot;
            let mut events = vec![(now(), "started")];
            loop {
                let final_push = tokio::select! {_=stop.changed()=>true,_=tokio::time::sleep(state.interval.min(Duration::from_secs(30)))=>false};
                let generation = *rx.borrow();
                let due = final_push || snapshot.elapsed() >= state.interval;
                let push = final_push || due && last != Some(generation);
                if due {
                    snapshot = std::time::Instant::now()
                }
                let heartbeat = beat.elapsed().as_secs() >= 30;
                if !push && !heartbeat {
                    continue;
                }
                if heartbeat {
                    beat = std::time::Instant::now()
                }
                let st = state.clone();
                let (res, cache) = spawn_blocking(move || {
                    let result = (|| -> Result<()> {
                        if truth(&st.status()["fenced"]) {
                            bail!("replication fenced")
                        }
                        if push {
                            st.push(generation, &mut sent)?
                        }
                        if heartbeat
                            && st.is_hub()
                            && !final_push
                            && let Ok(db) = board::connect(&st.dir)
                            && let Err(err) = files::cache::trim(&db, &st.root, 5 << 30)
                        {
                            eprintln!("storage cache eviction: {err}");
                        }
                        if (final_push || heartbeat) && st.owns()? {
                            st.lease(final_push)?
                        }
                        Ok(())
                    })();
                    (result, sent)
                })
                .await?;
                sent = cache;
                if let Err(e) = res {
                    state.status.lock().unwrap()["last_error"] =
                        json!(e.to_string().chars().take(300).collect::<String>());
                    if final_push {
                        return Err(e);
                    }
                } else if push {
                    last = Some(generation)
                }
                if final_push {
                    events.push((now(), "final-push-done"));
                    spawn_blocking(move || {
                        let _ = state.store.write(
                            &format!("events/{}.json", state.instance),
                            json!({"instance":state.instance,"events":events}),
                        );
                    })
                    .await?;
                    return Ok(());
                }
            }
        });
        *self.worker.lock().unwrap() = Some(task);
        Ok(())
    }
    pub async fn stop(&self) -> Result<()> {
        self.stop.send_replace(true);
        let task = self.worker.lock().unwrap().take();
        if let Some(task) = task {
            task.await??
        }
        Ok(())
    }
}
