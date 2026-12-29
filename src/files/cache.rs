//! Evict only indexed local copies of Hub objects. The cache never owns the
//! original bytes. A pin protects publication, rollback and opening a reader.
use super::*;
use std::time::SystemTime;
static ACTIVE: LazyLock<Mutex<HashMap<PathBuf, usize>>> = LazyLock::new(Default::default);
pub struct Pin(PathBuf);
impl Pin {
    pub(super) fn new(path: PathBuf) -> Self {
        *ACTIVE.lock().unwrap().entry(path.clone()).or_default() += 1;
        Self(path)
    }
}
impl Drop for Pin {
    fn drop(&mut self) {
        let mut active = ACTIVE.lock().unwrap();
        if let Some(count) = active.get_mut(&self.0) {
            *count -= 1;
            if *count == 0 {
                active.remove(&self.0);
            }
        }
    }
}
pub(crate) fn trim(db: &Connection, root: &Path, limit: u64) -> Result<()> {
    let mut objects = Vec::new();
    let mut bytes = 0;
    let mut query = db.prepare("SELECT owner_id,path FROM storage_files")?;
    let rows = query.query_map([], |row| {
        Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
    })?;
    for row in rows {
        let (owner, key) = row?;
        if !safe_key(&key) {
            continue;
        }
        let file = root.join("storage").join(owner.to_string()).join(key);
        if let Ok(meta) = file.symlink_metadata()
            && meta.is_file()
        {
            bytes += meta.len();
            let used = meta
                .accessed()
                .or_else(|_| meta.modified())
                .unwrap_or(SystemTime::UNIX_EPOCH);
            objects.push((used, file, meta.len()));
        }
    }
    if bytes > limit {
        objects.sort_unstable();
        for (_, path, len) in objects {
            if bytes <= limit {
                break;
            }
            let pins = ACTIVE.lock().unwrap();
            if !pins.contains_key(&path) && fs::remove_file(&path).is_ok() {
                bytes -= len;
            }
        }
    }
    Ok(())
}

#[test]
fn pinned_objects_survive_cache_cleanup() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let c = Connection::open_in_memory()?;
    c.execute_batch("CREATE TABLE storage_files(owner_id INTEGER,path TEXT); INSERT INTO storage_files VALUES(1,'x'),(1,'y')")?;
    let root = dir.path().join("storage/1");
    fs::create_dir_all(&root)?;
    for name in ["x", "y", "staging"] {
        fs::write(root.join(name), b"bytes")?;
    }
    let pin = Pin::new(root.join("x"));
    let second = Pin::new(root.join("x"));
    drop(pin);
    trim(&c, dir.path(), 0)?;
    assert!(root.join("x").exists() && !root.join("y").exists());
    drop(second);
    trim(&c, dir.path(), 0)?;
    assert!(!root.join("x").exists() && root.join("staging").exists());
    Ok(())
}
