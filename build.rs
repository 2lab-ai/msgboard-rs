//! Package only the sources and assets required for rebuilding this revision on a Space.
//! Never enumerate the operator's working directory at deployment time.
use std::{
    env, fs, io,
    path::{Path, PathBuf},
};

fn collect(root: &Path, dir: &Path, files: &mut Vec<String>) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let kind = entry.file_type()?;
        if kind.is_dir() {
            collect(root, &path, files)?;
            continue;
        }
        if !kind.is_file() {
            continue;
        }
        if matches!(path.extension().and_then(|ext| ext.to_str()), Some("rs")) {
            let rel = path.strip_prefix(root).expect("package path");
            files.push(rel.to_string_lossy().replace('\\', "/"));
        }
    }
    Ok(())
}

fn main() -> io::Result<()> {
    let root = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let mut files = Vec::new();
    for name in ["src", "assets", "space"] {
        let dir = root.join(name);
        if !dir.symlink_metadata()?.is_dir() {
            return Err(io::Error::other("invalid package source directory"));
        }
    }
    println!("cargo:rerun-if-changed=src");
    collect(&root, &root.join("src"), &mut files)?;
    for name in [
        "Cargo.toml",
        "Cargo.lock",
        "LICENSE",
        "NOTICE",
        "build.rs",
        "assets/192.png",
        "assets/512.png",
        "assets/dashboard.html",
        "assets/fonts/OFL-Geist.txt",
        "assets/fonts/OFL-Newsreader.txt",
        "assets/fonts/geist-latin-ext.woff2",
        "assets/fonts/geist-latin.woff2",
        "assets/fonts/newsreader-latin-ext.woff2",
        "assets/fonts/newsreader-latin.woff2",
        "assets/guide.md",
        "assets/openapi.json",
        "assets/schema.sql",
        "assets/visible.sql",
        "space/Dockerfile",
        "space/README.md",
        "space/embed.html",
        "space/page.html",
    ] {
        println!("cargo:rerun-if-changed={name}");
        if !root.join(name).symlink_metadata()?.is_file() {
            return Err(io::Error::other("invalid package asset"));
        }
        files.push(name.to_owned());
    }
    files.sort();
    let mut source = String::from("&[\n");
    for name in files {
        source.push_str(&format!(
            "  ({name:?}, include_bytes!({:?}) as &[u8]),\n",
            root.join(&name)
        ));
    }
    source.push_str("]\n");
    fs::write(
        PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("space_files.rs"),
        source,
    )
}
