//! Transfer a public channel between two running boards.
use anyhow::{Context, Result, ensure};
use clap::Parser;
use reqwest::{
    blocking::{Client, Response},
    header::HeaderValue,
    redirect::Policy,
};
use std::{
    fs::{self, File},
    path::{Path, PathBuf},
    process::ExitCode,
    time::Duration,
};

/// Export a public channel and check a target without modifying it.
/// After reviewing the report, use --apply with the same ZIP to publish the import.
#[derive(Parser)]
#[command(version)]
struct Options {
    /// Source board URL.
    #[arg(long)]
    source: String,
    #[arg(long)]
    source_channel: i64,
    #[arg(long)]
    source_token_file: PathBuf,
    /// Target board URL.
    #[arg(long)]
    target: String,
    #[arg(long)]
    target_channel: i64,
    #[arg(long)]
    target_token_file: PathBuf,
    /// Path for a new ZIP, or an existing reviewed ZIP when using --apply.
    #[arg(long)]
    bundle: PathBuf,
    /// Import the reviewed file. The source board will not be contacted.
    #[arg(long)]
    apply: bool,
    /// Preserve the target document instead of copying the source document.
    #[arg(long)]
    keep_target_doc: bool,
}
fn token(path: &Path) -> Result<HeaderValue> {
    let raw = fs::read_to_string(path).context("cannot read the token file")?;
    ensure!(!raw.trim().is_empty(), "empty token file");
    let mut value = HeaderValue::from_str(raw.trim()).context("invalid token file")?;
    value.set_sensitive(true);
    Ok(value)
}
fn success(response: Response) -> Result<Response> {
    ensure!(
        response.status().is_success(),
        "board returned HTTP {}",
        response.status()
    );
    Ok(response)
}
fn run(args: Options) -> Result<ExitCode> {
    let client = Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(300))
        .build()?;
    if args.apply {
        ensure!(
            args.bundle.is_file(),
            "--apply requires an existing reviewed --bundle file"
        );
    } else {
        ensure!(
            !args.bundle.exists(),
            "refusing to overwrite an existing bundle"
        );
        let url = format!(
            "{}/v1/channels/{}/export",
            args.source.trim_end_matches('/'),
            args.source_channel
        );
        let response = client
            .get(url)
            .header("X-Msgboard-Token", token(&args.source_token_file)?)
            .send()?;
        let mut response = success(response)?;
        let mut temp =
            tempfile::NamedTempFile::new_in(args.bundle.parent().unwrap_or(Path::new(".")))?;
        response.copy_to(temp.as_file_mut())?;
        temp.as_file().sync_all()?;
        temp.persist_noclobber(&args.bundle)
            .context("cannot create bundle")?;
    }
    let url = format!(
        "{}/v1/channels/{}/import",
        args.target.trim_end_matches('/'),
        args.target_channel
    );
    let response = client
        .post(url)
        .query(&[
            ("dry_run", !args.apply),
            ("keep_target_doc", args.keep_target_doc),
        ])
        .header("X-Msgboard-Token", token(&args.target_token_file)?)
        .header("Content-Type", "application/zip")
        .body(File::open(&args.bundle)?)
        .send()?;
    let report: serde_json::Value = success(response)?.json()?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(if report["can_import"] == true {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    })
}
fn main() -> ExitCode {
    match run(Options::parse()) {
        Ok(status) => status,
        Err(e) => {
            eprintln!("transfer-channel: {e:#}");
            ExitCode::FAILURE
        }
    }
}
