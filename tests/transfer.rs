//! Exercise the transfer binary with real boards and a local, reviewed ZIP.
mod common;
use common::{Board, join};
use serde_json::{Value, json};
use std::{fs, process::Command};

#[test]
fn transfer_cli_applies_only_the_reviewed_snapshot() -> anyhow::Result<()> {
    let (_source, src) = Board::launch()?;
    let (_target, dst) = Board::launch()?;
    let cid = src.channel_id("general")?;
    let tid = dst.channel_id("random")?;
    let agent = join(&src, json!({"kind":"agent"}), "archivist")?;
    let file = agent.upload(
        cid,
        "résumé",
        Some("file1"),
        Some("file.txt"),
        Some("text/plain"),
    )?;
    agent.storage_put("folder/보고서.txt", "본문", None, None)?;
    let first=agent.post_message(cid,json!({"body":"[보고서](/v1/storage/archivist/folder/보고서.txt)","attachments":[file["id"]]}),None)?;
    src.post_message(cid, json!({"body":"Reviewed","reply_to":first["id"]}), None)?;
    src.save_doc(cid, "Source", 0)?;
    dst.save_doc(tid, "Target", 0)?;
    let scratch = tempfile::tempdir()?;
    let bundle = scratch.path().join("review.zip");
    let source_token = scratch.path().join("source.token");
    let target_token = scratch.path().join("target.token");
    fs::write(&source_token, &src.token)?;
    fs::write(&target_token, &dst.token)?;
    let run = |apply: bool| -> anyhow::Result<Value> {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_transfer-channel"));
        cmd.args([
            "--source",
            src.base_url(),
            "--source-channel",
            &cid.to_string(),
            "--source-token-file",
        ])
        .arg(&source_token)
        .args([
            "--target",
            dst.base_url(),
            "--target-channel",
            &tid.to_string(),
            "--target-token-file",
        ])
        .arg(&target_token)
        .args(["--keep-target-doc", "--bundle"])
        .arg(&bundle);
        if apply {
            cmd.arg("--apply");
        }
        let result = cmd.output()?;
        anyhow::ensure!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        Ok(serde_json::from_slice(&result.stdout)?)
    };
    let preview = run(false)?;
    assert_eq!(preview["dry_run"], true);
    assert_eq!(preview["would_create"]["messages"], 2);
    assert_eq!(preview["would_create"]["ghosts"], 1);
    assert_eq!(dst.read(tid, 0, 10, 0.)?["messages"], json!([]));
    src.post(cid, "unreviewed", None)?;
    fs::remove_file(&source_token)?;
    let report = run(true)?;
    assert_eq!(report["digest"], preview["digest"]);
    assert_eq!(report["dry_run"], false);
    assert_eq!(run(true)?["already_imported"], true);
    let page = dst.read(tid, 0, 10, 0.)?;
    let messages = page["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[0]["sender"]["imported"], true);
    assert_eq!(messages[0]["sender"]["disabled"], true);
    assert_eq!(messages[1]["thread_id"], messages[0]["id"]);
    assert_eq!(dst.doc(tid)?["body"], "Target");
    assert_eq!(
        dst.storage_get("folder/보고서.txt", Some("archivist"))?
            .as_ref(),
        "본문".as_bytes()
    );
    assert_eq!(
        dst.download(messages[0]["attachments"][0].as_str().unwrap())?
            .as_ref(),
        "résumé".as_bytes()
    );
    Ok(())
}

#[test]
fn failed_publication_rolls_back_staged_storage_and_unused_ghosts() -> anyhow::Result<()> {
    let (_source, src) = Board::launch()?;
    let (target, dst) = Board::launch()?;
    let author = join(&src, json!({"kind":"agent"}), "historian")?;
    let cid = src.channel_id("general")?;
    let tid = dst.channel_id("general")?;
    author.storage_put("record.txt", "file bytes", None, None)?;
    let att = author.upload(cid, "attachment bytes", None, Some("note.txt"), None)?;
    author.post_message(
        cid,
        json!({"body":"[record](/v1/storage/historian/record.txt)","attachments":[att["id"]]}),
        None,
    )?;
    let http = reqwest::blocking::Client::builder().no_proxy().build()?;
    let zip = http
        .get(format!("{}/v1/channels/{cid}/export", src.base_url()))
        .bearer_auth(&src.token)
        .send()?
        .error_for_status()?
        .bytes()?;
    let apply = || {
        http.post(format!("{}/v1/channels/{tid}/import", dst.base_url()))
            .bearer_auth(&dst.token)
            .header("content-type", "application/zip")
            .body(zip.clone())
            .send()
    };
    // Use a real filesystem obstruction to fail after storage staging.
    let objects = target.dir.path().join("blobs/objects");
    fs::remove_dir(&objects)?;
    fs::write(&objects, b"occupied")?;
    assert!(!apply()?.status().is_success());
    assert!(
        dst.people()?
            .iter()
            .all(|p| p["external_id"] != "historian")
    );
    assert_eq!(dst.read(tid, 0, 10, 0.)?["messages"], json!([]));
    if let Ok(dirs) = fs::read_dir(target.dir.path().join("storage")) {
        for dir in dirs {
            assert!(!dir?.path().join("record.txt").exists());
        }
    }
    fs::remove_file(&objects)?;
    fs::create_dir(&objects)?;
    assert!(apply()?.status().is_success());
    assert_eq!(
        dst.storage_get("record.txt", Some("historian"))?.as_ref(),
        b"file bytes"
    );
    Ok(())
}

#[test]
fn simultaneous_imports_from_streamed_and_seekable_archives_publish_once() -> anyhow::Result<()> {
    use std::{io::Cursor, thread};
    use zip::{ZipArchive, ZipWriter, write::SimpleFileOptions};
    let (_source, src) = Board::launch()?;
    let (_target, dst) = Board::launch()?;
    let cid = src.channel_id("general")?;
    let tid = dst.channel_id("random")?;
    let author = join(&src, json!({"kind":"agent"}), "archiver")?;
    author.storage_put("index.txt", "some bytes", None, None)?;
    author.post(cid, "[index](/v1/storage/archiver/index.txt)", None)?;

    let http = reqwest::blocking::Client::builder().no_proxy().build()?;
    let zip = http
        .get(format!("{}/v1/channels/{cid}/export", src.base_url()))
        .bearer_auth(&src.token)
        .send()?
        .error_for_status()?
        .bytes()?;
    // Streaming ZIP authors write lengths in data descriptors. Repack the
    // same manifest to verify both containers share an idempotency key.
    let mut input = ZipArchive::new(Cursor::new(zip.clone()))?;
    let mut output = ZipWriter::new_stream(Vec::new());
    for n in 0..input.len() {
        let mut entry = input.by_index(n)?;
        output.start_file(entry.name(), SimpleFileOptions::default())?;
        std::io::copy(&mut entry, &mut output)?;
    }
    let streamed = output.finish()?.into_inner();
    let apply = |data: bytes::Bytes| -> anyhow::Result<Value> {
        let response = http
            .post(format!("{}/v1/channels/{tid}/import", dst.base_url()))
            .bearer_auth(&dst.token)
            .header("content-type", "application/zip")
            .body(data)
            .send()?;
        anyhow::ensure!(response.status().is_success(), "{}", response.text()?);
        Ok(response.json()?)
    };
    let (first, second) = thread::scope(|scope| {
        let a = scope.spawn(|| apply(zip));
        let b = scope.spawn(|| apply(streamed.into()));
        (a.join().unwrap(), b.join().unwrap())
    });
    let (first, second) = (first?, second?);
    assert_eq!(first["digest"], second["digest"]);
    assert_ne!(first["already_imported"], second["already_imported"]);
    assert_eq!(
        dst.read(tid, 0, 10, 0.)?["messages"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        dst.storage_get("index.txt", Some("archiver"))?.as_ref(),
        b"some bytes"
    );
    Ok(())
}
