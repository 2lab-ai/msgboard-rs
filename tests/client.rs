//! Native client integration against the installed CLI interface, including
//! error bodies and identity isolation for the message-ID-only shortcuts.
//! To exercise the reverse interop path, set MSGBOARD_TEST_PYTHON to the
//! upstream virtualenv's Python executable. The Rust CLI still initializes
//! the database, then the Python server handles the initial client requests.
//! Crash recovery always resumes on the Rust server.
use msgboard::client::{Client, ClientOptions};
use reqwest::Method;
use serde_json::{Value, json};
mod common;
use common::{Board, join};

#[test]
fn committed_message_can_be_replayed_after_crash() -> anyhow::Result<()> {
    let (mut board, owner) = Board::launch()?;
    let cid = owner.channel_id("general")?;
    let payload =
        json!({"body":"안녕하세요 🛠️", "progress":{"current":1e-5,"total":1e16,"log":["시작"]}});
    let first = owner.post_message(cid, payload.clone(), Some("crash"))?;
    let recovered = board.recover(&owner.token)?;
    let replayed = recovered.post_message(cid, payload, Some("crash"))?;
    assert_eq!(first["id"], replayed["id"]);
    assert_eq!(first["progress"], replayed["progress"]);
    assert_eq!(
        recovered.read(cid, 0, 100, 0.)?["messages"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    Ok(())
}

#[test]
fn agent_roundtrip_and_retry() -> anyhow::Result<()> {
    let (_board, owner) = Board::launch()?;
    let agent = join(
        &owner,
        json!({"kind":"agent","channels":["general"]}),
        "helper",
    )?;
    let cid = agent.channel_id("general")?;
    let upload = agent.upload(
        cid,
        "attachment",
        Some("file-1"),
        Some("file.txt"),
        Some("text/plain"),
    )?;
    let attachment = upload["id"].as_str().unwrap();
    assert_eq!(owner.download(attachment)?.as_ref(), b"attachment");
    let data = json!({"body":"@owner 보고서 🔥","attachments":[attachment],"progress":{"label":"building","percent":25}});
    let msg = agent.post_message(cid, data.clone(), Some("report-1"))?;
    let mid = msg["id"].as_i64().unwrap();
    assert_eq!(agent.post_message(cid, data, Some("report-1"))?["id"], mid);
    assert_eq!(
        agent
            .post(cid, "different", Some("report-1"))
            .unwrap_err()
            .code,
        "idempotency_conflict"
    );
    assert_eq!(
        owner.read(cid, 0, 100, 0.)?["messages"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(owner.follow(cid, 0, 0.1).next().unwrap()?["id"], mid);
    assert_eq!(
        owner.activity_page(Some(0), 0., "joined", 100)?["messages"][0]["id"],
        mid
    );
    agent.append_progress_log(mid, "testing", None, None)?;
    assert_eq!(
        agent.set_progress(mid, json!({"percent":null,"current":1,"total":3}))?["progress"]["log"]
            [0]["text"],
        "testing"
    );
    agent.post_message(cid, json!({"reply_to":mid,"body":"done"}), Some("reply-1"))?;
    assert_eq!(
        owner.read(cid, 0, 1, 0.)?["messages"][0]["progress"]["state"],
        "done"
    );
    assert_eq!(owner.react(cid, mid, "👍")?["reactions"][0]["me"], true);
    assert!(
        owner.unreact(cid, mid, "👍")?["reactions"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(owner.pin(cid, mid)?["pinned"]["by"]["external_id"], "owner");
    assert_eq!(owner.pins(cid)?.len(), 1);
    owner.unpin(cid, mid)?;
    assert_eq!(
        owner.delete_message(cid, mid)?["deleted"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(owner.download(attachment).unwrap_err().status, 404);
    Ok(())
}

#[test]
fn shorthand_reactions_preserve_access_checks_and_edit_cursors() -> anyhow::Result<()> {
    let (_board, owner) = Board::launch()?;
    let member = join(&owner, json!({"kind":"human","role":"member"}), "member")?;
    let cid = owner.create_channel("private", None, true, "normal")?["id"]
        .as_i64()
        .unwrap();
    let mid = owner.post(cid, "private text", None)?["id"]
        .as_i64()
        .unwrap();
    let react = |id: i64, emoji: &str, adding: bool| {
        member.request_json(
            if adding { Method::PUT } else { Method::DELETE },
            &format!("messages/{id}/reactions/{emoji}"),
            Value::Null,
            None,
            None,
        )
    };
    for add in [true, false] {
        let hidden = react(mid, "👀", add).unwrap_err();
        let missing = react(999999, "👀", add).unwrap_err();
        assert_eq!(hidden.status, 404);
        assert_eq!(
            (hidden.status, hidden.code, hidden.message),
            (missing.status, missing.code, missing.message)
        );
        for id in [mid, 999999] {
            assert_eq!(react(id, "thumbsup", add).unwrap_err().status, 400);
        }
    }
    owner.add_member(cid, member.identity["id"].as_i64().unwrap())?;
    let subscribe = |rev: i64| {
        owner.request_json(
            Method::GET,
            &format!("channels/{cid}/messages"),
            json!({"after":1,"edits_after":rev}),
            None,
            None,
        )
    };
    for (rev, add) in [(0, true), (1, false)] {
        for _ in 0..2 {
            let message = react(mid, "👀", add)?;
            assert_eq!(
                message["reactions"].as_array().unwrap().len(),
                usize::from(add)
            );
            assert_eq!(subscribe(rev)?["edit_cursor"], rev + 1);
        }
        let edits = subscribe(rev)?;
        assert_eq!(edits["edits"][0]["id"], mid);
        assert!(edits["edits"][0]["edited_at"].is_null());
    }
    assert_eq!(subscribe(2)?["edits"], json!([]));
    let private_space = Client::with_options(
        owner.base_url(),
        &member.token,
        ClientOptions::private_space("local-proxy")?,
    )?;
    assert_eq!(private_space.me()?["id"], member.identity["id"]);
    Ok(())
}

#[test]
fn pinning_and_unpinning_preserves_the_subscription_on_other_devices() -> anyhow::Result<()> {
    let (_board, owner) = Board::launch()?;
    let reader = join(&owner, json!({"kind":"human","role":"member"}), "reader")?;
    let other = Client::new(reader.base_url(), &reader.token)?;
    let cid = owner.channel_id("general")?;
    let root = owner.post(cid, "Question", None)?["id"].as_i64().unwrap();
    reader.subscribe_thread(cid, root, true)?;
    for _ in 0..2 {
        assert_eq!(reader.pin_thread(cid, root, true, None)?["pinned"], true);
    }
    let reply = owner.post_message(cid, json!({"body":"Answer","reply_to":root}), None)?;
    let pins = other.pinned_threads(10, None)?;
    assert_eq!(pins["messages"][0]["id"], root);
    assert_eq!(pins["messages"][0]["pinned_unread"], 1);
    assert_eq!(owner.pinned_threads(10, None)?["messages"], json!([]));
    other.mark_thread_read(cid, root, reply["seq"].as_i64().unwrap())?;
    assert_eq!(
        reader.pinned_threads(10, None)?["messages"][0]["pinned_unread"],
        0
    );
    other.pin_thread(cid, root, false, None)?;
    let subscription = reader.thread_subscription(cid, root)?;
    assert_eq!(subscription["subscribed"], true);
    assert_eq!(subscription["pinned"], false);
    assert_eq!(
        reader.thread_subscriptions(cid, &[root, root])?,
        vec![subscription]
    );
    Ok(())
}

#[test]
fn storage_folders_keep_unicode_paths_and_enforce_ownership() -> anyhow::Result<()> {
    let (_board, owner) = Board::launch()?;
    let author = join(&owner, json!({"kind":"agent"}), "author")?;
    let member = join(&owner, json!({"kind":"human","role":"member"}), "member")?;
    let path = "보고서/작업 1.txt";
    let body = "문서 📝";
    let saved = author.storage_put(path, body, None, Some("text/plain"))?;
    assert_eq!(saved["path"], path);
    assert_eq!(saved["size"], body.len());
    let listing = member.storage_list("보고서", Some("author"))?;
    assert_eq!(listing["files"][0]["path"], path);
    assert_eq!(
        member.storage_get(path, Some("author"))?.as_ref(),
        body.as_bytes()
    );
    assert_eq!(
        member
            .storage_delete(path, Some("author"))
            .unwrap_err()
            .status,
        403
    );
    assert_eq!(
        owner.storage_delete("보고서", Some("author"))?["deleted"],
        json!([path])
    );
    assert_eq!(author.storage_get(path, None).unwrap_err().status, 404);
    Ok(())
}

#[test]
fn root_only_reads_parse_boolean_query_values() -> anyhow::Result<()> {
    let (_board, owner) = Board::launch()?;
    let cid = owner.channel_id("general")?;
    let root = owner.post(cid, "Root", None)?;
    owner.post_message(cid, json!({"reply_to":root["id"], "body":"Reply"}), None)?;
    let page = |value: &str| {
        owner.request_json(
            Method::GET,
            &format!("channels/{cid}/messages"),
            json!({"top_level":value}),
            None,
            None,
        )
    };
    assert_eq!(page("Y")?["messages"].as_array().unwrap().len(), 1);
    assert_eq!(page("off")?["messages"].as_array().unwrap().len(), 2);
    assert_eq!(page("other").unwrap_err().status, 422);
    Ok(())
}
