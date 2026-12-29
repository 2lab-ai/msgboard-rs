//! Public API regression tests. Use a real SQLite connection only to seed
//! historical records with deterministic timestamps or populate a large channel.
mod common;
use common::{Board, join};
use rand::{Rng, SeedableRng};
use rusqlite::params;
use serde_json::json;
use std::time::{Duration, Instant};

#[test]
fn prefix_search_drives_from_fts_in_a_large_channel() -> anyhow::Result<()> {
    let (board, owner) = Board::launch()?;
    let agent = join(&owner, json!({"kind":"agent"}), "helper")?;
    let cid = owner.create_channel("big", None, false, "normal")?["id"]
        .as_i64()
        .unwrap();
    let pid = owner.me()?["id"].as_i64().unwrap();
    let mut db = msgboard::board::connect(board.dir.path())?;
    let mut rng = rand::rngs::StdRng::seed_from_u64(7);
    let vocab = (0..3000)
        .map(|i| format!("w{i}"))
        .chain(
            "you put on the right call sleep well nurse night"
                .split_whitespace()
                .map(String::from),
        )
        .collect::<Vec<_>>();
    let tx = db.transaction()?;
    {
        let mut insert=tx.prepare("INSERT INTO messages(channel_id,seq,sender_id,body,request_id,payload_hash,created_at) VALUES(?,?,?,?,?,'',?)")?;
        for n in 1..=8000 {
            let body = (0..40)
                .map(|_| vocab[rng.gen_range(0..vocab.len())].as_str())
                .collect::<Vec<_>>()
                .join(" ");
            insert.execute(params![
                cid,
                n,
                pid,
                body,
                format!("seed-{n}"),
                1728000000. + n as f64
            ])?;
        }
    }
    tx.execute("UPDATE channels SET next_seq=8001 WHERE id=?", [cid])?;
    tx.commit()?;
    let started = Instant::now();
    for q in ["you put on", "the right call sleep", "w1 w2 w3", "zebra on"] {
        let result = agent.search_with(&format!("{q} in:#big"), json!({"sort":"relevance"}))?;
        if q == "w1 w2 w3" {
            assert!(result["total"].as_u64().unwrap() > 0)
        }
        if q == "zebra on" {
            assert_eq!(result["total"], 0)
        }
    }
    let elapsed = started.elapsed();
    eprintln!("Four scoped searches over 8000 messages took {elapsed:?}");
    assert!(elapsed < Duration::from_secs(3));
    Ok(())
}

#[test]
fn analytics_ranges_unicode_and_first_response() -> anyhow::Result<()> {
    let (board, owner) = Board::launch()?;
    let bot = join(&owner, json!({"kind":"agent"}), "helper")?;
    let cid = owner.channel_id("general")?;
    let text = "@helper café! Don't stop.\n**two_words** 中文 🙂";
    let root = owner.post(cid, text, None)?;
    let reply = bot.post_message(cid, json!({"body":"One\n2","reply_to":root["id"]}), None)?;
    let last = owner.post(cid, "@helper unanswered", None)?;
    let db = msgboard::board::connect(board.dir.path())?;
    let start = 1_728_000_000.;
    for (row, offset) in [(&root, 100.), (&reply, 160.), (&last, 300.)] {
        db.execute(
            "UPDATE messages SET created_at=? WHERE id=?",
            params![start + offset, row["id"].as_i64()],
        )?;
    }
    let report = owner.analytics(7, Some(start + 100.), Some(start + 300.), 10)?;
    assert_eq!(report["message_stats"]["words"], 8);
    assert_eq!(
        report["message_stats"]["characters"],
        text.chars().count() + 5
    );
    assert_eq!(report["totals"]["messages_window"], 2);
    assert_eq!(report["response_times"]["requests"], 1);
    assert_eq!(report["response_times"]["answered"], 1);
    assert_eq!(report["response_times"]["median_seconds"], 60.);
    let report = owner.analytics(7, Some(start), Some(start + 301.), 10)?;
    assert_eq!(report["response_times"]["unanswered"], 1);
    Ok(())
}
