//! Byte-oriented probes for attachment and Unicode limits.
use super::{Args, Target, now, samples, save};
use anyhow::{Context, Result};
use bytes::Bytes;
use futures_util::{future::join_all, stream};
use rand::RngCore;
use reqwest::{Method, header};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, time::Duration};
use tokio::time::{Instant, sleep};
use uuid::Uuid;

async fn channel(target: &Target, prefix: &str) -> Result<i64> {
    let name = format!("{prefix}-{}", &Uuid::new_v4().simple().to_string()[..10]);
    target.post("/v1/channels", json!({"name":name})).await?["id"]
        .as_i64()
        .context("missing channel ID")
}

pub(super) async fn unicode(target: &Target, args: &Args) -> Result<()> {
    let cid = channel(target, "unicode").await?;
    let endpoint = format!("/v1/channels/{cid}/messages");
    let text = "🌍".repeat(16384);
    let payload = Bytes::from(serde_json::to_vec(&json!({"body":text}))?);
    let mut statuses = Vec::with_capacity(100);
    for _ in 0..100 {
        let response = target
            .request(Method::POST, &endpoint, &target.admin)
            .header(header::CONTENT_TYPE, "application/json")
            .header("Idempotency-Key", Uuid::new_v4().simple().to_string())
            .timeout(Duration::from_secs(60))
            .body(payload.clone())
            .send()
            .await?;
        statuses.push(response.status().as_u16());
        response.bytes().await?;
    }
    let response = target
        .request(Method::GET, &endpoint, &target.admin)
        .query(&[("limit", 500)])
        .header(header::ACCEPT_ENCODING, "identity")
        .timeout(Duration::from_secs(60))
        .send()
        .await?;
    let status = response.status().as_u16();
    let content = response.bytes().await?;
    let count = serde_json::from_slice::<Value>(&content)?["messages"]
        .as_array()
        .context("missing page of messages")?
        .len();
    let mut result = json!({"time":now(),"body_utf8_bytes":text.len(),"body_codepoints":text.chars().count(),
        "read_status":status,"returned_messages":count,"response_bytes":content.len(),"configured_max_page_bytes":4194304});
    println!("{result}");
    result["post_statuses"] = json!(statuses);
    save(&args.output, &result)
}

async fn upload(target: &Target, cid: i64, size: usize, slow: bool) -> Result<Value> {
    let mut bytes = vec![0_u8; 65536];
    rand::thread_rng().fill_bytes(&mut bytes);
    let source = Bytes::from(bytes);
    let parts = stream::unfold((size, source.clone()), move |(left, chunk)| async move {
        if left == 0 {
            return None;
        }
        let n = left.min(chunk.len());
        if left == size && size > 50 * 1024 * 1024 {
            // Let the server reject the declared length before a large body
            // fills the socket and obscures the response with a broken pipe.
            sleep(Duration::from_millis(150)).await;
        }
        if slow {
            sleep(Duration::from_millis(20)).await;
        }
        Some((Ok::<_, std::io::Error>(chunk.slice(..n)), (left - n, chunk)))
    });
    let path = format!("/v1/channels/{cid}/attachments/{}", Uuid::new_v4().simple());
    let start = Instant::now();
    let response = target
        .request(Method::PUT, &path, &target.admin)
        .header(header::CONTENT_LENGTH, size)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(reqwest::Body::wrap_stream(parts))
        .timeout(Duration::from_secs(120))
        .send()
        .await?;
    let status = response.status().as_u16();
    let data = response.json::<Value>().await?;
    let mut outcome = json!({"status":status,"duration_seconds":start.elapsed().as_secs_f64()});
    if !matches!(status, 200 | 201) {
        outcome["error"] = data;
        return Ok(outcome);
    }
    let mut expected = Sha256::new();
    for i in (0..size).step_by(source.len()) {
        expected.update(&source[..source.len().min(size - i)]);
    }
    outcome["upload_checksum_valid"] =
        json!(data["sha256"] == format!("{:x}", expected.finalize()));
    let id = data["id"].as_str().context("missing attachment id")?;
    outcome["attachment_id"] = json!(id);
    let mut resp = target
        .request(Method::GET, &format!("/v1/attachments/{id}"), &target.admin)
        .timeout(Duration::from_secs(120))
        .send()
        .await?;
    let mut received = Sha256::new();
    while let Some(chunk) = resp.chunk().await? {
        received.update(chunk);
    }
    outcome["download_checksum_valid"] =
        json!(data["sha256"] == format!("{:x}", received.finalize()));
    Ok(outcome)
}

pub(super) async fn attachments(target: &Target, args: &Args) -> Result<()> {
    let mut result = json!({"transport":if args.hf_auth{"external_https"}else{"loopback_shared_cpu"},
        "started_at":now(),"scenarios":[]});
    let cid = channel(target, "attachments").await?;
    const MIB: usize = 1024 * 1024;
    for (size, concurrency, slow) in [
        (MIB, 1, false),
        (10 * MIB, 1, false),
        (50 * MIB, 1, false),
        (50 * MIB + 1, 1, false),
        (MIB, 8, true),
    ] {
        let start = Instant::now();
        let uploads = join_all((0..concurrency).map(|_| upload(target, cid, size, slow))).await;
        let mut statuses = BTreeMap::<String, usize>::new();
        let mut durations = vec![];
        let mut outcomes = vec![];
        for value in uploads {
            let outcome = value.unwrap_or_else(|_| json!({"exception":"transport"}));
            let status = outcome["status"]
                .as_u64()
                .map(|s| s.to_string())
                .unwrap_or_else(|| "exception".to_owned());
            *statuses.entry(status).or_default() += 1;
            if let Some(n) = outcome["duration_seconds"].as_f64() {
                durations.push(n * 1000.);
            }
            outcomes.push(outcome);
        }
        let mut record = json!({"size_bytes":size,"concurrency":concurrency,"slow_stream":slow,
            "duration_seconds":start.elapsed().as_secs_f64(),"statuses":statuses,
            "upload_latency_ms":samples::percentiles(&mut durations)});
        println!("{record}");
        record["outcomes"] = json!(outcomes);
        result["scenarios"].as_array_mut().unwrap().push(record);
        save(&args.output, &result)?;
    }
    Ok(())
}
