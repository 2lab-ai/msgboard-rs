//! Scenario order and boundary probes for the HTTP benchmark suites.
use anyhow::{Context, Result, bail, ensure};
use reqwest::{Client, header::HeaderMap};
use serde_json::{Value, json};
use uuid::Uuid;

/// Return only explicit worker options, leaving defaults and clamping to the
/// worker. Seeding belongs immediately before the first read at each volume.
pub fn scenarios(config: &Value) -> Result<Vec<Value>> {
    let mut plan = Vec::new();
    let duration = config["duration"].as_f64().unwrap_or(10.).min(30.);
    match config["suite"].as_str() {
        Some("smoke") => {
            plan.push(json!({"name":"smoke","concurrency":2,"duration":2}));
        }
        Some("matrix") => {
            for n in [1, 8, 32, 128, 512] {
                plan.push(json!({
                    "name":format!("writers_{n}"), "concurrency":n, "duration":duration
                }));
            }
            for size in [256, 4096, 16384, 65536] {
                plan.push(json!({
                    "name":format!("payload_{size}"), "size":size, "duration":duration
                }));
            }
            plan.push(json!({
                "name":"distributed_32_channels","channel_count":32,"duration":duration
            }));
            for pct in [10, 50] {
                plan.push(json!({
                    "name":format!("mixed_{pct}pct_posts"), "write_fraction":pct as f64 / 100.,
                    "read_limit":10, "channel_count":32, "duration":duration
                }));
            }
        }
        Some("rate") => {
            let defaults = json!([100, 200, 400, 800]);
            let rates = config.get("rates").unwrap_or(&defaults);
            for rate in rates.as_array().context("rates must be an array")? {
                ensure!(rate.is_number(), "rates must contain numbers");
                plan.push(json!({
                    "name":format!("offered_{rate}_posts_s"), "rate":rate,
                    "concurrency":512, "size":2048, "duration":duration
                }));
            }
        }
        Some("fanout") => {
            let defaults = json!([10, 100, 500, 1000]);
            let counts = config.get("readers").unwrap_or(&defaults);
            for n in counts.as_array().context("readers must be an array")? {
                ensure!(n.is_number(), "readers must contain numbers");
                plan.push(json!({
                    "name":format!("fanout_{n}_shared"), "readers":n,
                    "rate":20, "concurrency":128, "duration":duration
                }));
            }
            plan.push(json!({
                "name":"fanout_1000_partitioned","readers":1000,"channel_count":32,
                "rate":20,"concurrency":128,"duration":duration
            }));
        }
        Some("volume") => {
            for target in [1_000, 100_000, 1_000_000] {
                for (label, cursor) in
                    [("start", 0), ("middle", target / 2), ("tail", target - 100)]
                {
                    let mut scenario = json!({
                        "name":format!("history_{target}_{label}"), "concurrency":16,
                        "after":cursor,"write_fraction":0,"read_limit":100,"duration":duration
                    });
                    if cursor == 0 {
                        scenario["seed_target"] = json!(target);
                    }
                    plan.push(scenario);
                }
                plan.push(json!({
                    "name":format!("write_at_{target}"),"size":2048,"duration":duration
                }));
            }
        }
        Some("limits") => {
            plan.push(json!({
                "name":"open_poll_limit_2100","readers":2100,"duration":15,"poll_capacity":true
            }));
            plan.push(json!({
                "name":"burst_1500_connections","concurrency":1500,"duration":30,"total_requests":6000
            }));
        }
        Some("scenario") => {
            if let Some(cases) = config.get("scenarios") {
                for case in cases.as_array().context("scenarios must be an array")? {
                    ensure!(case["name"].is_string(), "each scenario needs a name");
                    ensure!(
                        case.get("seed_target").is_none(),
                        "seed_target is reserved for volume tests"
                    );
                    plan.push(case.clone());
                }
            }
        }
        _ => bail!("unknown benchmark suite"),
    }
    Ok(plan)
}

/// Record unsuccessful HTTP responses as well. The size, page, and changed
/// idempotency payload probes intentionally exercise the server's error paths.
pub async fn boundaries(http: &Client, url: &str, headers: HeaderMap, cid: i64) -> Result<Value> {
    let messages = format!("{}/v1/channels/{cid}/messages", url.trim_end_matches('/'));
    let mut checks = Vec::with_capacity(7);
    for size in [65536, 65537] {
        let resp = http
            .post(&messages)
            .headers(headers.clone())
            .header("Idempotency-Key", Uuid::new_v4().simple().to_string())
            .json(&json!({"body":"a".repeat(size)}))
            .send()
            .await?;
        checks.push(json!({"check":"body_size","bytes":size,"status":resp.status().as_u16()}));
        resp.bytes().await?;
    }
    for limit in [500, 501] {
        let resp = http
            .get(&messages)
            .headers(headers.clone())
            .query(&[("limit", limit)])
            .send()
            .await?;
        checks.push(json!({"check":"page_limit","limit":limit,"status":resp.status().as_u16()}));
        resp.bytes().await?;
    }
    let request_id = Uuid::new_v4().simple().to_string();
    for text in ["deduplication", "deduplication", "changed"] {
        let resp = http
            .post(&messages)
            .headers(headers.clone())
            .header("Idempotency-Key", &request_id)
            .json(&json!({"body":text}))
            .send()
            .await?;
        let status = resp.status().as_u16();
        let response: Value = resp.json().await?;
        checks
            .push(json!({"check":"idempotency","body":text,"status":status,"seq":response["seq"]}));
    }
    Ok(Value::Array(checks))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn plans_cover_all_suites_and_preserve_overrides() -> Result<()> {
        for (name, count) in [
            ("smoke", 1),
            ("matrix", 12),
            ("rate", 4),
            ("fanout", 5),
            ("volume", 12),
            ("limits", 2),
            ("scenario", 0),
        ] {
            assert_eq!(scenarios(&json!({"suite":name}))?.len(), count);
        }
        let rate = scenarios(&json!({"suite":"rate","rates":[1,3],"duration":90}))?;
        assert_eq!(rate.len(), 2);
        assert_eq!(rate[1]["name"], "offered_3_posts_s");
        assert_eq!(rate[1]["duration"], 30.);
        let custom = json!({"suite":"scenario","scenarios":[{"name":"first","duration":42}]});
        assert_eq!(
            scenarios(&custom)?,
            custom["scenarios"].as_array().unwrap().clone()
        );
        Ok(())
    }
    #[test]
    fn volume_seeds_before_first_history_read_only() -> Result<()> {
        let plan = scenarios(&json!({"suite":"volume"}))?;
        for (cases, n) in plan.as_chunks::<4>().0.iter().zip([1000, 100000, 1000000]) {
            assert_eq!(cases[0]["seed_target"], n);
            assert!(cases[1..].iter().all(|c| c.get("seed_target").is_none()));
            assert_eq!(cases[0]["after"], 0);
            assert_eq!(cases[1]["after"], n / 2);
            assert_eq!(cases[2]["after"], n - 100);
            assert_eq!(cases[3]["name"], format!("write_at_{n}"));
        }
        Ok(())
    }
}
