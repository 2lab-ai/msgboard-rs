//! Dispatch check for the pinned upstream OpenAPI contract. This catches a
//! missing verb or route separately from the behavioral tests in other files.
mod common;
use anyhow::{Context, Result};
use reqwest::{Method, blocking::Client};
use serde_json::{Value, json};
use std::time::Duration;

#[test]
fn every_documented_operation_reaches_a_handler() -> Result<()> {
    let (_board, owner) = common::Board::launch()?;
    let http = Client::builder()
        .timeout(Duration::from_secs(10))
        .no_proxy()
        .build()?;
    let url = owner.base_url();
    let schema: Value = http
        .get(format!("{url}/v1/openapi.json"))
        .send()?
        .error_for_status()?
        .json()?;
    assert_eq!(
        schema,
        serde_json::from_str::<Value>(include_str!("../assets/openapi.json"))?
    );
    let mut failures = Vec::new();
    let mut count = 0;
    for (template, verbs) in schema["paths"].as_object().context("missing paths")? {
        // Nonexistent numeric identifiers avoid changing the operator's permissions.
        let path = template
            .split('/')
            .map(|p| match p {
                "{handle}" => "owner",
                "{path}" => "probe.txt",
                "{emoji}" => "OK",
                p if p.starts_with('{') => "99999991",
                other => other,
            })
            .collect::<Vec<_>>()
            .join("/");
        for verb in verbs.as_object().context("verb")?.keys() {
            let method = Method::from_bytes(verb.to_ascii_uppercase().as_bytes())?;
            let mut req = http
                .request(method.clone(), format!("{url}{path}"))
                .bearer_auth(&owner.token);
            if !matches!(method, Method::GET | Method::HEAD) {
                req = req.json(&json!({}));
            }
            let res = req.send()?;
            let status = res.status();
            let data = res.bytes()?;
            let error = serde_json::from_slice::<Value>(&data).unwrap_or_default();
            if status.is_server_error()
                || status == 405
                || (status == 404 && error["error"]["message"] == "not found")
            {
                failures.push(format!("{method} {template} ({status})"));
            }
            count += 1;
        }
    }
    assert_eq!(count, 111);
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}
