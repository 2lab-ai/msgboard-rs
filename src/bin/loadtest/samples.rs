use super::{Value, json, now};
use std::collections::{BTreeMap, BTreeSet};
type Counts = BTreeMap<String, usize>;

pub(super) fn percentiles(v: &mut [f64]) -> Value {
    if v.is_empty() {
        return json!({});
    }
    v.sort_unstable_by(f64::total_cmp);
    let at = |p: usize| (v[(v.len() * p).div_ceil(100) - 1] * 1000.).round() / 1000.;
    json!({"p50":at(50),"p95":at(95),"p99":at(99),"max":at(100)})
}
#[derive(Default)]
pub struct Samples {
    statuses: Counts,
    errors: Counts,
    operations: Counts,
    latency: Vec<f64>,
    success: Vec<f64>,
    lag: Vec<f64>,
    seq: BTreeMap<i64, BTreeSet<i64>>,
    bytes: usize,
    posted: usize,
    duplicates: usize,
    deliveries: usize,
    pub scheduler: Vec<f64>,
    pub dropped: usize,
    pub ingress: bool,
}
pub struct Response {
    status: u16,
    html: bool,
    bytes: usize,
    body: Value,
}
pub async fn execute(request: reqwest::RequestBuilder) -> reqwest::Result<Response> {
    let resp = request.send().await?;
    let status = resp.status().as_u16();
    let html = resp
        .headers()
        .get("content-type")
        .is_some_and(|v| v.as_bytes().starts_with(b"text/html"));
    let data = resp.bytes().await?;
    Ok(Response {
        status,
        html,
        bytes: data.len(),
        body: serde_json::from_slice(&data).unwrap_or_default(),
    })
}
impl Samples {
    pub fn record(
        &mut self,
        resp: reqwest::Result<Response>,
        elapsed: f64,
        op: &str,
        cid: i64,
        size: usize,
    ) -> Option<i64> {
        self.latency.push(elapsed);
        let r = match resp {
            Ok(r) => r,
            Err(e) => {
                *self.statuses.entry("exception".into()).or_default() += 1;
                let reason = if e.is_timeout() {
                    "timeout"
                } else if e.is_connect() {
                    "connect"
                } else {
                    "request"
                };
                *self.errors.entry(reason.into()).or_default() += 1;
                return None;
            }
        };
        *self.statuses.entry(r.status.to_string()).or_default() += 1;
        self.bytes += r.bytes;
        if !(200..300).contains(&r.status) {
            self.ingress |= r.status == 429 && r.html;
            let code = r.body["error"]["code"].as_str().unwrap_or("http_error");
            *self.errors.entry(code.into()).or_default() += 1;
            return None;
        }
        self.success.push(elapsed);
        *self.operations.entry(op.into()).or_default() += 1;
        if op == "post"
            && r.status == 201
            && let Some(seq) = r.body["seq"].as_i64()
        {
            self.posted += size;
            if !self.seq.entry(cid).or_default().insert(seq) {
                self.duplicates += 1;
            }
        }
        if op == "poll"
            && let Some(items) = r.body["messages"].as_array()
        {
            self.deliveries += items.len();
            let time = now();
            self.lag.extend(
                items
                    .iter()
                    .filter_map(|item| item["created_at"].as_f64())
                    .map(|ts| ((time - ts) * 1000.).max(0.)),
            );
            return r.body["next_cursor"].as_i64();
        }
        None
    }
    pub fn summary(&mut self, seconds: f64) -> Value {
        let gaps: i64 = self
            .seq
            .values()
            .filter_map(|s| Some(s.last()? - s.first()? + 1 - s.len() as i64))
            .sum();
        json!({"duration_seconds":seconds,"requests":self.latency.len(),"successes":self.success.len(),"statuses":self.statuses,"errors":self.errors,
        "successful_requests_per_second":self.success.len() as f64/seconds,"posts_per_second":self.operations.get("post").copied().unwrap_or(0) as f64/seconds,
        "operations":self.operations,"all_latency_ms":percentiles(&mut self.latency),"success_latency_ms":percentiles(&mut self.success),
        "response_mib_per_second":self.bytes as f64/seconds/1048576.,"posted_body_mib":self.posted as f64/1048576.,
        "duplicate_acknowledged_sequences":self.duplicates,"sequence_gaps":gaps,"deliveries":self.deliveries,
        "delivery_lag_ms":percentiles(&mut self.lag),"offered_dropped_by_generator":self.dropped,
        "scheduler_lag_ms":percentiles(&mut self.scheduler),"ingress_limited":self.ingress})
    }
}
#[test]
fn nearest_rank() {
    assert_eq!(percentiles(&mut []), json!({}));
    assert_eq!(
        percentiles(&mut [4., 1., 3., 2.]),
        json!({"p50":2.,"p95":4.,"p99":4.,"max":4.})
    );
}
