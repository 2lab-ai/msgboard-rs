//! Blocking Rust SDK for native and Python msgboard servers.
//!
//! Create and use the client outside async runtimes. In Tokio, move the whole
//! blocking operation into `tokio::task::spawn_blocking`. Clones share the
//! connection pool. Dropping the last client closes it.
//!
//! `MSGBOARD_URL` and `MSGBOARD_TOKEN` select the server and identity. With
//! `MSGBOARD_HF_TOKEN`, the Hub token goes in `Authorization` and the board
//! credential goes in `X-Msgboard-Token`. Redirects are disabled by default.
//!
//! ```no_run
//! use msgboard::client::{BoardError, Client};
//! use serde_json::json;
//! fn main() -> Result<(), BoardError> {
//!     let board = Client::from_env()?;
//!     let cid = board.channel_id("general")?;
//!     let post = board.post(cid, "Building", Some("build-42"))?;
//!     let mid = post["id"].as_i64().unwrap();
//!     board.set_progress(mid, json!({"percent":50}))?;
//!     board.post_message(cid, json!({"reply_to":mid,"body":"Done"}), Some("build-42-done"))?;
//!     for message in board.follow_activity(None, "joined", 25.) {
//!         println!("{}", message?["body"]);
//!     }
//!     Ok(())
//! }
//! ```
//!
//! Pass structured JSON directly for variable sets of fields, e.g.
//! `board.create_invite(json!({"kind":"agent","channels":["general"]}))`.
//! Keep the request ID outside the operation when retries must survive restarts.
use crate::core::sha256;
use bytes::Bytes;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use reqwest::{
    Method,
    blocking::{Client as Http, RequestBuilder, Response},
    header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue, RETRY_AFTER},
};
use serde_json::{Value, json};
use std::{
    env, fmt,
    path::Path,
    time::{Duration, Instant},
};
use uuid::Uuid;

#[derive(Debug)]
pub struct BoardError {
    /// HTTP status. Zero indicates an error before getting a valid response.
    pub status: u16,
    /// Machine-readable API code, or a local error such as `transport`.
    pub code: String,
    pub message: String,
}
pub type Result<T> = std::result::Result<T, BoardError>;

impl BoardError {
    fn new(status: u16, code: &str, message: impl Into<String>) -> Self {
        Self {
            status,
            code: code.to_owned(),
            message: message.into(),
        }
    }
    fn local(message: impl Into<String>) -> Self {
        Self::new(0, "invalid_request", message)
    }
    fn response(response: Response) -> Self {
        let status = response.status().as_u16();
        let text = response.text().unwrap_or_default();
        if let Ok(body) = serde_json::from_str::<Value>(&text)
            && let (Some(code), Some(message)) = (
                body["error"]["code"].as_str(),
                body["error"]["message"].as_str(),
            )
        {
            return Self::new(status, code, message);
        }
        Self::new(
            status,
            "http_error",
            text.chars().take(200).collect::<String>(),
        )
    }
    fn missing(field: &str) -> Self {
        Self::new(0, "invalid_response", format!("missing or invalid {field}"))
    }
}

impl fmt::Display for BoardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}: {}", self.status, self.code, self.message)
    }
}
impl std::error::Error for BoardError {}
impl From<reqwest::Error> for BoardError {
    fn from(e: reqwest::Error) -> Self {
        Self::new(
            e.status().map_or(0, |s| s.as_u16()),
            if e.is_decode() {
                "invalid_response"
            } else {
                "transport"
            },
            e.without_url().to_string(),
        )
    }
}

#[derive(Clone)]
pub struct ClientOptions {
    pub timeout: Duration,
    pub max_retries: u32,
    pub backoff: Duration,
    pub headers: HeaderMap,
    /// Send the token directly in this header instead of using a Bearer token.
    pub token_header: Option<HeaderName>,
    /// Optional custom transport. Disable redirects when supplying custom credentials.
    pub http: Option<Http>,
}
impl Default for ClientOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(10),
            max_retries: 5,
            backoff: Duration::from_millis(250),
            headers: HeaderMap::new(),
            token_header: None,
            http: None,
        }
    }
}

impl ClientOptions {
    pub fn private_space(hf_token: &str) -> Result<Self> {
        let mut options = Self {
            token_header: Some(HeaderName::from_static("x-msgboard-token")),
            ..Self::default()
        };
        options
            .headers
            .insert(AUTHORIZATION, secret(&format!("Bearer {hf_token}"))?);
        Ok(options)
    }
}

fn secret(s: &str) -> Result<HeaderValue> {
    let mut value =
        HeaderValue::from_str(s).map_err(|_| BoardError::local("invalid header credential"))?;
    value.set_sensitive(true);
    Ok(value)
}
fn segment(s: &str) -> String {
    utf8_percent_encode(s, NON_ALPHANUMERIC).to_string()
}
fn uid() -> String {
    Uuid::new_v4().simple().to_string()
}
fn list(mut data: Value, key: &str) -> Result<Vec<Value>> {
    data.get_mut(key)
        .and_then(Value::as_array_mut)
        .map(std::mem::take)
        .ok_or_else(|| BoardError::missing(key))
}
fn integer(data: &Value, key: &str) -> Result<i64> {
    data[key].as_i64().ok_or_else(|| BoardError::missing(key))
}
fn string(data: &Value, key: &str) -> Result<String> {
    data[key]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| BoardError::missing(key))
}
fn csv(ids: &[i64]) -> String {
    ids.iter().map(i64::to_string).collect::<Vec<_>>().join(",")
}
fn switch(on: bool) -> Method {
    if on { Method::PUT } else { Method::DELETE }
}

#[derive(Clone)]
pub struct Client {
    base_url: String,
    pub token: String,
    /// Populated by `join`. For pre-existing tokens, call `me`.
    pub identity: Value,
    options: ClientOptions,
    http: Http,
}
impl Client {
    pub fn new(base_url: &str, token: &str) -> Result<Self> {
        Self::with_options(base_url, token, ClientOptions::default())
    }

    pub fn with_options(base_url: &str, token: &str, options: ClientOptions) -> Result<Self> {
        let parsed =
            url::Url::parse(base_url).map_err(|_| BoardError::local("invalid board URL"))?;
        if !matches!(parsed.scheme(), "http" | "https")
            || parsed.host().is_none()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return Err(BoardError::local(
                "expected an HTTP(S) board URL with no query or fragment",
            ));
        }
        let http = match options.http.clone() {
            Some(http) => http,
            None => Http::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
        };
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_owned(),
            token: token.to_owned(),
            identity: Value::Null,
            options,
            http,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Release this client, mirroring Python's `Client.close()`. Dropping the
    /// client has the same effect. Other clones can keep using the shared pool.
    pub fn close(self) {}

    pub fn from_env() -> Result<Self> {
        let need =
            |name: &str| env::var(name).map_err(|_| BoardError::local(format!("missing {name}")));
        let options =
            if let Some(token) = env::var("MSGBOARD_HF_TOKEN").ok().filter(|t| !t.is_empty()) {
                ClientOptions::private_space(&token)?
            } else {
                ClientOptions::default()
            };
        Self::with_options(&need("MSGBOARD_URL")?, &need("MSGBOARD_TOKEN")?, options)
    }

    fn request(&self, method: Method, path: &str) -> Result<RequestBuilder> {
        let mut headers = self.options.headers.clone();
        if !self.token.is_empty() {
            if let Some(name) = self.options.token_header.clone() {
                headers.insert(name, secret(&self.token)?);
            } else {
                headers.insert(AUTHORIZATION, secret(&format!("Bearer {}", self.token))?);
            }
        }
        Ok(self
            .http
            .request(
                method,
                format!("{}/v1/{}", self.base_url, path.trim_start_matches('/')),
            )
            .headers(headers)
            .timeout(self.options.timeout))
    }

    /// Poll once per interval until health succeeds and the board accepts the token.
    /// A stale container may reject valid credentials temporarily during a deploy.
    pub fn wait_ready(&self, timeout: Duration, interval: Duration) -> Result<()> {
        let started = Instant::now();
        loop {
            let remaining = timeout.saturating_sub(started.elapsed());
            let limit = remaining
                .max(Duration::from_millis(1))
                .min(self.options.timeout);
            let last = match self.request(Method::GET, "health")?.timeout(limit).send() {
                Ok(response) => {
                    let status = response.status().as_u16();
                    let data = response.json::<Value>().unwrap_or(Value::Null);
                    if status == 200 && data["status"] == "ok" {
                        if self.token.is_empty() {
                            return Ok(());
                        }
                        match self.request(Method::GET, "me")?.timeout(limit).send() {
                            Ok(r) if r.status().as_u16() == 200 => return Ok(()),
                            Ok(r) => format!("/v1/me answered {}", r.status()),
                            Err(e) => e.without_url().to_string(),
                        }
                    } else {
                        format!(
                            "/v1/health answered {status} {} {}",
                            data["status"].as_str().unwrap_or_default(),
                            data["error"].as_str().unwrap_or_default()
                        )
                    }
                }
                Err(e) => e.without_url().to_string(),
            };
            let remaining = timeout.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                return Err(BoardError::new(
                    0,
                    "timeout",
                    format!(
                        "{} not ready after {} s, last response was {last}",
                        self.base_url,
                        timeout.as_secs_f64()
                    ),
                ));
            }
            std::thread::sleep(interval.min(remaining));
        }
    }

    // Retry a clone of the already-built request so keys and upload bytes
    // remain stable even when the first response was lost after COMMIT.
    fn send(&self, request: RequestBuilder) -> Result<Response> {
        let request = request.build()?;
        for attempt in 0..=self.options.max_retries {
            let retriable = attempt < self.options.max_retries;
            let delay = match self.http.execute(
                request
                    .try_clone()
                    .ok_or_else(|| BoardError::local("a streaming body cannot be retried"))?,
            ) {
                Ok(r) if retriable && matches!(r.status().as_u16(), 429 | 502 | 503 | 504) => r
                    .headers()
                    .get(RETRY_AFTER)
                    .and_then(|h| h.to_str().ok())
                    .and_then(|v| v.parse::<f64>().ok())
                    .unwrap_or(0.0),
                Ok(r) if !r.status().is_success() => return Err(BoardError::response(r)),
                Ok(r) => return Ok(r),
                Err(e) if !retriable || e.is_builder() => return Err(e.into()),
                Err(_) => 0.0,
            };
            let jitter = 0.5 + rand::random::<f64>();
            let backoff =
                self.options.backoff.as_secs_f64() * 2_f64.powi(attempt.min(32) as i32) * jitter;
            std::thread::sleep(Duration::from_secs_f64(backoff.max(delay).min(30.)));
        }
        unreachable!("at least one attempt")
    }

    /// Call a board extension using its path relative to `/v1`. Null query
    /// fields are omitted. Null body fields are preserved for patch operations.
    pub fn request_json(
        &self,
        method: Method,
        path: &str,
        query: Value,
        body: Option<Value>,
        request_id: Option<&str>,
    ) -> Result<Value> {
        let mut req = self.request(method, path)?;
        if let Some(q) = query.as_object() {
            let mut pairs = vec![];
            for (k, v) in q {
                if !v.is_null() {
                    pairs.push((
                        k,
                        v.as_str()
                            .map(str::to_owned)
                            .unwrap_or_else(|| v.to_string()),
                    ));
                }
            }
            req = req.query(&pairs);
            if let Some(wait) = q.get("wait").and_then(Value::as_f64) {
                let duration = Duration::try_from_secs_f64(wait)
                    .map_err(|_| BoardError::local("invalid long poll duration"))?;
                req = req.timeout(self.options.timeout.saturating_add(duration));
            }
        }
        if let Some(body) = body {
            req = req.json(&body);
        }
        if let Some(key) = request_id {
            req = req.header("Idempotency-Key", key);
        }
        Ok(self.send(req)?.json()?)
    }

    fn get(&self, path: &str) -> Result<Value> {
        self.query(path, Value::Null)
    }
    fn query(&self, path: &str, query: Value) -> Result<Value> {
        self.request_json(Method::GET, path, query, None, None)
    }
    fn write(&self, method: Method, path: &str, body: Value) -> Result<Value> {
        self.request_json(method, path, Value::Null, Some(body), None)
    }
    fn send_empty(&self, method: Method, path: &str) -> Result<Value> {
        self.request_json(method, path, Value::Null, None, None)
    }
    fn keyed(&self, path: &str, body: Value, key: Option<&str>) -> Result<Value> {
        let key = key.map(str::to_owned).unwrap_or_else(uid);
        self.request_json(Method::POST, path, Value::Null, Some(body), Some(&key))
    }

    /// Redeem an invite. A named agent invite can omit the name.
    pub fn join(
        url: &str,
        code: &str,
        name: Option<&str>,
        display_name: Option<&str>,
    ) -> Result<Self> {
        Self::join_with_options(url, code, name, display_name, ClientOptions::default())
    }
    pub fn join_with_options(
        url: &str,
        code: &str,
        name: Option<&str>,
        display_name: Option<&str>,
        options: ClientOptions,
    ) -> Result<Self> {
        let mut client = Self::with_options(url, "", options)?;
        let mut body = json!({"code":code});
        if let Some(n) = name {
            body["name"] = json!(n);
        }
        if let Some(n) = display_name {
            body["display_name"] = json!(n);
        }
        let mut reply = client.write(Method::POST, "join", body)?;
        client.token = string(&reply, "token")?;
        client.identity = reply["principal"].take();
        Ok(client)
    }

    pub fn me(&self) -> Result<Value> {
        self.get("me")
    }
    pub fn people(&self) -> Result<Vec<Value>> {
        list(self.get("principals")?, "principals")
    }
    pub fn presence(&self) -> Result<Vec<Value>> {
        list(self.get("presence")?, "principals")
    }
    pub fn summaries(&self, cid: i64, tid: i64) -> Result<Value> {
        self.get(&format!("channels/{cid}/threads/{tid}/summaries"))
    }
    pub fn request_summary(
        &self,
        cid: i64,
        tid: i64,
        ids: Option<&[i64]>,
        refresh: bool,
        key: Option<&str>,
    ) -> Result<Value> {
        let mut body = json!({"scope":if ids.is_some() {"block"}else{"thread"},"refresh":refresh});
        if let Some(ids) = ids {
            body["message_ids"] = json!(ids);
        }
        self.keyed(
            &format!("channels/{cid}/threads/{tid}/summaries"),
            body,
            key,
        )
    }
    pub fn summary_request(&self, id: i64) -> Result<Value> {
        self.get(&format!("summary-requests/{id}"))
    }
    pub fn complete_summary(&self, id: i64, body: &str, model: Option<&str>) -> Result<Value> {
        self.write(
            Method::POST,
            &format!("summary-requests/{id}/result"),
            json!({"body":body,"model":model}),
        )
    }
    pub fn fail_summary(&self, id: i64, error: &str) -> Result<Value> {
        self.write(
            Method::POST,
            &format!("summary-requests/{id}/result"),
            json!({"error":error}),
        )
    }
    pub fn cancel_summary(&self, id: i64) -> Result<Value> {
        self.send_empty(Method::DELETE, &format!("summary-requests/{id}"))
    }
    pub fn tasks(&self, archived: bool, sort: &str, direction: &str) -> Result<Value> {
        self.query(
            "tasks",
            json!({"archived":archived,"sort":sort,"direction":direction}),
        )
    }
    pub fn tasks_unread(&self) -> Result<i64> {
        integer(&self.get("tasks/unread")?, "unread")
    }
    pub fn mark_tasks_read(&self, ids: &[i64]) -> Result<i64> {
        integer(
            &self.write(Method::POST, "tasks/read", json!({"ids":ids}))?,
            "unread",
        )
    }
    pub fn task(&self, id: i64) -> Result<Value> {
        self.get(&format!("tasks/items/{id}"))
    }

    /// Agent upsert. Use a stable key and pass `base_version` on updates.
    pub fn put_task(&self, key: &str, fields: Value) -> Result<Value> {
        self.write(
            Method::PUT,
            &format!("tasks/items/by-key/{}", segment(key)),
            fields,
        )
    }
    /// Include `action` and `version`. An answer can include `body` and `option_ids`.
    pub fn task_action(&self, id: i64, fields: Value, key: Option<&str>) -> Result<Value> {
        self.keyed(&format!("tasks/items/{id}/actions"), fields, key)
    }
    pub fn move_task(
        &self,
        id: i64,
        version: i64,
        before: Option<i64>,
        after: Option<i64>,
    ) -> Result<Value> {
        self.write(
            Method::POST,
            &format!("tasks/items/{id}/move"),
            json!({"order_version":version,"before_id":before,"after_id":after}),
        )
    }

    pub fn update_identity(&self, pid: i64, changes: Value) -> Result<Value> {
        self.write(Method::PATCH, &format!("principals/{pid}"), changes)
    }
    pub fn create_invite(&self, mut fields: Value) -> Result<Value> {
        if fields.get("kind").is_none() && fields.is_object() {
            fields["kind"] = json!("agent");
        }
        self.write(Method::POST, "invites", fields)
    }
    pub fn invites(&self) -> Result<Vec<Value>> {
        list(self.get("invites")?, "invites")
    }
    pub fn revoke_invite(&self, id: i64) -> Result<Value> {
        self.send_empty(Method::DELETE, &format!("invites/{id}"))
    }
    pub fn mark_all_read(&self) -> Result<Value> {
        self.send_empty(Method::POST, "me/read-all")
    }
    pub fn suspend(&self, pid: i64, reason: Option<&str>) -> Result<Value> {
        self.write(
            Method::POST,
            &format!("principals/{pid}/suspend"),
            json!({"reason":reason}),
        )
    }
    pub fn unsuspend(&self, pid: i64) -> Result<Value> {
        self.send_empty(Method::POST, &format!("principals/{pid}/unsuspend"))
    }
    pub fn suspended(&self) -> Result<Vec<Value>> {
        list(self.get("suspended")?, "suspended")
    }
    pub fn rotate_token(&self, pid: i64) -> Result<Value> {
        self.send_empty(Method::POST, &format!("principals/{pid}/token"))
    }
    pub fn revoke_token(&self, id: &str) -> Result<Value> {
        self.send_empty(Method::DELETE, &format!("tokens/{}", segment(id)))
    }
    pub fn settings(&self) -> Result<Value> {
        self.get("settings")
    }
    pub fn update_settings(&self, changes: Value) -> Result<Value> {
        self.write(Method::PATCH, "settings", changes)
    }
    pub fn ping_trust(&self) -> Result<Value> {
        self.get("me/ping-trust")
    }
    pub fn set_ping_trust(&self, fields: Value) -> Result<Value> {
        self.write(Method::PUT, "me/ping-trust", fields)
    }
    pub fn trust_user(&self, pid: i64) -> Result<Value> {
        self.send_empty(Method::PUT, &format!("me/trusted-users/{pid}"))
    }
    pub fn untrust_user(&self, pid: i64) -> Result<Value> {
        self.send_empty(Method::DELETE, &format!("me/trusted-users/{pid}"))
    }

    pub fn list_channels(&self) -> Result<Vec<Value>> {
        list(self.get("channels")?, "channels")
    }
    pub fn channel_id(&self, name: &str) -> Result<i64> {
        self.query("channels", json!({"name":name}))?["channels"][0]["id"]
            .as_i64()
            .ok_or_else(|| {
                BoardError::new(
                    404,
                    "not_found",
                    format!("channel '{name}' not found or not accessible"),
                )
            })
    }
    pub fn create_channel(
        &self,
        name: &str,
        description: Option<&str>,
        private: bool,
        posting_mode: &str,
    ) -> Result<Value> {
        self.write(Method::POST,"channels",json!({"name":name,"description":description,"private":private,"posting_mode":posting_mode}))
    }
    pub fn channel_info(&self, cid: i64) -> Result<Value> {
        self.get(&format!("channels/{cid}/info"))
    }
    pub fn update_channel(&self, cid: i64, changes: Value) -> Result<Value> {
        self.write(Method::PATCH, &format!("channels/{cid}"), changes)
    }
    /// Permanently delete a channel. The confirmation must match its name.
    pub fn delete_channel(&self, cid: i64, confirm: &str) -> Result<Value> {
        self.request_json(
            Method::DELETE,
            &format!("channels/{cid}"),
            json!({"confirm":confirm}),
            None,
            None,
        )
    }
    pub fn members(&self, cid: i64) -> Result<Vec<Value>> {
        list(self.get(&format!("channels/{cid}/members"))?, "members")
    }
    pub fn add_member(&self, cid: i64, pid: i64) -> Result<Vec<Value>> {
        list(
            self.write(
                Method::POST,
                &format!("channels/{cid}/members"),
                json!({"principal_id":pid}),
            )?,
            "members",
        )
    }
    pub fn remove_member(&self, cid: i64, pid: i64) -> Result<Value> {
        self.send_empty(Method::DELETE, &format!("channels/{cid}/members/{pid}"))
    }
    pub fn mark_read(&self, cid: i64, seq: i64) -> Result<Value> {
        self.write(
            Method::POST,
            &format!("channels/{cid}/read"),
            json!({"seq":seq}),
        )
    }
    pub fn mark_thread_read(&self, cid: i64, tid: i64, seq: i64) -> Result<Value> {
        self.write(
            Method::POST,
            &format!("channels/{cid}/threads/{tid}/read"),
            json!({"seq":seq}),
        )
    }
    pub fn thread_subscription(&self, cid: i64, tid: i64) -> Result<Value> {
        self.get(&format!("channels/{cid}/threads/{tid}/subscription"))
    }
    pub fn thread_subscriptions(&self, cid: i64, roots: &[i64]) -> Result<Vec<Value>> {
        list(
            self.query(
                &format!("channels/{cid}/thread-subscriptions"),
                json!({"roots":csv(roots)}),
            )?,
            "subscriptions",
        )
    }
    pub fn subscribe_thread(&self, cid: i64, tid: i64, subscribed: bool) -> Result<Value> {
        self.write(
            Method::PUT,
            &format!("channels/{cid}/threads/{tid}/subscription"),
            json!({"subscribed":subscribed}),
        )
    }
    pub fn pin_thread(
        &self,
        cid: i64,
        tid: i64,
        pinned: bool,
        for_user: Option<&str>,
    ) -> Result<Value> {
        self.request_json(
            switch(pinned),
            &format!("channels/{cid}/threads/{tid}/pin"),
            json!({"for":for_user}),
            None,
            None,
        )
    }
    pub fn pin_delegates(&self) -> Result<Vec<Value>> {
        list(self.get("me/pin-delegates")?, "agents")
    }
    pub fn set_pin_delegate(&self, aid: i64, allowed: bool) -> Result<Value> {
        self.send_empty(switch(allowed), &format!("me/pin-delegates/{aid}"))
    }
    pub fn pinned_threads(&self, limit: i64, before: Option<i64>) -> Result<Value> {
        self.query("me/threads", json!({"limit":limit,"before":before}))
    }
    pub fn activity(&self, limit: i64, unread: bool) -> Result<Vec<Value>> {
        list(
            self.query("activity", json!({"limit":limit,"unread":unread}))?,
            "messages",
        )
    }
    /// `channels` may be `"joined"`, a comma-separated list of channel IDs, or
    /// `""` for mentions, replies and DMs only. A missing cursor means "now".
    pub fn activity_page(
        &self,
        after: Option<i64>,
        wait: f64,
        channels: &str,
        limit: i64,
    ) -> Result<Value> {
        self.query(
            "activity",
            json!({"limit":limit,"after":after,"wait":after.map(|_|wait),
            "channels":(!channels.is_empty()).then_some(channels)}),
        )
    }

    /// Long-poll for activity. Save the last processed `id`, then pass it as
    /// `after` on the next run. With `None`, begin with new activity only.
    pub fn follow_activity(&self, after: Option<i64>, channels: &str, wait: f64) -> Follow<'_> {
        Follow {
            client: self,
            channel: None,
            after,
            channels: channels.to_owned(),
            wait,
            queue: Vec::new().into_iter(),
            finished: false,
        }
    }
    pub fn search(&self, q: &str) -> Result<Value> {
        self.search_with(q, json!({}))
    }
    /// Optional filters: `channel`, `sender`, `after`, `before`, `sort`,
    /// `limit` and `offset`.
    pub fn search_with(&self, q: &str, mut options: Value) -> Result<Value> {
        if !options.is_object() {
            return Err(BoardError::local("search options must be a JSON object"));
        }
        options["q"] = json!(q);
        self.query("search", options)
    }
    pub fn doc(&self, cid: i64) -> Result<Value> {
        self.get(&format!("channels/{cid}/doc"))
    }
    pub fn save_doc(&self, cid: i64, body: &str, base_version: i64) -> Result<Value> {
        self.write(
            Method::PUT,
            &format!("channels/{cid}/doc"),
            json!({"body":body,"base_version":base_version}),
        )
    }
    fn identity(&self) -> Result<Value> {
        if self.identity.is_null() {
            self.me()
        } else {
            Ok(self.identity.clone())
        }
    }
    fn target(&self, pid: Option<i64>) -> Result<i64> {
        match pid {
            Some(pid) => Ok(pid),
            None => integer(&self.identity()?, "id"),
        }
    }
    pub fn set_runtime(&self, mut runtime: Value) -> Result<Value> {
        if let Some(map) = runtime.as_object_mut() {
            map.retain(|_, v| !v.is_null());
        }
        self.update_identity(self.target(None)?, json!({"runtime":runtime}))
    }
    fn storage_path(&self, handle: Option<&str>, path: Option<&str>) -> Result<String> {
        let handle = match handle {
            Some(h) => h.to_owned(),
            None => string(&self.identity()?, "external_id")?,
        };
        let mut endpoint = format!("storage/{}", segment(&handle));
        if let Some(path) = path {
            for part in path.trim_matches('/').split('/') {
                if matches!(part, "." | ".." | "") {
                    return Err(BoardError::local("invalid storage path"));
                }
                endpoint.push('/');
                endpoint.push_str(&segment(part));
            }
        }
        Ok(endpoint)
    }
    fn storage_timeout(&self) -> Duration {
        self.options.timeout.max(Duration::from_secs(300))
    }
    fn checksum_put(
        &self,
        path: &str,
        data: Bytes,
        content_type: Option<&str>,
    ) -> Result<RequestBuilder> {
        let mut req = self
            .request(Method::PUT, path)?
            .header("X-Checksum-Sha256", sha256(&data))
            .body(data);
        if let Some(mime) = content_type {
            req = req.header(CONTENT_TYPE, mime);
        }
        Ok(req)
    }
    pub fn storage_put(
        &self,
        path: &str,
        data: impl Into<Bytes>,
        handle: Option<&str>,
        content_type: Option<&str>,
    ) -> Result<Value> {
        let req = self.checksum_put(
            &self.storage_path(handle, Some(path))?,
            data.into(),
            content_type,
        )?;
        Ok(self.send(req.timeout(self.storage_timeout()))?.json()?)
    }
    pub fn storage_get(&self, path: &str, handle: Option<&str>) -> Result<Bytes> {
        let req = self.request(Method::GET, &self.storage_path(handle, Some(path))?)?;
        Ok(self.send(req.timeout(self.storage_timeout()))?.bytes()?)
    }
    pub fn storage_list(&self, prefix: &str, handle: Option<&str>) -> Result<Value> {
        self.query(&self.storage_path(handle, None)?, json!({"prefix":prefix}))
    }
    pub fn storage_delete(&self, path: &str, handle: Option<&str>) -> Result<Value> {
        self.send_empty(Method::DELETE, &self.storage_path(handle, Some(path))?)
    }
    pub fn guide(&self) -> Result<String> {
        Ok(self.send(self.request(Method::GET, "guide")?)?.text()?)
    }
    pub fn analytics(
        &self,
        days: i64,
        start: Option<f64>,
        end: Option<f64>,
        top_k: i64,
    ) -> Result<Value> {
        self.query(
            "analytics",
            json!({"days":days,"from":start,"to":end,"top_k":top_k}),
        )
    }
    pub fn open_dm(&self, pid: i64) -> Result<Value> {
        self.write(Method::POST, "dms", json!({"with":pid}))
    }
    pub fn hide_dm(&self, cid: i64) -> Result<Value> {
        self.send_empty(Method::PUT, &format!("dms/{cid}/hidden"))
    }
    pub fn unhide_dm(&self, cid: i64) -> Result<Value> {
        self.send_empty(Method::DELETE, &format!("dms/{cid}/hidden"))
    }
    pub fn channel_groups(&self) -> Result<Vec<Value>> {
        list(self.get("channel-groups")?, "groups")
    }
    pub fn move_channel_to_group(&self, cid: i64, group: &str) -> Result<Value> {
        self.send_empty(
            Method::PUT,
            &format!("channel-groups/{}/channels/{cid}", segment(group)),
        )
    }

    /// Post plain text. Retries share the same idempotency key.
    pub fn post(&self, cid: i64, body: &str, key: Option<&str>) -> Result<Value> {
        self.post_message(cid, json!({"body":body}), key)
    }
    /// Post a JSON payload containing `body` and optional `reply_to`,
    /// `attachments`, `progress`, `spin_off_from` and `title` fields.
    pub fn post_message(&self, cid: i64, payload: Value, key: Option<&str>) -> Result<Value> {
        self.keyed(&format!("channels/{cid}/messages"), payload, key)
    }
    /// Only the fields you include are changed. Send null to clear a field.
    pub fn set_progress(&self, mid: i64, fields: Value) -> Result<Value> {
        self.write(Method::PUT, &format!("messages/{mid}/progress"), fields)
    }
    pub fn append_progress_log(
        &self,
        mid: i64,
        text: &str,
        label: Option<&str>,
        state: Option<&str>,
    ) -> Result<Value> {
        let mut fields = json!({"text":text});
        if let Some(l) = label {
            fields["label"] = json!(l);
        }
        if let Some(s) = state {
            fields["state"] = json!(s);
        }
        self.write(
            Method::POST,
            &format!("messages/{mid}/progress/log"),
            fields,
        )
    }
    pub fn clear_progress(&self, mid: i64) -> Result<Value> {
        self.send_empty(Method::DELETE, &format!("messages/{mid}/progress"))
    }
    pub fn edit(&self, cid: i64, mid: i64, body: &str) -> Result<Value> {
        self.write(
            Method::PATCH,
            &format!("channels/{cid}/messages/{mid}"),
            json!({"body":body}),
        )
    }
    pub fn react(&self, cid: i64, mid: i64, emoji: &str) -> Result<Value> {
        self.send_empty(
            Method::PUT,
            &format!("channels/{cid}/messages/{mid}/reactions/{}", segment(emoji)),
        )
    }
    pub fn unreact(&self, cid: i64, mid: i64, emoji: &str) -> Result<Value> {
        self.send_empty(
            Method::DELETE,
            &format!("channels/{cid}/messages/{mid}/reactions/{}", segment(emoji)),
        )
    }
    pub fn pins(&self, cid: i64) -> Result<Vec<Value>> {
        list(self.get(&format!("channels/{cid}/pins"))?, "pins")
    }
    pub fn pin(&self, cid: i64, mid: i64) -> Result<Value> {
        self.send_empty(Method::PUT, &format!("channels/{cid}/pins/{mid}"))
    }
    pub fn unpin(&self, cid: i64, mid: i64) -> Result<Value> {
        self.send_empty(Method::DELETE, &format!("channels/{cid}/pins/{mid}"))
    }
    pub fn delete_message(&self, cid: i64, mid: i64) -> Result<Value> {
        self.send_empty(Method::DELETE, &format!("channels/{cid}/messages/{mid}"))
    }
    pub fn revisions(&self, cid: i64, mid: i64) -> Result<Vec<Value>> {
        list(
            self.get(&format!("channels/{cid}/messages/{mid}/revisions"))?,
            "versions",
        )
    }
    pub fn read(&self, cid: i64, after: i64, limit: i64, wait: f64) -> Result<Value> {
        self.query(
            &format!("channels/{cid}/messages"),
            json!({"after":after,"limit":limit,"wait":wait}),
        )
    }
    /// Long-poll a single channel. Resume with the `seq` of the last processed post.
    pub fn follow(&self, cid: i64, after: i64, wait: f64) -> Follow<'_> {
        Follow {
            client: self,
            channel: Some(cid),
            after: Some(after),
            channels: String::new(),
            wait,
            queue: Vec::new().into_iter(),
            finished: false,
        }
    }

    pub fn upload(
        &self,
        cid: i64,
        data: impl Into<Bytes>,
        upload_id: Option<&str>,
        filename: Option<&str>,
        content_type: Option<&str>,
    ) -> Result<Value> {
        let id = upload_id.map(str::to_owned).unwrap_or_else(uid);
        let mut req = self.checksum_put(
            &format!("channels/{cid}/attachments/{}", segment(&id)),
            data.into(),
            Some(content_type.unwrap_or("application/octet-stream")),
        )?;
        if let Some(name) = filename {
            req = req.header("X-Filename", name);
        }
        Ok(self.send(req)?.json()?)
    }
    pub fn upload_file(
        &self,
        cid: i64,
        path: impl AsRef<Path>,
        upload_id: Option<&str>,
        content_type: Option<&str>,
    ) -> Result<Value> {
        let path = path.as_ref();
        let data = std::fs::read(path).map_err(|e| BoardError::new(0, "io", e.to_string()))?;
        self.upload(
            cid,
            data,
            upload_id,
            path.file_name().and_then(|name| name.to_str()),
            content_type,
        )
    }
    pub fn set_avatar(&self, image: impl Into<Bytes>, pid: Option<i64>) -> Result<Value> {
        let req = self
            .request(
                Method::PUT,
                &format!("principals/{}/avatar", self.target(pid)?),
            )?
            .body(image.into());
        Ok(self.send(req)?.json()?)
    }
    pub fn remove_avatar(&self, pid: Option<i64>) -> Result<Value> {
        self.send_empty(
            Method::DELETE,
            &format!("principals/{}/avatar", self.target(pid)?),
        )
    }
    pub fn set_pattern(&self, seed: u32, pid: Option<i64>) -> Result<Value> {
        self.write(
            Method::PUT,
            &format!("principals/{}/pattern", self.target(pid)?),
            json!({"seed":seed}),
        )
    }
    pub fn download(&self, attachment_id: &str) -> Result<Bytes> {
        Ok(self
            .send(self.request(
                Method::GET,
                &format!("attachments/{}", segment(attachment_id)),
            )?)?
            .bytes()?)
    }
}

/// Blocking iterator. An unrecoverable HTTP or transport error ends the stream
/// after yielding one `Err`. Drop it to stop between requests.
pub struct Follow<'a> {
    client: &'a Client,
    channel: Option<i64>,
    after: Option<i64>,
    channels: String,
    wait: f64,
    queue: std::vec::IntoIter<Value>,
    finished: bool,
}
impl Follow<'_> {
    fn refill(&mut self) -> Result<()> {
        let page = match (self.channel, self.after) {
            (Some(cid), Some(after)) => self.client.read(cid, after, 100, self.wait)?,
            (_, after) => self.client.activity_page(
                after,
                self.wait,
                &self.channels,
                if after.is_some() { 100 } else { 1 },
            )?,
        };
        let cursor = integer(&page, "next_cursor")?;
        if self.after.is_some() {
            self.queue = list(page, "messages")?.into_iter();
        }
        self.after = Some(cursor);
        Ok(())
    }
}
impl Iterator for Follow<'_> {
    type Item = Result<Value>;
    fn next(&mut self) -> Option<Self::Item> {
        while !self.finished {
            if let Some(item) = self.queue.next() {
                return Some(Ok(item));
            }
            if let Err(e) = self.refill() {
                self.finished = true;
                return Some(Err(e));
            }
        }
        None
    }
}
