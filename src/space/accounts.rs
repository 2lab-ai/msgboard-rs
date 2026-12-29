//! Optional Hugging Face OAuth for the Space. One-use states are bound to a
//! browser cookie. A separate capability, never part of a URL, authorizes the
//! initiating frame to retrieve the result of an embedded login.
use crate::server::Board;
use crate::*;
use axum::{
    Json, Router,
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use hmac::{Hmac, Mac};
use rand::Rng;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    env,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};
use subtle::ConstantTimeEq;
use url::form_urlencoded;
const TTL: f64 = 600.;
const HF: &str = "https://huggingface.co";

#[derive(Clone, Default)]
struct Login {
    created: f64,
    principal: Option<Principal>,
    invite: Option<String>,
    browser: String,
    handoff: Option<String>,
}
#[derive(Clone)]
struct Ticket {
    created: f64,
    code: String,
    username: String,
    display: Option<String>,
    cookie: String,
    browser: String,
    handoff: Option<String>,
}
struct Handoff {
    created: f64,
    browser: Option<String>,
    status: &'static str,
    result: Option<Value>,
    error: Option<String>,
    confirmation: Option<String>,
    user_code: String,
    invite: Option<String>,
    link_username: Option<String>,
    link_sub: Option<String>,
    principal: Option<Principal>,
}
impl Handoff {
    fn new() -> Self {
        Self {
            created: now(),
            browser: None,
            status: "waiting",
            result: None,
            error: None,
            confirmation: None,
            user_code: String::new(),
            invite: None,
            link_username: None,
            link_sub: None,
            principal: None,
        }
    }
}
#[derive(Default)]
struct Pending {
    logins: HashMap<String, Login>,
    tickets: HashMap<String, Ticket>,
    handoffs: HashMap<String, Handoff>,
    confirms: HashMap<String, String>,
}
fn room(len: usize) -> Result<()> {
    if len >= 5000 {
        return Err(Error::new(
            429,
            "busy",
            "too many sign-ins in progress; try again shortly",
        ));
    }
    Ok(())
}
impl Pending {
    fn discard(&mut self, key: &str) {
        if let Some(hand) = self.handoffs.remove(key)
            && let Some(confirm) = hand.confirmation
        {
            self.confirms.remove(&confirm);
        }
    }
    fn entry(&mut self, key: &str) -> Result<&mut Handoff> {
        if self
            .handoffs
            .get(key)
            .is_some_and(|h| now() - h.created > TTL)
        {
            self.discard(key);
        }
        self.handoffs
            .get_mut(key)
            .ok_or_else(|| Error::new(410, "login_expired", "Sign-in expired. Please try again."))
    }
    fn reserve(&mut self) -> Result<()> {
        self.handoffs.retain(|_, h| now() - h.created <= TTL);
        self.confirms.retain(|_, k| self.handoffs.contains_key(k));
        room(self.handoffs.len())
    }
}
struct Accounts {
    board: Arc<Board>,
    pending: Mutex<Pending>,
    provider: String,
    api: String,
    id: String,
    secret: String,
    origin: String,
    enabled: bool,
    http: reqwest::Client,
    pictures: reqwest::Client,
}
struct Started {
    url: String,
    state: String,
    browser: String,
}
impl Started {
    fn bind(self, out: Response) -> Result<Response> {
        cookie(out, &login_cookie(&self.state), &self.browser, 600)
    }
    fn json(self) -> Result<Response> {
        let out = json_response(200, json!({"url":self.url}));
        self.bind(out)
    }
    fn redirect(self, status: u16) -> Result<Response> {
        let out = redirect(&self.url, status)?;
        self.bind(out)
    }
}
fn digest(value: &str) -> String {
    sha256(value.as_bytes())
}
fn login_cookie(key: &str) -> String {
    format!("__Host-msgboard-login-{key}")
}
fn secure_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}
fn get_cookie<'a>(headers: &'a HeaderMap, key: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(';'))
        .filter_map(|v| v.trim().split_once('='))
        .find_map(|(name, v)| (key == name && !v.is_empty()).then_some(v))
}
fn matches_browser(headers: &HeaderMap, cookie: &str, hash: &str) -> bool {
    get_cookie(headers, cookie).is_some_and(|v| secure_eq(&digest(v), hash))
}
fn cookie(mut out: Response, name: &str, value: &str, age: u16) -> Result<Response> {
    let v = HeaderValue::from_str(&format!(
        "{name}={value}; Max-Age={age}; Path=/; Secure; HttpOnly; SameSite=Lax"
    ))
    .map_err(internal)?;
    out.headers_mut().append(header::SET_COOKIE, v);
    out.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(out)
}
fn escape(t: &str) -> String {
    t.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}
fn secured(mut response: Response) -> Response {
    let h = response.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("frame-ancestors 'none'; base-uri 'none'"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}
fn page(title: &str, body: &str, status: u16) -> Response {
    let text = include_str!("../../space/page.html")
        .replace("__TITLE__", &escape(title))
        .replace("__BODY__", body);
    secured(
        (
            StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            Html(text),
        )
            .into_response(),
    )
}
fn json_response(status: u16, value: Value) -> Response {
    (
        StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        [("cache-control", "no-store")],
        Json(value),
    )
        .into_response()
}
fn redirect(url: &str, status: u16) -> Result<Response> {
    let location = HeaderValue::from_str(url).map_err(internal)?;
    Ok(secured(
        (
            StatusCode::from_u16(status).map_err(internal)?,
            [(header::LOCATION, location)],
        )
            .into_response(),
    ))
}
fn encode(values: &[(&str, &str)]) -> String {
    form_urlencoded::Serializer::new(String::new())
        .extend_pairs(values.iter().copied())
        .finish()
}
fn query(raw: &[u8], field: &str) -> Option<String> {
    form_urlencoded::parse(raw)
        .find(|(key, _)| key == field)
        .map(|(_, v)| v.into_owned())
}
fn parse_body(raw: &[u8]) -> Result<Value> {
    if raw.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice::<Value>(raw)
        .ok()
        .filter(Value::is_object)
        .ok_or_else(|| bad_request("Expected a JSON object."))
}
fn csrf(key: &str, nonce: &str) -> Result<String> {
    let bytes = (0..key.len())
        .step_by(2)
        .map(|j| u8::from_str_radix(&key[j..j + 2], 16))
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(internal)?;
    let mut mac = Hmac::<Sha256>::new_from_slice(&bytes).map_err(internal)?;
    mac.update(nonce.as_bytes());
    Ok(format!("{:x}", mac.finalize().into_bytes()))
}
fn user_code() -> String {
    let mut rng = rand::rngs::OsRng;
    let alphabet = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";
    let mut code = (0..8)
        .map(|_| alphabet[rng.gen_range(0..alphabet.len())] as char)
        .collect::<String>();
    code.insert(4, '-');
    code
}

impl Accounts {
    fn pending(&self) -> Result<MutexGuard<'_, Pending>> {
        self.pending
            .lock()
            .map_err(|_| internal("login state unavailable"))
    }
    fn start(
        &self,
        cache: &mut Pending,
        principal: Option<Principal>,
        invite: Option<String>,
        handoff: Option<String>,
    ) -> Result<Started> {
        if principal.is_some() && invite.is_some() {
            return Err(bad_request("Account linking cannot redeem an invite."));
        }
        cache.logins.retain(|_, login| now() - login.created <= TTL);
        room(cache.logins.len())?;
        let state = random_url(24);
        let browser = random_url(32);
        let uri = format!("{}/login/callback", self.origin);
        let args = encode(&[
            ("client_id", &self.id),
            ("redirect_uri", &uri),
            ("scope", "openid profile"),
            ("state", &state),
            ("response_type", "code"),
        ]);
        let url = format!("{}/oauth/authorize?{args}", self.provider);
        if let Some(key) = handoff.as_deref() {
            cache.entry(key)?.status = "pending";
        }
        cache.logins.insert(
            state.clone(),
            Login {
                created: now(),
                principal,
                invite,
                browser: digest(&browser),
                handoff,
            },
        );
        Ok(Started {
            url,
            state,
            browser,
        })
    }
    fn frame(&self, h: &HeaderMap) -> Result<()> {
        if h.get(header::ORIGIN).and_then(|v| v.to_str().ok()) != Some(&self.origin) {
            return Err(Error::new(
                403,
                "invalid_origin",
                "Open sign-in from this board.",
            ));
        }
        Ok(())
    }
    fn capability(&self, h: &HeaderMap, b: &Value) -> Result<String> {
        self.frame(h)?;
        let proof = b["capability"]
            .as_str()
            .filter(|v| v.len() <= 128)
            .ok_or_else(|| bad_request("Missing sign-in proof."))?;
        Ok(digest(proof))
    }
    async fn auth(&self, h: &HeaderMap, link: bool) -> Result<Principal> {
        let token = server::token(h);
        let p = self
            .board
            .db(false, move |c| authenticate(c, &token, now()))
            .await?;
        if link && !self.enabled {
            return Err(Error::new(
                404,
                "not_enabled",
                "Hugging Face sign-in is not set up on this board",
            ));
        }
        if link && !p.is_human() {
            return Err(bad_request("only people can link a Hugging Face account"));
        }
        Ok(p)
    }
    async fn write<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Connection) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        self.board
            .db(true, move |conn| {
                let tx =
                    conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                let result = f(&tx)?;
                tx.commit()?;
                Ok(result)
            })
            .await
    }
    async fn adopt(&self, pid: i64, username: &str) -> anyhow::Result<()> {
        if self
            .board
            .db(false, move |c| {
                exists(c, "SELECT 1 FROM avatars WHERE principal_id=?", [pid])
            })
            .await?
        {
            return Ok(());
        }
        let mut url = url::Url::parse(&self.api)?;
        url.path_segments_mut()
            .map_err(|_| anyhow::anyhow!("invalid profile URL"))?
            .extend(["api", "users", username, "overview"]);
        let info = self
            .pictures
            .get(url)
            .send()
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?;
        let Some(avatar) = info["avatarUrl"].as_str() else {
            return Ok(());
        };
        let src = if avatar.starts_with('/') {
            format!("{}{avatar}", self.api)
        } else {
            avatar.to_owned()
        };
        let mut response = self.pictures.get(src).send().await?.error_for_status()?;
        let mut data = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            if data.len() + chunk.len() > 256 * 1024 {
                return Ok(());
            }
            data.extend(chunk);
        }
        self.write(move |c| {
            if !exists(c, "SELECT 1 FROM avatars WHERE principal_id=?", [pid])? {
                people::save_avatar(c, pid, &data, now())?;
            }
            Ok(())
        })
        .await?;
        Ok(())
    }
    async fn adopt_all(&self) {
        let rows=self.board.db(false,|c|all(c,"SELECT p.id,p.hf_username FROM principals p LEFT JOIN avatars a ON a.principal_id=p.id
            WHERE p.hf_username IS NOT NULL AND p.disabled=0 AND a.principal_id IS NULL",[])).await;
        if let Ok(rows) = rows {
            for row in rows {
                let _ = self.adopt(i(&row["id"]), s(&row["hf_username"])).await;
            }
        }
    }
    fn login(&self, query_string: &[u8]) -> Result<Response> {
        if !self.enabled {
            return Ok(page(
                "Hugging Face sign-in is not set up",
                "<p>Use an invite link or a token.</p>",
                404,
            ));
        }
        let mut cache = self.pending()?;
        self.start(
            &mut cache,
            None,
            query(query_string, "invite").filter(|v| !v.is_empty()),
            None,
        )?
        .redirect(307)
    }
    async fn handoff(&self, h: &HeaderMap, raw: &[u8]) -> Result<Response> {
        if !self.enabled {
            return Err(Error::new(
                404,
                "not_enabled",
                "Hugging Face sign-in is not set up on this board.",
            ));
        }
        self.frame(h)?;
        let b = parse_body(raw)?;
        let invite = &b["invite"];
        let mode = b
            .get("mode")
            .map(s)
            .unwrap_or(if truth(invite) { "join" } else { "signin" });
        if !matches!(mode, "signin" | "join" | "link") || (mode == "join") == invite.is_null() {
            return Err(bad_request("Use an invite only when joining a board."));
        }
        if !invite.is_null() && (s(invite).trim().is_empty() || s(invite).chars().count() > 256) {
            return Err(bad_request("Invalid invite."));
        }
        let principal = if mode == "link" {
            Some(self.auth(h, true).await?)
        } else {
            None
        };
        let mut cache = self.pending()?;
        cache.reserve()?;
        let proof = random_url(32);
        let public = random_url(24);
        let key = digest(&proof);
        let confirmation = digest(&public);
        let code = user_code();
        cache.handoffs.insert(
            key.clone(),
            Handoff {
                principal,
                invite: invite.as_str().map(str::to_owned),
                confirmation: Some(confirmation.clone()),
                user_code: code.clone(),
                ..Handoff::new()
            },
        );
        cache.confirms.insert(confirmation, key);
        Ok(json_response(
            200,
            json!({"capability":proof,"user_code":code,"url":format!("{}/login/confirm/{public}",self.origin),"expires_in":600}),
        ))
    }

    fn confirm(&self, h: &HeaderMap, id: &str, get: bool, raw: &[u8]) -> Result<Response> {
        let mut cache = self.pending()?;
        let confirmation = digest(id);
        let expired = || {
            page(
                "Sign-in expired",
                "<p>Start again from your board tab.</p>",
                410,
            )
        };
        let Some(key) = cache.confirms.get(&confirmation).cloned() else {
            return Ok(expired());
        };
        let Ok(entry) = cache.entry(&key) else {
            return Ok(expired());
        };
        if entry.status != "waiting" {
            return Ok(page(
                "Already confirmed",
                "<p>Finish sign-in in the original browser window.</p>",
                409,
            ));
        }
        let name = format!("__Host-msgboard-confirm-{confirmation}");
        let browser = get_cookie(h, &name);
        let nonce = browser.map(str::to_owned).unwrap_or_else(|| random_url(32));
        let proof = csrf(&key, &nonce)?;
        if get {
            let (title, action) = if entry.principal.is_some() {
                ("Confirm account linking", "Choose a Hugging Face account")
            } else {
                ("Confirm sign-in", "Sign in with Hugging Face")
            };
            let content = format!(
                r#"<p>Confirm this code matches the board tab where you started sign-in.</p>
<div class="code">{}</div>
<form method="post">
<input type="hidden" name="csrf" value="{proof}">
<button type="submit">Confirm &amp; {action}</button>
</form>
<p class="hint">If you didn’t start this request or the codes differ, close this tab.</p>"#,
                entry.user_code
            );
            return cookie(page(title, &content, 200), &name, &nonce, 600);
        }
        if h.get(header::ORIGIN)
            .is_some_and(|v| v != "null" && v != self.origin.as_str())
            || browser.is_none()
            || !secure_eq(&query(raw, "csrf").unwrap_or_default(), &proof)
        {
            return Ok(page(
                "Could not confirm",
                "<p>Reopen sign-in from your board tab and check the code.</p>",
                403,
            ));
        }
        let principal = entry.principal.clone();
        let invite = entry.invite.clone();
        let redirect = self
            .start(&mut cache, principal, invite, Some(key))?
            .redirect(303)?;
        cookie(redirect, &name, "", 0)
    }

    fn embed(&self) -> Result<Response> {
        if !self.enabled {
            return Ok(page(
                "Sign-in unavailable",
                "<p>Open the board at its own address or use a board token.</p>",
                404,
            ));
        }
        let mut cache = self.pending()?;
        cache.reserve()?;
        let proof = random_url(32);
        let browser = random_url(32);
        let key = digest(&proof);
        cache.handoffs.insert(
            key.clone(),
            Handoff {
                browser: Some(digest(&browser)),
                ..Handoff::new()
            },
        );
        let body =
            include_str!("../../space/embed.html").replace("PROOF", &json!(proof).to_string());
        cookie(
            page("Continue sign-in", &body, 200),
            &login_cookie(&key),
            &browser,
            600,
        )
    }
    fn embed_action(&self, h: &HeaderMap, raw: &[u8], action: &str) -> Result<Response> {
        self.frame(h)?;
        let b = parse_body(raw)?;
        let key = self.capability(h, &b)?;
        let mut cache = self.pending()?;
        let entry = cache.entry(&key)?;
        if action == "start" {
            if entry.status != "waiting"
                || !entry
                    .browser
                    .as_deref()
                    .is_some_and(|hash| matches_browser(h, &login_cookie(&key), hash))
            {
                return Err(Error::new(
                    403,
                    "invalid_proof",
                    "Sign-in must start in its original browser popup.",
                ));
            }
            let invite = &b["invite"];
            if !invite.is_null() && (!invite.is_string() || s(invite).chars().count() > 256) {
                return Err(bad_request("Invalid invite."));
            }
            let principal = entry.principal.clone();
            return self
                .start(
                    &mut cache,
                    principal,
                    invite.as_str().filter(|v| !v.is_empty()).map(str::to_owned),
                    Some(key),
                )?
                .json();
        }
        if action == "cancel" {
            if entry.status == "processing" {
                return Err(conflict(
                    "login_finishing",
                    "Sign-in is finishing. Please wait.",
                ));
            }
            cache.discard(&key);
            return Ok(json_response(200, json!({"status":"cancelled"})));
        }
        match entry.status {
            "confirm_link" => Ok(json_response(
                202,
                json!({"status":"confirm_link","hf_username":entry.link_username}),
            )),
            "done" | "error" => {
                let result =
                    json!({"status":entry.status,"result":entry.result,"message":entry.error});
                cache.discard(&key);
                Ok(json_response(200, result))
            }
            _ => Ok(json_response(202, json!({"status":entry.status}))),
        }
    }

    async fn link(&self, h: &HeaderMap, raw: &[u8]) -> Result<Response> {
        let p = self.auth(h, true).await?;
        let b = parse_body(raw)?;
        let mut cache = self.pending()?;
        if b.get("capability").is_some() {
            let key = self.capability(h, &b)?;
            let entry = cache.entry(&key)?;
            if entry.browser.is_none() || entry.status != "waiting" || entry.principal.is_some() {
                return Err(conflict(
                    "login_started",
                    "Sign-in is already bound or started. Please try again.",
                ));
            }
            entry.principal = Some(p);
            return Ok(json_response(200, json!({"embedded":true})));
        }
        self.start(&mut cache, Some(p), None, None)?.json()
    }
    async fn confirm_link(&self, h: &HeaderMap, raw: &[u8]) -> Result<Response> {
        let p = self.auth(h, true).await?;
        let key = self.capability(h, &parse_body(raw)?)?;
        let (username, sub) = {
            let mut cache = self.pending()?;
            let entry = cache.entry(&key)?;
            if entry
                .principal
                .as_ref()
                .is_none_or(|o| o.credential_id != p.credential_id)
            {
                return Err(Error::new(
                    403,
                    "invalid_proof",
                    "Confirm linking in the board tab where you started.",
                ));
            }
            let username = entry
                .link_username
                .clone()
                .filter(|_| entry.status == "confirm_link")
                .ok_or_else(|| {
                    conflict(
                        "login_pending",
                        "Choose a Hugging Face account before confirming.",
                    )
                })?;
            let sub = entry.link_sub.clone();
            cache.discard(&key);
            (username, sub)
        };
        let name = username.clone();
        let pid = p.id;
        self.write(move |c| people::change_hf_link(c, &p, Some(&name), now(), sub.as_deref()))
            .await?;
        let _ = self.adopt(pid, &username).await;
        Ok(json_response(200, json!({"hf_username":username})))
    }
    async fn unlink(&self, h: &HeaderMap) -> Result<Response> {
        let p = self.auth(h, false).await?;
        self.write(move |c| people::change_hf_link(c, &p, None, now(), None))
            .await?;
        Ok(json_response(200, json!({"hf_username":null})))
    }

    fn completed(&self, result: Value, key: Option<&str>) -> Result<Response> {
        if let Some(key) = key {
            let mut cache = self.pending()?;
            let entry = cache.entry(key)?;
            let title = if result["linked"] == true {
                "Hugging Face account linked"
            } else {
                "Signed in"
            };
            entry.result = Some(result);
            entry.status = "done";
            return Ok(page(
                title,
                "<p>You can close this tab and return to your board.</p><script>window.close()</script>",
                200,
            ));
        }
        let payload = result["token"].to_string().replace('<', "\\u003c");
        let html = format!(
            r#"<!doctype html><meta charset="utf-8"><title>Signed in</title>
<script>
try {{ localStorage.setItem("msgboard:token", {payload}); localStorage.setItem("msgboard:welcome-after-signin", "yes"); }} catch (e) {{}}
location.replace("/");
</script><p>Signed in. <a href="/">Open the board</a>.</p>"#
        );
        Ok(secured(Html(html).into_response()))
    }
    fn fail(&self, key: Option<&str>, title: &str, msg: &str, status: u16) -> Result<Response> {
        if let Some(key) = key {
            let mut cache = self.pending()?;
            let entry = cache.entry(key)?;
            entry.status = "error";
            entry.error = Some(format!("{title}. {msg}"));
        }
        Ok(page(title, &format!("<p>{}</p>", escape(msg)), status))
    }
    async fn join(
        &self,
        invite: &str,
        name: Value,
        display: Value,
        username: &str,
    ) -> Result<Value> {
        let payload = json!({"code":invite,"name":name,"display_name":display});
        let username = username.to_owned();
        self.write(move |c| {
            let hash = Sha256::digest(s(&payload["code"]).as_bytes());
            if exists(
                c,
                "SELECT 1 FROM invites WHERE code_hash=? AND kind!='human'",
                [&hash[..]],
            )? {
                return Err(bad_request(
                    "only invites for people can be used with Hugging Face",
                ));
            }
            let mut out = people::join(c, &payload, now())?;
            people::set_hf_username(c, i(&out["principal"]["id"]), Some(&username), now(), None)?;
            out["principal"]["hf_username"] = json!(username);
            Ok(out)
        })
        .await
    }
    async fn finish_join(&self, h: &HeaderMap, raw: &[u8]) -> Result<Response> {
        let b = parse_body(raw)?;
        let ticket = s(&b["ticket"]);
        let entry = {
            let mut cache = self.pending()?;
            let entry = cache
                .tickets
                .get(ticket)
                .filter(|t| now() - t.created <= TTL)
                .cloned()
                .ok_or_else(|| {
                    Error::new(
                        410,
                        "hf_join_expired",
                        "the Hugging Face sign-in expired; join with Hugging Face again",
                    )
                })?;
            if !matches_browser(h, &entry.cookie, &entry.browser) {
                return Err(Error::new(
                    403,
                    "invalid_proof",
                    "Finish joining in the browser where you started.",
                ));
            }
            if let Some(key) = &entry.handoff {
                let handoff = cache.entry(key)?;
                if handoff.status != "naming" {
                    return Err(conflict("login_finishing", "Sign-in is already finishing."));
                }
                handoff.status = "processing";
            }
            cache.tickets.remove(ticket);
            entry
        };
        let display = if truth(&b["display_name"]) {
            b["display_name"].clone()
        } else {
            json!(entry.display)
        };
        let result = match self
            .join(&entry.code, b["name"].clone(), display, &entry.username)
            .await
        {
            Ok(result) => result,
            Err(err) => {
                let retry = matches!(err.status, 400 | 409) && err.code != "hf_linked_elsewhere";
                let mut cache = self.pending()?;
                if let Some(key) = &entry.handoff {
                    let hand = cache.entry(key)?;
                    hand.status = if retry { "naming" } else { "error" };
                    hand.error = Some(err.message.clone());
                }
                if retry {
                    cache.tickets.insert(ticket.to_owned(), entry);
                }
                return Err(err);
            }
        };
        let _ = self
            .adopt(i(&result["principal"]["id"]), &entry.username)
            .await;
        if let Some(key) = &entry.handoff {
            let mut cache = self.pending()?;
            let hand = cache.entry(key)?;
            hand.status = "done";
            hand.result = Some(result);
            return Ok(json_response(201, json!({"embedded":true})));
        }
        Ok(json_response(201, result))
    }

    async fn exchange(&self, code: &str) -> Result<Value> {
        let failed = |_: reqwest::Error| {
            Error::new(
                502,
                "oauth_failed",
                "Could not read the Hugging Face response. Please try again.",
            )
        };
        let redirect_uri = format!("{}/login/callback", self.origin);
        let token = self
            .http
            .post(format!("{}/oauth/token", self.provider))
            .basic_auth(&self.id, Some(&self.secret))
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", &redirect_uri),
                ("client_id", &self.id),
            ])
            .send()
            .await
            .map_err(failed)?;
        if token.status() != 200 {
            return Err(Error::new(
                502,
                "oauth_failed",
                "Hugging Face did not accept the sign-in. Please try again.",
            ));
        }
        let token = token.json::<Value>().await.map_err(failed)?;
        let access = token["access_token"].as_str().ok_or_else(|| {
            Error::new(
                502,
                "oauth_failed",
                "Could not read the Hugging Face response. Please try again.",
            )
        })?;
        let info = self
            .http
            .get(format!("{}/oauth/userinfo", self.provider))
            .bearer_auth(access)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(failed)?
            .json::<Value>()
            .await
            .map_err(failed)?;
        if !info.is_object() {
            return Err(Error::new(
                502,
                "oauth_failed",
                "Invalid Hugging Face profile.",
            ));
        }
        if s(&info["preferred_username"]).is_empty() {
            return Err(Error::new(
                502,
                "oauth_failed",
                "No username in the Hugging Face profile.",
            ));
        }
        Ok(info)
    }
    async fn callback(&self, h: &HeaderMap, args: &[u8]) -> Result<Response> {
        let state = query(args, "state").unwrap_or_default();
        let expired = || {
            page(
                "Sign-in expired",
                r#"<p>Please <a href="/">start again</a>.</p>"#,
                400,
            )
        };
        let login = {
            let mut cache = self.pending()?;
            let Some(login) = cache
                .logins
                .get(&state)
                .filter(|entry| now() - entry.created <= TTL)
                .cloned()
            else {
                return Ok(expired());
            };
            if !matches_browser(h, &login_cookie(&state), &login.browser) {
                return Ok(page(
                    "Different browser",
                    "<p>Return to the browser tab where you started sign-in and try again.</p>",
                    403,
                ));
            }
            cache.logins.remove(&state);
            if let Some(key) = &login.handoff
                && cache.entry(key)?.status != "pending"
            {
                return Ok(expired());
            }
            login
        };
        let key = login.handoff.as_deref();
        let Some(code) = query(args, "code").filter(|v| !v.is_empty()) else {
            return self.fail(
                key,
                "Sign-in cancelled",
                "Return to the board and try again.",
                400,
            );
        };
        let info = match self.exchange(&code).await {
            Ok(info) => info,
            Err(e) => return self.fail(key, "Sign-in failed", &e.message, e.status),
        };
        let username = s(&info["preferred_username"]);
        // A different OpenID issuer cannot attest an HF deployment owner's ID.
        let sub = if self.provider == HF {
            info["sub"].as_str().map(str::to_owned)
        } else {
            None
        };
        if let Some(key) = key {
            let mut cache = self.pending()?;
            let entry = cache.entry(key)?;
            if entry.status != "pending" {
                return Ok(expired());
            }
            entry.status = "processing";
            if login.principal.is_some() && entry.confirmation.is_some() {
                entry.link_username = Some(username.to_owned());
                entry.link_sub = sub;
                entry.status = "confirm_link";
                return Ok(page(
                    "Return to your board",
                    &format!(
                        "<p>Confirm @{} in the board tab where you started. You can close this tab.</p>",
                        escape(username)
                    ),
                    200,
                ));
            }
        }
        let name = username.to_owned();
        if let Some(p) = login.principal {
            let pid = p.id;
            if let Err(err) = self
                .write(move |c| people::change_hf_link(c, &p, Some(&name), now(), sub.as_deref()))
                .await
            {
                return self.fail(key, "Sign-in failed", &err.message, err.status);
            }
            let _ = self.adopt(pid, username).await;
            if key.is_some() {
                return self.completed(
                    json!({"linked":true,"principal_id":pid,"hf_username":username}),
                    key,
                );
            }
            return Ok(page(
                "Hugging Face account linked",
                &format!(
                    r#"<p>You can now sign in as <b>@{}</b> on any device.</p><p><a href="/">Back to the board</a></p>"#,
                    escape(username)
                ),
                200,
            ));
        }
        let invite = login.invite.clone();
        let mut result = self
            .write(move |c| {
                people::sign_in_with_hf(c, &name, now(), sub.as_deref(), invite.as_deref())
            })
            .await;
        if result.as_ref().is_err_and(|e| e.status == 404) {
            let Some(code) = login.invite.as_deref() else {
                return self.fail(key,"No account linked",&format!("No board account is linked to @{username}. Join with an invite link first, then link your Hugging Face account from your profile."),404);
            };
            let display = info["name"]
                .as_str()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(|s| s.chars().take(128).collect::<String>());
            result = self
                .join(code, json!(username), json!(display), username)
                .await;
            if result.as_ref().is_err_and(|e| e.code == "name_taken") {
                let mut cache = self.pending()?;
                cache.tickets.retain(|_, t| now() - t.created <= TTL);
                room(cache.tickets.len())?;
                let ticket = random_url(24);
                cache.tickets.insert(
                    ticket.clone(),
                    Ticket {
                        created: now(),
                        code: code.into(),
                        username: username.into(),
                        display,
                        cookie: login_cookie(&state),
                        browser: login.browser,
                        handoff: login.handoff.clone(),
                    },
                );
                if let Some(key) = key {
                    cache.entry(key)?.status = "naming";
                }
                let args = encode(&[("invite", code), ("hf", &ticket), ("hf_user", username)]);
                return redirect(&format!("/?{args}"), 303);
            }
        }
        match result {
            Ok(value) => {
                let _ = self.adopt(i(&value["principal"]["id"]), username).await;
                self.completed(value, key)
            }
            Err(err) => self.fail(key, "Sign-in failed", &err.message, err.status),
        }
    }
}
async fn handle(State(a): State<Arc<Accounts>>, request: Request) -> Result<Response> {
    let (parts, body) = request.into_parts();
    let h = &parts.headers;
    let raw = axum::body::to_bytes(body, 65536)
        .await
        .map_err(|_| Error::new(413, "too_large", "request body too large"))?;
    let query = parts.uri.query().unwrap_or_default().as_bytes();
    let path = parts.uri.path();
    match path {
        "/auth/config" => Ok(json_response(200, json!({"hf_login":a.enabled}))),
        "/login" => a.login(query),
        "/login/handoff" => a.handoff(h, &raw).await,
        "/login/embed" => a.embed(),
        "/login/callback" => a.callback(h, query).await,
        "/v1/join/hf" => a.finish_join(h, &raw).await,
        "/v1/me/hf-link" if parts.method == "DELETE" => a.unlink(h).await,
        "/v1/me/hf-link" => a.link(h, &raw).await,
        "/v1/me/hf-link/confirm" => a.confirm_link(h, &raw).await,
        _ if path.starts_with("/login/confirm/") => a.confirm(
            h,
            path.trim_start_matches("/login/confirm/"),
            parts.method != "POST",
            &raw,
        ),
        _ if path.starts_with("/login/embed/") => {
            a.embed_action(h, &raw, path.trim_start_matches("/login/embed/"))
        }
        _ => Err(not_found("not found")),
    }
}
pub(crate) fn router(board: Arc<Board>) -> anyhow::Result<Router> {
    let get_env = |k: &str| env::var(k).unwrap_or_default();
    let id = get_env("OAUTH_CLIENT_ID");
    let secret = get_env("OAUTH_CLIENT_SECRET");
    let host = get_env("SPACE_HOST");
    let service = Arc::new(Accounts {
        board,
        pending: Mutex::default(),
        provider: env::var("OPENID_PROVIDER_URL")
            .unwrap_or_else(|_| HF.to_owned())
            .trim_end_matches('/')
            .to_owned(),
        api: env::var("MSGBOARD_HF_API")
            .unwrap_or_else(|_| HF.to_owned())
            .trim_end_matches('/')
            .to_owned(),
        enabled: !id.is_empty() && !secret.is_empty() && !host.is_empty(),
        id,
        secret,
        origin: format!("https://{host}"),
        http: reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .redirect(reqwest::redirect::Policy::none())
            .build()?,
        pictures: reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()?,
    });
    let startup = service.clone();
    tokio::spawn(async move {
        startup.adopt_all().await;
    });
    Ok(Router::new()
        .route("/auth/config", get(handle))
        .route("/login", get(handle))
        .route("/login/handoff", post(handle))
        .route("/login/confirm/{handoff_id}", get(handle).post(handle))
        .route("/login/callback", get(handle))
        .route("/login/embed", get(handle))
        .route("/login/embed/start", post(handle))
        .route("/login/embed/result", post(handle))
        .route("/login/embed/cancel", post(handle))
        .route("/v1/join/hf", post(handle))
        .route("/v1/me/hf-link", post(handle).delete(handle))
        .route("/v1/me/hf-link/confirm", post(handle))
        .with_state(service))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expired_handoff_discards_both_capabilities() {
        let mut pending = Pending::default();
        let mut entry = Handoff::new();
        entry.confirmation = Some("public".into());
        entry.created -= TTL + 1.;
        pending.handoffs.insert("secret".into(), entry);
        pending.confirms.insert("public".into(), "secret".into());
        assert!(matches!(
            pending.entry("secret"),
            Err(Error { status: 410, .. })
        ));
        assert!(pending.handoffs.is_empty());
        assert!(pending.confirms.is_empty());
    }

    #[test]
    fn reserved_owner_follows_subject_across_renames() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        board::init(directory.path(), false)?;
        let db = board::check(directory.path())?;
        let token = std::fs::read_to_string(directory.path().join("operator.token"))?;
        let setup = authenticate(&db, token.trim(), now())?;
        people::reserve_hf_owner(&db, &json!({"username":"original","sub":"stable-id"}))?;
        let login = |username: &str, sub: &str| {
            people::sign_in_with_hf(&db, username, now(), Some(sub), None)
        };
        assert_eq!(login("original", "wrong-subject").unwrap_err().status, 403);
        let first = login("renamed", "stable-id")?;
        assert_eq!(first["principal"]["id"], setup.id);
        assert_eq!(first["principal"]["role"], "admin");
        assert_eq!(first["principal"]["hf_username"], "renamed");
        assert!(authenticate(&db, token.trim(), now()).is_err());
        assert_eq!(
            people::change_hf_link(&db, &setup, None, now(), None)
                .unwrap_err()
                .status,
            401
        );
        assert_eq!(login("renamed", "wrong-subject").unwrap_err().status, 403);
        let next = login("new-name", "stable-id")?;
        assert_eq!(next["principal"]["hf_username"], "new-name");
        assert_eq!(next["principal"]["id"], setup.id);
        assert_eq!(authenticate(&db, s(&first["token"]), now())?.id, setup.id);
        Ok(())
    }
}
