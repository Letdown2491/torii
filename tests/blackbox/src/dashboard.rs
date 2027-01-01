//! The dashboard's HTTP API: NIP-98 sign-in, the session cookie, and the
//! role-gated `/api/` routes the web page calls.

use nostr::prelude::Keys;
use reqwest::header::HeaderMap;
use serde_json::Value;

use crate::torii::Torii;
use crate::util::{event_at, now};

/// One HTTP answer, read whole.
pub struct Resp {
    pub status: u16,
    pub headers: HeaderMap,
    pub text: String,
}

impl Resp {
    pub fn json(&self) -> Value {
        serde_json::from_str(&self.text).unwrap_or_else(|_| panic!("not JSON ({}): {}", self.status, self.text))
    }

    pub fn header(&self, name: &str) -> String {
        self.headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or("").to_string()
    }
}

/// A browser session against one torii: it keeps the session cookie.
pub struct Dash {
    base: String,
    http: reqwest::Client,
    pub cookie: Option<String>,
    /// The cookie torii ties sign-in challenges to, once it has set one.
    pub login_cookie: Option<String>,
    /// The `Origin` header a browser would send: the dashboard's own, unless
    /// a test plays another page.
    pub origin: Option<String>,
}

impl Dash {
    pub fn new(t: &Torii) -> Self {
        Self {
            base: t.http_url(),
            http: reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap(),
            cookie: None,
            login_cookie: None,
            origin: Some(t.http_url()),
        }
    }

    /// A NIP-98 sign-in event for `POST /api/login` on this torii, with a
    /// fresh challenge.
    pub async fn login_event(&mut self, keys: &Keys) -> String {
        let url = format!("{}/api/login", self.base);
        self.login_event_with(keys, 27235, &url, "POST", now()).await
    }

    /// A sign-in event with a fresh challenge, the rest as given.
    pub async fn login_event_with(&mut self, keys: &Keys, kind: u16, url: &str, method: &str, created_at: u64) -> String {
        let challenge = self.challenge().await;
        Self::login_event_raw(keys, kind, url, method, created_at, Some(&challenge))
    }

    /// A sign-in event carrying `challenge`, or none.
    pub fn login_event_raw(keys: &Keys, kind: u16, url: &str, method: &str, created_at: u64, challenge: Option<&str>) -> String {
        let (u, m) = (["u", url], ["method", method]);
        let c = challenge.map(|ch| ["challenge", ch]);
        let mut tags: Vec<&[&str]> = vec![&u, &m];
        if let Some(c) = &c {
            tags.push(c);
        }
        serde_json::to_string(&event_at(keys, kind, "", &tags, created_at)).unwrap()
    }

    /// Ask for a sign-in challenge, as the page does first, keeping the
    /// cookie it is tied to.
    pub async fn challenge(&mut self) -> String {
        let r = self.get("/api/login/challenge").await;
        assert_eq!(r.status, 200, "no sign-in challenge: {}", r.text);
        if let Some(c) = r.header("set-cookie").split(';').next().filter(|c| !c.is_empty()) {
            self.login_cookie = Some(c.to_string());
        }
        r.json()["challenge"].as_str().expect("a challenge").to_string()
    }

    /// POST a sign-in body; a 200 keeps the session cookie.
    pub async fn post_login(&mut self, body: String) -> Resp {
        let r = self
            .send(self.http.post(format!("{}/api/login", self.base)).header("Content-Type", "application/json").body(body))
            .await;
        if r.status == 200 {
            let set = r.header("set-cookie");
            self.cookie = set.split(';').next().map(str::to_string);
        }
        r
    }

    /// Sign in as `keys`, asserting it worked.
    pub async fn signed_in(t: &Torii, keys: &Keys) -> Self {
        let mut d = Self::new(t);
        let body = d.login_event(keys).await;
        let r = d.post_login(body).await;
        assert_eq!(r.status, 200, "sign-in failed: {}", r.text);
        d
    }

    pub async fn get(&self, path: &str) -> Resp {
        self.send(self.http.get(format!("{}{path}", self.base))).await
    }

    pub async fn post(&self, path: &str, body: &Value) -> Resp {
        self.send(
            self.http.post(format!("{}{path}", self.base)).header("Content-Type", "application/json").body(body.to_string()),
        )
        .await
    }

    /// POST a raw body, such as a file upload, as JSON (lines).
    pub async fn post_raw(&self, path: &str, body: String) -> Resp {
        self.post_typed(path, "application/json", body).await
    }

    /// POST a raw body with its own Content-Type.
    pub async fn post_typed(&self, path: &str, content_type: &str, body: String) -> Resp {
        self.send(self.http.post(format!("{}{path}", self.base)).header("Content-Type", content_type).body(body)).await
    }

    /// POST a binary body, such as a ZIP file.
    pub async fn post_bytes(&self, path: &str, content_type: &str, body: Vec<u8>) -> Resp {
        self.send(self.http.post(format!("{}{path}", self.base)).header("Content-Type", content_type).body(body)).await
    }

    async fn send(&self, mut req: reqwest::RequestBuilder) -> Resp {
        let cookies: Vec<&str> = [&self.cookie, &self.login_cookie].into_iter().flatten().map(String::as_str).collect();
        if !cookies.is_empty() {
            req = req.header("Cookie", cookies.join("; "));
        }
        if let Some(o) = &self.origin {
            req = req.header("Origin", o);
        }
        let r = req.send().await.expect("dashboard request");
        let status = r.status().as_u16();
        let headers = r.headers().clone();
        let text = r.text().await.unwrap_or_default();
        Resp { status, headers, text }
    }
}
