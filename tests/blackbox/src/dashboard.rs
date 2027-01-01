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
            origin: Some(t.http_url()),
        }
    }

    /// A NIP-98 sign-in event for `POST /api/login` on this torii.
    pub fn login_event(&self, keys: &Keys) -> String {
        self.login_event_with(keys, 27235, &format!("{}/api/login", self.base), "POST", now())
    }

    pub fn login_event_with(&self, keys: &Keys, kind: u16, url: &str, method: &str, created_at: u64) -> String {
        serde_json::to_string(&event_at(keys, kind, "", &[&["u", url], &["method", method]], created_at)).unwrap()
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
        let body = d.login_event(keys);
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
        if let Some(c) = &self.cookie {
            req = req.header("Cookie", c);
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
