//! Public mode's switches (#102): the owner's, which turns it on for a
//! domain and checks what torii can't set itself, and each member's, which
//! opts them in. Adding torii to a member's relay lists is signed in their
//! browser and published through `/api/relays` and `/api/dmrelays`, so torii
//! never holds a key: these routes only say which address to add.

use std::net::SocketAddr;

use super::*;

/// Public mode as the caller sees it, and the address a member would list.
pub async fn public(
    State(d): State<Arc<Dash>>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if method == Method::POST {
        return switch(&d, &headers, &body);
    }
    let (cfg, m) = match d.member(&headers) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let pk = m.pubkey();
    let p = &cfg.public;
    let url = (!p.domain.is_empty()).then(|| format!("wss://{}", p.domain));
    let me = cfg
        .members
        .iter()
        .any(|x| x.public == Some(true) && PublicKey::parse(&x.pubkey).ok() == Some(pk));
    let view = d.app.view.clone();
    let (relays, dms) = tokio::task::block_in_place(|| {
        (
            view.latest(pk, Kind::RelayList),
            view.latest(pk, Kind::Custom(10050)),
        )
    });
    let listed = |ev: &Option<Event>, tag: &str, u: &Option<String>| {
        u.as_ref().is_some_and(|u| {
            ev.iter().flat_map(|e| e.tags.iter()).any(|t| {
                let s = t.as_slice();
                s.len() >= 2 && s[0] == tag && same_relay(&s[1], u)
            })
        })
    };
    let dm_count = dms
        .iter()
        .flat_map(|e| e.tags.iter())
        .filter(|t| t.kind() == "relay")
        .count();
    json_ok(json!({
        "enabled": p.enabled,
        "domain": p.domain,
        "url": url,
        "me": me,
        "inRelays": listed(&relays, "r", &url),
        "inDms": listed(&dms, "relay", &url),
        // NIP-17 asks for short DM relay lists (#26): the page replaces one
        // rather than growing a list of three.
        "dmCount": dm_count,
        "docker": !std::env::var("TORII_ENV_FILE").unwrap_or_default().is_empty(),
    }))
}

/// Two relay URLs naming the same relay: case and a trailing slash aside.
fn same_relay(a: &str, b: &str) -> bool {
    a.trim_end_matches('/')
        .eq_ignore_ascii_case(b.trim_end_matches('/'))
}

/// POST: the owner's switch, `{on, domain}`, or a member's, `{me}`.
fn switch(d: &Dash, headers: &HeaderMap, body: &[u8]) -> Response {
    #[derive(Deserialize)]
    struct Body {
        on: Option<bool>,
        #[serde(default)]
        domain: String,
        me: Option<bool>,
    }
    let Ok(b) = serde_json::from_slice::<Body>(&body[..body.len().min(4 << 10)]) else {
        return text_error(StatusCode::BAD_REQUEST, "bad request");
    };
    if let Some(on) = b.me {
        let (cfg, pk) = match d.require(headers, Role::Member) {
            Ok(x) => x,
            Err(r) => return r,
        };
        if on && !cfg.public.enabled {
            return text_error(
                StatusCode::CONFLICT,
                "public mode is off; the owner turns it on first",
            );
        }
        if !cfg
            .members
            .iter()
            .any(|m| PublicKey::parse(&m.pubkey).ok() == Some(pk))
        {
            return text_error(
                StatusCode::BAD_REQUEST,
                "you aren't listed under [[members]], so there's nothing to opt in",
            );
        }
        return save(d, &cfg, |doc| {
            config::set_member_flag(doc, &pk, "public", on);
        });
    }
    let (cfg, _) = match d.require(headers, Role::Owner) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Some(on) = b.on else {
        return text_error(StatusCode::BAD_REQUEST, "bad request");
    };
    if !on {
        return save(d, &cfg, |doc| {
            config::table(doc, "public")["enabled"] = toml_edit::value(false);
        });
    }
    let typed = if b.domain.trim().is_empty() {
        &cfg.public.domain
    } else {
        &b.domain
    };
    let domain = match config::clean_domain(typed) {
        Ok(x) => x,
        Err(e) => return text_error(StatusCode::BAD_REQUEST, &e),
    };
    let docker = !std::env::var("TORII_ENV_FILE")
        .unwrap_or_default()
        .is_empty();
    save(d, &cfg, |doc| {
        let t = config::table(doc, "public");
        t["enabled"] = toml_edit::value(true);
        t["domain"] = toml_edit::value(domain.clone());
        doc["service_url"] = toml_edit::value(format!("wss://{domain}"));
        // Under Docker the bundled proxy is the one hop to trust, so per-address
        // limits see each client rather than the proxy.
        if docker {
            let list = doc
                .entry("trusted_proxies")
                .or_insert(toml_edit::value(toml_edit::Array::new()));
            if let Some(a) = list.as_array_mut()
                && !a.iter().any(|v| v.as_str() == Some(config::BUNDLED_PROXY))
            {
                a.push(config::BUNDLED_PROXY);
            }
        }
    })
}

/// One step of the owner's check: None when an earlier step failed first.
#[derive(Serialize)]
struct Step {
    step: &'static str,
    ok: Option<bool>,
    detail: String,
}

/// GET (owner): whether the public domain reaches this torii, step by step:
/// the name resolves, port 443 answers, the certificate is valid, and what
/// answers over HTTPS is this relay. Checked from this server, so a router
/// that can't loop back to its own public address fails here but works from
/// outside.
pub async fn check(State(d): State<Arc<Dash>>, headers: HeaderMap) -> Response {
    let (cfg, _) = match d.require(&headers, Role::Owner) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let domain = cfg.public.domain.clone();
    if domain.is_empty() {
        return text_error(StatusCode::CONFLICT, "set a domain first");
    }
    let steps = run_checks(&domain, &cfg.relay_info.name).await;
    json_ok(json!({"domain": domain, "steps": steps}))
}

async fn run_checks(domain: &str, name: &str) -> Vec<Step> {
    const WAIT: Duration = Duration::from_secs(8);
    let mut out = Vec::new();
    let push = |step, res: Result<String, String>, out: &mut Vec<Step>| {
        let (ok, detail) = match res {
            Ok(d) => (Some(true), d),
            Err(d) => (Some(false), d),
        };
        out.push(Step { step, ok, detail });
    };
    let failed = |out: &[Step]| out.iter().any(|s| s.ok == Some(false));

    let addrs: Vec<SocketAddr> =
        match tokio::time::timeout(WAIT, tokio::net::lookup_host((domain, 443))).await {
            Ok(Ok(a)) => a.collect(),
            _ => Vec::new(),
        };
    let dns = if addrs.is_empty() {
        Err(format!(
            "{domain} doesn't resolve yet. Add an A (and AAAA) record pointing at this server's public address; new records can take a while to spread."
        ))
    } else {
        let ips: Vec<String> = addrs.iter().map(|a| a.ip().to_string()).collect();
        Ok(format!("resolves to {}", ips.join(", ")))
    };
    push("DNS", dns, &mut out);

    let port = |p: u16| {
        let addrs = addrs.clone();
        async move {
            for a in addrs {
                let a = SocketAddr::new(a.ip(), p);
                if matches!(
                    tokio::time::timeout(WAIT, tokio::net::TcpStream::connect(a)).await,
                    Ok(Ok(_))
                ) {
                    return true;
                }
            }
            false
        }
    };
    if !failed(&out) {
        let (p443, p80) = tokio::join!(port(443), port(80));
        let res = match (p443, p80) {
            (true, true) => Ok("80 and 443 answer".to_string()),
            (true, false) => Ok("443 answers; 80 doesn't, which is fine once a certificate is issued".to_string()),
            _ => Err("port 443 doesn't answer. Forward ports 80 and 443 on your router or firewall to this server, and start the proxy (with Docker: docker compose --profile public up -d). Some routers can't reach their own public address from inside, so if everything else is set, check from another network.".to_string()),
        };
        push("Ports", res, &mut out);
    }

    if !failed(&out) {
        let res = https(domain, name).await;
        let cert = match &res {
            Err((true, e)) => Err(e.clone()),
            _ => Ok("valid".to_string()),
        };
        push("Certificate", cert, &mut out);
        if !failed(&out) {
            let answer = res.map_err(|(_, e)| e);
            push("torii", answer, &mut out);
        }
    }

    for step in ["DNS", "Ports", "Certificate", "torii"] {
        if !out.iter().any(|s| s.step == step) {
            out.push(Step {
                step,
                ok: None,
                detail: String::new(),
            });
        }
    }
    out
}

/// NIP-11 from `https://<domain>/`: whether it's this relay. An error says
/// whether the TLS handshake was what failed.
async fn https(domain: &str, name: &str) -> Result<String, (bool, String)> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| (false, format!("can't make HTTPS requests here: {e}")))?;
    let resp = client
        .get(format!("https://{domain}/"))
        .header(header::ACCEPT, "application/nostr+json")
        .send()
        .await
        .map_err(|e| {
            let chain = error_chain(&e);
            let tls = e.is_connect() && ["certificate", "tls", "handshake", "alert"].iter().any(|w| chain.to_ascii_lowercase().contains(w));
            if tls {
                (true, format!("no valid certificate yet ({chain}). The proxy gets one within a minute of DNS and ports being right."))
            } else {
                (false, format!("HTTPS request failed: {chain}"))
            }
        })?;
    let bytes = resp.bytes().await.unwrap_or_default();
    let info: Value =
        serde_json::from_slice(&bytes[..bytes.len().min(64 << 10)]).map_err(|_| {
            (
                false,
                "something answers, but not with a relay's NIP-11; is the proxy pointing at torii?"
                    .to_string(),
            )
        })?;
    if info["software"] != "https://github.com/Letdown2491/torii" || info["name"] != name {
        return Err((
            false,
            "a relay answers, but not this torii; is the domain pointing at another server?".into(),
        ));
    }
    Ok(format!("wss://{domain} is this relay"))
}

fn error_chain(e: &(dyn std::error::Error + 'static)) -> String {
    let mut parts = vec![e.to_string()];
    let mut src = e.source();
    while let Some(s) = src {
        let t = s.to_string();
        if !parts.contains(&t) {
            parts.push(t);
        }
        src = s.source();
    }
    parts.join(": ")
}

#[derive(Deserialize)]
pub struct Ask {
    #[serde(default)]
    domain: String,
}

/// The bundled proxy's on-demand TLS check: 200 for the public domain while
/// public mode is on, so it gets a certificate for that name and no other.
pub async fn tls_ask(State(app): State<Arc<AppState>>, Query(q): Query<Ask>) -> StatusCode {
    let cfg = app.config();
    let p = &cfg.public;
    if p.enabled && !p.domain.is_empty() && q.domain.eq_ignore_ascii_case(&p.domain) {
        StatusCode::OK
    } else {
        StatusCode::NOT_FOUND
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_urls_compare_loosely() {
        assert!(same_relay(
            "wss://Relay.Example.com/",
            "wss://relay.example.com"
        ));
        assert!(!same_relay(
            "wss://relay.example.com",
            "wss://relay.example.org"
        ));
    }
}
