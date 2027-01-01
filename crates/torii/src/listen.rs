//! The addresses torii listens on, changed live. The relay's `listen_addr`,
//! the onion listener (`[tor] onion_listen`), the dashboard's own
//! `[dashboard] listen_addr` and `[metrics] listen_addr` each run their own
//! accept loop. When the config
//! names a new address, the new one is bound first, then the old loop stops
//! accepting. Its open websockets carry on: they run apart from the accept
//! loop, so clients already connected aren't dropped. If the new address
//! can't be bound, the old one stays, and the error shows on the owner's
//! dashboard until the next change.
//!
//! Moving to another interface on the same port (127.0.0.1:3334 to
//! 0.0.0.0:3334) can't bind both at once, so there the old loop stops first,
//! and comes back if the new bind fails.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::config::Config;
use crate::serve::{self, Gate, Port};
use crate::util::Locked as _;

/// One running accept loop.
struct Running {
    addr: String,
    stop: oneshot::Sender<()>,
    done: JoinHandle<()>,
}

#[derive(Default)]
struct Slots {
    relay: Option<Running>,
    onion: Option<Running>,
    dashboard: Option<Running>,
    metrics: Option<Running>,
}

pub struct Listeners {
    gate: Arc<Gate>,
    /// The relay's routes, with the dashboard's (which answer only while the
    /// dashboard has no address of its own).
    relay_app: Router,
    /// The dashboard's own listener's routes.
    dashboard_app: Router,
    /// `/metrics`, alone.
    metrics_app: Router,
    slots: tokio::sync::Mutex<Slots>,
    /// Why the last change couldn't bind, per listener, for the dashboard.
    errors: Mutex<Vec<(Port, String)>>,
    /// Whether the dashboard's own listener is bound. Until it is, the
    /// relay port keeps serving the dashboard, so a new address that fails
    /// to bind doesn't lock the owner out.
    dashboard_own: AtomicBool,
}

/// The addresses a config asks for.
struct Wanted {
    relay: String,
    onion: Option<String>,
    dashboard: Option<String>,
    metrics: Option<String>,
}

impl Wanted {
    fn of(cfg: &Config) -> Self {
        let d = cfg.dashboard.listen_addr.trim();
        let m = cfg.metrics.listen_addr.trim();
        Self {
            relay: cfg.listen_addr.clone(),
            onion: cfg.tor.onion_listen(),
            dashboard: (!d.is_empty()).then(|| d.to_string()),
            metrics: (!m.is_empty()).then(|| m.to_string()),
        }
    }
}

impl Listeners {
    pub fn new(
        gate: Arc<Gate>,
        relay_app: Router,
        dashboard_app: Router,
        metrics_app: Router,
    ) -> Arc<Self> {
        Arc::new(Self {
            gate,
            relay_app,
            dashboard_app,
            metrics_app,
            slots: tokio::sync::Mutex::default(),
            errors: Mutex::default(),
            dashboard_own: AtomicBool::new(false),
        })
    }

    /// Bind every listener `cfg` names. At startup an address that can't be
    /// bound is fatal, as it always was.
    pub async fn start(&self, cfg: &Config) -> std::io::Result<()> {
        let want = Wanted::of(cfg);
        let mut s = self.slots.lock().await;
        let relay = TcpListener::bind(&want.relay).await?;
        tracing::info!(
            "torii {} listening on {}",
            env!("CARGO_PKG_VERSION"),
            want.relay
        );
        s.relay = Some(self.run(relay, want.relay, Port::Relay));
        if let Some(addr) = want.onion {
            let l = TcpListener::bind(&addr).await?;
            tracing::info!("tor: onion listener on {addr}, each circuit counted on its own");
            s.onion = Some(self.run(l, addr, Port::Onion));
        }
        if let Some(addr) = want.dashboard {
            let l = TcpListener::bind(&addr).await?;
            tracing::info!(
                "dashboard on private listener {addr} (relay port serves the wire protocol and /healthz only)"
            );
            s.dashboard = Some(self.run(l, addr, Port::Dashboard));
        }
        self.dashboard_own
            .store(s.dashboard.is_some(), Ordering::Release);
        if let Some(addr) = want.metrics {
            let l = TcpListener::bind(&addr).await?;
            tracing::info!("metrics on {addr}/metrics");
            s.metrics = Some(self.run(l, addr, Port::Metrics));
        }
        Ok(())
    }

    /// Move each listener to the address `cfg` names, if it changed.
    pub async fn apply(&self, cfg: &Config) {
        let want = Wanted::of(cfg);
        let mut s = self.slots.lock().await;
        let mut errors = Vec::new();
        self.move_to(&mut s.relay, Some(want.relay), Port::Relay, &mut errors)
            .await;
        self.move_to(&mut s.onion, want.onion, Port::Onion, &mut errors)
            .await;
        self.move_to(
            &mut s.dashboard,
            want.dashboard,
            Port::Dashboard,
            &mut errors,
        )
        .await;
        self.dashboard_own
            .store(s.dashboard.is_some(), Ordering::Release);
        self.move_to(&mut s.metrics, want.metrics, Port::Metrics, &mut errors)
            .await;
        *self.errors.locked() = errors;
    }

    /// Whether the dashboard has a listener of its own, bound now.
    pub fn dashboard_own(&self) -> bool {
        self.dashboard_own.load(Ordering::Acquire)
    }

    /// Why the last change couldn't move a listener, for the dashboard.
    pub fn errors(&self) -> Vec<String> {
        self.errors
            .locked()
            .iter()
            .map(|(p, e)| format!("{} {e}", p.label()))
            .collect()
    }

    /// Stop every accept loop and wait for their requests in flight.
    pub async fn stop(&self) {
        let mut s = self.slots.lock().await;
        for r in [
            s.relay.take(),
            s.onion.take(),
            s.dashboard.take(),
            s.metrics.take(),
        ]
        .into_iter()
        .flatten()
        {
            let _ = r.stop.send(());
            let _ = r.done.await;
        }
    }

    async fn move_to(
        &self,
        slot: &mut Option<Running>,
        want: Option<String>,
        port: Port,
        errors: &mut Vec<(Port, String)>,
    ) {
        let have = slot.as_ref().map(|r| r.addr.clone());
        if have == want {
            return;
        }
        let Some(addr) = want else {
            // Turned off: stop accepting.
            if let Some(r) = slot.take() {
                stop(r).await;
                tracing::info!("{}: no longer listening, applied live", port.label());
            }
            return;
        };
        match TcpListener::bind(&addr).await {
            Ok(l) => {
                if let Some(r) = slot.take() {
                    stop(r).await;
                }
                tracing::info!("{}: now listening on {addr}, applied live", port.label());
                *slot = Some(self.run(l, addr, port));
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::AddrInUse
                    && same_port(have.as_deref(), &addr) =>
            {
                // The old address holds the port: free it, then try again,
                // putting the old one back if the new still won't bind.
                let old = slot.take();
                let old_addr = old.as_ref().map(|r| r.addr.clone());
                if let Some(r) = old {
                    stop(r).await;
                }
                self.rebind_or_restore(slot, addr, old_addr, port, errors)
                    .await;
            }
            Err(e) => {
                tracing::warn!(
                    "{}: can't listen on {addr}: {e}; still on the old address",
                    port.label()
                );
                errors.push((port, format!("can't listen on {addr}: {e}")));
            }
        }
    }

    async fn rebind_or_restore(
        &self,
        slot: &mut Option<Running>,
        addr: String,
        old: Option<String>,
        port: Port,
        errors: &mut Vec<(Port, String)>,
    ) {
        match TcpListener::bind(&addr).await {
            Ok(l) => {
                tracing::info!("{}: now listening on {addr}, applied live", port.label());
                *slot = Some(self.run(l, addr, port));
            }
            Err(e) => {
                tracing::warn!("{}: can't listen on {addr}: {e}", port.label());
                errors.push((port, format!("can't listen on {addr}: {e}")));
                if let Some(old) = old
                    && let Ok(l) = TcpListener::bind(&old).await
                {
                    *slot = Some(self.run(l, old, port));
                }
            }
        }
    }

    fn run(&self, listener: TcpListener, addr: String, port: Port) -> Running {
        let app = match port {
            Port::Dashboard => self.dashboard_app.clone(),
            Port::Metrics => self.metrics_app.clone(),
            _ => self.relay_app.clone(),
        };
        let (stop, stopped) = oneshot::channel::<()>();
        let gate = self.gate.clone();
        let done = tokio::spawn(async move {
            let r = serve::serve(listener, app, gate, port, async {
                let _ = stopped.await;
            })
            .await;
            if let Err(e) = r {
                tracing::warn!("{}: {e}", port.label());
            }
        });
        Running { addr, stop, done }
    }
}

async fn stop(r: Running) {
    let _ = r.stop.send(());
    let _ = r.done.await;
}

/// Whether two addresses share a port (so binding one can clash with the
/// other).
fn same_port(a: Option<&str>, b: &str) -> bool {
    let port = |s: &str| s.rsplit_once(':').map(|(_, p)| p.to_string());
    a.is_some_and(|a| port(a).is_some() && port(a) == port(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_are_compared() {
        assert!(same_port(Some("127.0.0.1:3334"), "0.0.0.0:3334"));
        assert!(same_port(Some("[::1]:3334"), "[::]:3334"));
        assert!(!same_port(Some("127.0.0.1:3334"), "127.0.0.1:3335"));
        assert!(!same_port(None, "127.0.0.1:3334"));
    }
}
