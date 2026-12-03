//! Tunnel relay (server side).
//!
//! Two blackbook clients have no direct path to each other, so the server pairs
//! them and relays **opaque** frames between their WebSockets. The server's only
//! cryptographic role is as a *trusted introducer*: when both sides are
//! connected it tells each the other's client name and the SHA3-256 fingerprint
//! of their certificate (looked up from the DB by the authenticated identity).
//! Each client then runs the authenticated handshake from [`crate::tunnel_crypto`]
//! and verifies the peer's signature against that vouched fingerprint. The
//! server never sees an ephemeral private key, so while it vouches honestly it
//! cannot read or forge the E2E channel — it can only relay, drop, or refuse.
//! It also runs the CA, though, so a compromised server could vouch for a
//! certificate it issued itself and sit in the middle: nothing pins a peer's
//! identity independently of the server yet.
//!
//! The relay holds no policy on who may tunnel to whom: the accepting client
//! names the one peer it accepts (`tunnel accept --from`) and the destinations
//! it will dial (`--allow`). Revoking or rotating a client closes its tunnels
//! ([`TunnelHub::close_for`]).
//!
//! Lifecycle:
//!   1. Offerer `POST /api/v1/tunnels {target}` → server mints a tunnel id,
//!      records {offerer identity, target name}, returns the id.
//!   2. Offerer opens `GET /api/v1/tunnels/{id}/ws` (WebSocket upgrade).
//!   3. Answerer (must be the named target) opens the same WS URL.
//!   4. Server vouches each peer to the other (control frame), then pipes
//!      binary frames straight through until either side closes.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{mpsc, Mutex};

use crate::blackbook_core::Id;

/// One pending/active tunnel. Created by the offerer's POST, completed when both
/// WebSockets attach. The `tx` channels let each side's WS task forward frames
/// to the other.
pub struct Tunnel {
    /// Offerer (initiator) — authenticated client name + cert fingerprint.
    pub offerer_name: String,
    pub offerer_fp: String,
    /// The client name the offerer wants to reach (the only one allowed to join).
    pub target_name: String,
    /// Answerer identity, set when they attach.
    pub answerer_name: Option<String>,
    pub answerer_fp: Option<String>,
    /// Sender into each side's outbound queue (frames destined *to* that side).
    /// Set when that side's WS attaches.
    pub to_offerer: Option<mpsc::UnboundedSender<RelayMsg>>,
    pub to_answerer: Option<mpsc::UnboundedSender<RelayMsg>>,
    /// Wall-clock creation, for TTL sweeping of abandoned offers.
    pub created: std::time::Instant,
}

/// What the relay pushes to a connected side. `Vouch` is the one-time control
/// frame identifying the peer; `Frame` is opaque E2E ciphertext; `PeerGone`
/// signals teardown.
#[derive(Debug, Clone)]
pub enum RelayMsg {
    Vouch(Vouch),
    Frame(Vec<u8>),
    PeerGone,
}

/// The server's introduction of the peer to one side. The client trusts this
/// only as far as the fingerprint: it will still cryptographically verify the
/// peer's handshake signature against `peer_fingerprint`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Vouch {
    /// Is the receiving side the tunnel initiator (offerer)? Determines the
    /// handshake role so the two derive matching directional keys.
    pub you_are_initiator: bool,
    pub tunnel_id: String,
    pub peer_name: String,
    pub peer_fingerprint: String,
}

/// In-memory tunnel registry shared on AppState. Tunnels are ephemeral — no DB
/// row; if the server restarts, in-flight tunnels simply drop (clients reconnect).
#[derive(Clone, Default)]
pub struct TunnelHub {
    inner: Arc<Mutex<HashMap<String, Tunnel>>>,
}

/// Header a `bbk tunnel accept` sends on its WebSocket upgrade to state that
/// it enforces `--from` and `--allow`. Not a secret and not authentication:
/// it only lets the relay turn away honest older acceptors, which take any
/// offer and dial whatever the peer asks.
pub const ACCEPTOR_HEADER: &str = "x-blackbook-tunnel-acceptor";
/// The one value [`ACCEPTOR_HEADER`] may carry today. A future change to what
/// an acceptor enforces gets a new value.
pub const ACCEPTOR_POLICY: &str = "from-allow-v1";

/// May this answerer attach? Only if it declared the acceptor policy. The
/// offerer needs no marker: its side never dials for the peer (every version
/// ignores OPEN frames there), so an old one is no proxy.
pub fn acceptor_declares_policy(header: Option<&str>) -> bool {
    header.is_some_and(|v| v.trim() == ACCEPTOR_POLICY)
}

/// How long an unattached offer lives before it's swept.
const OFFER_TTL: std::time::Duration = std::time::Duration::from_secs(120);

impl TunnelHub {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register an offer; returns the new tunnel id.
    pub async fn offer(&self, offerer_name: &str, offerer_fp: &str, target_name: &str) -> String {
        let id = Id::new(16).to_hex();
        let mut map = self.inner.lock().await;
        // Opportunistic sweep of stale, never-completed offers. An offerer
        // still attached to one is told, so it stops waiting.
        map.retain(|_, t| {
            let keep = t.answerer_name.is_some() || t.created.elapsed() < OFFER_TTL;
            if !keep {
                if let Some(tx) = &t.to_offerer {
                    let _ = tx.send(RelayMsg::PeerGone);
                }
            }
            keep
        });
        map.insert(
            id.clone(),
            Tunnel {
                offerer_name: offerer_name.to_string(),
                offerer_fp: offerer_fp.to_string(),
                target_name: target_name.to_string(),
                answerer_name: None,
                answerer_fp: None,
                to_offerer: None,
                to_answerer: None,
                created: std::time::Instant::now(),
            },
        );
        id
    }

    /// List tunnels visible to `client_name` (those they offered or are the
    /// target of), for `tunnel ls`.
    pub async fn list_for(&self, client_name: &str) -> Vec<TunnelInfo> {
        let map = self.inner.lock().await;
        map.iter()
            .filter(|(_, t)| t.offerer_name == client_name || t.target_name == client_name)
            .map(|(id, t)| TunnelInfo {
                id: id.clone(),
                offerer: t.offerer_name.clone(),
                target: t.target_name.clone(),
                state: if t.to_offerer.is_some() && t.to_answerer.is_some() {
                    "connected"
                } else if t.answerer_name.is_some() {
                    "joining"
                } else {
                    "offered"
                }
                .to_string(),
            })
            .collect()
    }

    /// Drop every tunnel `client_name` is a party to, offered or attached,
    /// and tell both ends' relay tasks to close their WebSockets. Called when
    /// the client is revoked or its credentials are rotated, so a tunnel
    /// authenticated with the old credentials doesn't outlive them. Returns
    /// how many tunnels were closed.
    pub async fn close_for(&self, client_name: &str) -> usize {
        let mut map = self.inner.lock().await;
        let ids: Vec<String> = map
            .iter()
            .filter(|(_, t)| {
                t.offerer_name == client_name
                    || t.target_name == client_name
                    || t.answerer_name.as_deref() == Some(client_name)
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in &ids {
            if let Some(t) = map.remove(id) {
                for tx in [t.to_offerer, t.to_answerer].into_iter().flatten() {
                    let _ = tx.send(RelayMsg::PeerGone);
                }
            }
        }
        ids.len()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct TunnelInfo {
    pub id: String,
    pub offerer: String,
    pub target: String,
    pub state: String,
}

/// Access to the shared map for the WS handler (which needs fine-grained,
/// multi-step locking the helper methods above don't cover).
impl TunnelHub {
    pub async fn with_lock<R>(&self, f: impl FnOnce(&mut HashMap<String, Tunnel>) -> R) -> R {
        let mut map = self.inner.lock().await;
        f(&mut map)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Attach a fake WebSocket task to one side of a tunnel.
    async fn attach(
        hub: &TunnelHub,
        id: &str,
        offerer_side: bool,
    ) -> mpsc::UnboundedReceiver<RelayMsg> {
        let (tx, rx) = mpsc::unbounded_channel();
        hub.with_lock(|map| {
            let t = map.get_mut(id).unwrap();
            if offerer_side {
                t.to_offerer = Some(tx);
            } else {
                t.answerer_name = Some(t.target_name.clone());
                t.to_answerer = Some(tx);
            }
        })
        .await;
        rx
    }

    #[test]
    fn only_a_declared_acceptor_may_answer() {
        assert!(acceptor_declares_policy(Some(ACCEPTOR_POLICY)));
        assert!(acceptor_declares_policy(Some(" from-allow-v1 ")));
        for bad in [
            None,
            Some(""),
            Some("1"),
            Some("from-allow-v0"),
            Some("FROM-ALLOW-V1"),
        ] {
            assert!(!acceptor_declares_policy(bad), "{bad:?}");
        }
    }

    fn gone(rx: &mut mpsc::UnboundedReceiver<RelayMsg>) -> bool {
        matches!(rx.try_recv(), Ok(RelayMsg::PeerGone))
    }

    #[tokio::test]
    async fn close_for_drops_the_clients_tunnels_and_tells_both_ends() {
        let hub = TunnelHub::new();
        let ab = hub.offer("alice", "fp-a", "bob").await;
        let ca = hub.offer("carol", "fp-c", "alice").await;
        let cb = hub.offer("carol", "fp-c", "bob").await;
        let mut ab_off = attach(&hub, &ab, true).await;
        let mut ab_ans = attach(&hub, &ab, false).await;
        let mut ca_off = attach(&hub, &ca, true).await;
        let mut cb_off = attach(&hub, &cb, true).await;

        // alice offered one tunnel and is the target of another.
        assert_eq!(hub.close_for("alice").await, 2);
        assert!(gone(&mut ab_off) && gone(&mut ab_ans) && gone(&mut ca_off));
        assert!(hub.list_for("alice").await.is_empty());
        // carol's tunnel to bob is untouched.
        assert!(cb_off.try_recv().is_err());
        assert_eq!(hub.list_for("bob").await.len(), 1);
        assert_eq!(hub.close_for("nobody").await, 0);
    }
}
