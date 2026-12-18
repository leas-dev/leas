//! Per-link `AnyTLS` client: session pool plus the dial that feeds it.
//!
//! The protocol mandates reuse (spec "复用"): a new stream goes on the newest
//! idle session, a fresh TLS session is opened only when none is idle, and
//! idle sessions are reaped after a timeout. One `Client` exists per link
//! identity while the link is in use — the identity is the serialize of the
//! protocol config plus the endpoint plus a digest of the credential, which is
//! exactly what the session's TLS handshake and password depend on.
//!
//! Only the FIRST link of a chain pools. A later `AnyTLS` hop is carried by an
//! upstream tunnel, so its "dial" is the caller's stream, not a socket to the
//! server — `connect_pooled` is the first-link entry point and
//! `super::connect` the per-stream one.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, Weak};
use std::time::{Duration, Instant};

use leas_proto::proto_spec::ProtocolConfig;
use sha2::{Digest as _, Sha256};

use super::padding::PaddingScheme;
use super::session::{Padding, Session};
use crate::BoxStream;
use crate::context::LinkContext;
use crate::error::NativeError;

/// How often the reaper scans idle sessions.
const CHECK_INTERVAL: Duration = Duration::from_secs(30);
/// How long a session may sit idle before it is closed.
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Idle sessions kept regardless of age (the protocol's `minIdleSession`).
const MIN_IDLE: usize = 2;
/// Clients kept in the process-wide registry. A feed-wide Real Test touches
/// many identities once; without a bound every one of them stayed resident
/// (issue 032).
const MAX_CLIENTS: usize = 32;

/// The identity-keyed client registry.
static POOL: LazyLock<Mutex<HashMap<String, Arc<Client>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// One link's sessions.
pub struct Client {
    padding: Arc<Padding>,
    sessions: Mutex<Vec<Arc<Session>>>,
    seq: AtomicU64,
    /// Last lookup or dial: bounds how long the idle-session retention (and
    /// the registry entry itself) survives a link nobody talks to.
    last_used: Mutex<Instant>,
}

/// Entry point for the first chain link: reuse an idle session or dial.
pub async fn connect_pooled(ctx: &LinkContext) -> Result<BoxStream, NativeError> {
    let client = client_for(ctx);
    let session = client.session(ctx).await?;
    let stream = session.open_stream(&ctx.target).await?;
    Ok(Box::new(stream))
}

impl Client {
    fn new(padding: Arc<Padding>) -> Self {
        Self {
            padding,
            sessions: Mutex::new(Vec::new()),
            seq: AtomicU64::new(0),
            last_used: Mutex::new(Instant::now()),
        }
    }

    /// Mark this client as just looked up, so the registry does not evict it
    /// and the reaper keeps its idle sessions.
    fn touch(&self) {
        *self.last_used.lock().expect("anytls used lock poisoned") = Instant::now();
    }

    fn last_used(&self) -> Instant {
        *self.last_used.lock().expect("anytls used lock poisoned")
    }

    /// True when nothing this client carries is in use: every session is dead
    /// or idle. Eviction closes those sessions, which nothing is using.
    fn is_reapable(&self) -> bool {
        self.sessions
            .lock()
            .expect("anytls pool lock poisoned")
            .iter()
            .all(|session| session.is_dead() || session.is_idle())
    }

    /// Newest idle session, or a freshly dialed one.
    async fn session(&self, ctx: &LinkContext) -> Result<Arc<Session>, NativeError> {
        {
            // Newest-first: the protocol's documented preference.
            let sessions = self.sessions.lock().expect("anytls pool lock poisoned");
            if let Some(session) = sessions
                .iter()
                .rev()
                .find(|session| session.is_idle())
                .cloned()
            {
                // Touch under the lock: the reaper cannot pick it afterwards.
                session.touch();
                return Ok(session);
            }
        }
        let stream = dial(ctx).await?;
        let password = match &ctx.params.protocol {
            ProtocolConfig::AnyTls(cfg) => cfg
                .password
                .as_ref()
                .map(leas_proto::proto_spec::canonical::SecretString::exposed)
                .filter(|password| !password.is_empty())
                .ok_or_else(|| NativeError::Config("anytls: missing password".into()))?,
            other => {
                return Err(NativeError::Config(format!(
                    "anytls pool asked to dial {other:?}"
                )));
            }
        };
        let seq = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        let session = Arc::new(
            Session::start(stream, password, self.padding.clone(), ctx.ack.clone(), seq).await?,
        );
        self.sessions
            .lock()
            .expect("anytls pool lock poisoned")
            .push(session.clone());
        Ok(session)
    }

    /// Drop dead sessions and close idle ones past the timeout, keeping the
    /// newest [`MIN_IDLE`] only while the client was used inside
    /// [`IDLE_TIMEOUT`]. A link nobody talked to keeps no session alive: the
    /// protocol wants idle sessions for reuse, not sessions for a server the
    /// process no longer talks to (issue 032).
    fn reap(&self, now: Instant) {
        let keep = if now.duration_since(self.last_used()) < IDLE_TIMEOUT {
            MIN_IDLE
        } else {
            0
        };
        let mut sessions = self.sessions.lock().expect("anytls pool lock poisoned");
        sessions.retain(|session| !session.is_dead());
        let mut idle: Vec<Arc<Session>> = sessions
            .iter()
            .filter(|session| session.is_idle())
            .cloned()
            .collect();
        idle.sort_by_key(|session| std::cmp::Reverse(session.seq));
        let expired: Vec<Arc<Session>> = idle
            .into_iter()
            .skip(keep)
            .filter(|session| now.duration_since(session.idle_since()) >= IDLE_TIMEOUT)
            .collect();
        sessions.retain(|session| !expired.iter().any(|gone| gone.seq == session.seq));
        drop(sessions);
        for session in expired {
            session.close();
        }
    }
}

/// The pooled client for a link, created (with its reaper) on first use.
fn client_for(ctx: &LinkContext) -> Arc<Client> {
    let key = pool_key(ctx);
    let mut pool = POOL.lock().expect("anytls pool registry poisoned");
    if let Some(client) = pool.get(&key) {
        let client = Arc::clone(client);
        client.touch();
        return client;
    }
    // The padding scheme is shared across the link's sessions; a server update
    // received on one session applies to every session created afterwards.
    let padding = Arc::new(parking_lot::RwLock::new(Arc::new(
        PaddingScheme::default_scheme().clone(),
    )));
    let client = Arc::new(Client::new(padding));
    register(&mut pool, key, Arc::clone(&client));
    drop(pool);

    let weak = Arc::downgrade(&client);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(CHECK_INTERVAL);
        ticker.tick().await;
        loop {
            ticker.tick().await;
            let Some(client) = Weak::upgrade(&weak) else {
                return;
            };
            client.reap(Instant::now());
        }
    });
    client
}

/// Put `client` under `key`. At the cap, the least-recently-used client whose
/// sessions are all dead or idle is evicted; a client carrying a live stream is
/// never closed. When every entry is in use the registry grows past the cap
/// rather than break a stream.
fn register(pool: &mut HashMap<String, Arc<Client>>, key: String, client: Arc<Client>) {
    if pool.len() >= MAX_CLIENTS {
        let victim = pool
            .iter()
            .filter(|(_, candidate)| candidate.is_reapable())
            .min_by(|left, right| {
                left.1
                    .last_used()
                    .cmp(&right.1.last_used())
                    .then_with(|| left.0.cmp(right.0))
            })
            .map(|(key, _)| key.clone());
        if let Some(victim) = victim {
            // Dropping the entry closes its idle sessions (`Drop for Session`).
            pool.remove(&victim);
        }
    }
    pool.insert(key, client);
}

/// Every parameter that changes what a session authenticates as or how it is
/// dialed. Two rows that differ only in remarks share a client.
fn pool_key(ctx: &LinkContext) -> String {
    // `Debug` is the deterministic, total serialization available here: it
    // covers every field of both values (the typed configs derive `Serialize`
    // but this crate has no JSON dependency). A pool key only has to separate
    // links within one process, so a change to the debug format at worst
    // starts a fresh pool.
    let mut key = format!("{:?}|{:?}", ctx.params.protocol, ctx.params.server);
    // `SecretString`'s `Debug` is redacted, so the format above cannot tell two
    // passwords apart: hash the credential in (issue 031).
    if let ProtocolConfig::AnyTls(cfg) = &ctx.params.protocol
        && let Some(password) = &cfg.password
    {
        use std::fmt::Write as _;
        for byte in Sha256::digest(password.exposed().as_bytes()) {
            let _ = write!(key, "{byte:02x}");
        }
    }
    key
}

/// Dial one new session's TLS stream through the standard pipeline.
///
/// `AnyTLS` has no transport upgrade (the capability gate refuses one), so this
/// is exactly `dial → TLS`, the same two calls `chain::connect_chain` makes.
async fn dial(ctx: &LinkContext) -> Result<BoxStream, NativeError> {
    let dialed = crate::transport::connect(ctx, None).await?;
    crate::chain::secured_upgraded(ctx, dialed).await
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use leas_proto::proto_spec::endpoint::EndpointEssentials;
    use leas_proto::proto_spec::{AnyTlsConfig, ProtocolConfig, SecurityConfig};

    use super::*;
    use crate::addr::{Host, TargetAddr};
    use crate::context::NativeConnectParams;
    use crate::protocol::AuthAck;
    use crate::protocol::AuthAckSlot;

    fn padding() -> Arc<Padding> {
        Arc::new(parking_lot::RwLock::new(Arc::new(
            PaddingScheme::default_scheme().clone(),
        )))
    }

    fn target() -> TargetAddr {
        TargetAddr::new(Host::Ip("127.0.0.1".parse().expect("ip")), 80)
    }

    /// A first-hop context carrying only the fields `pool_key` reads.
    fn context(password: &str) -> LinkContext {
        let cfg = AnyTlsConfig {
            password: Some(password.into()),
            security: SecurityConfig::default(),
            remarks: None,
        };
        let params = NativeConnectParams::new(
            ProtocolConfig::AnyTls(cfg),
            EndpointEssentials::new("127.0.0.1", 8443),
            target(),
        );
        LinkContext::new(params, target())
    }

    /// Start one session on the client and keep its peer half alive: a dropped
    /// peer would end the session's read loop and the reaper would see it dead.
    async fn start_session(
        client: &Client,
        padding: &Arc<Padding>,
        seq: u64,
    ) -> tokio::io::DuplexStream {
        let (client_half, peer) = tokio::io::duplex(1024);
        let session = Session::start(
            Box::new(client_half),
            "secret",
            Arc::clone(padding),
            AuthAckSlot::new(AuthAck::Unknown),
            seq,
        )
        .await
        .expect("session starts");
        client
            .sessions
            .lock()
            .expect("pool")
            .push(Arc::new(session));
        peer
    }

    /// Issue 031: `SecretString`'s `Debug` is redacted, so the key must carry
    /// the credential digest or two passwords share one pooled session.
    #[test]
    fn pool_key_separates_password_only_differences() {
        assert_ne!(pool_key(&context("first")), pool_key(&context("second")));
        let same = context("same");
        let again = context("same");
        assert_eq!(pool_key(&same), pool_key(&again));
    }

    /// Issue 032: past the cap the least-recently-used client with no live
    /// stream is evicted, and a fresh lookup of its key builds a new client.
    #[test]
    fn registry_past_cap_evicts_the_oldest_idle_client() {
        let padding = padding();
        let base = Instant::now();
        let mut pool = HashMap::new();
        for index in 0..=MAX_CLIENTS {
            let client = Arc::new(Client::new(Arc::clone(&padding)));
            *client.last_used.lock().expect("used") =
                base + Duration::from_secs(u64::try_from(index).expect("index"));
            register(&mut pool, format!("key-{index}"), client);
        }
        assert_eq!(pool.len(), MAX_CLIENTS);
        assert!(!pool.contains_key("key-0"), "the oldest idle client goes");
        assert!(pool.contains_key("key-1"));
    }

    /// Issue 032: eviction never closes a client that carries a live stream,
    /// even when it is the oldest entry.
    #[tokio::test]
    async fn registry_never_evicts_a_client_with_a_live_stream() {
        let padding = padding();
        let base = Instant::now();
        let live = Arc::new(Client::new(Arc::clone(&padding)));
        *live.last_used.lock().expect("used") = base;
        let _peer = start_session(&live, &padding, 1).await;
        let session = live
            .sessions
            .lock()
            .expect("pool")
            .first()
            .cloned()
            .expect("one session");
        let _stream = session.open_stream(&target()).await.expect("stream");

        let mut pool = HashMap::new();
        register(&mut pool, "live".into(), Arc::clone(&live));
        for index in 1..MAX_CLIENTS {
            let client = Arc::new(Client::new(Arc::clone(&padding)));
            *client.last_used.lock().expect("used") =
                base + Duration::from_secs(u64::try_from(index).expect("index"));
            register(&mut pool, format!("idle-{index}"), client);
        }
        assert_eq!(pool.len(), MAX_CLIENTS);

        let extra = Arc::new(Client::new(Arc::clone(&padding)));
        *extra.last_used.lock().expect("used") =
            base + Duration::from_secs(u64::try_from(MAX_CLIENTS).expect("cap"));
        register(&mut pool, "new".into(), extra);

        assert!(pool.contains_key("live"), "a live stream is never cut");
        assert!(!pool.contains_key("idle-1"), "the oldest idle client goes");
        assert_eq!(pool.len(), MAX_CLIENTS);
    }

    /// Four idle sessions, all past the timeout, and a client dialed just now:
    /// the reaper keeps exactly the newest [`MIN_IDLE`] and closes the rest.
    #[tokio::test]
    async fn reaper_keeps_the_newest_idle_sessions_and_closes_the_rest() {
        let padding = padding();
        let client = Client::new(Arc::clone(&padding));
        let mut peers = Vec::new();
        for seq in 1..=4 {
            peers.push(start_session(&client, &padding, seq).await);
        }
        assert_eq!(client.sessions.lock().expect("pool").len(), 4);

        let now = Instant::now() + IDLE_TIMEOUT + Duration::from_secs(1);
        *client.last_used.lock().expect("used") = now;
        client.reap(now);

        let mut seqs: Vec<u64> = {
            let remaining = client.sessions.lock().expect("pool");
            assert_eq!(remaining.len(), MIN_IDLE);
            remaining.iter().map(|session| session.seq).collect()
        };
        seqs.sort_unstable();
        assert_eq!(seqs, vec![3, 4], "the newest idle sessions stay");
        drop(peers);
    }

    /// Issue 032: [`MIN_IDLE`] retention is time-bounded — a link the process
    /// has not talked to inside [`IDLE_TIMEOUT`] keeps no session open.
    #[tokio::test]
    async fn reaper_closes_every_idle_session_of_a_client_not_used_recently() {
        let padding = padding();
        let client = Client::new(Arc::clone(&padding));
        let mut peers = Vec::new();
        for seq in 1..=2 {
            peers.push(start_session(&client, &padding, seq).await);
        }

        client.reap(Instant::now() + IDLE_TIMEOUT + Duration::from_secs(1));

        assert!(
            client.sessions.lock().expect("pool").is_empty(),
            "a stale client keeps nothing idle"
        );
        drop(peers);
    }
}
