//! Secure DNS transport for leas: `sdns://` stamp parsing, a live resolver
//! pool over DNSCrypt/DoH/DoT/DoQ, and a latency probe.
//!
//! The crate owns the wire and the policy; it does not own persistence or
//! source URLs. [`parse_stamps`] turns source text into [`Candidate`]s,
//! [`fetch_source`] downloads one, [`measure`] times one candidate, and
//! [`DnsResolver`] serves lookups from whatever pool the caller installed via
//! [`DnsResolver::set_candidates`] — the app decides that pool and when it
//! changes.
//!
//! Policy, applied at parse: a stamp must claim `NO_LOGS|NO_FILTER`, its
//! transport address must be IPv4 and outside the local-use classes, and plain
//! DNS (and every unimplemented stamp kind) is refused. A refused stamp never
//! becomes a candidate.

// rustls 0.23.48 deprecates `ring::default_provider` (no PQ key exchange).
// Ring-only is deliberate here (workspace standard); see leas-core.
#![allow(deprecated)]
use std::collections::HashSet;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use arc_swap::ArcSwapOption;
use dns_stamp_parser::{Addr, DnsStamp, Props};
use hickory_resolver::{
    Resolver,
    config::{
        ConnectionConfig, LookupIpStrategy, NameServerConfig, ResolverConfig, ResolverOpts,
        ServerOrderingStrategy,
    },
    system_conf,
};

mod dnscrypt;

/// Upper bound on a source body (the published list is under 1 MB).
pub const MAX_SOURCE_BYTES: usize = 8 * 1024 * 1024;

/// Hard deadline for one source download.
const SOURCE_TIMEOUT: Duration = Duration::from_secs(10);

/// Runtime budget for one resolver exchange: the pool's request timeout, and
/// the ceiling a candidate may not exceed and still be installed (`measure`
/// rejects anything slower, issue 036).
pub const POOL_TIMEOUT: Duration = Duration::from_millis(500);

/// Pool behavior: 500 ms per attempt, rotate one measured resolver at a time.
/// The pool is already the measured fast set, so rotation never needs to be
/// smarter than round-robin and a hedge would leak every name to a second
/// operator.
static POOL_OPTS: std::sync::LazyLock<ResolverOpts> = std::sync::LazyLock::new(|| {
    let mut opts = ResolverOpts::default();
    opts.timeout = POOL_TIMEOUT;
    // ONE send per nameserver: `attempts` is hickory's RETRY count, and each
    // retry pays the fixed 5 s TCP/TLS CONNECT_TIMEOUT, so the default 2 made
    // a wedged resolver cost 15 s — longer than any caller deadline — while
    // the other pool members are the failover (issues 013/035, decided
    // 2026-11-23). 0 = the first send, no retry.
    opts.attempts = 0;
    // The rotation step and the parallel batch are both sized by this option,
    // so hickory's default 2 sent every lookup to two independent operators
    // whose stamps claim NO_LOGS|NO_FILTER (issue 112).
    opts.num_concurrent_reqs = 1;
    // hickory's default joins AAAA and A, so a dropped AAAA path waited out
    // the whole pool budget on every name; ask AAAA only when A was empty
    // (issue 112). IPv6-only names pay one extra round trip.
    opts.ip_strategy = LookupIpStrategy::Ipv4thenIpv6;
    opts.server_ordering_strategy = ServerOrderingStrategy::RoundRobin;
    opts
});

/// Process-wide reqwest client, built once: per-call `Client::build` pays a
/// full TLS-provider setup + connection pool on every source refresh.
/// `rustls-no-provider` needs the ring provider installed before first build —
/// done here, idempotently.
static HTTP_CLIENT: std::sync::LazyLock<reqwest::Client> = std::sync::LazyLock::new(|| {
    ensure_tls_provider();
    reqwest::Client::builder()
        .timeout(SOURCE_TIMEOUT)
        .build()
        .expect("reqwest client build must succeed")
});

/// Opt-in for artifact-supplied resolver addresses in the local-use classes
/// (loopback/private/link-local/multicast). Off by default, mirroring the
/// config layer's `allow_private_ips` default (finding f4).
const ALLOW_LOCAL_RESOLVERS: bool = false;

/// Whether an artifact-supplied stamp address may become the client's
/// resolver. Mirrors the host policy the config layer applies to profile hosts
/// (`crates/leas-config/src/import_export.rs`): an unspecified address is never
/// acceptable, and the local-use classes need an explicit opt-in. Without this,
/// an artifact line could point the client's own resolver at loopback/LAN/
/// metadata addresses and at arbitrary ports.
const fn stamp_addr_allowed(addr: IpAddr) -> bool {
    if ALLOW_LOCAL_RESOLVERS {
        return !addr.is_unspecified();
    }
    match addr {
        IpAddr::V4(v4) => {
            !(v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast())
        }
        IpAddr::V6(v6) => {
            !(v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || v6.is_multicast())
        }
    }
}

/// The transports this client can dial. Stored as the lowercase name the
/// database column carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsProtocol {
    Dnscrypt,
    Doh,
    Dot,
    Doq,
}

impl DnsProtocol {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dnscrypt => "dnscrypt",
            Self::Doh => "doh",
            Self::Dot => "dot",
            Self::Doq => "doq",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "dnscrypt" => Some(Self::Dnscrypt),
            "doh" => Some(Self::Doh),
            "dot" => Some(Self::Dot),
            "doq" => Some(Self::Doq),
            _ => None,
        }
    }
}

/// One resolver, identified by its exact stamp. Two stamps for one endpoint
/// differ by key/path and are distinct resolvers: only the live one answers.
#[derive(Clone)]
pub struct Candidate {
    /// The exact `sdns://` string — the persisted identity.
    pub stamp: String,
    pub protocol: DnsProtocol,
    /// Display endpoint: the TLS name for DoH/DoT/DoQ, the IP for `DNSCrypt`.
    pub host: String,
    pub port: u16,
    kind: Kind,
}

#[derive(Clone)]
enum Kind {
    Hickory(NameServerConfig),
    DnsCrypt(dnscrypt::DnsCryptServer),
}

/// The address a stamp dials, as a socket address.
fn stamp_addr(addr: Option<&Addr>) -> Option<SocketAddr> {
    match addr? {
        Addr::SocketAddr(addr) => Some(*addr),
        Addr::Port(_) => None,
    }
}

/// One stamp → one candidate, or `None` when the policy refuses it.
#[must_use]
pub fn candidate_from_stamp(stamp: &str) -> Option<Candidate> {
    let url = stamp.parse::<url::Url>().ok()?;
    let Ok(decoded) = DnsStamp::decode(url.as_str()) else {
        return None;
    };
    // DNSCrypt is its own wire; the parser applies the same address policy.
    if let Some(server) = dnscrypt::parse_stamp(stamp) {
        return Some(Candidate {
            stamp: stamp.to_string(),
            protocol: DnsProtocol::Dnscrypt,
            host: server.addr.ip().to_string(),
            port: server.addr.port(),
            kind: Kind::DnsCrypt(server),
        });
    }
    let (protocol, host, port, config) = match decoded {
        DnsStamp::DnsOverHttps(s) => {
            let addr = stamp_addr(s.addr.as_ref())?;
            allowed(addr, &s.props)?;
            let host = s.hostname;
            let mut conn =
                ConnectionConfig::https(Arc::from(host.as_str()), Some(Arc::from(s.path)));
            conn.port = addr.port();
            (
                DnsProtocol::Doh,
                host,
                addr.port(),
                NameServerConfig::new(addr.ip(), true, vec![conn]),
            )
        }
        DnsStamp::DnsOverTls(s) => {
            let addr = stamp_addr(s.addr.as_ref())?;
            allowed(addr, &s.props)?;
            let host = s.hostname;
            let mut conn = ConnectionConfig::tls(Arc::from(host.as_str()));
            conn.port = addr.port();
            (
                DnsProtocol::Dot,
                host,
                addr.port(),
                NameServerConfig::new(addr.ip(), true, vec![conn]),
            )
        }
        DnsStamp::DnsOverQuic(s) => {
            let addr = stamp_addr(s.addr.as_ref())?;
            allowed(addr, &s.props)?;
            let host = s.hostname;
            let mut conn = ConnectionConfig::quic(Arc::from(host.as_str()));
            conn.port = addr.port();
            (
                DnsProtocol::Doq,
                host,
                addr.port(),
                NameServerConfig::new(addr.ip(), true, vec![conn]),
            )
        }
        // A plain stamp carries no authenticated transport, so its answers are
        // forgeable by anyone on the path; never install one from artifact data.
        // The same holds for any stamp kind this client does not implement.
        _ => return None,
    };
    Some(Candidate {
        stamp: stamp.to_string(),
        protocol,
        host,
        port,
        kind: Kind::Hickory(config),
    })
}

/// Policy gate: address family/local use plus the `NO_LOGS|NO_FILTER` claim.
fn allowed(addr: SocketAddr, props: &Props) -> Option<()> {
    (addr.is_ipv4()
        && stamp_addr_allowed(addr.ip())
        && props.contains(Props::NO_LOGS)
        && props.contains(Props::NO_FILTER))
    .then_some(())
}

/// Parses source text into candidates, deduplicated by the exact stamp.
///
/// Non-`sdns://` lines (markdown headers, comments, blank lines) are ignored.
/// Stamp addresses stay IPv4-only: 467 of 893 published stamps are IPv6-only,
/// and with no IPv6 route each one burns a dial timeout.
#[must_use]
pub fn parse_stamps(text: &str) -> Vec<Candidate> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in text
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("sdns://"))
    {
        if !seen.insert(line) {
            continue;
        }
        if let Some(candidate) = candidate_from_stamp(line) {
            out.push(candidate);
        }
    }
    out
}

/// Idempotent install of the process-level rustls `CryptoProvider` (ring).
/// Required before any reqwest `Client::build` — reqwest 0.13 is built with
/// `rustls-no-provider` and panics otherwise.
fn ensure_tls_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Downloads one resolver source, bounded by [`SOURCE_TIMEOUT`] and
/// [`MAX_SOURCE_BYTES`].
///
/// Without the size cap a hostile or broken endpoint can exhaust memory;
/// without the timeout a blocked network hangs the refresh.
pub async fn fetch_source(url: &str) -> anyhow::Result<String> {
    let mut response = HTTP_CLIENT.get(url).send().await?.error_for_status()?;
    if let Some(n) = response.content_length()
        && n > MAX_SOURCE_BYTES as u64
    {
        anyhow::bail!("resolver source declares {n} bytes, over the {MAX_SOURCE_BYTES}-byte cap");
    }
    let mut bytes: Vec<u8> = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if bytes.len() + chunk.len() > MAX_SOURCE_BYTES {
            anyhow::bail!("resolver source exceeds the {MAX_SOURCE_BYTES}-byte cap");
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8(bytes)?)
}

/// One candidate's measured outcome. `latency_ms` is present exactly when the
/// lookup returned at least one address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestOutcome {
    pub stamp: String,
    /// Wall time from the call to a non-empty answer, in whole milliseconds.
    pub latency_ms: Option<u32>,
    /// The error class on failure; `None` on success.
    pub error: Option<String>,
}

/// Builds a resolver over `candidates` with the given options.
fn build_resolver(
    candidates: &[Candidate],
    opts: &ResolverOpts,
) -> anyhow::Result<Resolver<dnscrypt::DnsCryptProvider>> {
    let mut config = ResolverConfig::default();
    let mut servers = Vec::new();
    for candidate in candidates {
        match &candidate.kind {
            Kind::Hickory(name_server) => config.add_name_server(name_server.clone()),
            Kind::DnsCrypt(server) => {
                config.add_name_server(dnscrypt::name_server_config(server));
                servers.push(server.clone());
            }
        }
    }
    let provider = dnscrypt::DnsCryptProvider::new(&servers);
    Ok(Resolver::builder_with_config(config, provider)
        .with_options(opts.clone())
        .build()?)
}

/// A failed measurement: no latency, the error class kept for the tab.
fn failed(candidate: &Candidate, error: impl Into<String>) -> TestOutcome {
    TestOutcome {
        stamp: candidate.stamp.clone(),
        latency_ms: None,
        error: Some(error.into()),
    }
}

/// Times one candidate against `domain`. Never fails: a build error is an
/// outcome with its message.
///
/// The reported latency is the WARM lookup's: establishment (a `DNSCrypt`
/// certificate fetch, a `DoT`/`DoH` handshake) is paid once and the pool then
/// serves the cached connection, so measuring the cold query rejected a good
/// resolver for a cost it never pays again (issue 111). The cache is disabled
/// so the second lookup goes to the wire instead of returning the first
/// answer from hickory's cache.
///
/// Admission is exactly two facts: the COLD lookup succeeds inside the
/// measurement window (`timeout`, 2 s in the app) and the WARM lookup is
/// within [`POOL_TIMEOUT`]. The runtime cold path is deliberately not the
/// measurement clock: on a UDP-blocked network `DNSCrypt` converges through
/// its per-endpoint `UdpFallback` (≤ 3 probes, then TCP-only, which serves
/// RTT ≤ ~125 ms), so the first one or two runtime queries after a pool
/// rebuild may fail while that memory converges — and the measurement's
/// provider is not the runtime's, so no shared state could pre-pay it.
/// A far resolver can therefore be admitted yet never serve: on a working
/// UDP path the runtime needs RTT ≤ ~167 ms (else its first-query probe
/// half is < one RTT), and converged TCP-only needs ≤ ~125 ms, while the
/// warm gate admits up to RTT ~500 ms. A member in that band can consume a
/// whole pool round and fail that lookup outright (rotation spreads the
/// failures, it does not absorb them) — the same trade the native
/// transports already make.
async fn measure_one(candidate: &Candidate, domain: &str, timeout: Duration) -> TestOutcome {
    let mut opts = ResolverOpts::default();
    opts.timeout = timeout;
    opts.attempts = 1;
    opts.cache_size = 0;
    // The tested resolver must answer the way the pool will ask: measure with
    // the pool's record-type policy, or a resolver that drops AAAA looks slow
    // only because the test joined a query the runtime never sends (112).
    opts.ip_strategy = POOL_OPTS.ip_strategy;
    let resolver = match build_resolver(std::slice::from_ref(candidate), &opts) {
        Ok(resolver) => resolver,
        Err(e) => return failed(candidate, e.to_string()),
    };
    // A candidate that cannot answer at all — certificate fetch, handshake,
    // transport — is not admitted regardless of what a warm query would do.
    match tokio::time::timeout(timeout, resolver.lookup_ip(domain)).await {
        Ok(Ok(answer)) if answer.iter().next().is_some() => {}
        Ok(Ok(_)) => return failed(candidate, "empty answer"),
        Ok(Err(e)) => return failed(candidate, e.to_string()),
        Err(_) => return failed(candidate, "timed out"),
    }
    let started = Instant::now();
    match tokio::time::timeout(timeout, resolver.lookup_ip(domain)).await {
        Ok(Ok(answer)) if answer.iter().next().is_some() => {
            let elapsed = started.elapsed();
            // The test window is wider than the runtime window, so a slow
            // answer here is not a usable resolver: the pool installs it and
            // every real lookup then fails at `POOL_TIMEOUT` (issue 036).
            if elapsed > POOL_TIMEOUT {
                return failed(
                    candidate,
                    format!(
                        "slower than the {}-ms pool budget",
                        POOL_TIMEOUT.as_millis()
                    ),
                );
            }
            TestOutcome {
                stamp: candidate.stamp.clone(),
                latency_ms: Some(u32::try_from(elapsed.as_millis()).unwrap_or(u32::MAX)),
                error: None,
            }
        }
        Ok(Ok(_)) => failed(candidate, "empty answer"),
        Ok(Err(e)) => failed(candidate, e.to_string()),
        Err(_) => failed(candidate, "timed out"),
    }
}

/// Measures every candidate against `domain`, at most `concurrency` in flight.
///
/// Results keep the input order. An answer slower than [`POOL_TIMEOUT`] is
/// reported as an error: it cannot serve a runtime lookup (issue 036).
pub async fn measure(
    candidates: &[Candidate],
    domain: &str,
    timeout: Duration,
    concurrency: usize,
) -> Vec<TestOutcome> {
    let mut out = Vec::with_capacity(candidates.len());
    // `join_all` per chunk, not a `buffered` stream: the stream adapter needs
    // the per-item future type to be uniform across lifetimes, which a future
    // borrowing `domain` is not (the spawn in `ops::dns` saw it as
    // "FnOnce is not general enough"). Chunking is the same concurrency bound.
    for chunk in candidates.chunks(concurrency.max(1)) {
        out.extend(
            futures_util::future::join_all(
                chunk
                    .iter()
                    .map(|candidate| measure_one(candidate, domain, timeout)),
            )
            .await,
        );
    }
    out
}

/// The OS resolver keeps the configuration `resolv.conf` supplied (servers,
/// search, ndots) but takes the pool's bounds: hickory's defaults (5 s, and
/// `attempts` as retries) let one stalled resolver outlast every caller
/// (issue 035).
fn system_opts(mut opts: ResolverOpts) -> ResolverOpts {
    opts.timeout = POOL_TIMEOUT;
    opts.attempts = POOL_OPTS.attempts;
    // The same per-query policy as the stamp pool: a multi-server resolv.conf
    // must not fan one lookup out, nor wait on a joined AAAA query (112).
    opts.num_concurrent_reqs = POOL_OPTS.num_concurrent_reqs;
    opts.ip_strategy = POOL_OPTS.ip_strategy;
    opts
}

/// The OS resolver configuration as a pool, or `None` when the host has none
/// (a container without `resolv.conf`, a registry failure). A missing
/// configuration is a lookup error, never a panic: `lookup_ip` runs inside the
/// routing engine's connection task.
fn build_system_resolver() -> Option<Arc<Resolver<dnscrypt::DnsCryptProvider>>> {
    let (config, opts) = system_conf::read_system_conf().ok()?;
    Resolver::builder_with_config(config, dnscrypt::DnsCryptProvider::new(&[]))
        .with_options(system_opts(opts))
        .build()
        .ok()
        .map(Arc::new)
}

/// How long an answer counts as proof that its resolver is still alive.
///
/// A tunnel resolver that answered inside this window is "alive" even if the
/// next lookup fails; a resolver that has not answered for longer is not, and
/// only then may a lookup fall back to the local pool (the one leak the policy
/// permits).
pub const RESOLVER_ALIVE_WINDOW: Duration = Duration::from_secs(600);

/// Where a lookup's answer came from, so a caller can log the one permitted
/// fallback and a test can assert which path ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsScope {
    /// The caller-supplied transport (a `WireGuard` tunnel), or an IP literal.
    Tunnel,
    /// The user's measured stamp pool.
    Pool,
    /// The OS resolver configuration.
    System,
}

/// Resolution over a transport `leas-dns` does not own (a userspace tunnel, a
/// test double).
///
/// Policy, liveness and the local fallback stay here; the implementation owns
/// the wire and its servers. `lookup` reports failure by error; it must not
/// apply a fallback of its own.
pub trait PlainResolver: Send + Sync {
    /// Resolve `hostname`. `ipv6` widens the answer set.
    fn lookup<'a>(
        &'a self,
        hostname: &'a str,
        ipv6: bool,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<IpAddr>>> + Send + 'a>>;
}

struct PlainEntry {
    resolver: Arc<dyn PlainResolver>,
    last_success: Mutex<Option<Instant>>,
    /// The local fallback is permitted once per outage, with one WARN: a
    /// silently repeated fallback is the leak the policy exists to bound
    /// (`spec 2026-11-26 §3.7`). A tunnel answer resets it, so the next outage
    /// gets its own single fallback.
    fallback_used: AtomicBool,
}

/// The live resolver pool. Reads are one atomic load; a swap is rare and sync.
///
/// `ArcSwapOption` (not a lock): the read side is every lookup, and
/// `load_full` hands the `Arc` back with no guard, so an in-flight lookup
/// finishes on the pool it started with while every holder — including the
/// routing adapter's `Arc<DnsResolver>` — sees the next one.
pub struct DnsResolver {
    resolver: ArcSwapOption<Resolver<dnscrypt::DnsCryptProvider>>,
    /// OS resolver config, built at most once and never replaced: the fallback
    /// when no candidates are installed. `None` caches an unreadable
    /// configuration instead of panicking on every lookup.
    system: OnceLock<Option<Arc<Resolver<dnscrypt::DnsCryptProvider>>>>,
    /// A caller-owned transport (a tunnel) that takes precedence over the pool.
    plain: ArcSwapOption<PlainEntry>,
}

impl DnsResolver {
    #[must_use]
    pub fn new() -> Self {
        Self {
            resolver: ArcSwapOption::empty(),
            system: OnceLock::new(),
            plain: ArcSwapOption::empty(),
        }
    }

    /// Installs a new pool. An empty slice leaves the resolver unconfigured
    /// (lookups fall back to the OS configuration).
    pub fn set_candidates(&self, candidates: &[Candidate]) -> anyhow::Result<()> {
        if candidates.is_empty() {
            self.resolver.store(None);
            return Ok(());
        }
        let resolver = build_resolver(candidates, &POOL_OPTS)?;
        self.resolver.store(Some(Arc::new(resolver)));
        Ok(())
    }

    /// Whether a pool is installed (the UI's "no resolvers yet" state).
    #[must_use]
    pub fn is_configured(&self) -> bool {
        self.resolver.load().is_some()
    }

    /// Install a caller-owned transport (a tunnel) that takes precedence.
    pub fn set_plain_resolver(&self, resolver: Arc<dyn PlainResolver>) {
        self.plain.store(Some(Arc::new(PlainEntry {
            resolver,
            last_success: Mutex::new(None),
            fallback_used: AtomicBool::new(false),
        })));
    }

    /// Remove the caller-owned transport (session end).
    pub fn clear_plain_resolver(&self) {
        self.plain.store(None);
    }

    /// Whether a caller-owned transport is installed.
    #[must_use]
    pub fn has_plain_resolver(&self) -> bool {
        self.plain.load().is_some()
    }

    /// Mark the plain transport as freshly successful (tests and the
    /// `WireGuard` session's first answer).
    #[cfg(test)]
    fn force_plain_last_success(&self, ago: Duration) {
        if let Some(entry) = self.plain.load_full() {
            *entry.last_success.lock().expect("plain liveness lock") =
                Instant::now().checked_sub(ago);
        }
    }

    /// Resolves `hostname`, returning all addresses as a boxed slice — one
    /// contiguous allocation, no growth headroom, so cache and callers hold
    /// exactly the answer. IPv6 results are included when `allow_ipv6`.
    pub async fn lookup_ip(
        &self,
        hostname: &str,
        allow_ipv6: bool,
    ) -> anyhow::Result<Box<[IpAddr]>> {
        self.lookup_ip_scoped(hostname, allow_ipv6)
            .await
            .map(|(ips, _)| ips)
    }

    /// Resolve `hostname` and report which path answered.
    ///
    /// The caller-owned transport wins while it is alive: a resolver that
    /// answered inside [`RESOLVER_ALIVE_WINDOW`] keeps its errors (a broken
    /// tunnel is an error, not a silent local lookup). Only a transport with
    /// no answer inside the window falls through to the pool or the system
    /// resolver — once per outage, the one fallback the policy allows; a
    /// tunnel answer resets it.
    pub async fn lookup_ip_scoped(
        &self,
        hostname: &str,
        allow_ipv6: bool,
    ) -> anyhow::Result<(Box<[IpAddr]>, DnsScope)> {
        if let Ok(ip) = hostname.parse::<IpAddr>() {
            return Ok((vec![ip].into_boxed_slice(), DnsScope::Tunnel));
        }
        if let Some(entry) = self.plain.load_full() {
            let last_success = *entry.last_success.lock().expect("plain liveness lock");
            match entry.resolver.lookup(hostname, allow_ipv6).await {
                Ok(mut ips) => {
                    if !allow_ipv6 {
                        ips.retain(IpAddr::is_ipv4);
                    }
                    if ips.is_empty() {
                        anyhow::bail!("{hostname}: the tunnel resolver returned no address");
                    }
                    *entry.last_success.lock().expect("plain liveness lock") = Some(Instant::now());
                    // A recovered tunnel starts a fresh outage: the oracle
                    // permits one local fallback per outage, not per session.
                    entry.fallback_used.store(false, Ordering::Relaxed);
                    return Ok((ips.into_boxed_slice(), DnsScope::Tunnel));
                }
                Err(error) => {
                    let alive = last_success.is_some_and(|at| at.elapsed() < RESOLVER_ALIVE_WINDOW);
                    if alive {
                        return Err(error);
                    }
                    // No answer inside the window: the transport is not alive,
                    // so the local pool takes this lookup — once per outage,
                    // and never silently (the leak is bounded and reported,
                    // `spec 2026-11-26 §3.7`). A spent fallback means the
                    // tunnel's error IS the answer: repeating the local lookup
                    // would leak every name for as long as the tunnel stays
                    // stale (issue 064).
                    if entry.fallback_used.swap(true, Ordering::Relaxed) {
                        return Err(error);
                    }
                    tracing::warn!(
                        host = hostname,
                        "dns: no tunnel resolver alive; resolving locally"
                    );
                }
            }
        }
        let pool = self.resolver.load_full();
        let scope = if pool.is_some() {
            DnsScope::Pool
        } else {
            DnsScope::System
        };
        let Some(resolver) =
            pool.or_else(|| self.system.get_or_init(build_system_resolver).clone())
        else {
            anyhow::bail!(
                "no resolver pool installed and the OS resolver configuration is unreadable"
            );
        };
        let ips: Vec<IpAddr> = resolver
            .lookup_ip(hostname)
            .await?
            .iter()
            .filter(|ip| allow_ipv6 || ip.is_ipv4())
            .collect();
        Ok((ips.into_boxed_slice(), scope))
    }
}

impl Default for DnsResolver {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::{DnsResolver, DnsScope, PlainResolver, RESOLVER_ALIVE_WINDOW};
    use std::future::Future;
    use std::net::{IpAddr, Ipv4Addr};
    use std::pin::Pin;
    use std::sync::atomic::AtomicUsize;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use hickory_resolver::proto::rr::RecordType;

    /// A plain transport whose answer is scripted, so each policy branch is
    /// reachable without a tunnel or a network.
    struct FakePlain {
        answer: Mutex<Result<Vec<IpAddr>, String>>,
    }

    impl FakePlain {
        fn new(answer: Result<Vec<IpAddr>, &str>) -> Arc<Self> {
            Arc::new(Self {
                answer: Mutex::new(answer.map_err(str::to_string)),
            })
        }

        fn set(&self, answer: Result<Vec<IpAddr>, &str>) {
            *self.answer.lock().unwrap() = answer.map_err(str::to_string);
        }
    }

    impl PlainResolver for FakePlain {
        fn lookup<'a>(
            &'a self,
            _hostname: &'a str,
            _ipv6: bool,
        ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<IpAddr>>> + Send + 'a>> {
            Box::pin(async move {
                match &*self.answer.lock().unwrap() {
                    Ok(ips) => Ok(ips.clone()),
                    Err(error) => anyhow::bail!("{error}"),
                }
            })
        }
    }

    #[tokio::test]
    async fn a_live_tunnel_answers_and_new_answers_refresh_its_liveness() {
        let resolver = DnsResolver::new();
        let plain = FakePlain::new(Ok(vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))]));
        resolver.set_plain_resolver(plain.clone());
        let (ips, scope) = resolver
            .lookup_ip_scoped("example.com", true)
            .await
            .unwrap();
        assert_eq!(ips.as_ref(), &[IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))]);
        assert_eq!(scope, DnsScope::Tunnel);

        // The stamp pool is empty, so a failure AFTER a success cannot be a
        // fallback: it is a live tunnel's error.
        plain.set(Err("tunnel down"));
        let error = resolver.lookup_ip("example.com", true).await.unwrap_err();
        assert!(error.to_string().contains("tunnel down"), "{error}");
    }

    #[tokio::test]
    async fn a_tunnel_with_no_answer_in_the_window_falls_back_locally() {
        let resolver = DnsResolver::new();
        let plain = FakePlain::new(Err("never answered"));
        resolver.set_plain_resolver(plain);
        // No success was ever stamped, so the local path runs. A host with a
        // usable resolv.conf resolves (System scope); one without reports the
        // missing pool. Either way the answer is not the tunnel's.
        match resolver.lookup_ip_scoped("example.com", true).await {
            Ok((_, scope)) => assert_ne!(scope, DnsScope::Tunnel),
            Err(error) => assert!(
                !error.to_string().contains("never answered"),
                "the local path must be attempted, got the tunnel's error: {error}"
            ),
        }
    }

    #[tokio::test]
    async fn an_expired_success_is_not_liveness() {
        let resolver = DnsResolver::new();
        let plain = FakePlain::new(Err("stale"));
        resolver.set_plain_resolver(plain);
        resolver.force_plain_last_success(RESOLVER_ALIVE_WINDOW + Duration::from_secs(1));
        // Stale stamp + failure => the local path, not the tunnel's error.
        match resolver.lookup_ip_scoped("example.com", true).await {
            Ok((_, scope)) => assert_ne!(scope, DnsScope::Tunnel),
            Err(error) => assert!(
                !error.to_string().contains("stale"),
                "a stale stamp must not surface the tunnel's error: {error}"
            ),
        }

        // A fresh stamp makes the same failure the tunnel's own.
        resolver.force_plain_last_success(Duration::from_secs(1));
        let error = resolver.lookup_ip("example.com", true).await.unwrap_err();
        assert!(error.to_string().contains("stale"), "{error}");
    }

    #[tokio::test]
    async fn the_one_local_fallback_is_spent_not_just_logged() {
        let resolver = DnsResolver::new();
        let plain = FakePlain::new(Err("tunnel down"));
        resolver.set_plain_resolver(plain);
        resolver.force_plain_last_success(RESOLVER_ALIVE_WINDOW + Duration::from_secs(1));

        // The first failing lookup spends the one permitted local fallback.
        match resolver.lookup_ip_scoped("example.com", true).await {
            Ok((_, scope)) => assert_ne!(scope, DnsScope::Tunnel),
            Err(error) => assert!(
                !error.to_string().contains("tunnel down"),
                "the first fallback must run locally: {error}"
            ),
        }

        // The second has no fallback left: the tunnel's error is the answer,
        // not a silent local lookup.
        let error = resolver.lookup_ip("example.com", true).await.unwrap_err();
        assert!(
            error.to_string().contains("tunnel down"),
            "a spent fallback must surface the tunnel's error, got: {error}"
        );
    }

    #[tokio::test]
    async fn a_tunnel_answer_resets_the_spent_fallback() {
        let resolver = DnsResolver::new();
        let plain = FakePlain::new(Err("tunnel down"));
        resolver.set_plain_resolver(plain.clone());
        resolver.force_plain_last_success(RESOLVER_ALIVE_WINDOW + Duration::from_secs(1));

        let _ = resolver.lookup_ip("example.com", true).await;
        let error = resolver.lookup_ip("example.com", true).await.unwrap_err();
        assert!(error.to_string().contains("tunnel down"), "{error}");

        // A tunnel answer resets the fallback (one per outage, not per
        // session), so the next stale failure may run locally again.
        plain.set(Ok(vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))]));
        resolver.lookup_ip("example.com", true).await.unwrap();
        resolver.force_plain_last_success(RESOLVER_ALIVE_WINDOW + Duration::from_secs(1));
        plain.set(Err("tunnel down"));
        match resolver.lookup_ip_scoped("example.com", true).await {
            Ok((_, scope)) => assert_ne!(scope, DnsScope::Tunnel),
            Err(error) => assert!(
                !error.to_string().contains("tunnel down"),
                "the reset fallback must run locally: {error}"
            ),
        }
    }

    #[tokio::test]
    async fn an_ip_literal_never_leaves_the_tunnel_scope() {
        let resolver = DnsResolver::new();
        let (ips, scope) = resolver.lookup_ip_scoped("192.0.2.7", false).await.unwrap();
        assert_eq!(ips.as_ref(), &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))]);
        assert_eq!(scope, DnsScope::Tunnel);
    }

    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A dns.aa.net.uk `DoH` stamp published with an IPv4 address.
    const STAMP_IPV4: &str =
        "sdns://AgcAAAAAAAAADTIxNy4xNjkuMjAuMjIADWRucy5hYS5uZXQudWsKL2Rucy1xdWVyeQ";
    /// The same resolver published with an IPv6-only address.
    const STAMP_IPV6: &str =
        "sdns://AgcAAAAAAAAAEFsyMDAxOjhiMDo6MjAyMl0ADWRucy5hYS5uZXQudWsKL2Rucy1xdWVyeQ";
    /// `AdGuard` `2.dnscrypt.unfiltered.ns1.adguard.com`.
    const STAMP_DNSCRYPT: &str = "sdns://AQcAAAAAAAAAEjk0LjE0MC4xNC4xNDA6NTQ0MyC16ETWuDo-PhJo62gfvqcN48X6aNvWiBQdvy7AZrLa-iUyLmRuc2NyeXB0LnVuZmlsdGVyZWQubnMxLmFkZ3VhcmQuY29t";

    /// Serves `body` as a single HTTP response on an ephemeral loopback port,
    /// returning the URL. Lets the download path run without the network.
    async fn serve(body: String) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        std::mem::drop(tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let body = body.clone();
                tokio::spawn(async move {
                    let mut buf = [0_u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                });
            }
        }));
        format!("http://{addr}/public-resolvers.md")
    }

    #[test]
    fn parse_stamps_dedupes_and_applies_policy() {
        // The markdown header, a duplicate, an IPv6-only stamp, a bogus line
        // and a plain stamp must all collapse to the one usable candidate.
        let text = format!(
            "# DNSCrypt resolver list\n{STAMP_IPV4}\nnot a stamp\n{STAMP_IPV4}\n{STAMP_IPV6}\nsdns://AAYAAAAAAAAACTEyNy4wLjAuMQ\n"
        );
        let parsed = parse_stamps(&text);
        assert_eq!(parsed.len(), 1, "only the IPv4 DoH stamp is usable");
        assert_eq!(parsed[0].protocol, DnsProtocol::Doh);
        assert_eq!(parsed[0].host, "dns.aa.net.uk");
        assert_eq!(parsed[0].port, 443);
    }

    #[test]
    fn dnscrypt_stamps_become_candidates() {
        let parsed = parse_stamps(&format!("# list\n{STAMP_DNSCRYPT}\n"));
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].protocol, DnsProtocol::Dnscrypt);
        assert_eq!(parsed[0].host, "94.140.14.140");
        assert_eq!(parsed[0].port, 5443);
    }

    #[test]
    fn stamp_addr_policy_matches_host_policy() {
        for bad in [
            "127.0.0.1",
            "10.0.0.1",
            "192.168.1.1",
            "169.254.1.1",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "fe80::1",
            "::",
        ] {
            assert!(
                !stamp_addr_allowed(bad.parse().unwrap()),
                "{bad} must be refused"
            );
        }
        for good in [
            "1.1.1.1",
            "8.8.8.8",
            "217.169.20.22",
            "2606:4700:4700::1111",
        ] {
            assert!(
                stamp_addr_allowed(good.parse().unwrap()),
                "{good} must be allowed"
            );
        }
    }

    /// A plain (unauthenticated) stamp and a stamp pointing at a local-use
    /// address must both be refused, while the published public stamp is still
    /// accepted (finding f4).
    #[test]
    fn plain_and_local_stamps_never_become_candidates() {
        // Plain 127.0.0.1, props NO_LOGS|NO_FILTER.
        const PLAIN_LOOPBACK: &str = "sdns://AAYAAAAAAAAACTEyNy4wLjAuMQ";
        // DoT 127.0.0.1:<port>, TLS name v12-verify.example.
        const DOT_LOOPBACK: &str =
            "sdns://AwYAAAAAAAAADzEyNy4wLjAuMTozMzk5OQASdjEyLXZlcmlmeS5leGFtcGxl";
        for stamp in [PLAIN_LOOPBACK, DOT_LOOPBACK] {
            assert!(
                candidate_from_stamp(stamp).is_none(),
                "must be refused: {stamp}"
            );
        }
        assert!(candidate_from_stamp(STAMP_IPV4).is_some());
    }

    #[test]
    fn an_empty_pool_leaves_the_resolver_unconfigured() {
        let resolver = DnsResolver::new();
        assert!(!resolver.is_configured());
        resolver.set_candidates(&[]).unwrap();
        assert!(!resolver.is_configured());
        let candidates = parse_stamps(&format!("{STAMP_IPV4}\n"));
        resolver.set_candidates(&candidates).unwrap();
        assert!(resolver.is_configured());
    }

    /// A TCP listener that accepts and never answers: the probe must time out
    /// and report the class, not hang.
    #[tokio::test]
    async fn measure_times_out_a_stalled_server() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        std::mem::drop(tokio::spawn(async move {
            // Hold every accepted stream open without writing.
            // Leak every accepted stream: the point is a connected peer that
            // never answers, and a dropped stream would close it.
            while let Ok((stream, _)) = listener.accept().await {
                std::mem::forget(stream);
            }
        }));
        let mut conn = ConnectionConfig::tls(Arc::from("stalled.example"));
        conn.port = addr.port();
        let candidate = Candidate {
            stamp: "sdns://test-stalled".to_string(),
            protocol: DnsProtocol::Dot,
            host: "stalled.example".to_string(),
            port: addr.port(),
            kind: Kind::Hickory(NameServerConfig::new(addr.ip(), true, vec![conn])),
        };
        let started = Instant::now();
        let outcomes = measure(&[candidate], "example.com", Duration::from_millis(200), 1).await;
        assert_eq!(outcomes.len(), 1);
        assert!(outcomes[0].latency_ms.is_none());
        assert_eq!(outcomes[0].error.as_deref(), Some("timed out"));
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn fetch_source_refuses_an_oversized_body() {
        let url = serve("x".repeat(MAX_SOURCE_BYTES + 1)).await;
        let err = fetch_source(&url)
            .await
            .expect_err("an over-cap body must be refused");
        assert!(
            err.to_string().contains("cap"),
            "error names the cap: {err}"
        );
    }

    #[tokio::test]
    async fn fetch_source_returns_the_body() {
        let url = serve(format!("# list\n{STAMP_IPV4}\n")).await;
        let body = fetch_source(&url).await.expect("body");
        assert_eq!(parse_stamps(&body).len(), 1);
    }

    /// The `DNSCrypt` transport end to end: one published server stamp and no
    /// hickory name server at all.
    #[tokio::test]
    #[ignore = "requires network (DNSCrypt resolver)"]
    async fn live_dnscrypt_only_lookup() -> anyhow::Result<()> {
        let resolver = DnsResolver::new();
        resolver.set_candidates(&parse_stamps(STAMP_DNSCRYPT))?;
        let ips = resolver.lookup_ip("example.com", true).await?;
        assert!(!ips.is_empty(), "DNSCrypt lookup returned no address");
        Ok(())
    }

    /// A nameserver that accepts a TCP connection and never answers, counting
    /// each connection. A TCP DNS request is one connection, so hickory's
    /// `attempts` (a RETRY count, not a send count) is visible here.
    async fn silent_tcp() -> (SocketAddr, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&seen);
        std::mem::drop(tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                // Hold the connection open without answering: dropping it
                // would close the peer and end the attempt early.
                std::mem::forget(stream);
            }
        }));
        (addr, seen)
    }

    /// A TCP candidate pointed at a loopback fixture, built past the stamp
    /// policy on purpose: tests own the fixture address.
    fn tcp_candidate(addr: SocketAddr) -> Candidate {
        let mut conn = ConnectionConfig::tcp();
        conn.port = addr.port();
        Candidate {
            stamp: format!("sdns://test-tcp-{}", addr.port()),
            // Label only; `Kind` decides the wire.
            protocol: DnsProtocol::Dot,
            host: "test.local".to_string(),
            port: addr.port(),
            kind: Kind::Hickory(NameServerConfig::new(addr.ip(), true, vec![conn])),
        }
    }

    /// A UDP candidate pointed at a loopback fixture, built past the stamp
    /// policy on purpose: tests own the fixture address.
    fn udp_candidate(addr: SocketAddr) -> Candidate {
        let mut conn = ConnectionConfig::udp();
        conn.port = addr.port();
        Candidate {
            stamp: format!("sdns://test-udp-{}", addr.port()),
            // Label only; `Kind` decides the wire.
            protocol: DnsProtocol::Dot,
            host: "test.local".to_string(),
            port: addr.port(),
            kind: Kind::Hickory(NameServerConfig::new(addr.ip(), true, vec![conn])),
        }
    }

    /// How the DNS fixture answers: which sends are delayed, whether answers
    /// are empty, whether AAAA is blackholed.
    #[derive(Clone, Copy)]
    struct FixturePlan {
        /// Delay every answer for the first N sends.
        slow_first: usize,
        /// Delay every answer from send N on (`usize::MAX` = never).
        delay_after: usize,
        delay: Duration,
        /// Answer every query with NODATA (no records) instead of an A record.
        nodata: bool,
        drop_aaaa: bool,
    }

    impl Default for FixturePlan {
        fn default() -> Self {
            Self {
                slow_first: 0,
                delay_after: usize::MAX,
                delay: Duration::ZERO,
                nodata: false,
                drop_aaaa: false,
            }
        }
    }

    /// A UDP DNS responder: one A record `203.0.113.7` for every query. It
    /// counts every query (and every AAAA query) and follows `plan`, so the
    /// pool's per-lookup shape, the cold and warm measurement and the
    /// record-type policy are observable.
    struct DnsFixture {
        addr: SocketAddr,
        queries: Arc<AtomicUsize>,
        aaaa: Arc<AtomicUsize>,
    }

    async fn serve_dns_counting(plan: FixturePlan) -> DnsFixture {
        let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = socket.local_addr().unwrap();
        let queries = Arc::new(AtomicUsize::new(0));
        let aaaa = Arc::new(AtomicUsize::new(0));
        let (query_count, aaaa_count) = (Arc::clone(&queries), Arc::clone(&aaaa));
        std::mem::drop(tokio::spawn(async move {
            let mut buf = [0_u8; 512];
            while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
                if len < 12 {
                    continue;
                }
                let sent = query_count.fetch_add(1, Ordering::SeqCst);
                // End of the question: labels, then QTYPE + QCLASS.
                let mut off = 12;
                while off < len && buf[off] != 0 {
                    off += usize::from(buf[off]) + 1;
                }
                off = (off + 5).min(len);
                // AAAA is QTYPE 28, four bytes before the question's end.
                let is_aaaa = off >= 4 && u16::from_be_bytes([buf[off - 4], buf[off - 3]]) == 28;
                if is_aaaa {
                    aaaa_count.fetch_add(1, Ordering::SeqCst);
                }
                if is_aaaa && plan.drop_aaaa {
                    continue;
                }
                let mut response = Vec::with_capacity(off + 16);
                response.extend_from_slice(&buf[..off]);
                response[2] = 0x81; // QR=1, RD=1
                response[3] = 0x80; // RA=1, rcode=0
                // ANCOUNT = 0 for NODATA, 1 for the A record below.
                let answers = u16::from(!plan.nodata);
                response[6] = answers.to_be_bytes()[0];
                response[7] = answers.to_be_bytes()[1];
                response[8] = 0; // NSCOUNT = 0
                response[9] = 0;
                response[10] = 0; // ARCOUNT = 0 (drop any EDNS OPT)
                response[11] = 0;
                if !plan.nodata {
                    response.extend_from_slice(&[
                        0xC0, 0x0C, // name: pointer to the question
                        0x00, 0x01, // A
                        0x00, 0x01, // IN
                        0x00, 0x00, 0x00, 0x3C, // TTL 60
                        0x00, 0x04, // RDLENGTH
                        203, 0, 113, 7,
                    ]);
                }
                let socket = Arc::clone(&socket);
                std::mem::drop(tokio::spawn(async move {
                    let slow = sent < plan.slow_first || sent >= plan.delay_after;
                    if slow && !plan.delay.is_zero() {
                        tokio::time::sleep(plan.delay).await;
                    }
                    let _ = socket.send_to(&response, peer).await;
                }));
            }
        }));
        DnsFixture {
            addr,
            queries,
            aaaa,
        }
    }

    /// A minimal UDP DNS responder: one A record `203.0.113.7` for every
    /// query. Proves `set_candidates` installs a pool that SERVES a lookup,
    /// not merely `is_configured`.
    async fn serve_dns() -> SocketAddr {
        serve_dns_counting(FixturePlan::default()).await.addr
    }

    /// The same responder, answering every query after `delay` — a candidate
    /// that is up but slower than the pool budget.
    async fn serve_dns_delayed(delay: Duration) -> SocketAddr {
        serve_dns_counting(FixturePlan {
            slow_first: usize::MAX,
            delay,
            ..FixturePlan::default()
        })
        .await
        .addr
    }

    /// The same responder answering A and blackholing AAAA — the common
    /// filtering/CPE resolver shape.
    async fn serve_dns_dropping_aaaa() -> SocketAddr {
        serve_dns_counting(FixturePlan {
            drop_aaaa: true,
            ..FixturePlan::default()
        })
        .await
        .addr
    }

    /// 013: hickory reads `attempts` as RETRIES, so `attempts = 1` is two
    /// sends and a wedged name server costs 2 × 5 s. One silent nameserver
    /// must see exactly one connection.
    #[tokio::test]
    async fn a_silent_nameserver_sees_exactly_one_send() {
        let (addr, seen) = silent_tcp().await;
        let resolver = build_resolver(&[tcp_candidate(addr)], &POOL_OPTS).unwrap();
        let lookup = tokio::time::timeout(
            Duration::from_secs(3),
            resolver.lookup("example.com.", RecordType::A),
        )
        .await;
        assert!(lookup.is_ok(), "the pool budget must end the lookup early");
        assert!(lookup.unwrap().is_err());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            seen.load(Ordering::SeqCst),
            1,
            "attempts must mean one send, not attempts + 1"
        );
    }

    /// 035: the OS resolver keeps its `resolv.conf` configuration but takes
    /// the pool's bounds, so a stalled fallback costs one send, not three.
    #[tokio::test]
    async fn the_system_resolver_takes_the_pool_bounds() {
        let (addr, seen) = silent_tcp().await;
        let mut config = ResolverConfig::default();
        let mut conn = ConnectionConfig::tcp();
        conn.port = addr.port();
        config.add_name_server(NameServerConfig::new(addr.ip(), true, vec![conn]));
        let resolver = Resolver::builder_with_config(config, dnscrypt::DnsCryptProvider::new(&[]))
            .with_options(system_opts(ResolverOpts::default()))
            .build()
            .unwrap();
        let started = Instant::now();
        let lookup = tokio::time::timeout(
            Duration::from_secs(3),
            resolver.lookup("example.com.", RecordType::A),
        )
        .await;
        assert!(lookup.is_ok(), "the fallback must be bounded");
        assert!(lookup.unwrap().is_err());
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "one send at the pool budget ends well inside 2 s"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(seen.load(Ordering::SeqCst), 1, "the OS resolver sends once");
    }

    /// 112: the OS resolver takes the pool's per-query policy, so a
    /// multi-server `resolv.conf` does not fan a lookup out or join AAAA.
    #[test]
    fn the_system_resolver_takes_the_pool_policy() {
        let opts = system_opts(ResolverOpts::default());
        assert_eq!(opts.num_concurrent_reqs, 1);
        assert_eq!(opts.ip_strategy, LookupIpStrategy::Ipv4thenIpv6);
    }

    /// 112: one lookup is one upstream exchange on one resolver, and an A
    /// answer never waits on a joined AAAA query.
    #[tokio::test]
    async fn a_lookup_sends_one_query_to_one_resolver() {
        let first = serve_dns_counting(FixturePlan::default()).await;
        let second = serve_dns_counting(FixturePlan::default()).await;
        let resolver = DnsResolver::new();
        resolver
            .set_candidates(&[udp_candidate(first.addr), udp_candidate(second.addr)])
            .expect("install the pool");
        let ips = resolver
            .lookup_ip("example.com", true)
            .await
            .expect("lookup");
        assert_eq!(ips.as_ref(), [IpAddr::from([203, 0, 113, 7])]);
        let total = first.queries.load(Ordering::SeqCst) + second.queries.load(Ordering::SeqCst);
        assert_eq!(total, 1, "one lookup must be one upstream exchange");
        let aaaa = first.aaaa.load(Ordering::SeqCst) + second.aaaa.load(Ordering::SeqCst);
        assert_eq!(aaaa, 0, "A answered, so AAAA must not be joined");
    }

    /// 111: the admission number is the WARM lookup, so establishment (a
    /// certificate fetch, a handshake) is not charged to the candidate.
    #[tokio::test]
    async fn a_candidate_is_measured_warm() {
        let fixture = serve_dns_counting(FixturePlan {
            slow_first: 1,
            delay: Duration::from_millis(150),
            ..FixturePlan::default()
        })
        .await;
        let outcome = measure_one(
            &udp_candidate(fixture.addr),
            "example.com",
            Duration::from_secs(2),
        )
        .await;
        assert!(outcome.error.is_none(), "{outcome:?}");
        let latency = outcome.latency_ms.expect("latency");
        assert!(
            latency < 150,
            "the reported latency is the warm one: {latency} ms"
        );
        let queries = fixture.queries.load(Ordering::SeqCst);
        assert_eq!(
            queries, 2,
            "the cold and warm lookups must both hit the wire"
        );
    }

    /// 111 (review): a slow cold lookup that answers fast when warm is
    /// admitted on its warm latency — admission is cold success within the
    /// measurement window plus the warm budget, not the runtime cold clock.
    #[tokio::test]
    async fn a_slow_cold_candidate_is_admitted_on_its_warm_latency() {
        let fixture = serve_dns_counting(FixturePlan {
            slow_first: 2,
            delay: POOL_TIMEOUT + Duration::from_millis(100),
            ..FixturePlan::default()
        })
        .await;
        let outcome = measure_one(
            &udp_candidate(fixture.addr),
            "example.com",
            Duration::from_secs(2),
        )
        .await;
        assert!(outcome.error.is_none(), "{outcome:?}");
        let latency = outcome.latency_ms.expect("latency");
        assert!(
            latency < 100,
            "a 600-ms cold path is admitted, warm is the number: {latency} ms"
        );
    }

    /// 111 (review): a cold lookup that never answers is rejected before the
    /// warm lookup runs, even though a warm lookup would answer.
    ///
    /// NODATA makes the failure deterministic in exactly two sends: A is
    /// answered empty, hickory falls back to AAAA only because A was empty,
    /// and the negative answer stops retransmission (a dropped-response
    /// fixture cannot pin a send count — the UDP client resends every 333 ms
    /// up to three times).
    #[tokio::test]
    async fn a_cold_failure_is_not_admitted_however_fast_the_warm_lookup_would_be() {
        let fixture = serve_dns_counting(FixturePlan {
            nodata: true,
            ..FixturePlan::default()
        })
        .await;
        let outcome = measure_one(
            &udp_candidate(fixture.addr),
            "example.com",
            Duration::from_secs(2),
        )
        .await;
        assert!(outcome.latency_ms.is_none(), "{outcome:?}");
        assert!(
            outcome
                .error
                .as_deref()
                .is_some_and(|e| e.contains("no records found")),
            "the cold failure keeps its class: {outcome:?}"
        );
        assert_eq!(
            fixture.queries.load(Ordering::SeqCst),
            2,
            "the warm lookup must not run after a cold failure"
        );
    }

    /// 112 (review): the admission test asks the way the pool does — A first,
    /// so a resolver that blackholes AAAA is admitted on its A latency instead
    /// of timing out on a joined AAAA query the runtime never sends.
    #[tokio::test]
    async fn a_resolver_that_drops_aaaa_is_admitted_on_its_a_latency() {
        let addr = serve_dns_dropping_aaaa().await;
        let outcome =
            measure_one(&udp_candidate(addr), "example.com", Duration::from_secs(2)).await;
        assert!(outcome.error.is_none(), "{outcome:?}");
        assert!(outcome.latency_ms.is_some(), "{outcome:?}");
    }

    /// 036/111: a WARM answer slower than the pool budget is rejected. Cold
    /// and warm are both delayed because the cold path's RTT is what widens
    /// hickory's per-try window; the candidate is native, so the cold gate
    /// does not fire and the warm branch is the one under test.
    #[tokio::test]
    async fn a_candidate_slower_than_the_pool_budget_is_rejected() {
        let addr = serve_dns_delayed(POOL_TIMEOUT + Duration::from_millis(100)).await;
        let outcome =
            measure_one(&udp_candidate(addr), "example.com", Duration::from_secs(2)).await;
        assert!(outcome.latency_ms.is_none(), "{outcome:?}");
        assert!(
            outcome
                .error
                .as_deref()
                .is_some_and(|e| e.contains("slower than the") && e.contains("pool budget")),
            "the WARM branch must reject: {outcome:?}"
        );
    }

    #[tokio::test]
    async fn a_candidate_inside_the_pool_budget_is_measured() {
        let addr = serve_dns().await;
        let outcome =
            measure_one(&udp_candidate(addr), "example.com", Duration::from_secs(2)).await;
        assert!(outcome.latency_ms.is_some(), "{outcome:?}");
        assert!(outcome.error.is_none(), "{outcome:?}");
    }

    /// The swap is only useful if the installed candidate actually answers.
    #[tokio::test]
    async fn a_pool_serves_a_lookup_from_the_installed_candidate() {
        let addr = serve_dns().await;
        let candidate = udp_candidate(addr);
        let resolver = DnsResolver::new();
        resolver
            .set_candidates(&[candidate])
            .expect("install the pool");
        let ips = resolver
            .lookup_ip("example.com", true)
            .await
            .expect("lookup");
        assert_eq!(
            ips.as_ref(),
            [IpAddr::from([203, 0, 113, 7])],
            "the installed candidate must answer"
        );
    }

    /// A real `DoH` pool through the same path the app uses.
    #[tokio::test]
    #[ignore = "requires network (DoH resolver)"]
    async fn live_doh_lookup() -> anyhow::Result<()> {
        let resolver = DnsResolver::new();
        resolver.set_candidates(&parse_stamps(STAMP_IPV4))?;
        let ips = resolver.lookup_ip("example.com", true).await?;
        assert!(!ips.is_empty());
        Ok(())
    }
}
