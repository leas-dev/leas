//! QUIC dial helpers shared by the xhttp h3 arm and the hysteria2 client.
//!
//! quinn's TLS is internal rustls (spec §5.2 — the engine TLS never wraps
//! QUIC), so the trust anchors and cert verification live on the rustls
//! side here, exactly as they did for xhttp. This is the ONE QUIC TLS
//! construction — the hysteria2 client consumes the same verifier setup as
//! the h3 arm instead of building a second convention.
// The test seam's `thread_local!` initializer is already a `const` block, but
// `missing_const_for_thread_local` fires on it anyway — the windows-gnu false
// positive in clippy#17566. An `allow` on the macro invocation itself is
// ignored (it produces its own `unused_attributes` warning), so the
// suppression sits at module level, where it reaches the expansion.
#![allow(
    clippy::missing_const_for_thread_local,
    reason = "false positive on an already-const initializer: clippy#17566"
)]

use std::net::SocketAddr;
use std::sync::Arc;

use sha2::{Digest as _, Sha256};

use crate::context::LinkContext;
use crate::error::{NativeError, timeouts};

/// rustls `ServerCertVerifier` for the `insecure` TLS option: skips the
/// certificate chain walk but still verifies the handshake signatures (xray
/// `allowInsecure` semantics — the QUIC session stays sound, only the
/// identity check is dropped).
#[derive(Debug)]
pub(crate) struct SkipServerVerify {
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl rustls::client::danger::ServerCertVerifier for SkipServerVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// rustls `ServerCertVerifier` for `pinSHA256`: the leaf's SPKI SHA-256 must
/// equal the pin (the chain walk and SAN are skipped, exactly like
/// `leas_tls::verify::WebPkiVerifier::with_pin`), while the handshake
/// signatures are still verified through the same algorithm set as
/// [`SkipServerVerify`] (issue 052).
#[derive(Debug)]
pub(crate) struct PinnedServerVerify {
    pin: [u8; 32],
    /// Hysteria2's `pinSHA256` is the SHA-256 of the whole end-entity DER
    /// certificate; every other QUIC pin is the SPKI digest.
    cert_der: bool,
    sigs: SkipServerVerify,
}

impl rustls::client::danger::ServerCertVerifier for PinnedServerVerify {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let digest = if self.cert_der {
            use sha2::Digest as _;
            let digest = sha2::Sha256::digest(end_entity.as_ref());
            let mut out = [0_u8; 32];
            out.copy_from_slice(&digest);
            out
        } else {
            leas_tls::verify::spki_sha256(end_entity.as_ref())
                .map_err(|e| rustls::Error::General(format!("QUIC pinSHA256: {e}")))?
        };
        if digest != self.pin {
            return Err(rustls::Error::General(if self.cert_der {
                "QUIC pinSHA256 does not match the server certificate".into()
            } else {
                "QUIC pinSHA256 does not match the server SPKI".into()
            }));
        }
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.sigs.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.sigs.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.sigs.supported_verify_schemes()
    }
}

/// Whether the stated pin still runs when `insecure` is set. The reference
/// Hysteria2 client sets `InsecureSkipVerify` and a `VerifyPeerCertificate`
/// pin together, so a Hysteria2 pin remains a trust anchor; other QUIC rows
/// keep the historical "insecure wins" behavior.
const fn pin_is_trust_anchor(insecure: bool, cert_der: bool, has_pin: bool) -> bool {
    has_pin && (!insecure || cert_der)
}

/// Maximum number of TLS configs retained per cache (issue 034). A real
/// client uses a handful of trust/ALPN combinations; a feed can vary the
/// ALPN list per row, so the map must have a bound.
const TLS_CACHE_CAP: usize = 32;

/// Insertion-ordered cache with a fixed cap: inserting at capacity evicts the
/// oldest entry. Linear lookup is deliberate — the cap is 32.
#[derive(Debug)]
pub(crate) struct BoundedCache<K, V> {
    entries: std::collections::VecDeque<(K, V)>,
}

impl<K: PartialEq, V> BoundedCache<K, V> {
    pub(crate) const fn new() -> Self {
        Self {
            entries: std::collections::VecDeque::new(),
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn get(&self, key: &K) -> Option<&V> {
        self.entries
            .iter()
            .find(|(candidate, _)| candidate == key)
            .map(|(_, value)| value)
    }

    pub(crate) fn insert(&mut self, key: K, value: V) {
        if self.entries.len() >= TLS_CACHE_CAP {
            self.entries.pop_front();
        }
        self.entries.push_back((key, value));
    }
}

// Test/e2e override: a QUIC-dial trust anchor trusting exactly one CA (the
// harness CA) — the counterpart of `security::fingerprint::set_test_ca` for
// quinn's internal rustls. Thread-local: each `#[tokio::test]` runs on its
// own OS thread with its own harness CA, so parallel e2e cases can't
// clobber each other's trust store. Production builds use webpki-roots and
// carry no test state.
#[cfg(any(test, feature = "e2e-support"))]
type TlsCacheKey = (bool, Option<[u8; 32]>, bool, [u8; 8], Option<Vec<u8>>);

#[cfg(any(test, feature = "e2e-support"))]
std::thread_local! {
    static TEST_CA: std::cell::RefCell<Option<rustls::pki_types::CertificateDer<'static>>> =
        const { std::cell::RefCell::new(None) };
    /// Per-test-thread TLS configs, so a second dial in the same test reuses
    /// the rustls session store and can actually attempt 0-RTT. The harness
    /// CA and the pin are part of the key: a test that installs a different
    /// anchor must not inherit the previous ticket store, and a pinned dial
    /// must not reuse an unpinned config.
    static TEST_TLS_CACHE: std::cell::RefCell<
        BoundedCache<TlsCacheKey, Arc<rustls::ClientConfig>>,
    > = std::cell::RefCell::new(BoundedCache::new());
}

/// Install a test-only QUIC trust anchor trusting exactly `ca_der`
/// (test/e2e harness).
#[doc(hidden)]
#[cfg(any(test, feature = "e2e-support"))]
pub fn set_test_ca(ca_der: &[u8]) {
    let der = rustls::pki_types::CertificateDer::from(ca_der.to_vec());
    TEST_CA.with(|c| *c.borrow_mut() = Some(der));
}

/// Cache key for an ALPN list: SHA-256 over the length-delimited ids, first
/// 8 bytes. Hashing keeps a feed-controlled list out of the key (issue 034
/// residual: the old key owned `alpns.to_vec()` per dial); the digest keeps a
/// crafted list from colliding with a real one by construction.
fn alpn_key(alpns: &[Vec<u8>]) -> [u8; 8] {
    let mut digest = Sha256::new();
    for alpn in alpns {
        digest.update(u16::try_from(alpn.len()).unwrap_or(u16::MAX).to_be_bytes());
        digest.update(alpn);
    }
    let mut key = [0u8; 8];
    key.copy_from_slice(&digest.finalize()[..8]);
    key
}

/// rustls client config for a QUIC dial.
///
/// ALPN `alpn`, early data enabled (0-RTT), and cert verification mirroring
/// the TLS opts: `insecure` skips the chain walk, otherwise webpki-roots run
/// (with the harness CA replacing the trust anchor in test/e2e builds). The
/// cached config is returned as an `Arc`, so a hit copies no config (issue
/// 034 residual).
pub fn quic_tls_config(
    ctx: &LinkContext,
    alpn: &[u8],
) -> Result<Arc<rustls::ClientConfig>, NativeError> {
    quic_tls_config_alpns(ctx, &[alpn.to_vec()])
}

/// [`quic_tls_config`] with the complete ALPN list (TUIC may carry more than
/// one protocol id). The cache key is a hash of the list.
pub fn quic_tls_config_alpns(
    ctx: &LinkContext,
    alpns: &[Vec<u8>],
) -> Result<Arc<rustls::ClientConfig>, NativeError> {
    if alpns.iter().any(|alpn| alpn.is_empty() || alpn.len() > 255) {
        return Err(NativeError::Config(
            "QUIC ALPN protocol ids must be 1..=255 bytes".into(),
        ));
    }
    let insecure = ctx
        .tls_opts()
        .ok()
        .flatten()
        .and_then(|o| o.insecure)
        .unwrap_or(false);
    // `insecure` wins over the pin (the plain-TLS verifier does the same);
    // otherwise the pin is a first-class trust anchor on this dial too.
    let (pin, cert_der) =
        if let leas_proto::proto_spec::ProtocolConfig::Hysteria2(cfg) = &ctx.params.protocol {
            (
                cfg.cert_sha256_pin()
                    .map_err(|reason| NativeError::Config(reason.into()))?,
                true,
            )
        } else {
            (
                crate::security::fingerprint::decode_pin_sha256(
                    ctx.tls_opts()
                        .ok()
                        .flatten()
                        .and_then(|o| o.pin_sha256.as_deref()),
                )?,
                false,
            )
        };
    // One `ClientConfig` per (trust mode, pin, ALPN) for the process. Building
    // one parses the whole webpki root store — ~40 KiB of allocations — and
    // every feed-wide probe dial did it again: 13 670 failed QUIC dials held
    // 541 MiB live under `transport::quic`, because a failed handshake retains
    // its endpoint for the 300 s idle timeout this transport config sets.
    // The cache is bounded (issue 034): a feed controls the ALPN list, so the
    // map must not grow with the number of distinct lists.
    //
    // Test/e2e builds keep a per-thread cache: the harness CA is a
    // thread-local that changes between tests.
    #[cfg(not(any(test, feature = "e2e-support")))]
    let key = (insecure, pin, cert_der, alpn_key(alpns));
    #[cfg(not(any(test, feature = "e2e-support")))]
    if let Some(cached) = tls_cache()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&key)
    {
        return Ok(cached.clone());
    }
    #[cfg(any(test, feature = "e2e-support"))]
    let key = (
        insecure,
        pin,
        cert_der,
        alpn_key(alpns),
        TEST_CA.with(|ca| ca.borrow().as_ref().map(|der| der.as_ref().to_vec())),
    );
    #[cfg(any(test, feature = "e2e-support"))]
    if let Some(cached) = TEST_TLS_CACHE.with(|cache| cache.borrow().get(&key).cloned()) {
        return Ok(cached);
    }
    let algorithms = || rustls::crypto::ring::default_provider().signature_verification_algorithms;
    // `insecure` skips the chain walk for every protocol EXCEPT Hysteria2 with
    // a stated pin: the reference sets InsecureSkipVerify and
    // VerifyPeerCertificate together, and Go still runs the custom verifier.
    let use_pin = pin_is_trust_anchor(insecure, cert_der, pin.is_some());
    let mut tls = if use_pin {
        rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedServerVerify {
                pin: pin.expect("use_pin implies a pin"),
                cert_der,
                sigs: SkipServerVerify {
                    algorithms: algorithms(),
                },
            }))
            .with_no_client_auth()
    } else if insecure {
        rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipServerVerify {
                algorithms: algorithms(),
            }))
            .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        #[cfg(any(test, feature = "e2e-support"))]
        match TEST_CA.with(|c| c.borrow().clone()) {
            Some(ca) => roots
                .add(ca)
                .map_err(|e| NativeError::Config(format!("QUIC test CA: {e}")))?,
            None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
        }
        #[cfg(not(any(test, feature = "e2e-support")))]
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    tls.alpn_protocols = alpns.to_vec();
    tls.enable_early_data = true;
    let tls = Arc::new(tls);
    #[cfg(not(any(test, feature = "e2e-support")))]
    tls_cache()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(key, Arc::clone(&tls));
    #[cfg(any(test, feature = "e2e-support"))]
    TEST_TLS_CACHE.with(|cache| {
        cache.borrow_mut().insert(key, Arc::clone(&tls));
    });
    Ok(tls)
}

/// Build-once cache behind [`quic_tls_config`].
#[cfg(not(any(test, feature = "e2e-support")))]
type TlsCache = std::sync::Mutex<
    BoundedCache<(bool, Option<[u8; 32]>, bool, [u8; 8]), Arc<rustls::ClientConfig>>,
>;

#[cfg(not(any(test, feature = "e2e-support")))]
fn tls_cache() -> &'static TlsCache {
    static CACHE: std::sync::LazyLock<TlsCache> =
        std::sync::LazyLock::new(|| std::sync::Mutex::new(BoundedCache::new()));
    &CACHE
}

/// Convert the rustls config into a quinn `ClientConfig` with a long idle
/// timeout + keepalive (hysteria2 and xray both keep idle QUIC tunnels alive
/// ~300s — quinn's 30s default would kill them mid-session).
///
/// QUIC DATAGRAM frames (the hysteria2 UDP relay) ride quinn's own default
/// `datagram_receive_buffer_size` — `Some(STREAM_RWND)` in
/// `quinn-proto/src/config/transport.rs`, which is also what gates SENDING
/// datagrams; clearing it would disable the relay in both directions.
#[must_use]
pub(crate) fn quinn_client_config(tls: Arc<rustls::ClientConfig>) -> quinn::ClientConfig {
    let mut quic = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls)
            .expect("rustls QUIC config conversion"),
    ));
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_idle_timeout(Some(
            quinn::IdleTimeout::try_from(std::time::Duration::from_mins(5))
                .expect("300s idle timeout fits a VarInt"),
        ))
        .keep_alive_interval(Some(std::time::Duration::from_secs(10)));
    quic.transport_config(Arc::new(transport));
    quic
}

/// Bind a QUIC client endpoint on the same address family as the server.
///
/// ONE endpoint per family, shared by every dial. A fresh `Endpoint::client`
/// allocates a ~188 KiB receive buffer (quinn sizes it
/// `max_udp_payload_size × GRO segments × BATCH_SIZE`), and a feed-wide probe
/// runs these dials hundreds per second: the h3-only lab peaked at 202 MiB
/// live in `client_endpoint`, and the full-feed run held 541 MiB under
/// `transport::quic`. One UDP socket multiplexes every connection (quinn
/// routes by connection id), so the buffer is paid once instead of per dial.
/// The obfuscated hysteria2 socket is a different wrapper and still binds per
/// dial (see `protocol::hysteria2::quic::client_endpoint`).
///
/// Test and e2e builds bind per dial: the shared endpoint's driver task lives
/// on the runtime that created it, and those harnesses create one runtime per
/// case.
#[must_use]
pub(crate) fn client_endpoint(server_addr: SocketAddr) -> quinn::Endpoint {
    #[cfg(any(test, feature = "e2e-support"))]
    {
        let bind: SocketAddr = if server_addr.is_ipv6() {
            "[::]:0".parse().expect("static ipv6 bind addr")
        } else {
            "0.0.0.0:0".parse().expect("static ipv4 bind addr")
        };
        quinn::Endpoint::client(bind).expect("quic client endpoint bind")
    }
    #[cfg(not(any(test, feature = "e2e-support")))]
    {
        use std::sync::LazyLock;
        static V4: LazyLock<quinn::Endpoint> = LazyLock::new(|| {
            quinn::Endpoint::client("0.0.0.0:0".parse().expect("static ipv4 bind addr"))
                .expect("quic client endpoint bind")
        });
        static V6: LazyLock<quinn::Endpoint> = LazyLock::new(|| {
            quinn::Endpoint::client("[::]:0".parse().expect("static ipv6 bind addr"))
                .expect("quic client endpoint bind")
        });
        if server_addr.is_ipv6() {
            V6.clone()
        } else {
            V4.clone()
        }
    }
}

/// Complete a QUIC client handshake to `addr` with `server_name` SNI,
/// bounded by [`timeouts::DIAL`]. Tries 0-RTT first (a fresh connection
/// without a ticket falls back to the full handshake — xray `DialEarly`).
pub(crate) async fn connect(
    endpoint: &quinn::Endpoint,
    config: quinn::ClientConfig,
    addr: SocketAddr,
    server_name: &str,
    step: &'static str,
) -> Result<quinn::Connection, NativeError> {
    let connecting = endpoint
        .connect_with(config, addr, server_name)
        .map_err(|e| NativeError::Dial(format!("{step} connect: {e}")))?;
    let conn = match connecting.into_0rtt() {
        Ok((conn, _accepted)) => conn,
        Err(connecting) => {
            let limit = timeouts::DIAL;
            tokio::time::timeout(limit, connecting)
                .await
                .map_err(|_| NativeError::Timeout { step, limit })?
                .map_err(|e| NativeError::Dial(format!("{step} handshake: {e}")))?
        }
    };
    Ok(conn)
}

/// The bare QUIC transport dial (`TransportConfig::Quic`): a fresh QUIC
/// connection (UDP + quinn, TLS internal to QUIC — the engine TLS never
/// wraps it, sing-box `v2rayquic` shape) carrying ONE raw bidi stream,
/// handed to the protocol phase as a plain [`crate::BoxStream`]. The
/// VLESS/VMess/Trojan header runs inside that stream exactly as over TCP.
///
/// Security is plain TLS or nothing: QUIC mandates TLS 1.3, and REALITY is
/// a TCP-TLS construct with no QUIC form, so both refusals are named here
/// (and earlier, by name, in the capability gate). ALPN is the row's
/// explicit tokens, else `h3` (sing-box's default when none is set).
/// No connection pooling: one QUIC connection per stream, like the xhttp
/// h3 arm dials per link.
///
/// The dial completes the FULL handshake before the stream opens — never
/// the shared [`connect`]'s 0-RTT shortcut. That helper discards
/// `ZeroRttAccepted`; with a cached early-data ticket a second dial to
/// the same server would write the protocol header as early data, and a
/// server that advertised early data but rejects it (lost ticket state:
/// restart, ticketer-key rotation, a second instance behind a balancer)
/// silently drops it (`ZeroRttRejected` on the stream). The
/// `quic_tls_config_alpns` cache is process-global, so the ticket — and
/// the trap — survive across dials.
pub(crate) async fn connect_stream(ctx: &LinkContext) -> Result<crate::BoxStream, NativeError> {
    match ctx.security().and_then(|s| s.tls.as_ref()) {
        Some(leas_proto::proto_spec::TlsConfig::Tls(_)) => {}
        Some(leas_proto::proto_spec::TlsConfig::Reality(_)) => {
            return Err(NativeError::Config(
                "quic transport with REALITY security is not implemented".into(),
            ));
        }
        None => {
            return Err(NativeError::Config(
                "quic transport requires TLS security".into(),
            ));
        }
    }
    let mut alpns = ctx.alpn_vec();
    if alpns.is_empty() {
        alpns.push(b"h3".to_vec());
    }
    let tls = quic_tls_config_alpns(ctx, &alpns)?;
    let server_name = ctx.server_name();
    let (endpoint, conn) = ctx
        .dial_server(|server_addr| {
            let endpoint = client_endpoint(server_addr);
            let dial_endpoint = endpoint.clone();
            let quic_config = quinn_client_config(Arc::clone(&tls));
            let server_name = server_name.clone();
            async move {
                // Full handshake first (see the fn doc): awaiting the
                // `Connecting` directly never sends application data in
                // 0-RTT, so a rejected-early-data server cannot eat the
                // protocol header on a resumed dial.
                let connecting = dial_endpoint
                    .connect_with(quic_config, server_addr, &server_name)
                    .map_err(|e| NativeError::Dial(format!("quic transport connect: {e}")))?;
                let limit = timeouts::DIAL;
                let conn = tokio::time::timeout(limit, connecting)
                    .await
                    .map_err(|_| NativeError::Timeout {
                        step: "quic transport handshake",
                        limit,
                    })?
                    .map_err(|e| NativeError::Dial(format!("quic transport handshake: {e}")))?;
                Ok((endpoint, conn))
            }
        })
        .await?;
    let limit = timeouts::TRANSPORT;
    let (send, recv) = match tokio::time::timeout(limit, conn.open_bi()).await {
        Ok(Ok(pair)) => pair,
        Ok(Err(e)) => {
            conn.close(0_u32.into(), b"quic transport stream open failed");
            return Err(NativeError::Transport(format!(
                "quic transport stream open: {e}"
            )));
        }
        Err(_) => {
            conn.close(0_u32.into(), b"quic transport stream open timed out");
            return Err(NativeError::Timeout {
                step: "quic transport stream open",
                limit,
            });
        }
    };
    Ok(Box::new(QuicStream {
        _endpoint: endpoint,
        conn,
        send,
        recv,
    }))
}

/// One bare-QUIC-transport tunnel: a raw quinn bidi stream kept alive by
/// the connection and endpoint it carries. Dropping the stream closes the
/// connection explicitly — a dropped handle alone would leave quinn's
/// 300 s idle timeout to reap it, and a feed-wide probe dials these
/// hundreds of times a second.
struct QuicStream {
    _endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}

impl Drop for QuicStream {
    fn drop(&mut self) {
        self.conn
            .close(0_u32.into(), b"quic transport stream closed");
    }
}

impl tokio::io::AsyncRead for QuicStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        tokio::io::AsyncRead::poll_read(std::pin::Pin::new(&mut self.recv), cx, buf)
    }
}

impl tokio::io::AsyncWrite for QuicStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        tokio::io::AsyncWrite::poll_write(std::pin::Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        tokio::io::AsyncWrite::poll_flush(std::pin::Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        tokio::io::AsyncWrite::poll_shutdown(std::pin::Pin::new(&mut self.send), cx)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BoundedCache, PinnedServerVerify, SkipServerVerify, TLS_CACHE_CAP, pin_is_trust_anchor,
    };
    use rustls::client::danger::ServerCertVerifier as _;

    /// Issue 052: the pin replaces the webpki chain walk and compares the
    /// leaf SPKI SHA-256 exactly like `leas_tls::verify::WebPkiVerifier::with_pin`.
    #[test]
    fn pinned_verifier_accepts_only_the_matching_spki() {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let der = certified.cert.der();
        let pin = leas_tls::verify::spki_sha256(der.as_ref()).expect("leaf SPKI digest");
        let algorithms =
            || rustls::crypto::ring::default_provider().signature_verification_algorithms;
        let ee = rustls::pki_types::CertificateDer::from(der.to_vec());
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let now = rustls::pki_types::UnixTime::now();

        let good = PinnedServerVerify {
            pin,
            cert_der: false,
            sigs: SkipServerVerify {
                algorithms: algorithms(),
            },
        };
        assert!(
            good.verify_server_cert(&ee, &[], &name, &[], now).is_ok(),
            "the pinned SPKI must be accepted"
        );

        let mut wrong = pin;
        wrong[0] ^= 1;
        let bad = PinnedServerVerify {
            pin: wrong,
            cert_der: false,
            sigs: SkipServerVerify {
                algorithms: algorithms(),
            },
        };
        assert!(
            bad.verify_server_cert(&ee, &[], &name, &[], now).is_err(),
            "a different SPKI must be refused"
        );
    }

    /// Hysteria2's pin is the certificate DER hash, not the SPKI digest; the
    /// verifier must not accept one as the other.
    #[test]
    fn certificate_pin_accepts_only_the_matching_certificate_der() {
        use sha2::Digest as _;
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let der = certified.cert.der();
        let spki = leas_tls::verify::spki_sha256(der.as_ref()).expect("leaf SPKI digest");
        let cert: [u8; 32] = sha2::Sha256::digest(der.as_ref()).into();
        let algorithms =
            || rustls::crypto::ring::default_provider().signature_verification_algorithms;
        let ee = rustls::pki_types::CertificateDer::from(der.to_vec());
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let now = rustls::pki_types::UnixTime::now();

        let good = PinnedServerVerify {
            pin: cert,
            cert_der: true,
            sigs: SkipServerVerify {
                algorithms: algorithms(),
            },
        };
        assert!(good.verify_server_cert(&ee, &[], &name, &[], now).is_ok());
        let spki_as_cert = PinnedServerVerify {
            pin: spki,
            cert_der: true,
            sigs: SkipServerVerify {
                algorithms: algorithms(),
            },
        };
        assert!(
            spki_as_cert
                .verify_server_cert(&ee, &[], &name, &[], now)
                .is_err()
        );
        let cert_as_spki = PinnedServerVerify {
            pin: cert,
            cert_der: false,
            sigs: SkipServerVerify {
                algorithms: algorithms(),
            },
        };
        assert!(
            cert_as_spki
                .verify_server_cert(&ee, &[], &name, &[], now)
                .is_err()
        );
    }

    #[test]
    fn hysteria2_pin_survives_insecure_but_spki_pin_does_not() {
        assert!(pin_is_trust_anchor(true, true, true));
        assert!(!pin_is_trust_anchor(true, false, true));
        assert!(pin_is_trust_anchor(false, false, true));
        assert!(!pin_is_trust_anchor(true, true, false));
    }

    /// Issue 034 (residual): a warm lookup returns the cached allocation
    /// itself, so a dial pays neither an ALPN key copy nor a config clone.
    #[test]
    fn warm_lookup_reuses_one_cached_config() {
        use std::sync::Arc;

        use leas_proto::proto_spec::ProtocolConfig;
        use leas_proto::proto_spec::endpoint::EndpointEssentials;

        use crate::addr::{Host, TargetAddr};
        use crate::context::{LinkContext, NativeConnectParams};

        let cfg: ProtocolConfig = serde_json::from_value(serde_json::json!({
            "schema": "Vless",
            "uuid": "00000000-0000-0000-0000-000000000000",
            "transport": { "type": "x_http", "path": "/x", "host": "example.com" }
        }))
        .expect("config parses");
        let ctx = LinkContext::new(
            NativeConnectParams::new(
                cfg,
                EndpointEssentials::new("127.0.0.1", 443),
                TargetAddr::new(Host::Domain("dest.test".into()), 80),
            ),
            TargetAddr::new(Host::Domain("dest.test".into()), 80),
        );

        let first = super::quic_tls_config(&ctx, b"h3").expect("first build");
        let second = super::quic_tls_config(&ctx, b"h3").expect("warm lookup");
        assert!(
            Arc::ptr_eq(&first, &second),
            "a warm lookup must hand back the cached config, not a clone"
        );
        assert_eq!(first.alpn_protocols, vec![b"h3".to_vec()]);
    }

    /// Two-dial seam for the bare QUIC transport: both dials carry their
    /// payload end to end, across a forwarding proxy that delays every
    /// server→client flight by 250 ms and a server ticketer rotation
    /// between the dials (the shape of a restart / second instance).
    ///
    /// Honest limit: this cannot DISCRIMINATE the 0-RTT shortcut in the
    /// shared `connect()` helper. A quinn/rustls test server never emits
    /// session tickets (quinn-proto never calls rustls `send_ticket`),
    /// so the client never attempts resumption here no matter the
    /// settings — verified by branch tracing: both dials take the
    /// full-handshake branch even through `connect()`. The production
    /// trigger needs a server that ADVERTISES early data in tickets but
    /// rejects it later (lost ticket state); `connect_stream`'s
    /// full-handshake dial closes it by construction (see its doc), and
    /// this test pins the surrounding behavior: delayed flights, ticketer
    /// rotation, and a second dial in the same process carrying its
    /// payload through the shared TLS config cache.
    #[tokio::test]
    async fn two_dials_carry_payload_across_ticketer_rotation() {
        use std::sync::Arc;
        use std::time::Duration;

        use tokio::io::AsyncWriteExt as _;

        use leas_proto::proto_spec::ProtocolConfig;
        use leas_proto::proto_spec::endpoint::EndpointEssentials;

        use crate::addr::{Host, TargetAddr};
        use crate::context::{LinkContext, NativeConnectParams};

        // Early-data-advertising server with a flippable ticketer: dial 1
        // gets a ticket encrypted under key set A; flipping the ticketer
        // to set B makes the server reject that ticket's early data on
        // dial 2 while still completing the (1-RTT) handshake.
        // Test ticketer (rustls 0.23 ships no public ready-made one):
        // `key_id(1) || nonce(8) || plain XOR key`. Decrypt accepts only
        // the CURRENT key id — flipping `flipped` orphans every ticket
        // issued under the other key, exactly like a server restart with
        // fresh ticketer keys.
        #[derive(Debug)]
        struct FlipTicketer {
            flipped: Arc<std::sync::atomic::AtomicBool>,
            nonce: std::sync::atomic::AtomicU64,
        }
        impl FlipTicketer {
            fn key(&self) -> (u8, [u8; 16]) {
                if self.flipped.load(std::sync::atomic::Ordering::SeqCst) {
                    (2, [0xB2; 16])
                } else {
                    (1, [0xA1; 16])
                }
            }
            fn xor(key: &[u8; 16], nonce: u64, data: &mut [u8]) {
                let nonce_bytes = nonce.to_le_bytes();
                for (i, b) in data.iter_mut().enumerate() {
                    *b ^= key[i % 16] ^ nonce_bytes[i % 8];
                }
            }
        }
        impl rustls::server::ProducesTickets for FlipTicketer {
            fn enabled(&self) -> bool {
                true
            }
            fn lifetime(&self) -> u32 {
                3600
            }
            fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
                let (id, key) = self.key();
                let nonce = self.nonce.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut out = Vec::with_capacity(9 + plain.len());
                out.push(id);
                out.extend_from_slice(&nonce.to_le_bytes());
                let mut body = plain.to_vec();
                Self::xor(&key, nonce, &mut body);
                out.extend_from_slice(&body);
                Some(out)
            }
            fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>> {
                let (id, key) = self.key();
                let (head, body) = cipher.split_first()?;
                if *head != id {
                    return None;
                }
                let (nonce_bytes, body) = body.split_at_checked(8)?;
                let nonce = u64::from_le_bytes(nonce_bytes.try_into().ok()?);
                let mut plain = body.to_vec();
                Self::xor(&key, nonce, &mut plain);
                Some(plain)
            }
        }
        let _ = rustls::crypto::ring::default_provider().install_default();
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = rustls::pki_types::CertificateDer::from(certified.cert.der().to_vec());
        let key_der =
            rustls::pki_types::PrivateKeyDer::try_from(certified.signing_key.serialize_der())
                .expect("key der");
        let mut server_tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .expect("server tls");
        server_tls.alpn_protocols = vec![b"h3".to_vec()];
        server_tls.max_early_data_size = u32::MAX;
        let flipped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        server_tls.ticketer = Arc::new(FlipTicketer {
            flipped: flipped.clone(),
            nonce: std::sync::atomic::AtomicU64::new(1),
        });
        let server_config = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(server_tls)
                .expect("quic server config"),
        ));
        let endpoint =
            quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().expect("bind addr"))
                .expect("server endpoint");
        let addr = endpoint.local_addr().expect("server addr");
        // Forwarding proxy: client→server immediate, server→client delayed
        // 250 ms (see the fn doc). `up` faces the client dial, `down`
        // faces the server; the client peer is learned from its first
        // datagram.
        let up = Arc::new(
            tokio::net::UdpSocket::bind("127.0.0.1:0")
                .await
                .expect("proxy up"),
        );
        let down = Arc::new(
            tokio::net::UdpSocket::bind("127.0.0.1:0")
                .await
                .expect("proxy down"),
        );
        let proxy_addr = up.local_addr().expect("proxy addr");
        let client_peer: Arc<std::sync::Mutex<Option<std::net::SocketAddr>>> =
            Arc::new(std::sync::Mutex::new(None));
        {
            let (up, down, client_peer) = (up.clone(), down.clone(), client_peer.clone());
            tokio::spawn(async move {
                let mut buf = vec![0_u8; 65535];
                loop {
                    let Ok((n, src)) = up.recv_from(&mut buf).await else {
                        break;
                    };
                    *client_peer.lock().expect("peer lock") = Some(src);
                    let _ = down.send_to(&buf[..n], addr).await;
                }
            });
        }
        {
            let (up, down, client_peer) = (up.clone(), down.clone(), client_peer.clone());
            tokio::spawn(async move {
                let mut buf = vec![0_u8; 65535];
                loop {
                    let Ok((n, _src)) = down.recv_from(&mut buf).await else {
                        break;
                    };
                    let packet = buf[..n].to_vec();
                    let peer = *client_peer.lock().expect("peer lock");
                    let up = up.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        if let Some(peer) = peer {
                            let _ = up.send_to(&packet, peer).await;
                        }
                    });
                }
            });
        }
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let server_task = tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let tx = tx.clone();
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else { return };
                    let Ok((mut send, mut recv)) = conn.accept_bi().await else {
                        return;
                    };
                    let mut buf = [0_u8; 5];
                    if recv.read_exact(&mut buf).await.is_ok() {
                        let _ = tx.send(buf.to_vec());
                    }
                    let _ = send.finish();
                });
            }
        });

        let protocol: ProtocolConfig = serde_json::from_value(serde_json::json!({
            "schema": "Vless",
            "uuid": "00000000-0000-0000-0000-000000000000",
            "transport": { "type": "quic" },
            "security": { "type": "tls", "insecure": true }
        }))
        .expect("config parses");
        let ctx = LinkContext::new(
            NativeConnectParams::new(
                protocol,
                EndpointEssentials::new(proxy_addr.ip().to_string(), proxy_addr.port()),
                TargetAddr::new(Host::Domain("dest.test".into()), 80),
            ),
            TargetAddr::new(Host::Domain("dest.test".into()), 80),
        );

        // Streams stay alive until both dials finish: closing the first
        // connection early would tear down its endpoint (per-dial in
        // test builds) mid-exchange.
        let mut streams = Vec::new();
        for (i, payload) in [b"first".as_slice(), b"secnd".as_slice()]
            .iter()
            .enumerate()
        {
            let mut stream = super::connect_stream(&ctx)
                .await
                .expect("quic transport dial");
            stream
                .write_all(payload)
                .await
                .expect("payload write must not hit ZeroRttRejected");
            stream.flush().await.expect("flush");
            let got = tokio::time::timeout(Duration::from_secs(10), rx.recv())
                .await
                .expect("server payload within deadline")
                .expect("payload channel open");
            assert_eq!(got.as_slice(), *payload, "server received the dial payload");
            streams.push(stream);
            // Settle across the delayed flights, then rotate the server
            // ticketer keys before the next dial (restart shape).
            tokio::time::sleep(Duration::from_millis(600)).await;
            if i == 0 {
                flipped.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
        drop(streams);
        server_task.abort();
    }

    /// Issue 034: the config cache is bounded and drops its oldest entry.
    #[test]
    fn bounded_cache_evicts_the_oldest_entry() {
        let mut cache: BoundedCache<u8, u32> = BoundedCache::new();
        let last = u8::try_from(TLS_CACHE_CAP).unwrap();
        for i in 0..=last {
            cache.insert(i, u32::from(i));
        }
        assert_eq!(cache.len(), TLS_CACHE_CAP);
        assert!(cache.get(&0).is_none(), "the oldest key must be evicted");
        assert!(cache.get(&1).is_some());
        assert!(cache.get(&last).is_some());
    }
}
