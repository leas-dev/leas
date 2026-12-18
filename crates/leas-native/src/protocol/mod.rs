//! Protocol phase: the INNERMOST layer — write the protocol handshake onto
//! the secured stream and produce the byte tunnel.
//!
//! Dispatch strategy (see `shape.rs`): the uniform handshake-over-stream
//! pipeline applies to the TCP-stream family. Device tunnels
//! (WireGuard/Tailscale), own-handshake protocols (SSH/Tor), and the
//! outbound-only kinds (Redirect/TProxy/Mixed) take divergent paths at their
//! own `connect()` and return `NotImplemented` here until those paths exist.

use leas_proto::proto_spec::{ProtocolConfig, ProtocolKind};

use crate::BoxStream;
use crate::context::LinkContext;
use crate::error::NativeError;
use crate::protocol::vless::PacketMode;

pub mod anytls;
/// Request-header coalescing: the header leaves with the first payload.
pub mod first_flight;
pub mod http;
pub mod hysteria1;
pub mod hysteria2;
pub mod mixed;
pub mod naive;
pub mod redirect;
pub mod shadowtls;
pub mod socks;
pub mod ss;
pub mod ssh;
pub mod ssr;
pub mod tailscale;
pub mod tor;
pub mod tproxy;
pub mod trojan;
pub mod tuic;
pub mod vless;
pub mod vmess;
pub mod wireguard;

/// One-line error shorthand for the placeholder arms.
fn not_impl(feature: &str) -> Result<BoxStream, NativeError> {
    Err(NativeError::NotImplemented {
        feature: format!("protocol {feature}"),
    })
}

/// What the PROTOCOL stage saw of the server's authentication ack.
///
/// The quad-state flag's source (spec D3). The distinction that matters is
/// between an ack that was OBSERVED and one that was merely POSSIBLE:
///
/// - `Ok` — the ack arrived. The server accepted this config.
/// - `Failed` — credential-grade evidence: the peer's own authentication answer
///   rejected this config's secret (an `AnyTLS` close before the first session
///   frame or `cmdAlert`, hysteria2's auth status). Only this evidence may
///   produce the state, because `Failed` is also the `[cred]` purge trigger
///   (spec 2026-09-17, amendment 2026-11-18 D8). A silent close is `Unknown`:
///   sing-box writes the VLESS response header lazily, so the same EOF is also
///   a target failure.
/// - `NotApplicable` — the family has no server ack at all (Trojan, SS-AEAD),
///   or the engine cannot serve the row.
/// - `Unknown` — the ack was possible but was not observed in time (a lazy
///   sing-box server + a slow target).
///
/// `Unknown` is the state that must never be silently `Failed`: sing-box
/// writes the VLESS response header LAZILY (only before the first
/// application-data write), so a slow target means the ack never arrives, and
/// recording that as a rejection would persist a false negative
/// indistinguishable from a wrong UUID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuthAck {
    /// The ack arrived — the server accepted this config.
    Ok,
    /// Positive rejection evidence.
    Failed,
    /// The family has no server ack, or the engine cannot serve the row.
    #[default]
    NotApplicable,
    /// The ack was possible but was not observed in time.
    Unknown,
}

/// The shared slot the ack is reported through.
///
/// The ack is observed INSIDE the tunnel's own read path — the response
/// header is peeled on the first read, which happens during the probe's
/// target-TLS handshake, not during the protocol phase. The slot is what
/// carries the observation back out: the protocol phase installs the family's
/// initial state (an ack is possible → `Unknown`; the family has none →
/// `NotApplicable`), the tunnel's own read path UPDATES it when it sees the
/// ack or its rejection, and the probe reads it when the attempt is over.
///
/// An `Arc` because the tunnel crosses a `Box<dyn Stream>` boundary (the
/// target TLS wrap) that no downcast can cross back, and a plain cell would
/// move the observation with the stream.
#[derive(Debug, Clone, Default)]
pub struct AuthAckSlot(std::sync::Arc<std::sync::atomic::AtomicU8>);

impl AuthAckSlot {
    const fn code(ack: AuthAck) -> u8 {
        match ack {
            AuthAck::Ok => 1,
            AuthAck::Failed => 2,
            AuthAck::NotApplicable => 3,
            AuthAck::Unknown => 4,
        }
    }

    const fn from_code(code: u8) -> AuthAck {
        match code {
            1 => AuthAck::Ok,
            2 => AuthAck::Failed,
            4 => AuthAck::Unknown,
            _ => AuthAck::NotApplicable,
        }
    }

    /// A slot seeded with the family's initial state.
    #[must_use]
    pub fn new(initial: AuthAck) -> Self {
        Self(std::sync::Arc::new(std::sync::atomic::AtomicU8::new(
            Self::code(initial),
        )))
    }

    /// Record an observation.
    ///
    /// `Ok` is terminal: once the server accepted the config, a later close or
    /// alert is not credential evidence and must not downgrade the verdict the
    /// `cred` purge reads (spec amendment D10).
    pub fn set(&self, ack: AuthAck) {
        use std::sync::atomic::Ordering;
        let next = Self::code(ack);
        let ok = Self::code(AuthAck::Ok);
        loop {
            let current = self.0.load(Ordering::Acquire);
            if current == ok {
                return;
            }
            if self
                .0
                .compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return;
            }
        }
    }

    /// Read the observation.
    #[must_use]
    pub fn get(&self) -> AuthAck {
        Self::from_code(self.0.load(std::sync::atomic::Ordering::Acquire))
    }
}

impl AuthAck {
    /// The stored integer (`latency_auth`), aligned with the TUI's
    /// `AuthState` mapping: 1 = ok, 2 = failed, 3 = n-a, 4 = unknown.
    #[must_use]
    pub const fn as_i64(self) -> i64 {
        match self {
            Self::Ok => 1,
            Self::Failed => 2,
            Self::NotApplicable => 3,
            Self::Unknown => 4,
        }
    }
}

/// The ack state a family STARTS with, before anything is observed (spec D3).
///
/// The families whose server sends an ack start at `Unknown`: the ack is
/// possible, and nothing has been observed yet. The families with no server
/// ack (Trojan, SS-AEAD) start at `NotApplicable`, and stay there.
#[must_use]
pub fn initial_auth_ack(protocol: &ProtocolConfig) -> AuthAck {
    match protocol {
        // The ack-capable families. The response header IS the ack, but it is
        // LAZY (sing-box writes it only before the first application-data
        // write), so an unobserved ack is not a rejection — the state starts
        // unknown. Hysteria2's h3 auth exchange verifies status 233
        // (`quic.rs` `runtime_auth`): the ack exists there too.
        ProtocolConfig::Vless(_)
        | ProtocolConfig::Vmess(_)
        | ProtocolConfig::Hysteria2(_)
        // AnyTLS: `cmdServerSettings` (Ok) and `cmdAlert` (Failed) are the
        // only observations; a v1 server never sends either.
        | ProtocolConfig::AnyTls(_) => AuthAck::Unknown,
        // SS2022: the response header echoes the client's salt. The same
        // laziness argument applies to the reply's arrival. Classic-AEAD
        // Shadowsocks has no server ack at all.
        ProtocolConfig::Ss(cfg) => match ss::resolve_method(cfg) {
            Ok(method) if method.family() == ss::method::SsFamily::Blake3_2022 => AuthAck::Unknown,
            _ => AuthAck::NotApplicable,
        },
        // Every other family the engine serves has no server ack; every
        // family it does not serve never reaches a protocol phase at all
        // (the capability gate marks those rows), so `NotApplicable` is the
        // honest state for both.
        _ => AuthAck::NotApplicable,
    }
}

/// Run the protocol phase: handshake + tunnel over the given stream.
pub async fn connect(ctx: &LinkContext, stream: BoxStream) -> Result<BoxStream, NativeError> {
    match &ctx.params.protocol {
        ProtocolConfig::Vless(cfg) => vless::connect(ctx, stream, cfg).await,
        ProtocolConfig::Vmess(cfg) => vmess::connect(ctx, stream, cfg).await,
        ProtocolConfig::Trojan(cfg) => trojan::connect(ctx, stream, cfg).await,
        ProtocolConfig::Hysteria2(_) => not_impl("hysteria2"),
        ProtocolConfig::Ss(cfg) => ss::connect(ctx, stream, cfg).await,
        ProtocolConfig::Ssr(_) => not_impl("shadowsocksr"),
        ProtocolConfig::Tuic(_) => not_impl("tuic"),
        ProtocolConfig::Wireguard(_) => not_impl("wireguard"),
        ProtocolConfig::Socks(cfg) => socks::connect(ctx, stream, cfg).await,
        ProtocolConfig::Http(_) => not_impl("http"),
        ProtocolConfig::Naive(_) => not_impl("naive"),
        ProtocolConfig::AnyTls(cfg) => anytls::connect(ctx, stream, cfg).await,
        ProtocolConfig::ShadowTls(_) => not_impl("shadowtls"),
        ProtocolConfig::Tor(_) => not_impl("tor"),
        ProtocolConfig::Ssh(_) => not_impl("ssh"),
        ProtocolConfig::Tailscale(_) => not_impl("tailscale"),
        ProtocolConfig::Hysteria1(_) => not_impl("hysteria1"),
        ProtocolConfig::Redirect(_) => not_impl("redirect (outbound-only kind)"),
        ProtocolConfig::TProxy(_) => not_impl("tproxy (outbound-only kind)"),
        ProtocolConfig::Mixed(_) => not_impl("mixed (outbound-only kind)"),
    }
}

/// True when the link's protocol is a QUIC-family proxy (Hysteria2 /
/// Hysteria1 / TUIC) whose dial replaces the TCP dial + security + upgrade
/// chain entirely (shape.rs `ConnectShape::Quic`). The chain dispatches
/// these to [`connect_quic`] instead of the uniform transport pipeline.
#[must_use]
pub(crate) const fn is_quic_link(ctx: &LinkContext) -> bool {
    matches!(
        ctx.params.protocol,
        ProtocolConfig::Hysteria2(_) | ProtocolConfig::Hysteria1(_) | ProtocolConfig::Tuic(_)
    )
}

/// True when the link's UDP path dials its own UDP socket instead of riding
/// the TCP-tunnel stream carrier.
///
/// Shadowsocks' UDP relay is a separate UDP endpoint: the client sends
/// datagrams to the server's own port, so the dial REPLACES dial + security +
/// transport + upgrade (there is no in-tunnel framing for it, and no place
/// for a chain — `chain.rs::ss_udp_guard`). The protocol's TCP path is
/// unaffected (`is_quic_link` is its own, unrelated shape).
#[must_use]
pub(crate) const fn is_udp_dial_link(ctx: &LinkContext) -> bool {
    matches!(ctx.params.protocol, ProtocolConfig::Ss(_))
}

/// Run the QUIC protocol phase: a fresh QUIC dial (dial + security +
/// upgrade REPLACED by the QUIC connection — spec §5.2), then the protocol's
/// own handshake over a QUIC stream.
///
/// The implemented members are Hysteria2 and TUIC; Hysteria1 stays
/// `NotImplemented` until its module lands.
pub async fn connect_quic(ctx: &LinkContext) -> Result<BoxStream, NativeError> {
    match &ctx.params.protocol {
        ProtocolConfig::Hysteria2(cfg) => hysteria2::connect(ctx, cfg).await,
        ProtocolConfig::Hysteria1(_) => not_impl("hysteria1 (QUIC)"),
        // One heap box per TUIC dial keeps this branch out of the routing
        // future's stack image: the quinn/auth/stream state is large, and the
        // Windows MSVC build otherwise crosses clippy's 16 KiB future lint in
        // the local HTTP inbound.
        ProtocolConfig::Tuic(cfg) => Box::pin(tuic::connect(ctx, cfg)).await,
        _ => Err(NativeError::Config(
            "connect_quic requires a QUIC-family protocol (Hysteria2/Hysteria1/Tuic)".into(),
        )),
    }
}

/// A protocol-generic UDP datagram tunnel — the result of the UDP protocol
/// phase. Each variant owns its protocol's datagram carrier:
///
/// - [`PacketTunnel::Vless`] — command 0x02 `[2B len]` framing (+ per-packet
///   address in packetaddr mode, mux XUDP in mux mode).
/// - [`PacketTunnel::Vmess`] — command 0x02 AEAD records (one record = one
///   datagram, no per-packet address).
/// - [`PacketTunnel::Trojan`] — command 3 address-prefixed frames
///   (`ATYP|addr|port || len || CRLF || payload`).
/// - [`PacketTunnel::Hysteria2`] — QUIC DATAGRAM `UDPMessage` frames
///   (hysteria2 is a QUIC dial, not a stream chain).
/// - [`PacketTunnel::Ss`] — one Shadowsocks datagram per UDP datagram on a
///   socket dialed straight to the SS server (a dial-end carrier, like
///   hysteria2; classic-AEAD or 2022-blake3 per the row's method).
///
/// All variants expose the same datagram API: [`send`](Self::send) /
/// [`recv`](Self::recv).
pub enum PacketTunnel {
    Vless(vless::PacketConn<BoxStream>),
    Vmess(vmess::udp::PacketConn<BoxStream>),
    Trojan(trojan::PacketConn<BoxStream>),
    Hysteria2(hysteria2::udp::UdpConn),
    Ss(ss::udp::SsUdpTunnel),
    AnyTls(anytls::udp::UdpConn),
    Tuic(tuic::udp::UdpConn),
    /// A sing-box/mihomo sbox UDP association (length-prefixed datagrams on a
    /// session stream).
    Sbox(crate::transport::sbox::udp::SboxUdpTunnel),
    /// A `WireGuard` association: each datagram is a full inner IP/UDP packet
    /// over the profile's device (`spec 2026-11-26 §3.6`).
    WireGuard(crate::protocol::wireguard::stack::WgUdpConn),
}

impl PacketTunnel {
    /// Send one datagram.
    ///
    /// `dest = None` means **the session/header destination** — the
    /// destination the tunnel was opened for. Every variant accepts it.
    ///
    /// `dest = Some(d)` is a **per-packet destination**. The carriers that
    /// have one put `d` on the wire (trojan's address-prefixed frame,
    /// hysteria2's `UDPMessage` address, vless packetaddr / XUDP). The
    /// variants that cannot carry a per-packet address — vmess records and
    /// vless `Raw` — accept `Some(d)` only when `d` IS their session target
    /// and refuse a differing one with
    /// [`std::io::ErrorKind::InvalidInput`], rather than silently
    /// mis-routing the datagram to the header destination.
    pub async fn send(
        &mut self,
        dest: Option<std::net::SocketAddr>,
        payload: &[u8],
    ) -> std::io::Result<()> {
        match self {
            Self::Vless(c) => c.send(dest, payload).await,
            Self::Vmess(c) => c.send(dest, payload).await,
            Self::Trojan(c) => c.send(dest, payload).await,
            Self::Hysteria2(c) => c.send(dest, payload).await,
            Self::Ss(c) => c.send(dest, payload).await,
            Self::AnyTls(c) => c.send(dest, payload).await,
            Self::Tuic(c) => c.send(dest, payload).await,
            Self::Sbox(c) => c.send(dest, payload).await,
            Self::WireGuard(c) => c.send(dest, payload),
        }
    }

    /// Receive one datagram. `Ok(None)` on a clean end-of-stream.
    ///
    /// Every carrier returns `Bytes` from its own `recv`: the zero-copy
    /// carriers hand out a slice of the datagram they already hold
    /// (hysteria2's QUIC `Bytes`, VLESS's frame), and the rest freeze their
    /// staged `Vec` (`Bytes::from(Vec)` reuses the allocation). There is no
    /// seam-level copy (issue 007).
    pub async fn recv(
        &mut self,
    ) -> std::io::Result<Option<(Option<std::net::SocketAddr>, bytes::Bytes)>> {
        match self {
            Self::Vless(c) => c.recv().await,
            Self::Vmess(c) => c.recv().await,
            Self::Trojan(c) => c.recv().await,
            Self::Hysteria2(c) => c.recv().await,
            Self::Ss(c) => c.recv().await,
            Self::AnyTls(c) => c.recv().await,
            Self::Tuic(c) => c.recv().await,
            Self::Sbox(c) => c.recv().await,
            Self::WireGuard(c) => c.recv().await,
        }
    }
}

/// The read half of a split [`PacketTunnel`] — see [`PacketTunnel::split`].
pub enum PacketReader {
    Vless(vless::PacketReader<tokio::io::ReadHalf<BoxStream>>),
    /// VLESS XUDP: the mux UDP session's event channel (no byte stream).
    VlessXudp(crate::transport::mux::UdpReader),
    Vmess(vmess::udp::PacketReader<tokio::io::ReadHalf<BoxStream>>),
    Trojan(trojan::PacketReader<tokio::io::ReadHalf<BoxStream>>),
    Hysteria2(hysteria2::udp::UdpReader),
    Ss(ss::udp::SsUdpReader),
    AnyTls(anytls::udp::UdpReader),
    Tuic(tuic::udp::UdpReader),
    /// sbox UDP association reader.
    Sbox(crate::transport::sbox::udp::SboxUdpReader),
    /// `WireGuard` association reader.
    WireGuard(crate::protocol::wireguard::stack::WgUdpReader),
}

/// The write half of a split [`PacketTunnel`] — see [`PacketTunnel::split`].
pub enum PacketWriter {
    Vless(vless::PacketWriter<tokio::io::WriteHalf<BoxStream>>),
    /// VLESS XUDP: the mux UDP session's writer (owns the End on drop).
    VlessXudp(crate::transport::mux::UdpWriter),
    Vmess(vmess::udp::PacketWriter<tokio::io::WriteHalf<BoxStream>>),
    Trojan(trojan::PacketWriter<tokio::io::WriteHalf<BoxStream>>),
    Hysteria2(hysteria2::udp::UdpWriter),
    Ss(ss::udp::SsUdpWriter),
    AnyTls(anytls::udp::UdpWriter),
    Tuic(tuic::udp::UdpWriter),
    /// sbox UDP association writer.
    Sbox(crate::transport::sbox::udp::SboxUdpWriter),
    /// `WireGuard` association writer.
    WireGuard(crate::protocol::wireguard::stack::WgUdpWriter),
}

impl PacketTunnel {
    /// Split the tunnel into halves that may be used from separate tasks.
    ///
    /// A bidirectional relay needs this: [`Self::recv`] is a multi-step frame
    /// read for the stream carriers, so racing it against a send in a
    /// `tokio::select!` would drop a partially-read frame and desynchronise
    /// the tunnel. With halves the reader lives in its own task and its
    /// future is never cancelled.
    ///
    /// # Errors
    /// VLESS XUDP has halves too (the mux session's event channel and writer),
    /// so a pooled datagram association relays like a stream one.
    pub fn split(self) -> std::io::Result<(PacketReader, PacketWriter)> {
        match self {
            Self::Vless(c) => {
                if c.is_xudp() {
                    let (r, w) = c.split_xudp()?;
                    Ok((PacketReader::VlessXudp(r), PacketWriter::VlessXudp(w)))
                } else {
                    let (r, w) = c.split()?;
                    Ok((PacketReader::Vless(r), PacketWriter::Vless(w)))
                }
            }
            Self::Vmess(c) => {
                let (r, w) = c.split()?;
                Ok((PacketReader::Vmess(r), PacketWriter::Vmess(w)))
            }
            Self::Trojan(c) => {
                let (r, w) = c.split()?;
                Ok((PacketReader::Trojan(r), PacketWriter::Trojan(w)))
            }
            Self::Hysteria2(c) => {
                let (r, w) = c.split()?;
                Ok((PacketReader::Hysteria2(r), PacketWriter::Hysteria2(w)))
            }
            Self::Ss(c) => {
                let (r, w) = c.split()?;
                Ok((PacketReader::Ss(r), PacketWriter::Ss(w)))
            }
            Self::AnyTls(c) => {
                let (r, w) = c.split()?;
                Ok((PacketReader::AnyTls(r), PacketWriter::AnyTls(w)))
            }
            Self::Tuic(c) => {
                let (r, w) = c.split();
                Ok((PacketReader::Tuic(r), PacketWriter::Tuic(w)))
            }
            Self::Sbox(c) => {
                let (r, w) = c.split();
                Ok((PacketReader::Sbox(r), PacketWriter::Sbox(w)))
            }
            Self::WireGuard(c) => {
                let (r, w) = c.split();
                Ok((PacketReader::WireGuard(r), PacketWriter::WireGuard(w)))
            }
        }
    }
}

impl PacketReader {
    /// Receive one datagram. `Ok(None)` on a clean end-of-stream.
    ///
    /// Cancellation-safe for every carrier: partial frame progress lives in
    /// the reader, not in the future. See [`PacketTunnel::recv`] for the
    /// `Bytes` convention.
    pub async fn recv(
        &mut self,
    ) -> std::io::Result<Option<(Option<std::net::SocketAddr>, bytes::Bytes)>> {
        match self {
            Self::Vless(r) => r.recv().await,
            Self::VlessXudp(r) => Ok(r.recv().await?.map(|(dest, payload)| (Some(dest), payload))),
            Self::Vmess(r) => r.recv().await,
            Self::Trojan(r) => r.recv().await,
            Self::Hysteria2(r) => r.recv().await,
            Self::Ss(r) => r.recv().await,
            Self::AnyTls(r) => r.recv().await,
            Self::Tuic(r) => r.recv().await,
            Self::Sbox(r) => r.recv().await,
            Self::WireGuard(r) => r.recv().await,
        }
    }
}

impl PacketWriter {
    /// The carrier's own resolver, when it has one.
    ///
    /// Only the `WireGuard` device carries a resolver; every stream carrier
    /// sends the name to the proxy, so the host never needs to resolve it. The
    /// Arc is handed out instead of a borrow so the resolve future stays
    /// `Send` even though `PacketWriter` itself is not `Sync` (the stream
    /// carrier halves are not).
    #[must_use]
    pub fn resolver(&self) -> Option<std::sync::Arc<leas_dns::DnsResolver>> {
        match self {
            Self::WireGuard(w) => w.resolver(),
            _ => None,
        }
    }

    /// Whether this carrier needs an explicit destination on every datagram.
    ///
    /// XUDP's first `New` frame names the association, so the relay's `None`
    /// shortcut (same destination as the session) is not valid there.
    #[must_use]
    pub const fn requires_destination(&self) -> bool {
        matches!(self, Self::VlessXudp(_) | Self::WireGuard(_))
    }

    /// Send one datagram — the same contract as [`PacketTunnel::send`].
    pub async fn send(
        &mut self,
        dest: Option<std::net::SocketAddr>,
        payload: &[u8],
    ) -> std::io::Result<()> {
        match self {
            Self::Vless(w) => w.send(dest, payload).await,
            Self::VlessXudp(w) => {
                let dest = dest.ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "vless xudp send requires a destination",
                    )
                })?;
                w.send(dest, payload).await
            }
            Self::Vmess(w) => w.send(dest, payload).await,
            Self::Trojan(w) => w.send(dest, payload).await,
            Self::Hysteria2(w) => w.send(dest, payload).await,
            Self::Ss(w) => w.send(dest, payload).await,
            Self::AnyTls(w) => w.send(dest, payload).await,
            Self::Tuic(w) => w.send(dest, payload).await,
            Self::Sbox(w) => w.send(dest, payload).await,
            Self::WireGuard(w) => w.send(dest, payload),
        }
    }
}

/// Refuse the VLESS-only packet modes on a non-VLESS UDP link.
///
/// [`PacketMode::PacketAddr`] (per-packet magic-address headers — spec §4.3)
/// and [`PacketMode::XUdp`] (datagrams over a mux UDP session — §4.1) are
/// VLESS wire features. The other carriers have their own per-packet
/// address (trojan frames, hysteria2 `UDPMessage`) or none at all (vmess
/// records), so a row asking for those modes on a vmess / trojan /
/// hysteria2 link is a misconfiguration — refuse it instead of silently
/// handing back a header-dest tunnel that ignores the request.
pub(crate) fn reject_vless_only_mode(
    ctx: &LinkContext,
    kind: ProtocolKind,
) -> Result<(), NativeError> {
    if let Some(mode @ (PacketMode::PacketAddr | PacketMode::XUdp)) = ctx.params.udp {
        return Err(NativeError::Protocol {
            kind,
            detail: format!(
                "packet mode {mode:?} exists only on the VLESS wire (packetaddr magic-address headers, mux XUDP sessions) — this protocol's UDP tunnel cannot carry it"
            ),
        });
    }
    Ok(())
}

/// Run the UDP protocol phase over an already-established stream (the last
/// link of a stream-chain `connect_udp`). Hysteria2 is a QUIC dial and is
/// dispatched by [`crate::connect_chain_udp`], never here.
pub async fn connect_udp(
    ctx: &LinkContext,
    stream: BoxStream,
) -> Result<PacketTunnel, NativeError> {
    match &ctx.params.protocol {
        ProtocolConfig::Vless(cfg) => Ok(PacketTunnel::Vless(
            vless::connect_udp(ctx, stream, cfg).await?,
        )),
        ProtocolConfig::Vmess(cfg) => {
            reject_vless_only_mode(ctx, ProtocolKind::Vmess)?;
            Ok(PacketTunnel::Vmess(
                vmess::connect_udp(ctx, stream, cfg).await?,
            ))
        }
        ProtocolConfig::Trojan(cfg) => {
            reject_vless_only_mode(ctx, ProtocolKind::Trojan)?;
            Ok(PacketTunnel::Trojan(
                trojan::connect_udp(ctx, stream, cfg).await?,
            ))
        }
        ProtocolConfig::Hysteria2(_) => Err(NativeError::NotImplemented {
            feature:
                "hysteria2 udp over a stream chain (hy2 is a QUIC dial — use connect_chain_udp)"
                    .into(),
        }),
        ProtocolConfig::AnyTls(cfg) => Ok(PacketTunnel::AnyTls(
            anytls::connect_udp(ctx, stream, cfg).await?,
        )),
        // WireGuard is a device tunnel: `connect_chain_udp` opens the
        // association on the device before any transport is dialled.
        ProtocolConfig::Wireguard(_) => Err(NativeError::NotImplemented {
            feature: "wireguard udp under the stream phase (use connect_chain_udp)".into(),
        }),
        // SOCKS5 UDP (ASSOCIATE) datagrams ride a raw UDP socket to the proxy,
        // not this byte stream — a divergent shape with no PacketTunnel here.
        ProtocolConfig::Socks(_) => Err(NativeError::NotImplemented {
            feature: "socks5 udp (needs a raw UDP socket shape, not the stream tunnel)".into(),
        }),
        _ => Err(NativeError::NotImplemented {
            feature:
                "udp protocol connect (native UDP path: vless, vmess, trojan, hysteria2, shadowsocks)"
                    .into(),
        }),
    }
}

/// What a mux tunnel hands back, per family.
///
/// They are NOT the same type, and that is the point (spec §5.2).
///
/// VLESS's codec sits *under* the multiplexer, so its sessions are already framed by
/// the time they leave it. A Shadowsocks plugin row's codec must sit *above* each
/// session — one salt/subkey/counter stream is one SS connection — so it is
/// [`ss::mux::SsMux`], which opens a session and runs that session's own handshake.
/// The multiplexer is boxed so the two variants differ in size by a pointer, not by
/// the multiplexer itself.
// Deliberately NOT `Clone`: a derived clone would hand out duplicate session ids
// against the same tunnel (the allocator is an `AtomicU16` plus `Arc`ed maps).
// A caller that needs a handle keeps an `Arc` explicitly, as `probe_mux` does.
pub enum MuxTunnel {
    /// VLESS: sessions are ready to read. `Arc` because a tunnel is shared by
    /// every session opened on it (and because it is not `Clone` itself).
    Vless(std::sync::Arc<crate::protocol::vless::MuxClient<BoxStream>>),
    /// Shadowsocks with a plugin: sessions still need their codec.
    Ss(std::sync::Arc<ss::mux::SsMux>),
    /// A sing-box/mihomo sbox carrier (`h2mux`/`smux`/`yamux`): frames are
    /// already stream-level, so a session is one stream.
    Sbox(std::sync::Arc<crate::transport::sbox::SboxTunnel>),
}

impl MuxTunnel {
    /// Open one session, whatever the family, and return a ready byte stream.
    ///
    /// The application destination goes in: for VLESS it is the mux frame's target
    /// (the server routes it), and for a plugin row it is the SS handshake's address,
    /// because the New frame's address is a dummy the server overrides.
    pub async fn open_session(
        &self,
        target: &crate::addr::TargetAddr,
    ) -> Result<BoxStream, NativeError> {
        match self {
            Self::Vless(client) => {
                let frame_target = mux_target(target);
                let session = client
                    .open_session(frame_target)
                    .await
                    .map_err(|e| NativeError::Transport(format!("mux session: {e}")))?;
                Ok(Box::new(session))
            }
            Self::Ss(mux) => mux.open_session(target).await,
            Self::Sbox(tunnel) => tunnel.open(target),
        }
    }

    /// Whether the carrier is dead. A Shadowsocks plugin tunnel has no
    /// liveness flag of its own; its sessions surface the failure instead.
    #[must_use]
    pub fn is_dead(&self) -> bool {
        match self {
            Self::Vless(client) => client.is_dead(),
            Self::Ss(_) => false,
            Self::Sbox(tunnel) => tunnel.is_dead(),
        }
    }
}

/// The `New`-frame target for an application destination.
///
/// A real destination, NOT the plugin dummy: this is the VLESS path, whose server
/// routes the frame's target. The plugin path never uses it — there the frame carries
/// the dummy and the SS handshake carries the real address.
fn mux_target(target: &crate::addr::TargetAddr) -> crate::transport::mux::MuxTarget {
    use std::net::SocketAddr;

    use crate::addr::Host;
    use crate::transport::mux::MuxTarget;
    match &target.host {
        Host::Ip(ip) => MuxTarget::Tcp(SocketAddr::new(*ip, target.port)),
        Host::Domain(domain) => MuxTarget::TcpDomain(domain.clone(), target.port),
    }
}

/// Run the mux protocol phase over the given stream.
///
/// The last link of a `connect_mux` chain. VLESS writes its `command = 0x03`
/// header first; a Shadowsocks plugin row has no header to write, and its codec
/// moves per session.
pub async fn connect_mux(ctx: &LinkContext, stream: BoxStream) -> Result<MuxTunnel, NativeError> {
    match &ctx.params.protocol {
        ProtocolConfig::Vless(cfg) => Ok(MuxTunnel::Vless(std::sync::Arc::new(
            vless::connect_mux(ctx, stream, cfg).await?,
        ))),
        ProtocolConfig::Ss(cfg) => {
            let spec = ctx.plugin_spec().ok_or_else(|| {
                NativeError::Config(
                    "shadowsocks mux requested for a row with no plugin — the plain SS path \
                     does not multiplex"
                        .into(),
                )
            })?;
            if !spec.mux_active() {
                return Err(NativeError::Config(format!(
                    "shadowsocks plugin `{}` resolves mux off (stored {:?}); the mux path does \
                     not apply to it",
                    spec.name, spec.mux
                )));
            }
            Ok(MuxTunnel::Ss(std::sync::Arc::new(ss::mux::SsMux::new(
                stream,
                cfg.clone(),
            )?)))
        }
        _ => Err(NativeError::NotImplemented {
            feature: "mux protocol connect (native mux paths are vless and shadowsocks+plugin)"
                .into(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use leas_proto::proto_spec::endpoint::EndpointEssentials;

    use super::*;
    use crate::addr::{Host, TargetAddr};
    use crate::context::NativeConnectParams;

    /// A `LinkContext` carrying `params.udp = mode`. The mode gate never
    /// reads `params.protocol` — the caller names the kind (its dispatch arm
    /// already matched the config), so one config serves every kind here.
    fn udp_ctx(mode: Option<PacketMode>) -> LinkContext {
        let protocol: ProtocolConfig = serde_json::from_value(serde_json::json!({
            "schema": "Vless",
            "uuid": "00000000-0000-0000-0000-000000000000",
            "transport": { "type": "tcp" }
        }))
        .expect("config parses");
        let mut params = NativeConnectParams::new(
            protocol,
            EndpointEssentials::new("proxy.example", 443),
            TargetAddr::new(Host::new("1.2.3.4"), 53),
        );
        params.udp = mode;
        let target = params.target.clone();
        LinkContext::new(params, target)
    }

    #[test]
    fn vless_only_modes_are_refused_per_protocol() {
        // The non-VLESS UDP entry points: the vmess and trojan arms of
        // `connect_udp`, the hysteria2 branch of `connect_chain_udp`, and the
        // shadowsocks dial-end arm (which passes `method.kind()`, either SS
        // kind).
        for kind in [
            ProtocolKind::Vmess,
            ProtocolKind::Trojan,
            ProtocolKind::Hysteria2,
            ProtocolKind::Shadowsocks,
            ProtocolKind::Shadowsocks2022,
        ] {
            for mode in [PacketMode::PacketAddr, PacketMode::XUdp] {
                let err = reject_vless_only_mode(&udp_ctx(Some(mode)), kind)
                    .expect_err("a VLESS-only mode must be refused");
                match err {
                    NativeError::Protocol { kind: got, detail } => {
                        assert_eq!(got, kind, "the error names the refusing protocol");
                        assert!(detail.contains("VLESS"), "detail: {detail}");
                    }
                    other => panic!("expected a protocol error, got {other:?}"),
                }
            }
            // Raw (the header-dest mode every carrier has) and the TCP-path
            // `None` pass through untouched.
            reject_vless_only_mode(&udp_ctx(Some(PacketMode::Raw)), kind)
                .expect("raw is every protocol's header-dest mode");
            reject_vless_only_mode(&udp_ctx(None), kind).expect("no mode is not a mode error");
        }
    }

    /// The verdict the `cred` purge reads must not be downgraded by a later
    /// close: a v2 `AnyTLS` session can send `cmdServerSettings` and only then
    /// die, and that is still an accepted config (amendment D10).
    #[test]
    fn an_observed_ok_is_terminal_in_the_slot() {
        let slot = AuthAckSlot::new(AuthAck::Unknown);
        slot.set(AuthAck::Ok);
        slot.set(AuthAck::Failed);
        assert_eq!(slot.get(), AuthAck::Ok);

        // Before the acceptance, a failure still lands.
        let slot = AuthAckSlot::new(AuthAck::Unknown);
        slot.set(AuthAck::Failed);
        assert_eq!(slot.get(), AuthAck::Failed);
    }

    #[test]
    fn auth_ack_slot_is_sticky_under_concurrent_writers() {
        let slot = AuthAckSlot::new(AuthAck::Unknown);
        let writers: Vec<_> = (0..8)
            .map(|i| {
                let slot = slot.clone();
                std::thread::spawn(move || {
                    for _ in 0..1000 {
                        slot.set(if i % 2 == 0 {
                            AuthAck::Failed
                        } else {
                            AuthAck::Ok
                        });
                    }
                })
            })
            .collect();
        for writer in writers {
            writer.join().expect("writer");
        }
        assert_eq!(slot.get(), AuthAck::Ok, "Ok remains terminal under races");
        slot.set(AuthAck::Failed);
        assert_eq!(slot.get(), AuthAck::Ok);
    }
}
