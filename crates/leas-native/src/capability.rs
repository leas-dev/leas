//! Native-capability predicate: which protocol+config rows the in-process
//! core may serve (spec brief §2).
//!
//! [`kind_supported`] is the cheap kind-only gate (display/sort paths that
//! cannot load the full config); [`support_reason`] is the config-aware
//! runtime gate (connect/ping paths) and [`supported`] its bool form, so the
//! reason it returns doubles as the user-visible `[real]` marker text. A row
//! native serves *worse* than a subprocess is refused so Auto resolution falls
//! back to the subprocess. VLESS `mlkem768x25519plus` account encryption was
//! such a row until 2026-09-23; it is now supported, and validity is the
//! proto-owned rule (`VlessConfig::validate`, the same normaliser the parser
//! runs), so a stored invalid value is refused by name and never dialed.
//!
//! The predicate mirrors the native dispatch arms, not xray's feature set:
//! [`crate::protocol`], [`crate::transport`], and [`crate::security`]. A
//! combo both cores reject (equal-failure) stays `true` per brief D5; only
//! native-worse/deferred markers return `false`.
//!
//! Unknown values fail CLOSED. A row carrying a field native cannot parse (an
//! mKCP seed, an unimplemented transport) returns `false`: a false positive is
//! a connection that dies (or worse, hangs) where the subprocess would have
//! worked, while a false negative costs only the in-process fast path.
//!
//! A TLS fingerprint id is **no longer a refusal**: an id with no roster row is
//! probed with the engine default and marked approximated
//! (`security::fingerprint::resolve_fingerprint`, read by `security::wrap`
//! where the substitution happens), so this gate does not consult one.

use std::borrow::Cow;

use leas_proto::proto_spec::common::{KcpConfig, TransportConfig};
use leas_proto::proto_spec::{
    AnyTlsConfig, Hysteria2Config, MuxSetting, PluginFamily, PluginMode, PluginSpec,
    ProtocolConfig, ProtocolKind, SsConfig, TrojanConfig, TuicConfig, VlessConfig, VlessMux,
    VmessConfig,
};
use leas_proto::proto_spec::{
    SecurityConfig, TlsConfig,
    ss_plugin::{OBFS_KEYS, V2RAY_KEYS},
};

use crate::crypto::aead::SsAead;
use crate::protocol::ss::method::{SsFamily, password_chain};
use crate::protocol::ss::resolve_method;

/// Revision of the native support decision.
///
/// Bump it in the same change as any `NATIVE_KINDS` or `support_reason` move:
/// `app_meta.capability_version` clears the persisted "not testable" verdicts
/// once per revision (`Database::clear_stale_capability_verdicts`).
///
/// Revision 5: the bare `quic` transport (`type=quic`) is native under
/// plain TLS for VLESS/VMess/Trojan. Revision 4: `WireGuard` rows are
/// native (an L3 outbound: the device owns a userspace stack, spec
/// `2026-11-26-wireguard-native`); revision 3 made TUIC v5 rows native,
/// revision 2 added the Hysteria2 obfs-shape refusal.
pub const SUPPORT_REVISION: i64 = 5;

/// The protocols with a native implementation, in canonical display order.
///
/// The connect-time authority is [`kind_supported`] plus [`support_reason`];
/// this list is the ordered roster other agents read (and the TUI sorts by).
/// The two Shadowsocks kinds are separate entries because the typed kind
/// carries the cipher family (`2022-blake3-*` → `Shadowsocks2022`) even though
/// both share one [`SsConfig`]; `Socks` is admitted by the gate but is a
/// proxy inbound kind, not a tunnel to advertise here.
pub const NATIVE_KINDS: &[ProtocolKind] = &[
    ProtocolKind::Vless,
    ProtocolKind::Vmess,
    ProtocolKind::Trojan,
    ProtocolKind::Hysteria2,
    ProtocolKind::Shadowsocks,
    ProtocolKind::Shadowsocks2022,
    ProtocolKind::AnyTls,
    ProtocolKind::Tuic,
    ProtocolKind::WireGuard,
];

/// True when the protocol kind has a native implementation at all.
///
/// Config-blind: used where the loaded [`ProtocolConfig`] is unavailable
/// (display/sort). Connect-time may still downgrade on a
/// capability-deferred config (see [`supported`]).
#[must_use]
pub const fn kind_supported(kind: ProtocolKind) -> bool {
    matches!(
        kind,
        ProtocolKind::Vless
            | ProtocolKind::Vmess
            | ProtocolKind::Trojan
            | ProtocolKind::Hysteria2
            | ProtocolKind::Shadowsocks
            | ProtocolKind::Shadowsocks2022
            | ProtocolKind::AnyTls
            // TUIC v5: QUIC dial, exporter auth, TCP CONNECT and both UDP
            // lanes. Config-level refusals live in `tuic_reason`.
            | ProtocolKind::Tuic
            // The SOCKS5 client shipped with the kind excluded; the oracle row
            // `socks5_client_oracle` proved the wire end to end before this
            // flip (spec `2026-11-19-probe-truth` S8). TCP CONNECT only: the
            // proxy UDP leg is not implemented, as the module docs say.
            | ProtocolKind::Socks
            // WireGuard: a device tunnel (spec `2026-11-26-wireguard-native`).
            // Config-level refusals live in `wireguard_reason`.
            | ProtocolKind::WireGuard
    )
}

/// The reason a protocol kind has no native implementation at all.
///
/// Public because the ping gate decides this level WITHOUT a loaded config and
/// must not duplicate the text.
pub const KIND_UNSUPPORTED_REASON: &str = "no native implementation for this protocol kind";

/// Why native refuses this exact protocol+config row, or [`None`] when it
/// serves it.
///
/// The reason is the persisted, user-visible `[real]` marker text, so these
/// strings are an interface, not log prose. `support_reason(kind,
/// config).is_none()` is exactly [`supported`]. A row is refused when
/// `kind_supported(kind)` is false (`"no native implementation for this
/// protocol kind"`), when the config variant does not match `kind`
/// (`"protocol kind and config type do not match"`), or when the config
/// requests a native-worse/deferred feature — each predicate below documents
/// its own string.
///
/// The verdict is TCP-truthful — it covers the byte-stream path only.
/// SOCKS5 UDP ASSOCIATE through the native proxy outbound is not
/// implemented: `inbound::outbound::proxy_params` never sets `params.udp`,
/// and `protocol::vless::connect_udp` rejects `params.udp == None` as a
/// config error, so a native session drops the proxy UDP leg (debug-logged)
/// no matter what this predicate answers. Gating UDP-capable shapes off
/// that gap would cost them their native TCP path for a UDP leg no config
/// can reach today — see `vless_reason` for the vision flows.
///
/// The Shadowsocks row is the sharpest case of that stance: `SsConfig` has no
/// transport field at all, so the verdict covers the plain-TCP dial plus
/// optional `security` and nothing else — the UDP dial-end refuses a
/// non-empty `security` inside `ss::udp::connect_udp`, and refuses a chain in
/// `chain.rs::ss_udp_guard`, which is where both refusals belong.
///
/// Chain POSITION is not a config fact, so this predicate is hop-blind. A
/// caller dialing or listing a later hop uses [`support_reason_hop`], which
/// adds the one hop-dependent refusal (the xhttp h1 upload's second
/// connection).
#[must_use]
pub fn support_reason(kind: ProtocolKind, config: &ProtocolConfig) -> Option<Cow<'static, str>> {
    support_reason_hop(kind, config, true)
}

/// [`support_reason`] at a known chain position.
///
/// `direct_hop == false` means the row rides an earlier hop's tunnel; the
/// config-only predicate cannot see that, so this form appends
/// [`chain_reason`]'s refusal. Listings that know the hop pass it here; the
/// existing config-only API is the direct-hop (`true`) case.
#[must_use]
pub fn support_reason_hop(
    kind: ProtocolKind,
    config: &ProtocolConfig,
    direct_hop: bool,
) -> Option<Cow<'static, str>> {
    if !kind_supported(kind) {
        return Some(Cow::Borrowed(KIND_UNSUPPORTED_REASON));
    }
    // A TLS knob the native engine would silently drop is a refusal, not a
    // no-op: `ech=` is implemented (`leas_tls::ech`), so what `security_reason`
    // still refuses is a VALUE it cannot honour, never the feature itself —
    // accepting a malformed config would leak the SNI the user asked to hide.
    if let Some(reason) = security_reason(kind, config) {
        return Some(reason);
    }
    // The Shadowsocks arm is dispatched first, and apart from ordering it is
    // also the one that can name a VALUE from the row (a plugin option), which
    // needs an owned string rather than a `&'static` reason.
    if let (ProtocolKind::Shadowsocks | ProtocolKind::Shadowsocks2022, ProtocolConfig::Ss(cfg)) =
        (kind, config)
    {
        return ss_reason(kind, cfg);
    }
    match (kind, config) {
        // VLESS first: its mux refusals are value-bearing (an unusable option
        // names the option), so it already returns `Cow`.
        (ProtocolKind::Vless, ProtocolConfig::Vless(cfg)) => vless_reason(cfg),
        (ProtocolKind::Vmess, ProtocolConfig::Vmess(cfg)) => vmess_reason(cfg).map(Cow::Borrowed),
        (ProtocolKind::Trojan, ProtocolConfig::Trojan(cfg)) => {
            trojan_reason(cfg).map(Cow::Borrowed)
        }
        (ProtocolKind::Hysteria2, ProtocolConfig::Hysteria2(cfg)) => {
            hysteria2_reason(cfg).map(Cow::Borrowed)
        }
        (ProtocolKind::AnyTls, ProtocolConfig::AnyTls(cfg)) => {
            anytls_reason(cfg).map(Cow::Borrowed)
        }
        (ProtocolKind::Tuic, ProtocolConfig::Tuic(cfg)) => tuic_reason(cfg).map(Cow::Borrowed),
        // The SOCKS5 client dials TCP CONNECT only; nothing in the config can
        // make the row undialable (spec `2026-11-19-probe-truth` S8 — the
        // oracle row proves the wire before the gate admits the kind).
        (ProtocolKind::Socks, ProtocolConfig::Socks(_)) => None,
        (ProtocolKind::WireGuard, ProtocolConfig::Wireguard(cfg)) => wireguard_reason(cfg),
        _ => Some(Cow::Borrowed("protocol kind and config type do not match")),
    }
    .or_else(|| chain_reason(config, direct_hop))
}

/// The xhttp h1 chain refusal text, shared by [`chain_reason`] and the dial
/// guard so the capability layer and `xhttp::connect` cannot drift.
pub const XHTTP_H1_CHAIN_REASON: &str =
    "xhttp h1 needs a second connection for uploads and cannot ride a chain";

/// Why this row cannot ride a chain at this hop, or [`None`].
///
/// [`support_reason`] is hop-blind: a direct (first-hop) xhttp row is
/// servable. This adds the one hop-dependent refusal. The xhttp h1 arms
/// (`packet_up_h1`/`stream_up_h1`) need a SECOND connection for uploads and
/// dial it directly to the row's server, so a chained row would send its
/// upload half around the chain (issue 011). The h2/h3 arms carry both halves
/// on the one tunnel and stay chainable.
///
/// `direct_hop` is [`crate::context::LinkContext::direct_hop`]: the chain sets
/// it from `base.is_none()`, exactly as the h2 pool guard reads it.
#[must_use]
pub fn chain_reason(config: &ProtocolConfig, direct_hop: bool) -> Option<Cow<'static, str>> {
    if direct_hop {
        return None;
    }
    let (transport, security) = match config {
        ProtocolConfig::Vless(cfg) => (&cfg.transport, &cfg.security),
        ProtocolConfig::Vmess(cfg) => (&cfg.transport, &cfg.security),
        ProtocolConfig::Trojan(cfg) => (&cfg.transport, &cfg.security),
        _ => return None,
    };
    let TransportConfig::XHttp(xhttp) = transport else {
        return None;
    };
    if crate::transport::xhttp::http_version(Some(security)) != "1.1" {
        return None;
    }
    // stream-one carries both halves on the one request the chain handed us;
    // only the packet-up/stream-up arms open a second connection.
    if xhttp.mode.as_deref() == Some("stream-one") {
        return None;
    }
    Some(Cow::Borrowed(XHTTP_H1_CHAIN_REASON))
}

/// A `WireGuard` row the device cannot build: keys that do not decode, no
/// usable interface address, or a `dns` entry that is not an address.
///
/// The MTU is clamped, never refused (the reference clamps too).
fn wireguard_reason(cfg: &leas_proto::proto_spec::WireguardConfig) -> Option<Cow<'static, str>> {
    if let Err(error) = crate::protocol::wireguard::keys::decode_private(&cfg.private_key) {
        return Some(Cow::Owned(format!("wireguard private key: {error}")));
    }
    if let Err(error) = crate::protocol::wireguard::keys::decode_public(&cfg.public_key) {
        return Some(Cow::Owned(format!("wireguard public key: {error}")));
    }
    if let Some(psk) = cfg
        .preshared_key
        .as_deref()
        .filter(|psk| !psk.trim().is_empty())
        && let Err(error) = crate::protocol::wireguard::keys::decode_preshared(psk)
    {
        return Some(Cow::Owned(format!("wireguard preshared key: {error}")));
    }
    if crate::protocol::wireguard::pool::parse_addresses_for_gate(&cfg.address).is_err() {
        return Some(Cow::Borrowed(
            "wireguard address is empty or not an interface address",
        ));
    }
    if let Some(dns) = &cfg.dns
        && dns
            .iter()
            .filter(|entry| !entry.trim().is_empty())
            .any(|entry| entry.trim().parse::<std::net::IpAddr>().is_err())
    {
        return Some(Cow::Borrowed("wireguard dns entry is not an IP address"));
    }
    None
}

/// TLS/REALITY knobs the native engine cannot honour. Every arm is a named
/// refusal (`security=` stays honest); the protocol reasons run afterwards.
fn security_reason(kind: ProtocolKind, config: &ProtocolConfig) -> Option<Cow<'static, str>> {
    let security = match (kind, config) {
        (_, ProtocolConfig::Vless(c)) => &c.security,
        (_, ProtocolConfig::Vmess(c)) => &c.security,
        (_, ProtocolConfig::Trojan(c)) => &c.security,
        (_, ProtocolConfig::AnyTls(c)) => &c.security,
        (_, ProtocolConfig::Tuic(c)) => &c.security,
        _ => return None,
    };
    if let Some(ech) = security.ech() {
        // ECH is implemented (`leas_tls::ech`); what is not is guessing: a
        // value that is not a base64 `ECHConfigList` would leave the real SNI
        // in the clear, so it is refused by name rather than ignored.
        if leas_tls::ech::EchConfigList::from_base64(ech).is_err() {
            return Some(Cow::Borrowed("tls ech config is not a valid ECHConfigList"));
        }
    }
    None
}

/// True when native should serve this exact protocol+config row.
///
/// The bool form of [`support_reason`], which documents the predicate
/// itself.
#[must_use]
pub fn supported(kind: ProtocolKind, config: &ProtocolConfig) -> bool {
    support_reason(kind, config).is_none()
}

/// Why the transport is not buildable, or [`None`] — the transports native
/// can build are a POSITIVE match of the arms `transport::connect` /
/// `transport::upgrade` actually dispatch: tcp/ws/grpc/httpupgrade/xhttp/http
/// (v2rayhttp) ride the dial + upgrade chain, xhttp+h3 and bare `quic`
/// replace the dial with their own QUIC one, and kcp is a fresh UDP dial.
///
/// The match is deliberately exhaustive (no wildcard): a variant added to
/// `TransportConfig` breaks THIS function at compile time rather than
/// inheriting `true`, which is the strongest fail-closed shape available —
/// nothing new can pass unreviewed.
///
/// `path` is the protocol row's own `path` field, forwarded for the mKCP
/// seed check ([`kcp_reason`]); every other arm ignores it (their path
/// lives inside the transport config). `security` is read only by the
/// `Quic` arm ([`quic_reason`]).
fn transport_reason(
    transport: &TransportConfig,
    path: Option<&str>,
    security: &SecurityConfig,
) -> Option<&'static str> {
    match transport {
        TransportConfig::Tcp
        | TransportConfig::Ws(_)
        | TransportConfig::Grpc(_)
        | TransportConfig::Http(_)
        | TransportConfig::HttpUpgrade(_)
        | TransportConfig::XHttp(_) => None,
        TransportConfig::Kcp(cfg) => kcp_reason(cfg, path),
        TransportConfig::Quic => quic_reason(security),
    }
}

/// Bare QUIC transport (`type=quic`): dialable only under plain TLS —
/// QUIC's own TLS 1.3 replaces the security layer, so the row must carry
/// a plain-TLS security block (its `insecure`/pin/SNI/ALPN ride the QUIC
/// handshake). No security block at all is refused by name rather than
/// implied, and REALITY — a TCP-TLS construct — has no QUIC form.
const fn quic_reason(security: &SecurityConfig) -> Option<&'static str> {
    match &security.tls {
        Some(TlsConfig::Tls(_)) => None,
        Some(TlsConfig::Reality(_)) => {
            Some("quic transport with REALITY security is not implemented")
        }
        None => Some("quic transport requires TLS security"),
    }
}

/// Bool form of [`transport_reason`] — the shape the direct dispatch-table
/// test asserts on.
#[cfg(test)]
fn transport_supported(
    transport: &TransportConfig,
    path: Option<&str>,
    security: &SecurityConfig,
) -> bool {
    transport_reason(transport, path, security).is_none()
}

/// mKCP row: the settings the native dial reads.
///
/// `mtu`, `tti`, `uplink_capacity` and `downlink_capacity` are read by
/// [`crate::transport::kcp::connect`]; `seed` and `header_type` are WIRE
/// FORMAT and are implemented by [`crate::transport::kcp::mask`] (AES-128-GCM
/// for a seed, the camouflage prefixes for a header name). Only an unknown
/// `header_type` is refused: ignoring it would frame every datagram
/// differently than the peer expects, and the datagrams would be dropped
/// rather than the dial failing — the worst failure shape there is.
///
/// The numeric knobs are not refused either: the dial clamps `mtu` to
/// `19..=1460` (with a warning) and derives the in-flight windows in `u64`,
/// clamped to `8..=64 Ki` (issue 109) — a stored row keeps its values.
fn kcp_reason(cfg: &KcpConfig, _path: Option<&str>) -> Option<&'static str> {
    let known = cfg
        .header_type
        .as_deref()
        .is_none_or(crate::transport::kcp::mask::header_supported);
    (!known).then_some("mKCP header_type is not a known camouflage header")
}

// The fingerprint refusal gate is retired: an id with no engine hello is now
// probed with the engine default and marked approximated
// (`security::fingerprint::resolve_fingerprint`) rather than refused, so a
// subscription carrying `qq`/`android`/`360` no longer defers to the
// subprocess. It was removed rather than left returning `None`, so no caller
// can quietly re-introduce a divergence between this gate and
// `security::wrap`: both now read the same resolver.

/// VLESS row: implemented account encryption and flow, implemented transport.
///
/// Account encryption: [`VlessConfig::validate`] is the same rule the parser
/// applies (restore `none`/`auto`/junk suffix, then require valid mlkem), so a
/// stored row written by an older build cannot be dialed with an invalid value.
/// Its reason names the value. Flows are limited to the vision pair native
/// encodes (`connect_vision`); any other non-empty flow is a `NotImplemented`
/// guard, refused as `"vless flow is not implemented"`. A transport refusal
/// appends the [`transport_reason`] string.
///
/// Both vision flows stay supported even though a native session cannot
/// carry their UDP leg (`xtls-rprx-vision-udp443` forces XUDP, and the proxy
/// leg never sets `params.udp` — see [`supported`]): vision over REALITY is
/// the most common native shape and its TCP path is fully implemented, so
/// deferring it would trade a live fast path for a UDP leg that is dead on
/// both sides of the decision.
fn vless_reason(cfg: &VlessConfig) -> Option<Cow<'static, str>> {
    if let Err(error) = cfg.validate() {
        let reason = match error {
            leas_proto::proto_spec::SupportError::Config(reason) => reason,
            other => other.to_string(),
        };
        return Some(Cow::Owned(reason));
    }
    if let Some(flow) = cfg.flow.as_deref()
        && !(flow.is_empty() || flow == "xtls-rprx-vision" || flow == "xtls-rprx-vision-udp443")
    {
        return Some(Cow::Borrowed("vless flow is not implemented"));
    }
    // A mux spelling we cannot serve, refused HERE rather than at parse so the
    // row stays importable, exportable and correctly marked untestable — the same
    // two-layer rule the plugin family follows with `MuxSetting::Invalid`.
    if let Some(VlessMux::Invalid { key, value }) = &cfg.mux {
        return Some(match key.as_str() {
            // Named WITH its value: §8 requires every refusal to name the row's
            // own key/value, and the plugin family already interpolates the same
            // way (`ss_reason`).
            "muxtype" => Cow::Owned(format!(
                "vless multiplexer `{key}={value}` is not implemented — use muxcool, h2mux, smux \
                 or yamux"
            )),
            // An unusable value: named, because "the row asked for mux and we
            // cannot honour it" is the diagnosis, and silently treating it as "no
            // mux" would dial without frames while looking as if it had asked.
            // The value is named, not just the key: "the row asked for mux and
            // we cannot honour it" needs the spelling to be actionable.
            _ => {
                return Some(Cow::Owned(format!(
                    "vless mux option `{key}={value}` is not a supported cap"
                )));
            }
        });
    }
    // Vision × mux: MUX.Cool is dialable (the codec ships `connect_mux_vision`;
    // Xray rejects TCP mux under XRV server-side, sing-box/mihomo accept it —
    // spec 2026-11-17 D9). An sbox wire has no vision story, so it is refused
    // by name rather than silently downgraded.
    if cfg.mux.as_ref().is_some_and(VlessMux::is_active)
        && let Some(flow) = cfg.flow.as_deref()
        && flow.starts_with("xtls-rprx-vision")
        && cfg
            .mux
            .as_ref()
            .and_then(VlessMux::wire)
            .is_some_and(|wire| wire != leas_proto::proto_spec::MuxWire::MuxCool)
    {
        return Some(Cow::Owned(format!(
            "vless flow `{flow}` with sbox mux is not implemented — vision may only carry \
             Mux.Cool"
        )));
    }
    // Vision over the bare QUIC transport: sing-box's own vision client
    // refuses the QUIC stream wrapper outright (oracle-probed: "vision: not
    // a valid supported TLS connection: *v2rayquic.StreamWrapper"), and
    // xray-core has no QUIC transport — no pinned core serves the shape.
    if matches!(cfg.transport, TransportConfig::Quic)
        && cfg
            .flow
            .as_deref()
            .is_some_and(|flow| flow.starts_with("xtls-rprx-vision"))
    {
        return Some(Cow::Borrowed(
            "vless vision flow over quic transport is not implemented",
        ));
    }
    // Account encryption over QUIC: no pinned core serves the composition
    // (xray-core removed the QUIC transport; sing-box has no VLESS account
    // encryption), so it is refused by name rather than dialed unproven.
    if matches!(cfg.transport, TransportConfig::Quic)
        && cfg.encryption.as_deref().is_some_and(|enc| {
            matches!(
                leas_proto::proto_spec::normalize_vless_encryption(enc),
                Ok(Some(_))
            )
        })
    {
        return Some(Cow::Borrowed(
            "vless encryption over quic transport is not implemented",
        ));
    }
    transport_reason(&cfg.transport, cfg.path.as_deref(), &cfg.security).map(Cow::Borrowed)
}

/// `VMess` row: modern AEAD payload security only, implemented transport.
///
/// Native maps `security.enc` to the header security byte
/// (`protocol::vmess::security_byte`): absent/`auto`/`aes-128-gcm`/
/// `chacha20-poly1305` only. Legacy `none`/`zero`/`aes-128-cfb`/bare
/// `chacha20` are refused as `"legacy vmess payload security is not
/// implemented"` — this is OUR engine's gap, not an invalid config: the pinned
/// xray 26.11.9 rejects them (`common/protocol/headers.pb.go` has no
/// `NONE`/`ZERO`), but sing-box still declares them (`option/vmess.go`) and
/// mihomo dials `none` outright (`transport/vmess/vmess.go`), so they must
/// stay out of `is_undialable_shape` and keep their `[n-a]` badge. A non-zero
/// `alter_id` selects the legacy pre-AEAD
/// session scheme, which native dials (CFB header + four-byte response peel,
/// `protocol::vmess::legacy`), so it is NOT refused. A transport refusal
/// appends the [`transport_reason`] string.
fn vmess_reason(cfg: &VmessConfig) -> Option<&'static str> {
    if let Some(enc) = cfg.security.enc.as_deref()
        && !(enc.is_empty() || enc == "auto" || enc == "aes-128-gcm" || enc == "chacha20-poly1305")
    {
        return Some("legacy vmess payload security is not implemented");
    }
    transport_reason(&cfg.transport, cfg.path.as_deref(), &cfg.security)
}

/// Trojan row: implemented transport.
///
/// Trojan has no account-level encryption/flow variants in the typed config;
/// security is none/tls/reality, all of which `security::wrap` implements, and
/// every fingerprint id now resolves (an id with no roster row is approximated,
/// never refused). So the only refusal left is the transport.
fn trojan_reason(cfg: &TrojanConfig) -> Option<&'static str> {
    transport_reason(&cfg.transport, cfg.path.as_deref(), &cfg.security)
}

/// `AnyTLS` row: the password is the only credential, and the carrier is
/// certificate TLS — there is no transport to upgrade and no REALITY mode.
fn anytls_reason(cfg: &AnyTlsConfig) -> Option<&'static str> {
    if cfg.password.as_ref().is_none_or(|p| p.exposed().is_empty()) {
        return Some("anytls: missing password");
    }
    if matches!(cfg.security.tls, Some(TlsConfig::Reality(_))) {
        return Some("anytls: REALITY security does not apply (TLS only)");
    }
    None
}

/// Hysteria2 row: refused only when the obfs block cannot be dialed.
///
/// It is a self-contained QUIC dial (`protocol::hysteria2`, quinn's internal
/// rustls), so there is no transport matrix and no fingerprint gate: the TLS
/// side comes from `transport::quic::quic_tls_config`, which reads only
/// `insecure` and never looks at `fp`, so an xray-only fingerprint id on a
/// hysteria2 row is inert rather than fatal.
///
/// The obfs shape is resolved by `Hysteria2Config::obfs_spec` — the same owner
/// the dial and every exporter use. An unknown obfs name, a missing password
/// or a password below Salamander's 4-byte floor is refused with the
/// resolver's persisted reason; invalid Gecko sizes are repaired, so they
/// never gate. Fields native ignores: `up` (the client advertises no send
/// cap) and `hop_interval` (no port hopping — the dial pins to the endpoint's
/// base port). The certificate pin does gate: a malformed value is refused by
/// name, and a valid one is the QUIC dial's trust anchor.
fn hysteria2_reason(cfg: &Hysteria2Config) -> Option<&'static str> {
    // A pin that is not the reference's hex certificate hash cannot be a
    // trust anchor; refusing it by name keeps the dial from spending a QUIC
    // timeout on a config that can never verify.
    if let Err(reason) = cfg.cert_sha256_pin() {
        return Some(reason);
    }
    cfg.obfs_spec()
        .err()
        .map(leas_proto::proto_spec::ObfsShapeError::reason)
}

/// TUIC v5 row: the values native can honour. A value outside the reference
/// enums is refused by name so the row falls back to sing-box instead of
/// silently running a different behaviour.
fn tuic_reason(cfg: &TuicConfig) -> Option<&'static str> {
    if uuid::Uuid::parse_str(&cfg.uuid).is_err() {
        return Some("tuic uuid is not a valid UUID");
    }
    match cfg.security.tls {
        Some(leas_proto::proto_spec::TlsConfig::Tls(_)) => {}
        Some(leas_proto::proto_spec::TlsConfig::Reality(_)) => {
            return Some("tuic: REALITY security does not apply (TLS only)");
        }
        None => return Some("tuic requires TLS"),
    }
    if let Some(control) = cfg.congestion_control.as_deref()
        && !matches!(control, "cubic" | "new_reno" | "bbr")
    {
        return Some("tuic congestion control is not implemented");
    }
    if let Some(mode) = cfg.udp_relay_mode.as_deref()
        && !matches!(mode, "native" | "quic")
    {
        return Some("tuic udp_relay_mode is not implemented");
    }
    if let Some(alpn) = cfg.security.alpn() {
        for token in alpn.split(',') {
            let token = token.trim();
            if !token.is_empty() && token.len() > 255 {
                return Some("tuic ALPN protocol id exceeds 255 bytes");
            }
        }
    }
    None
}

/// Shadowsocks row (both kinds share this payload type): a native method
/// family matching `kind`, no SIP003 plugin, a key the connect path can
/// derive.
///
/// SS has no transport dimension — `SsConfig` carries no transport field, so
/// the row always rides a plain TCP dial, plus optional `security` applied by
/// the chain. The UDP dial-end's own refusals (a non-empty `security` on the
/// UDP path, chaining) live in `ss::udp::connect_udp`/`chain`, not here: this
/// predicate stays TCP-truthful, exactly as [`supported`] documents.
///
/// Refusals, in check order: `"shadowsocks method is not implemented"`,
/// `"shadowsocks method family does not match the protocol kind"`,
/// `"shadowsocks SIP003 plugin is not implemented"`, `"shadowsocks 2022
/// multi-user PSK list is not supported for chacha20-poly1305"`,
/// `"shadowsocks 2022 password key is malformed"`.
///
/// Every refusal below is a dead native dial the subprocess would have
/// served:
///
/// - [`resolve_method`] is the connect path's ONE config entry point
///   (`ss::connect` calls it before dispatching to a family codec), so the
///   gate and the codec cannot drift: routing through the same function
///   rejects exactly what the dial would reject — an unknown method name —
///   and keeps those rows on the subprocess. The legacy stream set
///   (`aes-*-cfb/ctr`, `rc4-md5`, `chacha20-ietf`, `xchacha20`, `none`) is
///   served natively since the stream codecs landed. Should `resolve_method`
///   ever grow a check, this gate inherits it.
/// - Method family vs `kind`: the two kinds share `SsConfig`, and
///   `2022-blake3-*` selects the BLAKE3 schedule while everything else uses
///   HKDF-SHA1, so a mismatch means the wrong KDF, not a fallback.
/// - The SIP003 **plugin spec**, one verdict per shape, each naming the key or
///   value that caused it. This is the single validation owner for plugin rows
///   (spec §8): the parse/store layer never refuses, so every verdict lives here
///   and reaches the row as the `[untestable]` marker — which is also what keeps
///   `remove_failed_servers` from deleting a row we merely cannot serve.
/// - `password_chain`: a 2022 PSK that is neither standard base64 nor an exact
///   raw-length key is a fatal `NativeError::Config` in the connect path, so
///   refusing at gate time keeps Auto resolution on the subprocess. The shape
///   rule is xray's `ParseKey` ([`leas_proto::proto_spec::ss2022_key`]), and
///   the import funnel drops such a row before it is ever stored. A
///   `:`-separated list is served (EIH, `ss::eih`) except on `ChaCha`, which
///   every core refuses a list for.
///
/// A fingerprint id is no longer a refusal here: `security::wrap` resolves
/// every id, approximating one with no roster row rather than failing.
fn ss_reason(kind: ProtocolKind, cfg: &SsConfig) -> Option<Cow<'static, str>> {
    let Ok(method) = resolve_method(cfg) else {
        return Some(Cow::Borrowed("shadowsocks method is not implemented"));
    };
    if method.kind() != kind {
        return Some(Cow::Borrowed(
            "shadowsocks method family does not match the protocol kind",
        ));
    }
    if let Some(plugin) = &cfg.plugin
        && let Some(reason) = plugin_reason(plugin, &cfg.security)
    {
        return Some(reason);
    }
    // A `:`-separated list is xray's multi-user client form. AES methods carry
    // it through the extensible identity headers; `ChaCha` has no AES block
    // and xray/sing-box both refuse a list, so the row is irreparable rather
    // than a malformed key.
    if method.family() == SsFamily::Blake3_2022
        && cfg.password.exposed().contains(':')
        && method.aead() == SsAead::ChaCha20Poly1305
    {
        return Some(Cow::Borrowed(
            "shadowsocks 2022 multi-user PSK list is not supported for chacha20-poly1305",
        ));
    }
    if password_chain(method, cfg.password.exposed()).is_err() {
        return Some(Cow::Borrowed("shadowsocks 2022 password key is malformed"));
    }
    None
}

/// The plugin verdicts — one per shape, each naming the key or value that
/// caused it (spec §8).
///
/// This is the only place a plugin row is judged: the parse layer never refuses
/// (it preserves what it cannot interpret in `extra`), so a row we cannot serve
/// still imports, exports and round-trips — it just carries this reason as its
/// `[untestable]` marker, which is also what keeps `remove_failed_servers` from
/// deleting it.
/// `mode=quic`: named, deliberately not served, and not because it is hard.
/// The full evidence is in the comment at the refusal site; the short form is
/// what a row's marker has to say.
const QUIC_WIRE_UNPINNED: &str = "shadowsocks plugin mode `quic` is not implemented — the peer speaks \
     QUIC draft-29/32/34 (v2ray-plugin v1.3.2 embeds v2ray-core 4.38.3 + quic-go 0.20.1) and every QUIC \
     stack here speaks RFC 9000 v1; new rows of this shape are rejected at import";

fn plugin_reason(spec: &PluginSpec, security: &SecurityConfig) -> Option<Cow<'static, str>> {
    // A row that speaks both vocabularies is not decidable: the two describe
    // different wire framings, and guessing would dial a server neither spells.
    if spec.family == PluginFamily::Unknown
        && !spec.extra.is_empty()
        && (spec.extra.keys().any(|k| OBFS_KEYS.contains(&k.as_str()))
            || spec.extra.keys().any(|k| V2RAY_KEYS.contains(&k.as_str())))
    {
        return Some(Cow::Borrowed(
            "shadowsocks plugin carries both option vocabularies (obfs/obfs-host and mode/mux/tls/path/host); which one is on the wire is not decidable",
        ));
    }
    if spec.name.is_empty() {
        return Some(Cow::Borrowed(
            "shadowsocks plugin options arrived with no plugin name",
        ));
    }
    let family = spec.effective_family();
    if family == PluginFamily::Unknown {
        return Some(Cow::Owned(format!(
            "shadowsocks plugin `{}` is not implemented",
            spec.name
        )));
    }
    // A mode the row states that we do not implement — named, never rewritten
    // to a default (that would dial a server neither spelling describes).
    if let PluginMode::Invalid(value) = &spec.mode {
        if family == PluginFamily::Obfs && value.eq_ignore_ascii_case("websocket") {
            return Some(Cow::Borrowed(
                "shadowsocks plugin `obfs=websocket` is the legacy smux dialect, not the v2ray-plugin websocket framing",
            ));
        }
        return Some(Cow::Owned(format!(
            "shadowsocks plugin mode `{value}` is not implemented for `{name}`",
            name = spec.name
        )));
    }
    // `mode=quic` is a mode we name but do NOT serve, and the reason is a
    // recorded evidence gap rather than a missing snippet: v2ray-plugin v1.3.2
    // embeds V2Ray **4.38.3**, and that tree's source is not in the repo. Three
    // divergent QUIC wires ARE in it — v2ray-core v5.53.0 (`KeepAlivePeriod`
    // 15 s), v2ray-core v4.31.0 legacy (`HandshakeTimeout`, quic-go 0.18.1) and
    // sing-box's own `v2rayquic` (which sing-box's own docs state is *not*
    // v2ray-core-compatible here) — so picking any of them would be a guess
    // about the peer's wire, and a wrong QUIC wire fails as an opaque handshake
    // timeout. Xray-core is no help: it removed its QUIC transport outright and
    // has no SIP003 surface at all. So the row is refused BY NAME here and the
    // dial never happens: without this it would open a TCP connection to a
    // server that answers on UDP/443 and fail in the framing layer with a
    // message that describes neither the mode nor the reason.
    if spec.resolved_mode() == leas_proto::proto_spec::PluginMode::Quic {
        return Some(Cow::Borrowed(QUIC_WIRE_UNPINNED));
    }
    if let MuxSetting::Invalid(value) = &spec.mux {
        return Some(Cow::Owned(format!(
            "shadowsocks plugin option `mux={value}` is not a number we can use"
        )));
    }
    // `cert` / `certRaw` used to be refused here ("a client CA pin the engine
    // does not implement"). They are now honoured as a per-row SPKI pin
    // (`security::pin`), so the row is servable — the pin is enforced at the
    // TLS verifier, and a mismatch earns `[cert]` rather than a gate verdict.
    // The `security` layer: on a TLS-bearing plugin mode it is the *supported*
    // case (it supplies the SNI/fingerprint/insecure the plugin's own `tls` key
    // turns on). REALITY never is — a steal target around an obfs stream is a
    // construct no server has — and the obfs modes cannot carry one at all,
    // because their server expects the plugin's first bytes on a plain socket.
    if let Some(layer) = security_layer(security) {
        if layer == SecurityLayer::Reality {
            return Some(Cow::Borrowed(
                "shadowsocks plugin row carries a REALITY layer; a steal target cannot wrap an obfuscated stream",
            ));
        }
        if family == PluginFamily::Obfs {
            return Some(Cow::Borrowed(
                "shadowsocks obfs plugin row also requests a TLS layer; the plugin's framing is what its server parses first",
            ));
        }
    }
    None
}

/// The `security` layer a row states, if any.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SecurityLayer {
    Tls,
    Reality,
}

const fn security_layer(security: &SecurityConfig) -> Option<SecurityLayer> {
    match &security.tls {
        Some(TlsConfig::Reality(_)) => Some(SecurityLayer::Reality),
        Some(TlsConfig::Tls(_)) => Some(SecurityLayer::Tls),
        None => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use leas_proto::proto_spec::common::{
        GrpcConfig, HttpConfig, KcpConfig, TransportConfig, WebSocketConfig,
    };
    use leas_proto::proto_spec::{
        HttpUpgradeConfig, RealityOpts, SecurityConfig, TlsConfig, TlsOpts, XHttpConfig,
    };
    use leas_proto::urlx::TinyText;

    fn vless_cfg() -> VlessConfig {
        VlessConfig {
            uuid: "00000000-0000-0000-0000-000000000000".into(),
            uuid_origin: None,
            security: SecurityConfig::default(),
            transport: TransportConfig::Tcp,
            encryption: None,
            flow: None,
            path: None,
            splice: None,
            remarks: None,
            mux: None,
        }
    }

    fn vmess_cfg() -> VmessConfig {
        VmessConfig {
            uuid: "00000000-0000-0000-0000-000000000000".into(),
            uuid_origin: None,
            security: SecurityConfig::default(),
            transport: TransportConfig::Tcp,
            alter_id: None,
            path: None,
            remarks: None,
        }
    }

    fn trojan_cfg() -> TrojanConfig {
        TrojanConfig {
            password: "secret".into(),
            security: SecurityConfig::default(),
            transport: TransportConfig::Tcp,
            encryption: None,
            path: None,
            remarks: None,
        }
    }

    fn anytls_cfg() -> AnyTlsConfig {
        AnyTlsConfig {
            password: Some("secret".into()),
            security: SecurityConfig::default(),
            remarks: None,
        }
    }

    fn tuic_cfg() -> TuicConfig {
        TuicConfig {
            uuid: "36106e0f-4d9a-470b-a3fd-535f3b7a1e92".into(),
            password: "secret".into(),
            congestion_control: None,
            udp_relay_mode: None,
            security: SecurityConfig {
                tls: Some(TlsConfig::Tls(TlsOpts::default())),
                enc: None,
            },
            remarks: None,
        }
    }

    fn hysteria2_cfg() -> Hysteria2Config {
        Hysteria2Config {
            auth: "secret".into(),
            security: SecurityConfig::default(),
            obfs: None,
            obfs_password: None,
            obfs_min_packet_size: None,
            obfs_max_packet_size: None,
            up: None,
            down: None,
            hop_interval: None,
            pin_sha256: None,
            cert_pin_sha256: None,
            remarks: None,
        }
    }

    /// A plain-TLS security config carrying the `fp` id.
    fn tls_fp(fp: &str) -> SecurityConfig {
        SecurityConfig {
            tls: Some(TlsConfig::Tls(TlsOpts {
                sni: Some(TinyText::from("example.com")),
                fp: Some(TinyText::from(fp)),
                ..TlsOpts::default()
            })),
            enc: None,
        }
    }

    /// A REALITY security config carrying the `fp` id (the other arm of
    /// `security::wrap` that parses it).
    fn reality_fp(fp: &str) -> SecurityConfig {
        SecurityConfig {
            tls: Some(TlsConfig::Reality(RealityOpts {
                sni: Some(TinyText::from("example.com")),
                fp: Some(TinyText::from(fp)),
                pbk: Some("cHVibGljLWtleS0zMi1ieXRlcy1iYXNlNjR1cmw".into()),
                ..RealityOpts::default()
            })),
            enc: None,
        }
    }

    /// A shadowsocks row with no plugin and default (no-op) security.
    fn ss_cfg(method: &str, password: &str) -> SsConfig {
        SsConfig {
            method: method.into(),
            password: password.into(),
            security: SecurityConfig::default(),
            remarks: None,
            plugin: None,
        }
    }

    /// A plugin spec built through the ONE constructor the parse path uses.
    fn plugin(name: &str, opts: &str) -> PluginSpec {
        PluginSpec::from_parts(if name.is_empty() { None } else { Some(name) }, opts)
    }

    fn ss_with_plugin(method: &str, name: &str, opts: &str) -> SsConfig {
        SsConfig {
            plugin: Some(plugin(name, opts)),
            ..ss_cfg(method, "pw")
        }
    }

    /// The verdict text for a plugin row, or `""` when it is accepted.
    fn ss_reason_text(method: &str, name: &str, opts: &str) -> String {
        support_reason(
            ProtocolKind::Shadowsocks,
            &ProtocolConfig::Ss(ss_with_plugin(method, name, opts)),
        )
        .map_or_else(String::new, std::borrow::Cow::into_owned)
    }

    /// A plain-TLS security config with an optional SNI.
    fn tls_security(sni: Option<&str>) -> SecurityConfig {
        SecurityConfig {
            tls: Some(TlsConfig::Tls(TlsOpts {
                sni: sni.map(TinyText::from),
                ..TlsOpts::default()
            })),
            enc: None,
        }
    }

    fn reality_security() -> SecurityConfig {
        SecurityConfig {
            tls: Some(TlsConfig::Reality(RealityOpts {
                sni: Some(TinyText::from("example.com")),
                pbk: Some("cHVibGljLWtleS0zMi1ieXRlcy1iYXNlNjR1cmw".into()),
                ..RealityOpts::default()
            })),
            enc: None,
        }
    }

    /// `supported` for an SS row (both kinds share the payload type).
    fn ss_row(kind: ProtocolKind, cfg: SsConfig) -> bool {
        supported(kind, &ProtocolConfig::Ss(cfg))
    }

    /// `supported` for a vless row whose security is `security`.
    fn vless_with(security: SecurityConfig) -> bool {
        let mut cfg = vless_cfg();
        cfg.security = security;
        supported(ProtocolKind::Vless, &ProtocolConfig::Vless(cfg))
    }

    /// `supported` for a kcp-transport row of every stream protocol, with
    /// `path` on the protocol row (the share-link seed carrier).
    fn kcp_rows_supported(kcp: &KcpConfig, path: Option<&str>) -> [bool; 3] {
        let transport = TransportConfig::Kcp(kcp.clone());
        let path = path.map(TinyText::from);
        [
            supported(
                ProtocolKind::Vless,
                &ProtocolConfig::Vless(VlessConfig {
                    transport: transport.clone(),
                    path: path.clone(),
                    ..vless_cfg()
                }),
            ),
            supported(
                ProtocolKind::Vmess,
                &ProtocolConfig::Vmess(VmessConfig {
                    transport: transport.clone(),
                    path: path.clone(),
                    ..vmess_cfg()
                }),
            ),
            supported(
                ProtocolKind::Trojan,
                &ProtocolConfig::Trojan(TrojanConfig {
                    transport,
                    path,
                    ..trojan_cfg()
                }),
            ),
        ]
    }

    #[test]
    fn tuic_values_are_gated_by_name() {
        assert!(supported(
            ProtocolKind::Tuic,
            &ProtocolConfig::Tuic(tuic_cfg())
        ));

        let mut control = tuic_cfg();
        control.congestion_control = Some("bbr3".into());
        assert_eq!(
            support_reason(ProtocolKind::Tuic, &ProtocolConfig::Tuic(control)).as_deref(),
            Some("tuic congestion control is not implemented")
        );

        let mut mode = tuic_cfg();
        mode.udp_relay_mode = Some("uot".into());
        assert_eq!(
            support_reason(ProtocolKind::Tuic, &ProtocolConfig::Tuic(mode)).as_deref(),
            Some("tuic udp_relay_mode is not implemented")
        );

        let mut uuid = tuic_cfg();
        uuid.uuid = "not-a-uuid".into();
        assert_eq!(
            support_reason(ProtocolKind::Tuic, &ProtocolConfig::Tuic(uuid)).as_deref(),
            Some("tuic uuid is not a valid UUID")
        );

        let mut reality = tuic_cfg();
        reality.security = reality_security();
        assert_eq!(
            support_reason(ProtocolKind::Tuic, &ProtocolConfig::Tuic(reality)).as_deref(),
            Some("tuic: REALITY security does not apply (TLS only)")
        );

        let mut no_tls = tuic_cfg();
        no_tls.security = SecurityConfig::default();
        assert_eq!(
            support_reason(ProtocolKind::Tuic, &ProtocolConfig::Tuic(no_tls)).as_deref(),
            Some("tuic requires TLS")
        );
    }

    #[test]
    fn native_kinds_exact_order() {
        assert_eq!(
            NATIVE_KINDS,
            &[
                ProtocolKind::Vless,
                ProtocolKind::Vmess,
                ProtocolKind::Trojan,
                ProtocolKind::Hysteria2,
                ProtocolKind::Shadowsocks,
                ProtocolKind::Shadowsocks2022,
                ProtocolKind::AnyTls,
                ProtocolKind::Tuic,
                ProtocolKind::WireGuard,
            ]
        );
    }

    #[test]
    fn anytls_password_is_the_only_required_field_and_reality_is_refused() {
        assert!(supported(
            ProtocolKind::AnyTls,
            &ProtocolConfig::AnyTls(anytls_cfg())
        ));
        let mut missing = anytls_cfg();
        missing.password = None;
        assert_eq!(
            support_reason(ProtocolKind::AnyTls, &ProtocolConfig::AnyTls(missing)).as_deref(),
            Some("anytls: missing password")
        );
        let mut empty = anytls_cfg();
        empty.password = Some(String::new().into());
        assert_eq!(
            support_reason(ProtocolKind::AnyTls, &ProtocolConfig::AnyTls(empty)).as_deref(),
            Some("anytls: missing password")
        );
        // AnyTLS is certificate TLS; a REALITY block has no meaning on it.
        let mut reality = anytls_cfg();
        reality.security = reality_security();
        assert_eq!(
            support_reason(ProtocolKind::AnyTls, &ProtocolConfig::AnyTls(reality)).as_deref(),
            Some("anytls: REALITY security does not apply (TLS only)")
        );
    }

    #[test]
    fn plain_defaults_supported() {
        assert!(supported(
            ProtocolKind::Vless,
            &ProtocolConfig::Vless(vless_cfg())
        ));
        assert!(supported(
            ProtocolKind::Vmess,
            &ProtocolConfig::Vmess(vmess_cfg())
        ));
        assert!(supported(
            ProtocolKind::Trojan,
            &ProtocolConfig::Trojan(trojan_cfg())
        ));
        assert!(supported(
            ProtocolKind::Hysteria2,
            &ProtocolConfig::Hysteria2(hysteria2_cfg())
        ));
    }

    /// `mlkem768x25519plus` IS served natively (the record-layer EOF
    /// classification was the bug, fixed 2026-09-23 — see `encryption/mlkem.rs`
    /// `poll_read`). The gate now accepts every value the CONNECT PATH accepts.
    #[test]
    fn pq_enc_vless_supported() {
        // A valid 32-byte X25519 key segment (base64url, raw) — a `<20`-char
        // segment would be parsed as padding, not a key.
        const KEY32: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";
        for enc in [
            format!("mlkem768x25519plus.native.1rtt.{KEY32}"),
            // Padding + key (the shape a padded account carries).
            format!("mlkem768x25519plus.native.1rtt.100-35-70.0-0-0.{KEY32}"),
            // Every mode is implemented.
            format!("mlkem768x25519plus.xorpub.1rtt.{KEY32}"),
            format!("mlkem768x25519plus.random.1rtt.{KEY32}"),
        ] {
            let mut cfg = vless_cfg();
            cfg.encryption = Some(TinyText::from(enc.as_str()));
            assert!(
                supported(ProtocolKind::Vless, &ProtocolConfig::Vless(cfg)),
                "must be served natively: {enc}"
            );
        }
    }

    /// A malformed `mlkem768x25519plus` value stays REFUSED — the gate runs the
    /// connect path's own parser, so anything the codec would reject at dial
    /// time never reaches the native fast path.
    #[test]
    fn malformed_pq_enc_vless_deferred() {
        let mut cfg = vless_cfg();
        cfg.encryption = Some(TinyText::from("mlkem768x25519plus.xor.1rtt.a2V5"));
        assert!(!supported(ProtocolKind::Vless, &ProtocolConfig::Vless(cfg)));
    }

    #[test]
    fn unknown_vless_encryption_deferred() {
        let mut cfg = vless_cfg();
        cfg.encryption = Some(TinyText::from("some-future-scheme"));
        assert!(!supported(ProtocolKind::Vless, &ProtocolConfig::Vless(cfg)));
    }

    /// A stored row (older build or direct JSON) can still carry a value the
    /// parser would now reject. The capability backstop names it; it must not
    /// claim the value is merely "not implemented", and it must never dial.
    #[test]
    fn stored_invalid_vless_encryption_is_refused_by_name() {
        let mut cfg = vless_cfg();
        cfg.encryption = Some(TinyText::from("aes-128-gcm"));
        let reason = support_reason(ProtocolKind::Vless, &ProtocolConfig::Vless(cfg))
            .expect("must be refused")
            .into_owned();
        assert!(reason.contains("aes-128-gcm"), "{reason}");
        assert!(!reason.contains("not implemented"), "{reason}");

        // A stored restore case is accepted: it means plain VLESS.
        let mut cfg = vless_cfg();
        cfg.encryption = Some(TinyText::from("auto"));
        assert!(supported(ProtocolKind::Vless, &ProtocolConfig::Vless(cfg)));
    }

    #[test]
    fn unknown_vless_flow_deferred() {
        let mut cfg = vless_cfg();
        cfg.flow = Some(TinyText::from("xtls-rprx-splice"));
        assert!(!supported(ProtocolKind::Vless, &ProtocolConfig::Vless(cfg)));
    }

    #[test]
    fn vision_flows_supported() {
        for flow in ["xtls-rprx-vision", "xtls-rprx-vision-udp443"] {
            let mut cfg = vless_cfg();
            cfg.flow = Some(TinyText::from(flow));
            assert!(
                supported(ProtocolKind::Vless, &ProtocolConfig::Vless(cfg)),
                "{flow}"
            );
        }
    }

    /// Vision pairs with MUX.Cool only (spec 2026-11-17 D9): the codec ships
    /// `connect_mux_vision`, Xray rejects it server-side, sing-box/mihomo accept
    /// it. An sbox wire has no vision story, so the combination is refused by
    /// name HERE (not at parse), keeping the row importable and purge-safe.
    #[test]
    fn vision_with_sbox_mux_is_refused_by_name() {
        for flow in ["xtls-rprx-vision", "xtls-rprx-vision-udp443"] {
            let mut cfg = vless_cfg();
            cfg.flow = Some(TinyText::from(flow));
            cfg.mux = Some(VlessMux::Named {
                wire: leas_proto::proto_spec::MuxWire::Smux,
                cap: 8,
            });
            assert!(
                !supported(ProtocolKind::Vless, &ProtocolConfig::Vless(cfg)),
                "{flow} + sbox mux must not be served"
            );
            let mut cfg = vless_cfg();
            cfg.flow = Some(TinyText::from(flow));
            cfg.mux = Some(VlessMux::Named {
                wire: leas_proto::proto_spec::MuxWire::Smux,
                cap: 8,
            });
            let reason = support_reason(ProtocolKind::Vless, &ProtocolConfig::Vless(cfg))
                .unwrap_or_else(|| panic!("{flow} + sbox mux must be refused"));
            assert!(
                reason.contains("mux") && reason.contains(flow),
                "the refusal names the row's own combination, got {reason}"
            );
            // MUX.Cool is allowed under a flow (D9).
            let mut cfg = vless_cfg();
            cfg.flow = Some(TinyText::from(flow));
            cfg.mux = Some(VlessMux::Limited(8));
            assert!(
                supported(ProtocolKind::Vless, &ProtocolConfig::Vless(cfg)),
                "{flow} + MUX.Cool is dialable"
            );
            // And the row itself is NOT refused — only the combination is.
            let mut cfg = vless_cfg();
            cfg.flow = Some(TinyText::from(flow));
            cfg.mux = None;
            assert!(
                supported(ProtocolKind::Vless, &ProtocolConfig::Vless(cfg)),
                "vision alone still works"
            );
        }
    }

    /// §8: every refusal names the row's OWN key/value, so the row reads as
    /// "this spelling", not as a generic "mux is unsupported".
    #[test]
    fn an_unusable_mux_spelling_is_named_in_its_refusal() {
        // Row 29 names smux/yamux/h2mux, so ALL THREE are driven: a refusal
        // covering only `smux` would pass while a `yamux` row was handed
        // mux.cool frames — which is a different wire format, not a different
        // cap. (An earlier version of this test covered `smux` alone while the
        // plan claimed three; the claim was wrong, not the code.)
        for multiplexer in ["smux", "yamux", "h2mux"] {
            let mut cfg = vless_cfg();
            cfg.mux = Some(VlessMux::Invalid {
                key: "muxtype".into(),
                value: multiplexer.into(),
            });
            assert!(
                !supported(ProtocolKind::Vless, &ProtocolConfig::Vless(cfg.clone())),
                "muxtype={multiplexer} must not be served"
            );
            let reason =
                support_reason(ProtocolKind::Vless, &ProtocolConfig::Vless(cfg)).expect("refused");
            assert!(
                reason.contains(&format!("muxtype={multiplexer}")),
                "the refusal names the offending spelling, got {reason}"
            );
            // An `Invalid` row must NOT be refused for something else, and must
            // not be "supported" either — it is stored, importable and marked
            // untestable, which is what keeps it purge-safe.
            assert!(!reason.contains("vision"), "no unrelated reason leaks in");
        }
    }

    /// T22's disposition, made executable: `mode=quic` is STORED (parse never
    /// refuses it) and refused HERE, by name, so the row stays importable,
    /// exportable and `[untestable]` — and, the point of the refusal, is never
    /// dialled. Without it the row opened a TCP connection to a server that
    /// answers on UDP and failed downstream with a message describing neither the
    /// mode nor the reason.
    ///
    /// It is NOT `PluginMode::Invalid`: the mode is well-formed and sing-box
    /// serves it. The reason is recorded in the message.
    #[test]
    fn a_quic_plugin_row_is_refused_by_name_and_never_dialled() {
        let mut cfg = ss_cfg("aes-256-gcm", "pw");
        cfg.plugin = Some(PluginSpec::from_parts(
            Some("v2ray-plugin"),
            "mode=quic;host=cdn.example",
        ));
        assert!(
            !supported(ProtocolKind::Shadowsocks, &ProtocolConfig::Ss(cfg.clone())),
            "a quic plugin row is not served by the native engine"
        );
        let reason =
            support_reason(ProtocolKind::Shadowsocks, &ProtocolConfig::Ss(cfg)).expect("refused");
        assert!(
            reason.contains("quic"),
            "the refusal names the mode, got {reason}"
        );
        assert!(
            reason.contains("4.38.3"),
            "and says WHY it is not implemented rather than implying it is hard, got {reason}"
        );
        // The mode is well-formed, so it must NOT read as an invalid spelling —
        // that would tell a user their URL is malformed when it is not.
        assert!(
            !reason.contains("is not implemented for"),
            "a valid mode is refused as unpinned, not as malformed, got {reason}"
        );
        // Anti-overreach: the modes we DO serve are untouched by this.
        for (opts, served) in [
            ("mode=websocket;host=cdn.example", true),
            ("obfs=http;obfs-host=cdn.example", true),
            ("mode=gun;host=cdn.example", false), // gun is a framing we do not own
        ] {
            let mut cfg = ss_cfg("aes-256-gcm", "pw");
            cfg.plugin = Some(PluginSpec::from_parts(Some("v2ray-plugin"), opts));
            assert_eq!(
                supported(ProtocolKind::Shadowsocks, &ProtocolConfig::Ss(cfg)),
                served,
                "{opts}"
            );
        }
    }

    #[test]
    fn legacy_vmess_ciphers_deferred() {
        for enc in ["none", "zero", "aes-128-cfb", "chacha20"] {
            let mut cfg = vmess_cfg();
            cfg.security.enc = Some(TinyText::from(enc));
            assert!(
                !supported(ProtocolKind::Vmess, &ProtocolConfig::Vmess(cfg)),
                "{enc}"
            );
        }
    }

    #[test]
    fn modern_vmess_ciphers_supported() {
        for enc in ["auto", "aes-128-gcm", "chacha20-poly1305"] {
            let mut cfg = vmess_cfg();
            cfg.security.enc = Some(TinyText::from(enc));
            assert!(
                supported(ProtocolKind::Vmess, &ProtocolConfig::Vmess(cfg)),
                "{enc}"
            );
        }
    }

    #[test]
    fn ech_config_is_validated_not_ignored() {
        // ECH is implemented (`leas_tls::ech`). What the gate still refuses is
        // a value that is not a base64 `ECHConfigList` — accepting that would
        // leave the SNI the user asked to hide in the clear.
        let row = |ech: &str| {
            let mut vless = vless_cfg();
            vless.security = leas_proto::proto_spec::SecurityConfig {
                tls: Some(leas_proto::proto_spec::TlsConfig::Tls(
                    leas_proto::proto_spec::TlsOpts {
                        ech: Some(TinyText::from(ech)),
                        ..Default::default()
                    },
                )),
                enc: None,
            };
            (ProtocolKind::Vless, ProtocolConfig::Vless(vless))
        };

        // A real deployed config (crypto.cloudflare.com) is accepted…
        let (kind, config) = row(
            "AEX+DQBBlwAgACD5y8b2ysonYsAe68O0szS1iyyKWjiOA8gN1ZFyYLh7aQAEAAEAAQASY2xvdWRmbGFyZS1lY2guY29tAAA=",
        );
        assert!(
            support_reason(kind, &config).is_none(),
            "a valid ECHConfigList must be dialable"
        );

        // …and something that is not one is named, not ignored.
        let (kind, config) = row("not-base64!!");
        let reason = support_reason(kind, &config).expect("invalid ech must be refused");
        assert!(reason.contains("ech"), "{reason}");
    }

    #[test]
    fn nonzero_alter_id_is_supported() {
        // The legacy wire is dialed by `protocol::vmess::legacy`; only the
        // payload security gate remains for this row.
        let mut cfg = vmess_cfg();
        cfg.alter_id = Some(TinyText::from("4"));
        assert!(supported(ProtocolKind::Vmess, &ProtocolConfig::Vmess(cfg)));
    }

    #[test]
    fn bare_quic_without_tls_refused() {
        let mut cfg = vless_cfg();
        cfg.transport = TransportConfig::Quic;
        assert!(!supported(ProtocolKind::Vless, &ProtocolConfig::Vless(cfg)));
    }

    #[test]
    fn kind_config_mismatch_deferred() {
        // Right kind, wrong payload — never servable.
        assert!(!supported(
            ProtocolKind::Vless,
            &ProtocolConfig::Vmess(vmess_cfg())
        ));
    }

    #[test]
    fn support_reason_agrees_with_supported() {
        // One row per refusal class plus an accepted row per native kind: the
        // two entry points must never disagree, so the marker text can never
        // describe a row `supported` accepts (or the reverse).
        let mut vless_enc = vless_cfg();
        vless_enc.encryption = Some("mlkem768x25519plus.native.0rtt".into());
        let mut vless_flow = vless_cfg();
        vless_flow.flow = Some("xtls-rprx-direct".into());
        let mut vless_kcp = vless_cfg();
        vless_kcp.transport = TransportConfig::Kcp(KcpConfig {
            header_type: Some("mux.cool".into()),
            seed: Some("obfs".into()),
            ..KcpConfig::default()
        });
        let mut vless_quic = vless_cfg();
        vless_quic.transport = TransportConfig::Quic;
        let mut vmess_sec = vmess_cfg();
        vmess_sec.security.enc = Some("aes-128-cfb".into());
        let mut vmess_alter = vmess_cfg();
        vmess_alter.alter_id = Some("1".into());
        let mut ss_legacy = ss_cfg("aes-128-cfb", "secret");
        ss_legacy.method = "aes-128-cfb".into();
        let mut ss_family = ss_cfg("2022-blake3-aes-128-gcm", "secret");
        ss_family.method = "2022-blake3-aes-128-gcm".into();
        let mut ss_plugin = ss_cfg("aes-256-gcm", "secret");
        ss_plugin.plugin = Some(plugin("v2ray-plugin", "host=cdn.example;tls"));

        let rows: Vec<(ProtocolKind, ProtocolConfig)> = vec![
            // Refusals.
            (ProtocolKind::Tuic, ProtocolConfig::Vless(vless_cfg())),
            (ProtocolKind::Vless, ProtocolConfig::Vmess(vmess_cfg())),
            (ProtocolKind::Vless, ProtocolConfig::Vless(vless_enc)),
            (ProtocolKind::Vless, ProtocolConfig::Vless(vless_flow)),
            (ProtocolKind::Vless, ProtocolConfig::Vless(vless_kcp)),
            (ProtocolKind::Vless, ProtocolConfig::Vless(vless_quic)),
            (ProtocolKind::Vmess, ProtocolConfig::Vmess(vmess_sec)),
            (ProtocolKind::Vmess, ProtocolConfig::Vmess(vmess_alter)),
            (ProtocolKind::Shadowsocks, ProtocolConfig::Ss(ss_family)),
            (ProtocolKind::Shadowsocks, ProtocolConfig::Ss(ss_plugin)),
            (
                ProtocolKind::Shadowsocks,
                ProtocolConfig::Ss(ss_with_plugin(
                    "aes-256-gcm",
                    "obfs-local",
                    "obfs=websocket",
                )),
            ),
            (
                ProtocolKind::Shadowsocks,
                ProtocolConfig::Ss(ss_with_plugin("aes-256-gcm", "kcptun", "key=x")),
            ),
            // Accepted rows.
            (ProtocolKind::Vless, ProtocolConfig::Vless(vless_cfg())),
            (ProtocolKind::Vmess, ProtocolConfig::Vmess(vmess_cfg())),
            (ProtocolKind::Trojan, ProtocolConfig::Trojan(trojan_cfg())),
            (
                ProtocolKind::Hysteria2,
                ProtocolConfig::Hysteria2(hysteria2_cfg()),
            ),
            (ProtocolKind::Tuic, ProtocolConfig::Tuic(tuic_cfg())),
            (
                ProtocolKind::Shadowsocks,
                ProtocolConfig::Ss(ss_cfg("aes-256-gcm", "secret")),
            ),
            // The legacy stream set is native (spec D1): a servable row, not a
            // refusal.
            (ProtocolKind::Shadowsocks, ProtocolConfig::Ss(ss_legacy)),
        ];

        let mut refusals = 0;
        for (kind, config) in rows {
            let reason = support_reason(kind, &config);
            assert_eq!(
                reason.is_none(),
                supported(kind, &config),
                "support_reason/supported disagree for {kind:?}"
            );
            if reason.is_some() {
                refusals += 1;
            }
        }
        // Every refusal class in the table above: kind, kind/config mismatch,
        // ech, vless encryption/flow/mux/vision, vmess security, transport,
        // kcp header, kcp-by-transport, and the plugin family. The legacy
        // cipher class left this list when the stream codecs landed (spec D1).
        assert!(
            refusals >= 10,
            "the table must exercise every refusal class (got {refusals})"
        );
    }

    /// S8: the gate admits the kind AND the config arm, or every SOCKS5 row is
    /// refused with a mismatch before a dial.
    #[test]
    fn a_socks5_row_passes_the_config_gate() {
        let config = ProtocolConfig::Socks(leas_proto::proto_spec::Socks5Config {
            username: None,
            password: None,
            security: leas_proto::proto_spec::SecurityConfig::default(),
            remarks: None,
        });
        assert_eq!(
            support_reason(ProtocolKind::Socks, &config).map(std::borrow::Cow::into_owned),
            None,
            "the SOCKS5 client must reach the dial path"
        );
    }

    /// The `WireGuard` gate is value-bearing: a decodable row with an
    /// interface address is served; a bad key or address is refused by name.
    #[test]
    fn a_wireguard_row_is_gated_on_its_own_shape() {
        use base64::Engine as _;
        let encode = |bytes: [u8; 32]| base64::engine::general_purpose::STANDARD.encode(bytes);
        let key = encode([7u8; 32]);
        let mut cfg = leas_proto::proto_spec::WireguardConfig {
            private_key: key.clone().into(),
            security: leas_proto::proto_spec::SecurityConfig::default(),
            address: "172.16.0.2/32".into(),
            public_key: encode([9u8; 32]).into(),
            preshared_key: None,
            reserved: None,
            mtu: None,
            persistent_keepalive: None,
            dns: None,
            remote_dns_resolve: None,
            remarks: None,
        };
        assert_eq!(
            support_reason(
                ProtocolKind::WireGuard,
                &ProtocolConfig::Wireguard(cfg.clone())
            )
            .map(std::borrow::Cow::into_owned),
            None,
            "a decodable row with an address must reach the dial"
        );

        cfg.private_key = "not-a-key".into();
        let reason = support_reason(
            ProtocolKind::WireGuard,
            &ProtocolConfig::Wireguard(cfg.clone()),
        )
        .map(std::borrow::Cow::into_owned)
        .expect("a bad key is refused");
        assert!(reason.contains("wireguard private key"), "{reason}");

        cfg.private_key = key.into();
        cfg.address = leas_proto::urlx::TinyText::from("");
        let reason = support_reason(
            ProtocolKind::WireGuard,
            &ProtocolConfig::Wireguard(cfg.clone()),
        )
        .map(std::borrow::Cow::into_owned)
        .expect("no address is refused");
        assert!(reason.contains("wireguard address"), "{reason}");

        cfg.address = leas_proto::urlx::TinyText::from("172.16.0.2/32");
        cfg.dns = Some(vec!["tls://1.1.1.1".into()]);
        let reason = support_reason(ProtocolKind::WireGuard, &ProtocolConfig::Wireguard(cfg))
            .map(std::borrow::Cow::into_owned)
            .expect("a non-IP dns entry is refused");
        assert!(reason.contains("wireguard dns"), "{reason}");
    }

    #[test]
    fn non_native_kinds_unsupported() {
        let non_native = [
            ProtocolKind::Http,
            ProtocolKind::DokodemoDoor,
            ProtocolKind::Freedom,
            ProtocolKind::Blackhole,
            ProtocolKind::Dns,
            ProtocolKind::Loopback,
            ProtocolKind::Custom,
            ProtocolKind::Hysteria,
            ProtocolKind::Naive,
            ProtocolKind::ShadowTls,
            ProtocolKind::Tor,
            ProtocolKind::Ssh,
            ProtocolKind::Tailscale,
            ProtocolKind::ShadowsocksR,
            ProtocolKind::Redirect,
            ProtocolKind::TProxy,
            ProtocolKind::Mixed,
        ];
        assert_eq!(non_native.len(), 17);
        let fallback = ProtocolConfig::Vless(vless_cfg());
        for kind in non_native {
            assert!(!kind_supported(kind), "{kind:?}");
            assert!(!supported(kind, &fallback), "{kind:?}");
        }
    }

    #[test]
    fn unrosterable_fingerprints_probed_with_the_default_not_refused() {
        // An id with no engine hello used to defer the row to the subprocess.
        // It is now probed with the engine default hello and MARKED
        // approximated (`security::fingerprint::resolve_fingerprint`), which is
        // the whole point of the policy: refusing a config the engine can dial
        // costs a testable link, and the marker keeps the substitution visible.
        // `""` and `unsafe` are not in this set — they mean "no fingerprint
        // requested", so the default IS the requested shape.
        for fp in ["android", "360", "qq", "randomizednoalpn", "chrome-130"] {
            assert!(vless_with(tls_fp(fp)), "vless tls fp={fp:?}");
            assert!(vless_with(reality_fp(fp)), "vless reality fp={fp:?}");

            let mut vmess = vmess_cfg();
            vmess.security = tls_fp(fp);
            assert!(
                supported(ProtocolKind::Vmess, &ProtocolConfig::Vmess(vmess)),
                "vmess fp={fp:?}"
            );

            let mut trojan = trojan_cfg();
            trojan.security = tls_fp(fp);
            assert!(
                supported(ProtocolKind::Trojan, &ProtocolConfig::Trojan(trojan)),
                "trojan fp={fp:?}"
            );
        }
    }

    #[test]
    fn no_fingerprint_request_is_supported_and_unmarked() {
        // The three spellings of "no fingerprint requested" reach the gate as
        // a supported row: absent, empty, and xray's `unsafe` sentinel.
        for security in [
            tls_fp(""),
            tls_fp("unsafe"),
            reality_fp(""),
            reality_fp("unsafe"),
        ] {
            assert!(vless_with(security));
        }
    }

    #[test]
    fn native_fingerprints_supported() {
        // Exactly the ids the parser accepts — the gate must not narrow it.
        // `randomized` is xray's alias for randomized Chrome; `edge` and `ios`
        // are presets the roster carries (edge_106, Safari-on-iOS), so they
        // are probed rather than marked untestable (2026-09-16: ~19 links per
        // subscription fell into that marker for no reason).
        for fp in [
            "chrome",
            "chrome-randomized",
            "randomized",
            "firefox",
            "safari",
            "edge",
            "ios",
            "random",
        ] {
            assert!(vless_with(tls_fp(fp)), "vless tls fp={fp:?}");
            assert!(vless_with(reality_fp(fp)), "vless reality fp={fp:?}");

            let mut vmess = vmess_cfg();
            vmess.security = tls_fp(fp);
            assert!(
                supported(ProtocolKind::Vmess, &ProtocolConfig::Vmess(vmess)),
                "vmess fp={fp:?}"
            );

            let mut trojan = trojan_cfg();
            trojan.security = tls_fp(fp);
            assert!(
                supported(ProtocolKind::Trojan, &ProtocolConfig::Trojan(trojan)),
                "trojan fp={fp:?}"
            );
        }
    }

    #[test]
    fn tls_without_fingerprint_supported() {
        // No `fp`: plain TLS uses the engine default, REALITY the fixed
        // chrome spec — nothing is parsed, nothing defers.
        assert!(vless_with(SecurityConfig {
            tls: Some(TlsConfig::Tls(TlsOpts {
                sni: Some(TinyText::from("example.com")),
                ..TlsOpts::default()
            })),
            enc: None,
        }));
        assert!(vless_with(SecurityConfig {
            tls: Some(TlsConfig::Reality(RealityOpts {
                sni: Some(TinyText::from("example.com")),
                pbk: Some("cHVibGljLWtleS0zMi1ieXRlcy1iYXNlNjR1cmw".into()),
                ..RealityOpts::default()
            })),
            enc: None,
        }));
    }

    #[test]
    fn hysteria2_ignores_fingerprint_and_stays_supported() {
        // quinn's internal rustls never reads `fp` (`quic_tls_config` looks
        // at `insecure` only), so an xray-only id is inert here — the test
        // pins that no fingerprint handling over-reaches onto the QUIC dial. (A `false` here WOULD downgrade to xray-core, which builds
        // hysteria2 outbounds — the gate is simply never triggered.)
        let mut cfg = hysteria2_cfg();
        cfg.security = tls_fp("ios");
        cfg.obfs = Some(TinyText::from("salamander"));
        cfg.obfs_password = Some("obfs-shared-secret".into());
        cfg.up = Some(TinyText::from("100 mbps"));
        cfg.down = Some(TinyText::from("200 mbps"));
        cfg.hop_interval = Some(30);
        cfg.cert_pin_sha256 =
            Some("bf7bebeecc1878789d73090588553cc51b17fb3b64bcefb1a39f26426ac43281".into());
        assert!(supported(
            ProtocolKind::Hysteria2,
            &ProtocolConfig::Hysteria2(cfg)
        ));
    }

    #[test]
    fn hysteria2_pin_shape_gates() {
        let mut cfg = hysteria2_cfg();
        cfg.cert_pin_sha256 =
            Some("bf7bebeecc1878789d73090588553cc51b17fb3b64bcefb1a39f26426ac43281".into());
        assert!(supported(
            ProtocolKind::Hysteria2,
            &ProtocolConfig::Hysteria2(cfg.clone())
        ));
        cfg.cert_pin_sha256 = Some("YmFzZTY0LXBpbg".into());
        assert!(
            support_reason(ProtocolKind::Hysteria2, &ProtocolConfig::Hysteria2(cfg))
                .is_some_and(|reason| reason.contains("pinSHA256")),
            "a non-hex pin must be refused by name"
        );
    }

    #[test]
    fn hysteria2_obfs_shape_gates() {
        let mut cfg = hysteria2_cfg();
        cfg.obfs = Some(TinyText::from("gecko"));
        cfg.obfs_password = Some("gecko-secret".into());
        assert!(supported(
            ProtocolKind::Hysteria2,
            &ProtocolConfig::Hysteria2(cfg.clone())
        ));

        cfg.obfs = Some(TinyText::from("xplus"));
        assert_eq!(
            support_reason(ProtocolKind::Hysteria2, &ProtocolConfig::Hysteria2(cfg)).as_deref(),
            Some("hysteria2 obfs type is not implemented")
        );

        let mut missing = hysteria2_cfg();
        missing.obfs = Some(TinyText::from("gecko"));
        assert_eq!(
            support_reason(ProtocolKind::Hysteria2, &ProtocolConfig::Hysteria2(missing)).as_deref(),
            Some("hysteria2 obfs requires a password")
        );
    }

    #[test]
    fn plain_kcp_supported() {
        // `mtu`/`tti` are the two fields the native dial reads; the pacing
        // knobs it ignores do not change the wire format, and an explicit
        // `none`/empty header is the bare-datagram default.
        for kcp in [
            KcpConfig::default(),
            KcpConfig {
                mtu: Some(1350),
                tti: Some(50),
                ..KcpConfig::default()
            },
            KcpConfig {
                header_type: Some(TinyText::from("none")),
                ..KcpConfig::default()
            },
            KcpConfig {
                header_type: Some(TinyText::from("")),
                seed: Some(TinyText::from("")),
                ..KcpConfig::default()
            },
            KcpConfig {
                uplink_capacity: Some(50),
                downlink_capacity: Some(100),
                congestion: Some(true),
                read_buffer: Some(2),
                write_buffer: Some(2),
                ..KcpConfig::default()
            },
        ] {
            assert_eq!(kcp_rows_supported(&kcp, None), [true; 3], "{kcp:?}");
        }
    }

    #[test]
    fn kcp_seed_is_supported() {
        // Clash carrier: `mkcp-opts.seed` → `KcpConfig::seed`. The dial masks
        // with an AES-128-GCM envelope keyed by the seed
        // (`transport::kcp::mask`).
        let kcp = KcpConfig {
            seed: Some(TinyText::from("hunter2")),
            ..KcpConfig::default()
        };
        assert_eq!(kcp_rows_supported(&kcp, None), [true; 3]);
    }

    #[test]
    fn kcp_share_link_seed_path_is_supported() {
        // Share-link carrier: `?type=kcp&path=<seed>` — the link parser copies
        // the path into `seed`, so a path on its own is not a refusal either.
        assert_eq!(
            kcp_rows_supported(&KcpConfig::default(), Some("hunter2")),
            [true; 3]
        );
    }

    #[test]
    fn kcp_header_type_is_supported() {
        // Packet camouflage: every name the mask layer frames is accepted…
        for header in [
            "srtp",
            "utp",
            "wechat",
            "wechat-video",
            "dtls",
            "wireguard",
            "dns",
        ] {
            let kcp = KcpConfig {
                header_type: Some(TinyText::from(header)),
                ..KcpConfig::default()
            };
            assert_eq!(kcp_rows_supported(&kcp, None), [true; 3], "{header}");
        }
    }

    #[test]
    fn kcp_unknown_header_type_is_refused() {
        // …and a name nothing frames is refused, not ignored: the server would
        // drop every datagram and the dial would hang instead of erroring.
        for header in ["mux.cool", "srtp2", "DNS "] {
            let kcp = KcpConfig {
                header_type: Some(TinyText::from(header)),
                ..KcpConfig::default()
            };
            assert_eq!(kcp_rows_supported(&kcp, None), [false; 3], "{header}");
        }
    }

    #[test]
    fn non_kcp_path_is_not_a_seed() {
        // The `path` gate is kcp-only: a ws/grpc row's path is its transport
        // path, not an obfuscation seed.
        for transport in [
            TransportConfig::Ws(WebSocketConfig::default()),
            TransportConfig::Grpc(GrpcConfig::default()),
            TransportConfig::HttpUpgrade(HttpUpgradeConfig::default()),
        ] {
            let mut cfg = vless_cfg();
            cfg.transport = transport.clone();
            cfg.path = Some(TinyText::from("/ws"));
            assert!(
                supported(ProtocolKind::Vless, &ProtocolConfig::Vless(cfg)),
                "{transport:?}"
            );
        }
    }

    #[test]
    fn transport_positive_match_known_set() {
        // The dispatch set of `transport::{connect, upgrade}`. Bare quic is
        // security-gated (`quic_reason`): the default fixture security has
        // no TLS block, so it stays refused here; the TLS-carrying shapes
        // are pinned in `quic_transport_requires_plain_tls`. The match is
        // exhaustive, so a variant added to `TransportConfig` fails to
        // compile there instead of silently inheriting `true`; this pins
        // the known answers.
        for (transport, want) in [
            (TransportConfig::Tcp, true),
            (TransportConfig::Ws(WebSocketConfig::default()), true),
            (TransportConfig::Grpc(GrpcConfig::default()), true),
            (TransportConfig::Http(HttpConfig::default()), true),
            (
                TransportConfig::HttpUpgrade(HttpUpgradeConfig::default()),
                true,
            ),
            (TransportConfig::XHttp(XHttpConfig::default()), true),
            (TransportConfig::Kcp(KcpConfig::default()), true),
            (TransportConfig::Quic, false),
        ] {
            assert_eq!(
                transport_supported(&transport, None, &SecurityConfig::default()),
                want,
                "{transport:?} direct"
            );
            let mut cfg = vless_cfg();
            cfg.transport = transport.clone();
            assert_eq!(
                supported(ProtocolKind::Vless, &ProtocolConfig::Vless(cfg)),
                want,
                "{transport:?} via supported"
            );
        }
    }

    #[test]
    fn quic_transport_requires_plain_tls() {
        // `type=quic` under plain TLS is native for all three transport
        // protocols; without a TLS block or under REALITY it is refused by
        // name (QUIC mandates TLS 1.3 inside the connection, and REALITY
        // has no QUIC form).
        let tls = SecurityConfig {
            tls: Some(TlsConfig::Tls(TlsOpts::default())),
            enc: None,
        };
        {
            let mut cfg = vless_cfg();
            cfg.transport = TransportConfig::Quic;
            cfg.security = tls.clone();
            assert!(supported(ProtocolKind::Vless, &ProtocolConfig::Vless(cfg)));
        }
        {
            let mut cfg = vmess_cfg();
            cfg.transport = TransportConfig::Quic;
            cfg.security = tls.clone();
            assert!(supported(ProtocolKind::Vmess, &ProtocolConfig::Vmess(cfg)));
        }
        {
            let mut cfg = trojan_cfg();
            cfg.transport = TransportConfig::Quic;
            cfg.security = tls;
            assert!(supported(
                ProtocolKind::Trojan,
                &ProtocolConfig::Trojan(cfg)
            ));
        }

        let mut no_tls = vless_cfg();
        no_tls.transport = TransportConfig::Quic;
        let reason = support_reason(ProtocolKind::Vless, &ProtocolConfig::Vless(no_tls))
            .expect("quic without TLS is refused");
        assert_eq!(reason.as_ref(), "quic transport requires TLS security");

        let mut reality = vless_cfg();
        reality.transport = TransportConfig::Quic;
        reality.security = SecurityConfig {
            tls: Some(TlsConfig::Reality(RealityOpts::default())),
            enc: None,
        };
        let reason = support_reason(ProtocolKind::Vless, &ProtocolConfig::Vless(reality))
            .expect("quic under REALITY is refused");
        assert_eq!(
            reason.as_ref(),
            "quic transport with REALITY security is not implemented"
        );
    }

    #[test]
    fn quic_transport_refuses_vision_and_encryption() {
        // Oracle-probed upstream limits: sing-box's vision client refuses
        // the QUIC stream wrapper by name, and no pinned core serves VLESS
        // account encryption over QUIC (xray-core removed the transport;
        // sing-box has no account encryption). Each composition is refused
        // BY NAME, never silently downgraded.
        let tls = SecurityConfig {
            tls: Some(TlsConfig::Tls(TlsOpts::default())),
            enc: None,
        };
        let base = |cfg: &mut VlessConfig| {
            cfg.transport = TransportConfig::Quic;
            cfg.security = tls.clone();
        };

        let mut vision = vless_cfg();
        base(&mut vision);
        vision.flow = Some("xtls-rprx-vision".into());
        let reason = support_reason(ProtocolKind::Vless, &ProtocolConfig::Vless(vision))
            .expect("vision over quic is refused");
        assert_eq!(
            reason.as_ref(),
            "vless vision flow over quic transport is not implemented"
        );

        let mut enc = vless_cfg();
        base(&mut enc);
        // A VALID mlkem value (32-byte key segment, the grammar the
        // normaliser accepts) so the refusal is the quic composition, not
        // the value.
        enc.encryption = Some(
            "mlkem768x25519plus.native.1rtt.BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc".into(),
        );
        let reason = support_reason(ProtocolKind::Vless, &ProtocolConfig::Vless(enc))
            .expect("mlkem over quic is refused");
        assert_eq!(
            reason.as_ref(),
            "vless encryption over quic transport is not implemented"
        );
    }

    #[test]
    fn ss_kinds_are_native_and_stream_methods_are_served() {
        assert!(kind_supported(ProtocolKind::Shadowsocks));
        assert!(kind_supported(ProtocolKind::Shadowsocks2022));
        assert!(ss_row(
            ProtocolKind::Shadowsocks,
            ss_cfg("aes-128-gcm", "pw")
        ));
        assert!(ss_row(
            ProtocolKind::Shadowsocks2022,
            ss_cfg(
                "2022-blake3-aes-256-gcm",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            )
        ));
        // The legacy stream set is native now (spec D1).
        for method in [
            "aes-128-cfb",
            "aes-192-cfb",
            "aes-256-cfb",
            "aes-128-ctr",
            "aes-192-ctr",
            "aes-256-ctr",
            "rc4-md5",
            "chacha20-ietf",
            "xchacha20",
            "none",
        ] {
            assert!(
                ss_row(ProtocolKind::Shadowsocks, ss_cfg(method, "pw")),
                "{method} must be served natively"
            );
        }
        // A name in neither roster still defers to the subprocess.
        for method in ["salsa20", "bf-cfb", "bogus"] {
            assert!(
                !ss_row(ProtocolKind::Shadowsocks, ss_cfg(method, "pw")),
                "{method}"
            );
        }
    }

    #[test]
    fn ss_kind_and_method_family_must_agree() {
        // A 2022 method on the classic kind (and vice versa) would pick the
        // wrong KDF, so mismatched rows defer.
        assert!(!ss_row(
            ProtocolKind::Shadowsocks,
            ss_cfg("2022-blake3-aes-256-gcm", "AAAAAAAAAAAAAAAAAAAAAA==")
        ));
        assert!(!ss_row(
            ProtocolKind::Shadowsocks2022,
            ss_cfg("aes-128-gcm", "pw")
        ));
    }

    /// The 2022 key rule is xray's `ParseKey`, so the rows it refuses are named
    /// for what they are: a valid multi-user list is NOT a malformed key.
    #[test]
    fn ss2022_key_verdicts_name_the_real_cause() {
        let kind = ProtocolKind::Shadowsocks2022;
        // xray's raw-bytes fallback: a literal 16-byte key is served.
        assert!(ss_row(
            kind,
            ss_cfg("2022-blake3-aes-128-gcm", "r@w-key-01234567")
        ));
        // A valid `:`-separated multi-user list is served by the EIH codec.
        assert!(ss_row(
            kind,
            ss_cfg(
                "2022-blake3-aes-128-gcm",
                "AAAAAAAAAAAAAAAAAAAAAA==:AAAAAAAAAAAAAAAAAAAAAA=="
            )
        ));
        // `ChaCha` has no AES block; every core refuses a list here.
        assert_eq!(
            support_reason(
                kind,
                &ProtocolConfig::Ss(ss_cfg(
                    "2022-blake3-chacha20-poly1305",
                    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
                ))
            )
            .as_deref(),
            Some("shadowsocks 2022 multi-user PSK list is not supported for chacha20-poly1305")
        );
        // Neither base64 nor the method's raw length: malformed.
        assert_eq!(
            support_reason(
                kind,
                &ProtocolConfig::Ss(ss_cfg(
                    "2022-blake3-aes-128-gcm",
                    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
                ))
            )
            .as_deref(),
            Some("shadowsocks 2022 password key is malformed")
        );
    }

    /// Every plugin shape gets its OWN named verdict (spec §8), and the shapes
    /// we do implement are accepted.
    #[test]
    fn ss_plugin_rows_are_judged_one_verdict_per_shape() {
        for (name, opts) in [
            ("obfs-local", "obfs=http"),
            ("obfs-local", "obfs=tls;obfs-host=example.com"),
            ("simple-obfs", "obfs=http;obfs-host=example.com:8080"),
            ("v2ray-plugin", "host=cdn.example"),
            ("v2ray-plugin", "mode=websocket;host=cdn.example;mux=0"),
            ("v2ray-plugin", "host=cdn.example;tls"),
            // presence-only `tls`: a value the old parser called invalid still
            // asks for TLS, exactly as both references read it.
            ("v2ray-plugin", "host=cdn.example;tls=maybe"),
            // a pinned certificate is honoured at the verifier, not refused.
            ("v2ray-plugin", "host=cdn.example;certRaw=PEM"),
        ] {
            assert!(
                ss_row(
                    ProtocolKind::Shadowsocks,
                    ss_with_plugin("aes-128-gcm", name, opts)
                ),
                "{name};{opts} must be servable natively"
            );
        }

        let cases: &[(&str, &str, &str)] = &[
            // Row 14's wording is "refused at connect **naming the name**", so
            // the expectation is the plugin's own name, not a generic phrase —
            // a refusal that said only "is not implemented" would leave the user
            // with nothing to act on.
            ("kcptun", "key=abc", "kcptun"),
            ("obfs", "", "obfs"),
            (
                "obfs-local",
                "obfs=websocket;obfs-host=h",
                "legacy smux dialect",
            ),
            ("v2ray-plugin", "host=h;mux=many", "mux=many"),
            (
                "obfs-local",
                "obfs=http;obfs-host=h;mode=websocket",
                "both option vocabularies",
            ),
            ("", "obfs=http;obfs-host=h", "no plugin name"),
        ];
        for (name, opts, expect) in cases {
            let reason = ss_reason_text("aes-128-gcm", name, opts);
            assert!(
                reason.contains(expect),
                "{name};{opts} → {reason:?} must mention {expect:?}"
            );
        }
    }

    /// A `wss` row that also states a `security` layer is the SUPPORTED case
    /// (it supplies the SNI/fingerprint/insecure for the plugin's `tls`), REALITY
    /// never is, and the obfs modes cannot carry one at all.
    #[test]
    fn ss_plugin_security_is_refused_only_where_it_is_meaningless() {
        let mut cfg = ss_with_plugin("aes-128-gcm", "v2ray-plugin", "host=cdn.example;tls");
        cfg.security = tls_security(Some("cdn.example"));
        assert!(
            ss_row(ProtocolKind::Shadowsocks, cfg),
            "wss + security is supported"
        );

        let mut reality = ss_with_plugin("aes-128-gcm", "v2ray-plugin", "host=cdn.example;tls");
        reality.security = reality_security();
        assert!(
            !ss_row(ProtocolKind::Shadowsocks, reality),
            "REALITY wraps no obfs stream"
        );

        let mut obfs = ss_with_plugin("aes-128-gcm", "obfs-local", "obfs=http");
        obfs.security = tls_security(None);
        assert!(
            !ss_row(ProtocolKind::Shadowsocks, obfs),
            "the obfs server parses the head first"
        );
    }

    #[test]
    fn ss2022_password_length_is_validated_at_gate_time() {
        // A wrong-length or non-base64 PSK is a config error in
        // `password_key`, not a fallback: refusing here keeps Auto
        // resolution on the subprocess instead of a dead native dial.
        assert!(!ss_row(
            ProtocolKind::Shadowsocks2022,
            ss_cfg("2022-blake3-aes-128-gcm", "c2hvcnQ=")
        ));
        assert!(!ss_row(
            ProtocolKind::Shadowsocks2022,
            ss_cfg("2022-blake3-aes-128-gcm", "!!!")
        ));
        // The classic KDF accepts any password, so an SS AEAD row with an
        // arbitrary password stays supported.
        assert!(ss_row(
            ProtocolKind::Shadowsocks,
            ss_cfg("chacha20-ietf-poly1305", "")
        ));
    }

    #[test]
    fn ss_unrosterable_fingerprint_probed_with_the_default() {
        // `security::wrap` resolves `fp` on the SS TCP path too, so an id with
        // no engine hello is approximated there exactly as on
        // vless/vmess/trojan — it is no longer a reason to defer the row.
        let mut cfg = ss_cfg("aes-128-gcm", "pw");
        cfg.security = tls_fp("qq");
        assert!(ss_row(ProtocolKind::Shadowsocks, cfg));

        let mut cfg = ss_cfg(
            "2022-blake3-aes-256-gcm",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        );
        cfg.security = reality_fp("android");
        assert!(ss_row(ProtocolKind::Shadowsocks2022, cfg));
    }

    #[test]
    fn ss_native_fingerprint_and_plain_tls_supported() {
        for security in [tls_fp("chrome"), reality_fp("firefox")] {
            let mut cfg = ss_cfg("aes-192-gcm", "pw");
            cfg.security = security.clone();
            assert!(ss_row(ProtocolKind::Shadowsocks, cfg), "{security:?}");
        }
    }

    /// 011: a chained xhttp row on the h1 arm would dial its upload half
    /// straight to the server. The hop-aware predicate refuses it while the
    /// direct hop (and every h2 arm) stays servable.
    #[test]
    fn chained_xhttp_h1_is_refused_but_direct_hop_and_h2_are_served() {
        let xhttp = |security: SecurityConfig| {
            ProtocolConfig::Vless(VlessConfig {
                security,
                transport: TransportConfig::XHttp(XHttpConfig::default()),
                ..vless_cfg()
            })
        };

        let plain = xhttp(SecurityConfig::default());
        assert_eq!(support_reason(ProtocolKind::Vless, &plain), None);
        assert_eq!(
            chain_reason(&plain, true),
            None,
            "direct hop stays dialable"
        );
        assert_eq!(
            chain_reason(&plain, false).as_deref(),
            Some(XHTTP_H1_CHAIN_REASON),
            "a chained plaintext xhttp row is h1"
        );

        let h1_tls = xhttp(SecurityConfig {
            tls: Some(TlsConfig::Tls(TlsOpts {
                alpn: Some(TinyText::from("http/1.1")),
                ..TlsOpts::default()
            })),
            enc: None,
        });
        assert_eq!(chain_reason(&h1_tls, true), None);
        assert_eq!(
            chain_reason(&h1_tls, false).as_deref(),
            Some(XHTTP_H1_CHAIN_REASON),
            "an explicit alpn=http/1.1 row is h1 too"
        );

        let h2 = xhttp(SecurityConfig {
            tls: Some(TlsConfig::Tls(TlsOpts::default())),
            enc: None,
        });
        assert_eq!(
            chain_reason(&h2, false),
            None,
            "h2 multiplexes both halves, so a chain is fine"
        );

        // stream-one makes ONE full-duplex request on the chained stream, so
        // it never opens the direct second dial and stays chainable.
        let stream_one = ProtocolConfig::Vless(VlessConfig {
            transport: TransportConfig::XHttp(XHttpConfig {
                mode: Some(TinyText::from("stream-one")),
                ..XHttpConfig::default()
            }),
            ..vless_cfg()
        });
        assert_eq!(chain_reason(&stream_one, false), None);
    }

    /// 011: the listing/dial gate must see chain POSITION, not only config.
    /// The direct-hop API keeps its old answer; the hop-aware form refuses the
    /// chained h1 row before any dial.
    #[test]
    fn hop_aware_support_reason_refuses_a_chained_xhttp_h1_row() {
        let row = ProtocolConfig::Vless(VlessConfig {
            transport: TransportConfig::XHttp(XHttpConfig::default()),
            ..vless_cfg()
        });
        assert_eq!(
            support_reason(ProtocolKind::Vless, &row),
            None,
            "the config-only API is the direct-hop case"
        );
        assert_eq!(support_reason_hop(ProtocolKind::Vless, &row, true), None);
        assert_eq!(
            support_reason_hop(ProtocolKind::Vless, &row, false).as_deref(),
            Some(XHTTP_H1_CHAIN_REASON),
            "a chained h1 row is unsupported before the dial"
        );
    }
}
