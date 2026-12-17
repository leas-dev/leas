//! VLESS (`vless://`) URL parsing.
//!
//! # Format
//! ```text
//! vless://<uuid>@<host>:<port>?<query_params>#<remarks>
//! ```
//!
//! Standard URI format (NOT base64-encoded). UUID goes in userinfo,
//! all configuration in query parameters, remarks in fragment.
//!
//! # Query Parameters
//!
//! | Key        | Values                                          | Purpose                     | Default   |
//! |------------|-------------------------------------------------|-----------------------------|-----------|
//! | `type`     | tcp, ws, grpc, http, kcp, quic, httpupgrade     | Transport/network type      | `"tcp"`   |
//! | `security` | none, tls, reality                               | TLS/security mode           | `"none"`  |
//! | `encryption`| none                                           | Payload encryption          | `"none"`  |
//! | `flow`     | xtls-rprx-vision, xtls-rprx-vision-udp443       | XTLS flow control           | —         |
//! | `host`     | domain                                          | HTTP Host header            | —         |
//! | `sni`      | domain                                          | TLS SNI override            | —         |
//! | `path`     | URL path                                        | WS path / gRPC serviceName  | —         |
//! | `alpn`     | comma-separated (h2,http/1.1)                   | ALPN list                   | —         |
//! | `fp`       | chrome, firefox, safari, random, randomized       | uTLS fingerprint            | —         |
//! | `pbk`      | base64 key                                      | REALITY public key          | —         |
//! | `sid`      | hex string                                      | REALITY short ID            | —         |
//! | `spx`      | path                                            | REALITY spider X            | —         |
//! | `splice`   | 1/0, true/false                                 | Splice mode                 | —         |
//!
//! # Edge Cases
//! - Userinfo may contain `@` for combined `userinfo@hostport` format
//! - UUID is validated via `uuid::Uuid::parse_str`
//! - For `type=grpc`, path is read from `serviceName` query param
//! - For `type=kcp`/`mkcp`, path is read from `seed` query param
//! - REALITY is VLESS-only (not supported by `VMess`)
//! - IPv6 addresses must be bracketed `[::1]`
//! - Empty `type` defaults to `"tcp"`, empty `security` to `"none"`
//!
//! # References
//! - Xray-core: `proxy/vless/account.go`, `proxy/vless/encoding/addons.proto`
//! - sing-box: `option/vless.go`
//! - v2rayN: `VLESSFmt.cs`
//! - outbound: `dialer/v2ray/v2ray.go` `ParseVlessURL`

use std::borrow::Cow;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::urlx::{HostSpec, RawUrlX, SchemeX, TinyText};

use super::ProtoIdentity;
use super::common::{
    RealityOpts, SecurityConfig, TlsConfig, TlsOpts, TransportConfig, security_force_insecure,
    should_skip_endpoint_param, to_singbox_tls, to_singbox_transport, to_xray_stream_settings,
    validate_xray_reality, validate_xray_transport,
};
use super::identity::IdentityWriter;
use super::utils;
use super::{
    CoreTarget, EndpointEssentials, InjectOptions, InjectToCoreConf, ParseError, ParsedProto,
    ProtoSpec, ProtocolConfig, ProtocolEssentials, ProtocolKind, SupportError,
};
use crate::clash::{ClashProxy, ClashVless};
use crate::proto_spec::ProtoSpecError;
use crate::proto_spec::canonical::UuidText;
use crate::proto_spec::common::{
    clash_alpn_as_str, clash_tls_to_security, clash_to_endpoint, clash_transport_to_transport,
    host_kind_for, security_to_clash_reality, security_to_clash_tls, transport_to_clash,
};

/// VLESS protocol configuration — the identity payload (sans host/port).
///
/// The endpoint (server host/port) lives in [`EndpointEssentials`] on the
/// [`ParsedProto`] boundary; this struct only carries endpoint-free protocol
/// parameters, so the same config pointed at different servers shares one
/// identity. Host-bearing fields on transports/security hold only EXPLICIT
/// protocol parameters (the host-free parse mandate) — never the endpoint.
#[serde_with::skip_serializing_none]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(PartialEq, Eq))]
#[serde(rename_all = "snake_case")]
pub struct VlessConfig {
    pub uuid: UuidText,
    pub uuid_origin: Option<TinyText>,
    #[serde(default, skip_serializing_if = "SecurityConfig::is_empty")]
    pub security: SecurityConfig,
    pub transport: TransportConfig,
    pub encryption: Option<TinyText>,
    pub flow: Option<TinyText>,
    /// The mux request, when the row states one. **Presence is the decision**, not
    /// magnitude: a row with no `mux*` key has no mux, and one with `mux=-1` asks for
    /// *unlimited*, which is active (§5.2's activity rule).
    ///
    /// Until this field landed, every `mux*` spelling a feed carries was parsed and
    /// dropped, so the rows it describes silently lost their mux.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mux: Option<VlessMux>,
    pub path: Option<TinyText>,
    pub splice: Option<bool>,
    pub remarks: Option<TinyText>,
}

/// A VLESS row's mux request.
///
/// A **variant, not a number**: `mux=-1` (and `muxConcurrency=-1`) mean
/// *unlimited*, which is an active mux request and must not collapse to
/// "off". A `u32` cannot hold it, and a magnitude test (`> 0`) would put an
/// unlimited row on the non-mux path — the silent-wrong-answer class this
/// predicate exists to prevent (spec §5.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VlessMux {
    /// A bounded concurrency cap.
    Limited(u32),
    /// `mux=-1`: unlimited. **Active.**
    Unlimited,
    /// A named multiplexer (`muxtype=`): the wire plus its stream cap.
    /// `cap == u32::MAX` is the `-1` (unlimited) spelling; `0` is explicit off.
    Named { wire: MuxWire, cap: u32 },
    /// A mux spelling we cannot serve — an unparseable `mux` value, or an
    /// unknown named multiplexer. The **key** is kept with the value so an
    /// export writes back the spelling the row arrived with, and so the refusal
    /// can name it.
    ///
    /// Stored rather than rejected at parse, for the same reason the plugin
    /// family stores `MuxSetting::Invalid` / `PluginMode::Invalid`: the parse
    /// layer never refuses, so the row stays importable, exportable and
    /// correctly marked untestable — a parse error would drop it from the feed
    /// before `capability` could ever name the reason.
    Invalid { key: String, value: String },
}

/// The multiplexer wire a row asks for (`muxtype=`), or the profile default.
///
/// A VLESS link cannot say which server implementation answers it: Xray/v2ray
/// speak MUX.Cool, sing-box/mihomo speak the sbox protocols. The wire is
/// therefore per-row (spec 2026-11-17 D5), defaulting to MUX.Cool.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum MuxWire {
    /// Xray/sing-box/mihomo `v1.mux.cool` (VLESS command 0x03).
    #[default]
    MuxCool,
    /// sing-box / mihomo `h2mux`.
    H2Mux,
    /// sing-box / mihomo `smux` (the `SagerNet` fork).
    Smux,
    /// sing-box / mihomo `yamux`.
    Yamux,
}

impl MuxWire {
    /// The wire's `muxtype=` spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MuxCool => "muxcool",
            Self::H2Mux => "h2mux",
            Self::Smux => "smux",
            Self::Yamux => "yamux",
        }
    }

    /// Parse a `muxtype=` value (case-insensitive).
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "muxcool" | "mux.cool" | "mux_cool" => Some(Self::MuxCool),
            "h2mux" | "h2" => Some(Self::H2Mux),
            "smux" => Some(Self::Smux),
            "yamux" => Some(Self::Yamux),
            _ => None,
        }
    }
}

impl VlessMux {
    /// Whether this request multiplexes at all.
    ///
    /// Stated over *activity*, never magnitude — see the type's doc.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        match self {
            Self::Limited(n) => *n > 0,
            Self::Unlimited => true,
            Self::Named { cap, .. } => *cap > 0,
            Self::Invalid { .. } => false,
        }
    }

    /// The wire spelling, for reconstructing a share URL.
    #[must_use]
    pub fn as_value(&self) -> String {
        match self {
            Self::Limited(n) => n.to_string(),
            Self::Unlimited => "-1".to_string(),
            Self::Named { cap, .. } => {
                if *cap == u32::MAX {
                    "-1".to_string()
                } else {
                    cap.to_string()
                }
            }
            Self::Invalid { value, .. } => value.clone(),
        }
    }

    /// The option key this request arrived under, so an export writes back the
    /// spelling the row used rather than a canonical one.
    #[must_use]
    pub fn as_key(&self) -> &str {
        match self {
            Self::Invalid { key, .. } => key,
            _ => "mux",
        }
    }

    /// The stored identity token: the cap, or the unusable spelling.
    #[must_use]
    pub fn identity_token(&self) -> String {
        match self {
            Self::Limited(n) => format!("cap:{n}"),
            Self::Unlimited => "cap:unlimited".to_string(),
            Self::Named { wire, cap } => format!("named:{}:cap:{cap}", wire.as_str()),
            Self::Invalid { key, value } => format!("invalid:{key}={value}"),
        }
    }

    /// The named wire, when the row asked for one.
    #[must_use]
    pub const fn wire(&self) -> Option<MuxWire> {
        match self {
            Self::Named { wire, .. } => Some(*wire),
            _ => None,
        }
    }

    /// Build a request from a signed cap (`muxConcurrency=-1` → unlimited).
    #[must_use]
    pub fn from_i64(cap: i64) -> Self {
        if cap < 0 {
            Self::Unlimited
        } else {
            // A cap above `u32::MAX` cannot be a real concurrency limit, so it
            // is clamped rather than truncated: `Limited(u32::MAX)` keeps the row
            // mux-ACTIVE, which is the part that decides the dial.
            Self::Limited(u32::try_from(cap).unwrap_or(u32::MAX))
        }
    }

    /// Parse a `mux`-family option value.
    ///
    /// `mux=8` → `Limited(8)`; `mux=true` → the ecosystem default cap of 8 (what
    /// xray/sing-box use); `mux=false` → `Limited(0)`, i.e. *explicitly no mux*,
    /// which is why presence alone cannot be the test and `is_active` exists;
    /// `mux=-1` / `muxConcurrency=-1` → `Unlimited`.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        let value = value.trim();
        match value.to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => Some(Self::Limited(8)),
            "false" | "0" | "no" | "off" => Some(Self::Limited(0)),
            other => other.parse::<i64>().ok().map_or_else(
                || None,
                |n| {
                    if n < 0 {
                        Some(Self::Unlimited)
                    } else {
                        Some(Self::Limited(u32::try_from(n).unwrap_or(u32::MAX)))
                    }
                },
            ),
        }
    }
}

/// Normalise a VLESS `flow` value at parse.
///
/// `None` and the empty string are the "no flow" spelling, `none` (any case) is
/// the alias some panels emit for it, a canonical `xtls-rprx-vision` prefix
/// carrying repeated `-udp443` suffixes collapses to the single-suffix
/// spelling, and everything else is kept verbatim for
/// `capability`/`is_deprecated_shape` to judge.
///
/// The repetition is feed junk, not a variant: mihomo truncates the value to
/// 16 bytes and compares it to `xtls-rprx-vision`
/// (`adapter/outbound/vless.go:464-470`), so a doubled suffix describes no
/// wire any core reads. Collapsing it here is what keeps such a row dialable
/// instead of refusing it.
#[must_use]
pub fn normalize_flow(raw: &str) -> Option<TinyText> {
    let value = raw.trim();
    if value.is_empty() || value.eq_ignore_ascii_case("none") {
        return None;
    }
    Some(match collapse_vision_suffixes(value) {
        Cow::Borrowed(_) => TinyText::from(value),
        Cow::Owned(canonical) => TinyText::from(canonical),
    })
}

/// `xtls-rprx-vision[-udp443]+` → the canonical single-suffix spelling.
///
/// Zero-copy unless a repetition exists: the common values (`vision`,
/// `vision-udp443`, and everything this function does not recognise) are
/// returned borrowed, so the parse path allocates nothing new.
fn collapse_vision_suffixes(value: &str) -> Cow<'_, str> {
    const BASE: &str = "xtls-rprx-vision";
    const SUFFIX: &str = "-udp443";
    let Some(head) = value.get(..BASE.len()) else {
        return Cow::Borrowed(value);
    };
    if !head.eq_ignore_ascii_case(BASE) {
        return Cow::Borrowed(value);
    }
    let mut rest = &value[BASE.len()..];
    let mut suffixes = 0usize;
    while let Some(tail) = rest.strip_prefix(SUFFIX) {
        suffixes += 1;
        rest = tail;
    }
    if !rest.is_empty() || suffixes <= 1 {
        return Cow::Borrowed(value);
    }
    Cow::Owned(format!("{BASE}{SUFFIX}"))
}

impl VlessConfig {
    /// Parse a VLESS URL into the parse boundary: [`ParsedProto`] with the
    /// endpoint essentials (host/port) split out and the identity payload
    /// ([`ProtocolEssentials::config`]) holding only endpoint-free protocol
    /// parameters.
    ///
    /// UUID is extracted from userinfo, server address from host:port,
    /// all configuration from query parameters, remarks from fragment.
    ///
    /// Supports combined `userinfo@hostport` or separate hostport components.
    /// UUID validated via `uuid::Uuid::parse_str`.
    pub fn try_parse_proto(raw: &RawUrlX<'_>) -> Result<ParsedProto, ParseError> {
        let (username, hostport) = if let Some(hostport) = raw.hostport {
            (raw.userinfo, hostport)
        } else {
            let userinfo = raw.userinfo;
            let (username, hostport) = userinfo.split_once('@').ok_or_else(|| {
                ParseError::InvalidUserInfo(format!("{userinfo}: missing hostport").into())
            })?;
            (username, hostport)
        };

        let (parsed_host, parsed_port_spec) = utils::parse_hostport(hostport)?;
        let parsed_port = parsed_port_spec
            .first()
            .ok_or_else(|| ParseError::InvalidPort("empty port spec".into()))?;
        let (uuid, uuid_origin) = uuid::Uuid::parse_str(username).map_or_else(
            |_| {
                let generated = uuid::Uuid::new_v5(&uuid::Uuid::nil(), username.as_bytes());
                (
                    UuidText::from_uuid(generated),
                    Some(TinyText::from(username)),
                )
            },
            |uuid| (UuidText::from_uuid(uuid), None),
        );

        // Endpoint essentials: host/port live here, never in the config payload.
        let mut endpoint = EndpointEssentials::new(parsed_host.to_str().into_owned(), parsed_port);
        endpoint.host_type = host_kind_for(&parsed_host);
        if parsed_port_spec.length() > 1 {
            // Multi-port spec: endpoints[0] carries the primary port plus the
            // full port list.
            endpoint.ports = parsed_port_spec.iter().collect();
        }

        let query = utils::parse_query_ref(raw.query);

        // type/transport: tcp/ws/grpc/http/kcp/quic/httpupgrade. Defaults to "tcp".
        let transport_type = utils::query_get_ref(&query, "type")
            .unwrap_or("tcp")
            .to_string();
        let path = utils::query_get_ref(&query, "path").map(TinyText::from);
        // encryption: typically "none" (VLESS relies on TLS, not payload
        // encryption). The normaliser restores generator noise and validates
        // the mlkem grammar, so an invalid value never reaches the model.
        let encryption = utils::query_get_ref(&query, "encryption")
            .map(normalize_vless_encryption)
            .transpose()?
            .flatten();
        // flow: xtls-rprx-vision for XTLS direct transmission (TLS 1.3 required).
        // `flow=none` (and an empty value) is the alias for ABSENT, not a flow:
        // xray's docs list "no flow or empty" as plain TLS proxying, and some
        // panels write the literal `none`.
        let flow = utils::query_get_ref(&query, "flow").and_then(normalize_flow);
        // splice: boolean splice mode flag
        let splice = utils::query_get_ref(&query, "splice").and_then(|v| match v {
            "1" | "true" | "yes" => Some(true),
            "0" | "false" | "no" => Some(false),
            _ => None,
        });

        // TLS/security config
        let security = match utils::query_get_ref(&query, "security") {
            Some("tls") => {
                let insecure = utils::query_get_multi_ref(
                    &query,
                    &[
                        "allowInsecure",
                        "allow_insecure",
                        "allowinsecure",
                        "skipVerify",
                    ],
                )
                .and_then(|v| match v {
                    "1" | "true" | "True" => Some(true),
                    "0" | "false" | "False" => Some(false),
                    _ => None,
                });
                SecurityConfig {
                    tls: Some(TlsConfig::Tls(TlsOpts {
                        pin_sha256: None,
                        sni: utils::query_get_ref(&query, "sni").map(TinyText::from),
                        alpn: utils::query_get_ref(&query, "alpn").map(TinyText::from),
                        fp: utils::query_get_ref(&query, "fp").map(TinyText::from),
                        insecure,
                        ..Default::default()
                    })),
                    enc: None,
                }
            }
            Some("reality") => SecurityConfig {
                tls: Some(TlsConfig::Reality(RealityOpts {
                    sni: utils::query_get_ref(&query, "sni").map(TinyText::from),
                    fp: utils::query_get_ref(&query, "fp").map(TinyText::from),
                    pbk: utils::query_get_ref(&query, "pbk")
                        .map(crate::proto_spec::canonical::RealityPbk::from),
                    sid: utils::query_get_ref(&query, "sid")
                        .map(crate::proto_spec::canonical::ShortId::from),
                    spx: utils::query_get_ref(&query, "spx").map(TinyText::from),
                    // `pqv` is the share-link spelling of Xray's
                    // `mldsa65Verify` (v2rayN BaseFmt.cs, v2rayNG FmtBase.kt).
                    mldsa65_verify: utils::query_get_ref(&query, "pqv")
                        .map(crate::proto_spec::canonical::Mldsa65Verify::from),
                })),
                enc: None,
            },
            _ => SecurityConfig::default(),
        };

        let remarks = utils::decode_fragment(raw)?;

        // HOST-FREE PARSE MANDATE (identity invariant): the endpoint host must
        // never leak into the config payload. Only EXPLICIT query params
        // (`host=`, `sni=`) are protocol parameters and are stored; `with_host`
        // is called with `None` as the server address, so absent params leave
        // the ws/grpc/http host fields unset (the builder injects the endpoint
        // host at build time in phase D).
        let host = utils::query_get_ref(&query, "host").map(str::to_string);
        let sni_from_query = utils::query_get_ref(&query, "sni").map(str::to_string);

        let mut transport =
            TransportConfig::from_type_and_path(Some(&transport_type), path.as_deref())?
                .unwrap_or(TransportConfig::Tcp);
        transport = transport.with_host(host, sni_from_query, None);

        // Extract mode and extra for XHttp, validate mode
        if let TransportConfig::XHttp(xcfg) = &mut transport {
            if let Some(mode) = utils::query_get_ref(&query, "mode") {
                if mode.is_empty() {
                    // Empty mode — keep the default ("auto") set by from_type_and_path
                } else if matches!(mode, "auto" | "packet-up" | "stream-up" | "stream-one") {
                    xcfg.mode = Some(TinyText::from(mode));
                } else if let Some(recovered) = recover_xhttp_mode(mode) {
                    tracing::warn!(
                        target: "proto_spec::vless",
                        "Recovered XHttp mode from '{}' to '{}'",
                        mode, recovered
                    );
                    xcfg.mode = Some(TinyText::from(recovered));
                } else {
                    return Err(ParseError::InvalidConf(
                        "mode".into(),
                        mode.to_string().into(),
                    ));
                }
            }
            if let Some(extra) = utils::query_get_ref(&query, "extra") {
                let bytes = extra.as_bytes().to_vec();
                match serde_json::from_slice(&bytes) {
                    Ok(v) => xcfg.extra = Some(v),
                    Err(_) => {
                        return Err(ParseError::InvalidConf(
                            "extra".into(),
                            extra.to_string().into(),
                        ));
                    }
                }
            }
        }

        let path = match &transport {
            TransportConfig::Ws(ws) => ws.path.clone(),
            TransportConfig::Grpc(g) => g.path.clone(),
            TransportConfig::Http(h) => h.path.clone(),
            TransportConfig::HttpUpgrade(cfg) => cfg.path.clone(),
            TransportConfig::XHttp(cfg) => cfg.path.clone(),
            _ => path,
        };

        // The mux family, in the order the feeds write it: an explicit `muxtype`
        // first (so a smux/yamux row is named as such rather than silently treated as
        // the default multiplexer), then `mux`/`muxConcurrency`/`muxconcurrency`.
        // `muxConcurrency` alone does not request mux — it caps one — so it is only
        // read together with a positive `mux`.
        // The mux family. Looked up CASE-INSENSITIVELY, because the feeds spell
        // these keys both ways (`muxConcurrency` and `muxconcurrency`, corpus
        // `-18:7717`) and a case-sensitive miss is a SILENT drop: the row would
        // store no mux and dial without frames while looking as if it had asked.
        let mux_key = |name: &str| -> Option<&str> {
            query
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_ref())
        };
        // A named multiplexer is a DIFFERENT wire format, not a cap we can
        // clamp: stored as-is so the row stays importable and exportable, and
        // refused by name at connect. Xray's own inbound rejects anything but
        // its default (`thirdparty/Xray-core/proxy/vless/inbound/inbound.go:180-184`).
        let named_value = mux_key("muxtype");
        let named_wire = named_value.and_then(MuxWire::parse);
        let named_invalid = named_value
            .filter(|value| MuxWire::parse(value).is_none())
            .map(|kind| VlessMux::Invalid {
                key: "muxtype".to_string(),
                value: kind.to_owned(),
            });
        // SIGNED, because `-1` means unlimited and a `u32` cannot hold it.
        let cap_override = ["muxConcurrency", "muxconcurrency", "muxmaxc"]
            .into_iter()
            .find_map(mux_key)
            .and_then(|v| v.parse::<i64>().ok());
        // A cap with no `mux` key is NOT a request: `muxConcurrency` caps a mux
        // the row already asked for. Strictness is SAFE here in a way it is not
        // for a plugin row — VLESS mux is client-elected, so a row that does not
        // multiplex still connects, whereas a v2ray-plugin server mandates frames.
        let from_mux_key = mux_key("mux").map(|raw| {
            VlessMux::parse(raw).map_or_else(
                // An unusable value is PRESERVED, not dropped: storing "absent"
                // would dial without frames AND hash identically to a plain
                // non-mux row, merging two rows into one `Protocol` — the
                // collision decision 11 exists to prevent.
                || VlessMux::Invalid {
                    key: "mux".to_string(),
                    value: raw.to_owned(),
                },
                |request| {
                    // An explicit cap WINS over the boolean's default: `mux=true`
                    // says *that* the row multiplexes and `muxConcurrency=-1`
                    // says how many.
                    cap_override.map_or(request, VlessMux::from_i64)
                },
            )
        });
        let mux = match (named_invalid, named_wire) {
            (Some(invalid), _) => Some(invalid),
            (None, Some(wire)) => {
                // A named multiplexer requests mux; the cap comes from `mux`
                // (bool/number) or `muxConcurrency`, defaulting to the
                // ecosystem's 8.
                let cap = cap_override.map_or_else(
                    || match mux_key("mux").and_then(VlessMux::parse) {
                        Some(VlessMux::Limited(n)) => n,
                        Some(VlessMux::Unlimited) => u32::MAX,
                        Some(VlessMux::Invalid { .. }) => 0,
                        _ => 8,
                    },
                    |n| {
                        if n < 0 {
                            u32::MAX
                        } else {
                            u32::try_from(n).unwrap_or(u32::MAX)
                        }
                    },
                );
                Some(VlessMux::Named { wire, cap })
            }
            (None, None) => from_mux_key,
        };

        // Vision × mux is NOT refused here: the combination STORES (`flow` present
        // and a mux request present) and `capability::vless_reason` refuses it by
        // name, so the row stays importable, exportable, `[untestable]` and
        // purge-safe — the same two-layer treatment the neighbouring unusable
        // `muxtype`/`mux` spellings get. Xray's own inbound rejects this shape
        // (`isMuxAndNotXUDP`,
        // `thirdparty/Xray-core/proxy/vless/inbound/inbound.go:180-184`; its XRV
        // outbound turns vision UDP into `command=Mux` with port 666).

        let config = Self {
            uuid,
            uuid_origin,
            security,
            transport,
            encryption,
            flow,
            mux,
            path,
            splice,
            remarks,
        };
        Ok(ParsedProto {
            endpoints: vec![endpoint],
            protocol: ProtocolEssentials {
                proto_kind: ProtocolKind::Vless,
                config: ProtocolConfig::Vless(config),
            },
        })
    }

    /// Rebuild the share URL from this endpoint-free config plus the endpoint
    /// essentials. Endpoint host/port come from `endpoint`; every protocol
    /// parameter (including explicit transport/security host fields) is taken
    /// from the config.
    pub fn reconstruct_proto(&self, endpoint: &EndpointEssentials) -> Result<String, ParseError> {
        let endpoint_host = endpoint.host.as_str();
        let hostport = if endpoint_host.contains(':') {
            format!("[{endpoint_host}]:{}", endpoint.port)
        } else {
            format!("{endpoint_host}:{}", endpoint.port)
        };

        let userinfo = self.uuid_origin.as_deref().unwrap_or(&self.uuid);
        let mut base = url::Url::parse(format!("vless://{userinfo}@{hostport}").as_str())
            .map_err(|e| ParseError::Unknown(e.into()))?;

        {
            let mut q = base.query_pairs_mut();
            // Security config
            if let Some(ref tls_config) = self.security.tls {
                match tls_config {
                    TlsConfig::Tls(opts) => {
                        q.append_pair("security", "tls");
                        if let Some(ref v) = opts.sni
                            && !should_skip_endpoint_param(endpoint_host, v)
                        {
                            q.append_pair("sni", v);
                        }
                        if let Some(ref v) = opts.alpn {
                            q.append_pair("alpn", v);
                        }
                        if let Some(ref v) = opts.fp {
                            q.append_pair("fp", v);
                        }
                        if opts.insecure == Some(true) {
                            q.append_pair("allowInsecure", "1");
                        }
                    }
                    TlsConfig::Reality(opts) => {
                        q.append_pair("security", "reality");
                        if let Some(ref v) = opts.sni
                            && !should_skip_endpoint_param(endpoint_host, v)
                        {
                            q.append_pair("sni", v);
                        }
                        if let Some(ref v) = opts.fp {
                            q.append_pair("fp", v);
                        }
                        if let Some(ref v) = opts.pbk {
                            q.append_pair("pbk", v);
                        }
                        if let Some(ref v) = opts.sid {
                            q.append_pair("sid", v);
                        }
                        if let Some(ref v) = opts.spx {
                            q.append_pair("spx", v);
                        }
                        if let Some(ref v) = opts.mldsa65_verify {
                            q.append_pair("pqv", v);
                        }
                    }
                }
            }
            if self.transport.type_str() != "tcp" {
                q.append_pair("type", self.transport.type_str());
            }
            // The mux REQUEST, re-emitted so an exported URL re-imports to the
            // same row. An explicit "no" is emitted too: it is a stated request
            // about how the row dials, and dropping it would make an export of
            // `mux=false` indistinguishable from a row that never said.
            if let Some(mux) = &self.mux {
                match mux {
                    // A named wire is TWO keys: `muxtype` names the wire and
                    // `mux` carries the cap.
                    VlessMux::Named { wire, .. } => {
                        q.append_pair("mux", &mux.as_value());
                        q.append_pair("muxtype", wire.as_str());
                    }
                    // Under the key the row ARRIVED with, not a canonical one: a
                    // `muxtype=smux` row exported as `mux=smux` would re-import as a
                    // different stored state — a different uid — and the exported
                    // row would duplicate instead of matching (§3.1 rule 2).
                    _ => {
                        q.append_pair(mux.as_key(), &mux.as_value());
                    }
                }
            }
            match &self.transport {
                TransportConfig::Ws(cfg) => {
                    if let Some(host) = &cfg.host
                        && !should_skip_endpoint_param(endpoint_host, host)
                    {
                        q.append_pair("host", host);
                    }
                }
                TransportConfig::Grpc(cfg) => {
                    if let Some(auth) = &cfg.authority
                        && !should_skip_endpoint_param(endpoint_host, auth)
                    {
                        q.append_pair("host", auth);
                    }
                }
                TransportConfig::Http(cfg) => {
                    if let Some(host) = &cfg.host
                        && !should_skip_endpoint_param(endpoint_host, host)
                    {
                        q.append_pair("host", host);
                    }
                }
                TransportConfig::HttpUpgrade(cfg) => {
                    if let Some(ref host) = cfg.host
                        && !should_skip_endpoint_param(endpoint_host, host)
                    {
                        q.append_pair("host", host);
                    }
                }
                TransportConfig::XHttp(cfg) => {
                    if let Some(ref host) = cfg.host
                        && !should_skip_endpoint_param(endpoint_host, host)
                    {
                        q.append_pair("host", host);
                    }
                    if let Some(ref mode) = cfg.mode {
                        q.append_pair("mode", mode);
                    }
                    if let Some(ref extra) = cfg.extra {
                        q.append_pair("extra", &extra.to_string());
                    }
                }
                _ => {}
            }
            if let Some(ref path) = self.path {
                q.append_pair("path", path);
            }
            if let Some(ref v) = self.encryption {
                q.append_pair("encryption", v);
            }
            if let Some(ref v) = self.flow {
                q.append_pair("flow", v);
            }
            if let Some(v) = self.splice {
                q.append_pair("splice", if v { "true" } else { "false" });
            }
        }
        if let Some(ref remarks) = self.remarks {
            let frag = urlencoding::decode(remarks).unwrap_or(std::borrow::Cow::Borrowed(remarks));
            let frag = frag.trim();
            if !frag.is_empty() {
                base.set_fragment(Some(frag));
            }
        }

        Ok(base.to_string())
    }
}

impl VlessConfig {
    /// Serialize this endpoint-free config plus the endpoint to a Clash proxy
    /// entry. Endpoint host/port are taken from `endpoint` (identity is not
    /// involved in this direction).
    pub fn to_clash_proto(
        &self,
        endpoint: &EndpointEssentials,
    ) -> Result<ClashProxy, ProtoSpecError> {
        let name = self.remarks.as_deref().unwrap_or("").to_string();
        let server = endpoint.host.clone();
        let alpn_str = self.security.alpn();
        // HOST-FREE: `None` — the endpoint host must never fall back into
        // Clash h2 `host` (which re-imports into the identity config).
        let (network, ws_opts, grpc_opts, _, _, _) = transport_to_clash(&self.transport, None);
        let (tls, servername, skip_cert_verify, _, _) = security_to_clash_tls(&self.security);
        let reality_opts = security_to_clash_reality(&self.security);
        Ok(ClashProxy::Vless(ClashVless {
            name,
            server,
            port: endpoint.port,
            uuid: self.uuid.to_string(),
            udp: None,
            tfo: None,
            network,
            flow: self.flow.as_ref().map(std::string::ToString::to_string),
            // Clash states mux as a bool, so a cap and `Unlimited` both become
            // `true` — the shape Clash can express. Re-importing such a row gives
            // the default cap, which is the documented lossiness of the Clash
            // round trip.
            mux: self.mux.as_ref().map(VlessMux::is_active),
            encryption: self
                .encryption
                .as_ref()
                .map(std::string::ToString::to_string),
            tls,
            servername,
            skip_cert_verify,
            alpn: alpn_str.map(|s| vec![s.to_string()]),
            reality_opts,
            ws_opts,
            grpc_opts,
            xhttp_opts: None,
        }))
    }

    /// Parse a Clash proxy entry into the parse boundary: `server`/`port`
    /// become the endpoint essentials; the config payload is endpoint-free.
    /// Explicit Clash TLS `servername` and ws `Host` header fields are
    /// protocol parameters and stay in the config.
    pub fn try_from_clash_proto(proxy: &ClashProxy) -> Result<ParsedProto, ParseError> {
        match proxy {
            ClashProxy::Vless(c) => {
                let security = clash_tls_to_security(
                    c.tls,
                    c.servername.as_deref(),
                    c.skip_cert_verify,
                    clash_alpn_as_str(c.alpn.as_ref()),
                    None,
                    c.reality_opts.as_ref(),
                );
                // HOST-FREE: the endpoint server is never copied into
                // transport host fields (`server = None`).
                let transport = clash_transport_to_transport(
                    c.network.as_deref(),
                    c.ws_opts.as_ref(),
                    c.grpc_opts.as_ref(),
                    None,
                    None,
                    None,
                    None,
                );
                let path = match &transport {
                    TransportConfig::Ws(ws) => ws.path.clone(),
                    TransportConfig::Grpc(g) => g.path.clone(),
                    TransportConfig::Http(h) => h.path.clone(),
                    TransportConfig::HttpUpgrade(cfg) => cfg.path.clone(),
                    TransportConfig::XHttp(cfg) => cfg.path.clone(),
                    _ => None,
                };
                let config = Self {
                    uuid: UuidText::from(c.uuid.clone()),
                    uuid_origin: None,
                    security,
                    transport,
                    encryption: c
                        .encryption
                        .as_deref()
                        .map(normalize_vless_encryption)
                        .transpose()?
                        .flatten(),
                    flow: c.flow.clone().map(TinyText::from),
                    // Clash states mux as a BOOL (`mux: true`); a true row asks
                    // for the default cap.
                    mux: c.mux.map(|on| VlessMux::Limited(if on { 8 } else { 0 })),
                    path,
                    splice: None,
                    remarks: match c.name.as_str() {
                        "" => None,
                        s => Some(TinyText::from(s)),
                    },
                };
                Ok(ParsedProto {
                    endpoints: vec![clash_to_endpoint(&c.server, c.port)],
                    protocol: ProtocolEssentials {
                        proto_kind: ProtocolKind::Vless,
                        config: ProtocolConfig::Vless(config),
                    },
                })
            }
            _ => Err(ParseError::Unknown("expected vless clash proxy".into())),
        }
    }
}

/// Legacy [`ProtoSpec`] bridge — kept so `ProtocolConfig` dispatch (and the
/// other 18 configs) compile unchanged.
///
/// DEGRADED PATH (documented): `try_parse`/`try_from_clash` still work by
/// delegating to the `*_proto` variants and discarding the parsed endpoints;
/// `to_clash`/`reconstruct` return errors because the config no longer stores
/// host/port. Import/export rewires to the `*_proto` variants in T11 (phase D
/// builders take the endpoint separately).
impl ProtoSpec for VlessConfig {
    /// # Errors
    ///
    /// If either the URL is invalid or the external configuration is invalid.
    fn try_parse(raw: &RawUrlX<'_>) -> Result<Self, ParseError> {
        let parsed = Self::try_parse_proto(raw)?;
        match parsed.protocol.config {
            ProtocolConfig::Vless(config) => Ok(config),
            // Parser invariant: a vless URL always yields a VlessConfig.
            _ => Err(ParseError::Unknown(
                "vless URL parsed to a non-vless config".into(),
            )),
        }
    }

    /// # Errors
    ///
    /// Always — host/port are no longer stored on the config; use
    /// [`Self::reconstruct_proto`] with the endpoint.
    fn reconstruct(&self) -> Result<String, ParseError> {
        Err(ParseError::InvalidHost(
            "vless config no longer stores host/port; use VlessConfig::reconstruct_proto(endpoint)"
                .into(),
        ))
    }

    fn schema(&self) -> SchemeX {
        SchemeX::Vless
    }

    /// `None` — the endpoint host moved to [`EndpointEssentials`] (T4).
    fn host(&self) -> Option<&HostSpec> {
        None
    }

    /// `None` — the endpoint port moved to [`EndpointEssentials`] (T4).
    fn port(&self) -> Option<u16> {
        None
    }

    fn remarks(&self) -> Option<&str> {
        self.remarks.as_deref()
    }

    fn transport_type(&self) -> Option<&str> {
        Some(self.transport.type_str())
    }

    fn security(&self) -> Option<&SecurityConfig> {
        Some(&self.security)
    }

    /// # Errors
    ///
    /// If the Clash proxy doesn't match this protocol type.
    fn try_from_clash(proxy: &ClashProxy) -> Result<Self, ParseError> {
        let parsed = Self::try_from_clash_proto(proxy)?;
        match parsed.protocol.config {
            ProtocolConfig::Vless(config) => Ok(config),
            _ => Err(ParseError::Unknown(
                "vless clash proxy parsed to a non-vless config".into(),
            )),
        }
    }

    /// # Errors
    ///
    /// Always — host/port are no longer stored on the config; use
    /// [`Self::to_clash_proto`] with the endpoint.
    fn to_clash(&self) -> Result<ClashProxy, ProtoSpecError> {
        Err(ProtoSpecError::Unsupported(
            "vless config no longer stores host/port; use VlessConfig::to_clash_proto(endpoint)"
                .into(),
        ))
    }
}

/// Per-kind identity tags (see [`super::identity`] for the reserved ranges).
const ID_ENCRYPTION: u8 = 0x50;
/// The mux-request tag. It records the mux REQUEST **with its value** (see
/// `write_identity`): `mux=-1` (`cap:unlimited`) and `mux=8` (`cap:8`) are two
/// rows, and `mux=false` (`cap:0`) is a third, distinct from a row that never
/// said. Only an ABSENT mux writes nothing — see `write_identity` for why
/// collapsing the others would merge rows and leak the refusal onto a plain one.
const ID_MUX: u8 = 0x52;

const ID_FLOW: u8 = 0x51;

impl ProtoIdentity for VlessConfig {
    /// Identity fields: everything that reaches a builder or the native core.
    ///
    /// Excluded on purpose: `remarks` (display), `uuid_origin` (redundant —
    /// the uuid is derived from it deterministically), `path` (a mirror of the
    /// transport's own path, which `write_transport` already covers) and
    /// `splice` (no consumer reads it). Credential: `uuid`.
    fn write_identity(&self, w: &mut IdentityWriter) {
        w.kind("vless");
        super::common::write_security(w, &self.security);
        super::common::write_transport(w, &self.transport);
        w.nonempty_str(ID_ENCRYPTION, self.encryption.as_deref());
        w.nonempty_str(ID_FLOW, self.flow.as_deref());
        // The mux REQUEST — for ANY present state, not only an active one, and
        // with its VALUE. The rule is "rows that export differently must not
        // merge", not "rows that dial alike are one row": `mux=8` and `mux=-1`
        // are two stored configs that both re-import to themselves, and an
        // unusable spelling (`VlessMux::Invalid`) is a third. Collapsing any of
        // them onto a plain row would merge two `Protocol` rows and leave
        // whichever imported first to supply the config for both — and because
        // the refusal verdict reads the STORED field, the `[untestable]` marker
        // would then land on the plain row, which the user never asked to mux.
        // This mirrors the plugin family, which likewise writes its mux value.
        if let Some(mux) = &self.mux {
            w.str(ID_MUX, &mux.identity_token());
        }
        match self.uuid.as_uuid() {
            Some(uuid) => w.cred_bytes("uuid", uuid.as_bytes()),
            None => w.cred("uuid", self.uuid.as_str()),
        }
    }
}

/// Try to recover a valid `XHttp` mode from an unrecognized mode string
/// by matching the longest known valid prefix.
fn recover_xhttp_mode(mode: &str) -> Option<&'static str> {
    const VALID_MODES: &[&str] = &["packet-up", "stream-one", "stream-up", "auto"];
    VALID_MODES
        .iter()
        .find(|&&valid| mode.starts_with(valid))
        .copied()
        .map(|v| v as _)
}

impl InjectToCoreConf for VlessConfig {
    fn inject_to(
        &self,
        core_conf: &mut Value,
        core_type: CoreTarget,
        endpoint: Option<&EndpointEssentials>,
        opts: InjectOptions,
    ) -> Result<(), SupportError> {
        match core_type {
            CoreTarget::Xray => self.inject_xray(core_conf, endpoint, opts),
            CoreTarget::SingBox => self.inject_singbox(core_conf, endpoint, opts),
        }
    }
}

impl VlessConfig {
    /// xray-core outbound for this config. `endpoint` supplies the server
    /// host/port (the outbound always needs it — there is no orphan form);
    /// transport host/authority left unset by the host-free parse mandate is
    /// filled at build time via `TransportConfig::with_host` (never mutating
    /// the stored config). Ported field-by-field from the old xray builder's
    /// `Protocol::Vless` arm.
    fn inject_xray(
        &self,
        core_conf: &mut Value,
        endpoint: Option<&EndpointEssentials>,
        opts: InjectOptions,
    ) -> Result<(), SupportError> {
        let Some(ep) = endpoint else {
            return Err(SupportError::MissingField("server", "vless"));
        };
        // A `reality` security without publicKey/serverName kills the core at
        // startup — refuse to emit such a config (old builder behavior).
        validate_xray_reality(&self.security)?;
        let transport = self
            .transport
            .clone()
            .with_host(Some(ep.host.clone()), None, None);
        // An `http`/`quic` transport would emit a config xray-core refuses to
        // load (a removed feature, not a warning) — refuse the BUILD instead.
        validate_xray_transport(&transport)?;
        let security = security_force_insecure(&self.security, opts.skip_cert_verify);
        let stream = to_xray_stream_settings(&security, &transport);
        let flow = self.flow.as_deref().unwrap_or("");
        *core_conf = json!({
            "tag": "proxy",
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": ep.host,
                    "port": ep.port,
                    "users": [{
                        "id": self.uuid,
                        "encryption": "none",
                        "flow": flow
                    }]
                }]
            },
        });
        if let Some(ss) = stream {
            core_conf["streamSettings"] = ss;
        }
        Ok(())
    }

    /// sing-box outbound for this config, ported field-by-field from the old
    /// builder's `Protocol::Vless` arm (`uuid` + `flow` when non-empty + TLS
    /// via the shared helper) plus the typed `transport` (sing-box
    /// `V2RayTransportOptions`; `kcp`/`xhttp` refuse at build time).
    fn inject_singbox(
        &self,
        core_conf: &mut Value,
        endpoint: Option<&EndpointEssentials>,
        opts: InjectOptions,
    ) -> Result<(), SupportError> {
        let Some(ep) = endpoint else {
            return Err(SupportError::MissingField("server", "vless"));
        };
        // Transport host left unset by the host-free parse mandate is filled
        // at build time (never mutating the stored config) — same rule as the
        // xray arm.
        let transport = self
            .transport
            .clone()
            .with_host(Some(ep.host.clone()), None, None);
        let mut out = json!({
            "tag": "proxy",
            "type": "vless",
            "server": ep.host,
            "server_port": ep.port,
            "uuid": self.uuid,
        });
        if let Some(flow) = self.flow.as_deref().filter(|s| !s.is_empty()) {
            out["flow"] = json!(flow);
        }
        if let Some(tls) = to_singbox_tls(&self.security, ep, opts.skip_cert_verify) {
            out["tls"] = tls;
        }
        if let Some(transport) = to_singbox_transport(&transport)? {
            out["transport"] = transport;
        }
        *core_conf = out;
        Ok(())
    }
}

/// ML-KEM payload-encryption mode (xray `account.XorMode`).
///
/// `native` = direct wire, `xorpub` = the transmitted X25519 public key /
/// ML-KEM ciphertext is XOR-masked with a CTR stream keyed by the server's
/// own key (`XorMode` 1), `random` = additionally the whole post-handshake
/// stream is XOR-masked (`XorMode` 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MlkemMode {
    Native,
    XorPub,
    Random,
}

impl MlkemMode {
    /// The xray `XorMode` integer (0/1/2).
    #[must_use]
    pub const fn xor_mode(self) -> u32 {
        match self {
            Self::Native => 0,
            Self::XorPub => 1,
            Self::Random => 2,
        }
    }
}

/// One decoded server key segment: an X25519 public key (32 bytes) or an
/// ML-KEM-768 encapsulation key (1184 bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MlkemKey {
    X25519([u8; 32]),
    Mlkem(Vec<u8>),
}

impl MlkemKey {
    /// The key's bytes on the wire.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        match self {
            Self::X25519(k) => k,
            Self::Mlkem(k) => k,
        }
    }
}

/// Parsed `mlkem768x25519plus` VLESS account `encryption` value
/// (xray `infra/conf/vless.go` outbound parser → `vless.Account`).
///
/// Wire format:
/// `mlkem768x25519plus.<mode>.<1rtt|0rtt>.<padding-segments...>.<keys...>`
/// — every field dot-separated; padding segments are `<20` chars
/// (`l-g-min` triples), keys are base64url (raw) of 32 bytes (X25519
/// public key) or 1184 bytes (ML-KEM-768 encapsulation key).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MlkemEncryption {
    pub mode: MlkemMode,
    /// xray `account.Seconds`: `1rtt` → 0 (full handshake every dial),
    /// `0rtt` → 1 (ticket-based 0-RTT resume allowed).
    pub seconds: u32,
    /// The padding segments (dot-joined), empty when none.
    pub padding: String,
    /// The remaining key material segments (base64url, dot-joined).
    pub keys: String,
    /// Decoded padding length blocks (`probability-min-max` triples).
    pub padding_lens: Vec<[usize; 3]>,
    /// Decoded padding delay blocks, alternating with `padding_lens`.
    pub padding_gaps: Vec<[usize; 3]>,
    /// Decoded server keys, in link order (the relay chain order).
    pub decoded_keys: Vec<MlkemKey>,
}

/// One `probability-min-max` padding block (xray `[3]int`).
pub type PaddingSpec = [usize; 3];

/// Alternating length and delay blocks, as `(lengths, gaps)`.
pub type ParsedPadding = (Vec<PaddingSpec>, Vec<PaddingSpec>);

/// Parse the padding spec (xray `ParsePadding`): dot-separated
/// `probability-min-max` triples, alternating length and delay blocks starting
/// with a length block.
///
/// The first block requires `probability >= 100` and both bounds `>= 35`; the
/// total maximum padding is 65553.
///
/// Public because the native handshake tests build a config from a padding
/// string without re-encoding a key.
///
/// # Errors
///
/// A non-numeric triple, a missing part, a first block below the bounds, or an
/// over-large total.
pub fn parse_padding_spec(padding: &str) -> Result<ParsedPadding, ParseError> {
    let invalid = |what: &str, detail: &str| {
        ParseError::InvalidConf(
            "mlkem768x25519plus padding".into(),
            format!("{detail}: {what}").into(),
        )
    };
    let mut lens = Vec::new();
    let mut gaps = Vec::new();
    if padding.is_empty() {
        return Ok((lens, gaps));
    }
    let mut max_len = 0usize;
    for (i, segment) in padding.split('.').enumerate() {
        let parts: Vec<&str> = segment.split('-').collect();
        if parts.len() < 3 || parts.iter().any(|part| part.is_empty()) {
            return Err(invalid(segment, "invalid padding segment"));
        }
        let mut y = [0usize; 3];
        for (slot, part) in y.iter_mut().zip(parts) {
            *slot = part
                .parse()
                .map_err(|_| invalid(segment, "non-numeric padding segment"))?;
        }
        if i == 0 && (y[0] < 100 || y[1] < 18 + 17 || y[2] < 18 + 17) {
            return Err(invalid(
                segment,
                "first padding length must not be smaller than 35 and its probability not below 100",
            ));
        }
        if i % 2 == 0 {
            // `saturating_add`, not `+`: each part is a parsed `usize`, and a
            // crafted pair (`usize::MAX` then `1`) would wrap the total below
            // the bound — or panic in an overflow-checked build.
            max_len = max_len.saturating_add(y[1].max(y[2]));
            lens.push(y);
        } else {
            gaps.push(y);
        }
    }
    if max_len > 18 + 65_535 {
        return Err(invalid(
            padding,
            "total padding length must not be larger than 65553",
        ));
    }
    Ok((lens, gaps))
}

/// Parse an mlkem768x25519plus `encryption` value, mirroring xray's
/// outbound parser in `infra/conf/vless.go` exactly.
///
/// Includes the `27 + len(window)` prefix strip (exactly the
/// `mlkem768x25519plus.<mode>.<window>.` prefix: 18 + 1 + 6 + 1 + w + 1)
/// and the `len(segment) + 1` padding accumulation over the segments
/// shorter than 20 chars.
///
/// Returns `Ok(None)` when the value is not an mlkem768x25519plus
/// encryption at all (`""`, `"none"`, any other scheme — those keep the
/// raw-string handling); `Err` when it claims to be one but is malformed.
pub fn parse_mlkem_encryption(value: &str) -> Result<Option<MlkemEncryption>, ParseError> {
    use base64::Engine as _;

    let invalid = |what: &str| {
        ParseError::InvalidConf(
            "mlkem768x25519plus encryption".into(),
            format!("{what}: {value}").into(),
        )
    };
    let s: Vec<&str> = value.split('.').collect();
    if s.len() < 4 || s[0] != "mlkem768x25519plus" {
        return Ok(None);
    }
    let mode = match s[1] {
        "native" => MlkemMode::Native,
        "xorpub" => MlkemMode::XorPub,
        "random" => MlkemMode::Random,
        other => return Err(invalid(other)),
    };
    let seconds = match s[2] {
        "1rtt" => 0,
        "0rtt" => 1,
        other => return Err(invalid(other)),
    };
    // Padding accumulation: every segment shorter than 20 chars counts
    // `len + 1` (itself plus its separating dot); longer segments are key
    // material and must decode to 32 or 1184 bytes (xray checks the decoded
    // length only — a failed decode yields length 0, also rejected).
    let mut padding = 0usize;
    let mut decoded_keys = Vec::new();
    for r in &s[3..] {
        if r.len() < 20 {
            padding += r.len() + 1;
            continue;
        }
        let decoded = base64::prelude::BASE64_URL_SAFE_NO_PAD
            .decode(r)
            .map_err(|_| invalid("invalid base64url key segment"))?;
        match decoded.len() {
            32 => {
                let mut key = [0u8; 32];
                key.copy_from_slice(&decoded);
                decoded_keys.push(MlkemKey::X25519(key));
            }
            1184 => decoded_keys.push(MlkemKey::Mlkem(decoded)),
            _ => return Err(invalid("key segment must be 32 or 1184 bytes")),
        }
    }
    if decoded_keys.is_empty() {
        return Err(invalid("no server keys"));
    }
    // The remainder after the (27 + window) strip carries the padding
    // segments then the keys, still dot-separated.
    let rest = value
        .get(27 + s[2].len()..)
        .ok_or_else(|| invalid("too short"))?;
    let (padding_str, keys) = if padding > 0 {
        let pad = rest
            .get(..padding - 1)
            .ok_or_else(|| invalid("too short"))?;
        let keys = rest.get(padding..).ok_or_else(|| invalid("too short"))?;
        (pad, keys)
    } else {
        ("", rest)
    };
    let (padding_lens, padding_gaps) = parse_padding_spec(padding_str)?;
    Ok(Some(MlkemEncryption {
        mode,
        seconds,
        padding: padding_str.to_string(),
        keys: keys.to_string(),
        padding_lens,
        padding_gaps,
        decoded_keys,
    }))
}

/// Restore what a share-link generator meant, then validate the VLESS
/// `encryption` value.
///
/// Restored to *absent* (the value VLESS actually means by `none`):
/// - `none` and `auto`, ASCII case-insensitive (a `VMess` `scy` leak: `auto`
///   requests no concrete cipher, and VLESS's only concrete non-mlkem answer is
///   `none`);
/// - `none` followed by a garbage suffix (`none=/@Telegram…`, the glued-remark
///   shape), recognised by a suffix starting with `= / @ # ? & ; ,` or
///   whitespace — the same healing class as `recover_transport_type`.
///
/// Anything else must be a fully valid `mlkem768x25519plus` value. Empty,
/// unknown and malformed values are `InvalidConf` (the row is not imported).
///
/// # Errors
///
/// Empty, non-mlkem, or malformed mlkem values.
pub fn normalize_vless_encryption(raw: &str) -> Result<Option<TinyText>, ParseError> {
    let value = raw.trim();
    if value.is_empty() {
        return Err(ParseError::InvalidConf(
            "encryption".into(),
            "<empty>".into(),
        ));
    }
    let lower = value.to_ascii_lowercase();
    if lower == "none" || lower == "auto" {
        return Ok(None);
    }
    if let Some(rest) = lower.strip_prefix("none")
        && (rest.starts_with(['=', '/', '@', '#', '?', '&', ';', ','])
            || rest.starts_with(char::is_whitespace))
    {
        return Ok(None);
    }
    match parse_mlkem_encryption(value)? {
        Some(_) => Ok(Some(TinyText::from(value))),
        None => Err(ParseError::InvalidConf(
            "encryption".into(),
            value.to_string().into(),
        )),
    }
}

impl VlessConfig {
    /// Re-run the encryption rule on a stored/deserialised config.
    ///
    /// The parser already rejects invalid values; this is the backstop for
    /// rows written by an older build or by a direct JSON import. The reason
    /// names the value and is the persisted `[ n-a]` marker text.
    ///
    /// # Errors
    ///
    /// A non-empty `encryption` that is neither a restore case nor valid
    /// mlkem.
    pub fn validate(&self) -> Result<(), SupportError> {
        let Some(value) = self.encryption.as_deref() else {
            return Ok(());
        };
        normalize_vless_encryption(value)
            .map(|_| ())
            .map_err(|error| {
                SupportError::Config(format!(
                    "vless encryption `{value}` is not a VLESS encryption value: {error}"
                ))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::super::{
        CoreTarget, HostKind, ParsedProto, ProtoSpec, ProtocolConfig, ProtocolKind,
    };
    use super::VlessConfig;
    use crate::proto_spec::common::TransportConfig;
    use crate::urlx::{RawUrlX, SchemeX};
    use rstest::rstest;

    const UUID: &str = "6202b230-417c-4d8e-b624-0f71afa9c75d";

    fn parse(url: &str) -> ParsedProto {
        VlessConfig::try_parse_proto(&RawUrlX::from(url))
            .unwrap_or_else(|e| panic!("parse failed for {url}: {e}"))
    }

    fn config(parsed: ParsedProto) -> VlessConfig {
        match parsed.protocol.config {
            ProtocolConfig::Vless(c) => c,
            other => panic!("expected VlessConfig, got {other:?}"),
        }
    }

    /// The identity payload must be endpoint-free: no top-level `host`/`port`
    /// keys in the serialized config.
    fn assert_no_top_level_host_port(cfg: &VlessConfig) {
        let json = serde_json::to_value(cfg).expect("serialize");
        let obj = json.as_object().expect("config is an object");
        assert!(
            !obj.contains_key("host"),
            "config payload must not carry a top-level host key: {json}"
        );
        assert!(
            !obj.contains_key("port"),
            "config payload must not carry a top-level port key: {json}"
        );
    }

    /// Reconstruct round-trip via the endpoint: parse → `reconstruct_proto(endpoint)`
    /// → re-parse must reproduce the same `ParsedProto` (endpoints + config).
    fn assert_reconstruct_roundtrip(url: &str) {
        let parsed = parse(url);
        let endpoint = parsed.endpoints[0].clone();
        let cfg = config(parsed.clone());
        let out = cfg
            .reconstruct_proto(&endpoint)
            .unwrap_or_else(|e| panic!("reconstruct failed for {url}: {e}"));
        let reparsed = parse(&out);
        assert_eq!(parsed, reparsed, "reconstruct round-trip failed for: {url}");
    }

    // ── URL parse: endpoints + config ─────────────────────────────────────

    #[test]
    fn test_vless_basic() {
        let url = format!(
            "vless://{UUID}@159.223.24.65:443?path=/?ed=2560&security=tls&encryption=none&sni=test.ir&type=ws"
        );
        let parsed = parse(&url);
        assert_eq!(parsed.endpoints.len(), 1);
        let ep = &parsed.endpoints[0];
        assert_eq!(ep.host, "159.223.24.65");
        assert_eq!(ep.host_type, HostKind::Ipv4);
        assert_eq!(ep.port, 443);
        assert_eq!(ep.ports, vec![443]);

        assert_eq!(parsed.protocol.proto_kind, ProtocolKind::Vless);
        let cfg = config(parsed);
        assert_eq!(cfg.uuid, UUID);
        assert_eq!(cfg.transport.type_str(), "ws");
        assert_eq!(cfg.security.type_str(), Some("tls"));
        assert_eq!(cfg.security.sni(), Some("test.ir"));
        if let TransportConfig::Ws(ws) = &cfg.transport {
            assert_eq!(ws.path.as_deref(), Some("/?ed=2560"));
        } else {
            panic!("expected ws transport");
        }
        assert_no_top_level_host_port(&cfg);
    }

    #[test]
    fn test_vless_endpoint_host_kinds() {
        let dns = parse("vless://6202b230-417c-4d8e-b624-0f71afa9c75d@example.com:443?type=tcp");
        assert_eq!(dns.endpoints[0].host, "example.com");
        assert_eq!(dns.endpoints[0].host_type, HostKind::Dns);

        let v6 = parse("vless://6202b230-417c-4d8e-b624-0f71afa9c75d@[2001:db8::1]:8443?type=tcp");
        assert_eq!(v6.endpoints[0].host, "2001:db8::1");
        assert_eq!(v6.endpoints[0].host_type, HostKind::Ipv6);
        assert_eq!(v6.endpoints[0].port, 8443);
    }

    #[test]
    fn test_vless_multi_port_endpoint() {
        let parsed = parse(
            "vless://6202b230-417c-4d8e-b624-0f71afa9c75d@example.com:443,8443,9000-9002?type=tcp",
        );
        assert_eq!(parsed.endpoints.len(), 1);
        let ep = &parsed.endpoints[0];
        assert_eq!(ep.port, 443, "primary port first");
        assert_eq!(ep.ports, vec![443, 8443, 9000, 9001, 9002]);
        // The config payload is untouched by the multi-port spec.
        assert_no_top_level_host_port(&config(parsed));
    }

    #[test]
    fn test_vless_reality() {
        let url = format!(
            "vless://{UUID}@159.223.24.65:443?security=reality&encryption=none&type=tcp&flow=xtls-rprx-vision&pbk=abc123"
        );
        let parsed = parse(&url);
        let cfg = config(parsed);
        assert_eq!(cfg.flow.as_deref(), Some("xtls-rprx-vision"));
        if let Some(super::TlsConfig::Reality(ref opts)) = cfg.security.tls {
            assert_eq!(opts.pbk.as_deref(), Some("abc123"));
        } else {
            panic!("expected reality config");
        }
        assert_no_top_level_host_port(&cfg);
    }

    // ── Identity: endpoint-free uid ───────────────────────────────────────

    #[test]
    fn uid_identical_across_servers_different_across_uuids() {
        let url_a = format!(
            "vless://{UUID}@a.example.com:443?path=/?ed=2560&security=tls&encryption=none&sni=test.ir&type=ws"
        );
        let url_b = format!(
            "vless://{UUID}@b.example.com:8443?path=/?ed=2560&security=tls&encryption=none&sni=test.ir&type=ws"
        );
        let url_c =
            "vless://22222222-3333-4444-5555-666666666666@a.example.com:443?path=/?ed=2560&security=tls&encryption=none&sni=test.ir&type=ws"
                .to_string();
        let a = parse(&url_a);
        let b = parse(&url_b);
        let c = parse(&url_c);
        assert_eq!(
            a.uid(),
            b.uid(),
            "same protocol on different servers must dedup to one uid"
        );
        assert_ne!(a.uid(), c.uid(), "different uuid -> different uid");
        assert_ne!(a.sig(), 0);
    }

    #[test]
    fn vless_reality_public_params_are_sig_credentials_are_cred_hash() {
        // REALITY pbk/sid/spx are PUBLIC server parameters: they distinguish
        // servers, so they belong to sig. The uuid is the only credential.
        let url_a = "vless://11111111-2222-3333-4444-555555555555@a.example.com:443?security=reality&pbk=AAAA&sid=1111&spx=%2F&fp=chrome#r";
        let url_b = "vless://11111111-2222-3333-4444-555555555555@a.example.com:443?security=reality&pbk=BBBB&sid=2222&spx=%2F&fp=chrome#r";
        let url_c = "vless://22222222-3333-4444-5555-666666666666@a.example.com:443?security=reality&pbk=AAAA&sid=1111&spx=%2F&fp=chrome#r";
        let a = parse(url_a).identity_once();
        let b = parse(url_b).identity_once();
        let c = parse(url_c).identity_once();
        assert_ne!(a.0, b.0, "pbk/sid are public server params: sig sees them");
        // Same public params, different uuid -> same sig, different cred_hash.
        assert_eq!(a.0, c.0, "same public params -> same sig");
        assert_ne!(a.1, c.1, "different uuid -> different cred_hash");
        assert_ne!(a.2, c.2, "different uuid -> different uid");
        assert_ne!(a.0, 0);
    }

    // ── Reconstruct round-trip via endpoint ───────────────────────────────

    #[test]
    fn reconstruct_roundtrip_via_endpoint() {
        assert_reconstruct_roundtrip(&format!(
            "vless://{UUID}@159.223.24.65:443?path=/?ed=2560&security=tls&encryption=none&sni=test.ir&type=ws"
        ));
        assert_reconstruct_roundtrip(&format!("vless://{UUID}@host:443?type=ws&path=%2F"));
        assert_reconstruct_roundtrip(&format!("vless://{UUID}@host:443"));
        assert_reconstruct_roundtrip(&format!(
            "vless://{UUID}@host.com:443?type=httpupgrade&path=/test&host=myhost.com"
        ));
        assert_reconstruct_roundtrip(&format!(
            "vless://{UUID}@host.com:443?type=xhttp&mode=auto&path=/test&host=myhost.com"
        ));
        assert_reconstruct_roundtrip(&format!(
            "vless://{UUID}@host.com:443?type=grpc&path=svc&security=tls&sni=cdn.example.com"
        ));
        assert_reconstruct_roundtrip(&format!("vless://{UUID}@[2001:db8::1]:443?type=tcp"));
    }

    #[test]
    fn explicit_host_params_survive_roundtrip() {
        for url in [
            format!(
                "vless://{UUID}@example.com:443?security=tls&type=ws&host=cdn.example.com&path=%2Fws#r"
            ),
            format!(
                "vless://{UUID}@example.com:443?security=tls&type=grpc&host=cdn.example.com&path=svc#r"
            ),
            format!(
                "vless://{UUID}@example.com:443?security=tls&type=http&host=cdn.example.com&path=%2Fh#r"
            ),
        ] {
            let parsed = parse(&url);
            let endpoint = parsed.endpoints[0].clone();
            let cfg = config(parsed);
            let out = cfg.reconstruct_proto(&endpoint).expect("reconstruct");
            assert!(
                out.contains("host=cdn.example.com"),
                "roundtrip keeps host for {url}: {out}"
            );
        }
    }

    // ── Clash round-trip via *_proto ──────────────────────────────────────

    #[test]
    fn clash_roundtrip_from_url_via_proto() {
        let url = format!(
            "vless://{UUID}@159.223.24.65:443?path=/?ed=2560&security=tls&encryption=none&sni=test.ir&type=ws"
        );
        let parsed = parse(&url);
        let endpoint = parsed.endpoints[0].clone();
        let cfg = config(parsed);
        let proxy = cfg.to_clash_proto(&endpoint).expect("to clash");
        let reparsed = VlessConfig::try_from_clash_proto(&proxy).expect("clash parse");
        assert_eq!(
            reparsed.endpoints[0], endpoint,
            "endpoint round-trips through clash"
        );
        assert_eq!(
            reparsed.protocol.config,
            ProtocolConfig::Vless(cfg),
            "config round-trips through clash"
        );
    }

    #[test]
    fn clash_proxy_roundtrip_via_proto() {
        use crate::clash::{ClashProxy, ClashVless, ClashWSOpts};

        let proxy = ClashProxy::Vless(ClashVless {
            name: "test".into(),
            server: "159.223.24.65".into(),
            port: 443,
            uuid: UUID.into(),
            udp: None,
            tfo: None,
            network: Some("ws".into()),
            flow: None,
            encryption: None,
            tls: Some(true),
            servername: Some("test.ir".into()),
            skip_cert_verify: None,
            alpn: None,
            reality_opts: None,
            ws_opts: Some(ClashWSOpts {
                path: Some("/ws".into()),
                headers: Some(std::collections::HashMap::from([(
                    "Host".to_string(),
                    "cdn.example.com".to_string(),
                )])),
                ..Default::default()
            }),
            grpc_opts: None,
            xhttp_opts: None,
            mux: None,
        });
        let parsed = VlessConfig::try_from_clash_proto(&proxy).expect("clash parse");
        assert_eq!(parsed.endpoints[0].host, "159.223.24.65");
        assert_eq!(parsed.endpoints[0].host_type, HostKind::Ipv4);
        assert_eq!(parsed.endpoints[0].port, 443);
        let cfg = match &parsed.protocol.config {
            ProtocolConfig::Vless(c) => c,
            other => panic!("expected VlessConfig, got {other:?}"),
        };
        // Explicit Clash ws Host header stays in the config (host-free mandate).
        if let TransportConfig::Ws(ws) = &cfg.transport {
            assert_eq!(ws.host.as_deref(), Some("cdn.example.com"));
            assert_eq!(ws.path.as_deref(), Some("/ws"));
        } else {
            panic!("expected ws transport");
        }
        assert_no_top_level_host_port(cfg);
        let out = cfg.to_clash_proto(&parsed.endpoints[0]).expect("to clash");
        match (out, proxy) {
            (ClashProxy::Vless(out), ClashProxy::Vless(orig)) => assert_eq!(out, orig),
            _ => panic!("expected vless clash proxy"),
        }
    }

    #[test]
    fn clash_roundtrip_via_proto_http_keeps_config_host_free() {
        // Regression (F1): the endpoint host must never leak into the identity
        // config through the clash export/import cycle.
        let url = format!("vless://{UUID}@example.com:443?type=http");
        let parsed = parse(&url);
        let endpoint = parsed.endpoints[0].clone();
        let cfg = config(parsed);
        if let TransportConfig::Http(h) = &cfg.transport {
            assert_eq!(h.host, None, "no explicit host -> config host unset");
        } else {
            panic!("expected http transport");
        }
        let proxy = cfg.to_clash_proto(&endpoint).expect("to clash");
        let reparsed = VlessConfig::try_from_clash_proto(&proxy).expect("clash parse");
        assert_eq!(
            reparsed.endpoints[0], endpoint,
            "endpoint round-trips through clash"
        );
        assert_eq!(
            reparsed.protocol.config,
            ProtocolConfig::Vless(cfg),
            "config must stay endpoint-free through the clash cycle"
        );
    }

    // ── HOST-FREE PARSE MANDATE: no server-address fallback ───────────────

    #[test]
    fn ws_host_param_stored_but_absent_param_stays_unset() {
        // Explicit `host=` is a protocol parameter and IS stored.
        let url = format!(
            "vless://{UUID}@example.com:443?security=tls&type=ws&host=cdn.example.com&path=%2Fws"
        );
        let parsed = parse(&url);
        let cfg = config(parsed);
        if let TransportConfig::Ws(ws) = &cfg.transport {
            assert_eq!(ws.host.as_deref(), Some("cdn.example.com"));
        } else {
            panic!("expected ws transport");
        }

        // Without `host=`, the ws host field must be UNSET — never the server.
        let url = format!("vless://{UUID}@example.com:443?security=tls&type=ws&path=%2Fws");
        let parsed = parse(&url);
        let endpoint = parsed.endpoints[0].clone();
        let cfg = config(parsed);
        if let TransportConfig::Ws(ws) = &cfg.transport {
            assert_eq!(ws.host, None, "ws host must not fall back to the server");
        } else {
            panic!("expected ws transport");
        }
        // Reconstruct must not invent a `host=` param for the absent one.
        let out = cfg.reconstruct_proto(&endpoint).expect("reconstruct");
        assert!(!out.contains("host="), "no host param emitted: {out}");
        assert_no_top_level_host_port(&cfg);
    }

    #[test]
    fn grpc_authority_and_httpupgrade_host_unset_without_param() {
        for url in [
            format!("vless://{UUID}@example.com:443?type=grpc&path=svc"),
            format!("vless://{UUID}@example.com:443?type=httpupgrade&path=%2Fup"),
        ] {
            let parsed = parse(&url);
            let cfg = config(parsed);
            match &cfg.transport {
                TransportConfig::Grpc(g) => {
                    assert_eq!(g.authority, None, "grpc authority must not be the server");
                }
                TransportConfig::HttpUpgrade(c) => {
                    assert_eq!(c.host, None, "httpupgrade host must not be the server");
                }
                other => panic!("unexpected transport for {url}: {other:?}"),
            }
        }
    }

    #[test]
    fn sni_param_stored_but_absent_sni_stays_unset() {
        // Explicit `sni=` is a protocol parameter and IS stored.
        let url =
            format!("vless://{UUID}@example.com:443?security=tls&type=tcp&sni=cdn.example.com");
        let cfg = config(parse(&url));
        assert_eq!(cfg.security.sni(), Some("cdn.example.com"));

        // No `sni=` param: security must not carry the server as sni.
        let url = format!("vless://{UUID}@example.com:443?security=tls&type=tcp");
        let cfg = config(parse(&url));
        assert_eq!(
            cfg.security.sni(),
            None,
            "sni must not fall back to the server"
        );
    }

    // ── Transport edge cases ──────────────────────────────────────────────

    #[test]
    fn test_vless_httpupgrade() {
        let url =
            format!("vless://{UUID}@host.com:443?type=httpupgrade&path=/test&host=myhost.com");
        let parsed = parse(&url);
        let cfg = config(parsed);
        assert_eq!(cfg.transport.type_str(), "httpupgrade");
        assert_reconstruct_roundtrip(&url);
    }

    #[test]
    fn test_vless_xhttp() {
        let url =
            format!("vless://{UUID}@host.com:443?type=xhttp&mode=auto&path=/test&host=myhost.com");
        let parsed = parse(&url);
        let cfg = config(parsed);
        assert_eq!(cfg.transport.type_str(), "xhttp");
        if let TransportConfig::XHttp(x) = &cfg.transport {
            assert_eq!(x.mode.as_deref(), Some("auto"));
            assert_eq!(x.host.as_deref(), Some("myhost.com"));
        } else {
            panic!("expected XHttp transport");
        }
        assert_reconstruct_roundtrip(&url);
    }

    #[test]
    fn test_vless_xhttp_bad_mode() {
        let url = format!("vless://{UUID}@host.com:443?type=xhttp&mode=badmode");
        assert!(VlessConfig::try_parse_proto(&RawUrlX::from(url.as_str())).is_err());
    }

    #[test]
    fn test_vless_xhttp_extra() {
        let url = format!(
            "vless://{UUID}@host.com:443?type=xhttp&mode=auto&path=/test&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%7D"
        );
        let parsed = parse(&url);
        let cfg = config(parsed);
        assert_eq!(cfg.transport.type_str(), "xhttp");
        if let TransportConfig::XHttp(x) = &cfg.transport {
            assert!(x.extra.is_some());
        } else {
            panic!("expected XHttp transport");
        }
        assert_reconstruct_roundtrip(&url);
    }

    // ── Short-string (uuidv5) handling ────────────────────────────────────

    #[test]
    fn test_vless_short_string_creates_uuidv5() {
        let parsed = parse("vless://somechannel@159.223.24.65:443?security=tls&type=tcp");
        let cfg = config(parsed);
        // uuid must be a valid UUID (generated by UUIDv5)
        assert!(
            uuid::Uuid::parse_str(&cfg.uuid).is_ok(),
            "generated uuid must be a valid UUID: {}",
            cfg.uuid
        );
        // uuid_origin must be the original short string
        assert_eq!(
            cfg.uuid_origin.as_deref(),
            Some("somechannel"),
            "uuid_origin should preserve the original short string"
        );
        // Verify the generated UUID matches UUIDv5 from nil namespace
        let expected = uuid::Uuid::new_v5(&uuid::Uuid::nil(), b"somechannel").to_string();
        assert_eq!(
            cfg.uuid, expected,
            "uuid should be UUIDv5(nil, \"somechannel\")"
        );
    }

    #[test]
    fn test_vless_short_string_roundtrip_preserves_origin() {
        let url = "vless://somechannel@159.223.24.65:443?security=tls&type=tcp";
        let parsed = parse(url);
        let endpoint = parsed.endpoints[0].clone();
        let cfg = config(parsed);
        // Reconstruct: the URL should contain the original short string, not the generated UUID
        let reconstructed = cfg.reconstruct_proto(&endpoint).expect("reconstruct");
        assert!(
            reconstructed.contains("somechannel@"),
            "reconstructed URL should contain the original short string: {reconstructed}"
        );
        // Re-parse the reconstructed URL
        let reparsed = parse(&reconstructed);
        assert_eq!(reparsed.endpoints[0], endpoint, "endpoint round-trip");
        let rcfg = config(reparsed);
        // uuid_origin should be preserved through roundtrip
        assert_eq!(
            rcfg.uuid_origin.as_deref(),
            Some("somechannel"),
            "uuid_origin should survive roundtrip"
        );
        assert_eq!(rcfg.uuid, cfg.uuid, "uuid should match");
    }

    #[test]
    fn test_vless_normal_uuid_has_no_uuid_origin() {
        // Standard UUIDs should have uuid_origin = None
        let url = format!("vless://{UUID}@159.223.24.65:443?type=tcp");
        let cfg = config(parse(&url));
        assert!(
            cfg.uuid_origin.is_none(),
            "normal UUID should not set uuid_origin"
        );
        assert_eq!(cfg.uuid, UUID);
    }

    // ── Legacy trait bridge ───────────────────────────────────────────────

    #[test]
    fn legacy_bridge_parse_works_but_reconstruct_to_clash_error() {
        let url = format!("vless://{UUID}@example.com:443?type=tcp");
        // try_parse still extracts the config (endpoints discarded).
        let bridged = VlessConfig::try_parse(&RawUrlX::from(url.as_str())).expect("bridged parse");
        assert_eq!(bridged.schema(), SchemeX::Vless);
        assert_eq!(bridged.uuid, UUID);
        // host/port accessors are gone — the endpoint lives on ParsedProto.
        assert_eq!(bridged.host(), None);
        assert_eq!(bridged.port(), None);
        // Degraded legacy paths error instead of fabricating a host.
        assert!(bridged.reconstruct().is_err());
        assert!(bridged.to_clash().is_err());
    }

    #[test]
    fn legacy_bridge_try_from_clash_extracts_config() {
        use crate::clash::{ClashProxy, ClashVless};

        let proxy = ClashProxy::Vless(ClashVless {
            name: "test".into(),
            server: "example.com".into(),
            port: 443,
            uuid: UUID.into(),
            udp: None,
            tfo: None,
            network: Some("ws".into()),
            flow: None,
            encryption: None,
            tls: Some(true),
            servername: Some("test.ir".into()),
            skip_cert_verify: None,
            alpn: None,
            reality_opts: None,
            ws_opts: None,
            grpc_opts: None,
            xhttp_opts: None,
            mux: None,
        });
        // try_from_clash delegates to try_from_clash_proto and extracts the
        // config (endpoints discarded).
        let bridged = VlessConfig::try_from_clash(&proxy).expect("bridged clash parse");
        assert_eq!(bridged.uuid, UUID);
        assert_eq!(bridged.security.sni(), Some("test.ir"));
        // host/port accessors are gone even via the bridge.
        assert_eq!(bridged.host(), None);
        assert_eq!(bridged.port(), None);
    }

    #[test]
    fn serialized_config_has_no_host_or_port_keys() {
        for url in [
            format!("vless://{UUID}@159.223.24.65:443?type=tcp"),
            format!("vless://{UUID}@example.com:443?type=ws&path=%2F&host=cdn.example.com"),
            format!("vless://{UUID}@example.com:443?type=grpc&path=svc&security=tls&sni=x"),
        ] {
            let cfg = config(parse(&url));
            assert_no_top_level_host_port(&cfg);
        }
    }

    // ── Xray inject_to (Task 14) ──────────────────────────────────────────

    use super::super::{EndpointEssentials, InjectOptions, InjectToCoreConf, SupportError};

    fn vless_ws_tls() -> VlessConfig {
        config(parse(&format!(
            "vless://{UUID}@159.223.24.65:443?path=/?ed=2560&security=tls&encryption=none&sni=test.ir&type=ws"
        )))
    }

    fn endpoint() -> EndpointEssentials {
        EndpointEssentials::new("159.223.24.65", 443)
    }

    #[test]
    fn xray_inject_writes_proxy_outbound() {
        let cfg = vless_ws_tls();
        let mut conf = serde_json::json!({});
        cfg.inject_to(
            &mut conf,
            CoreTarget::Xray,
            Some(&endpoint()),
            InjectOptions::default(),
        )
        .expect("vless inject");
        assert_eq!(conf["tag"], "proxy");
        assert_eq!(conf["protocol"], "vless");
        let users = &conf["settings"]["vnext"][0]["users"][0];
        assert_eq!(users["id"], UUID);
        assert_eq!(users["encryption"], "none");
        assert_eq!(users["flow"], "");
        assert_eq!(conf["settings"]["vnext"][0]["address"], "159.223.24.65");
        assert_eq!(conf["settings"]["vnext"][0]["port"], 443);
        // streamSettings == to_xray_stream_settings output
        let expected = super::super::common::to_xray_stream_settings(
            &cfg.security,
            &cfg.transport
                .clone()
                .with_host(Some("159.223.24.65".into()), None, None),
        )
        .expect("ws+tls stream settings");
        assert_eq!(conf["streamSettings"], expected);
        assert_eq!(conf["streamSettings"]["network"], "ws");
        assert_eq!(conf["streamSettings"]["security"], "tls");
    }

    #[test]
    fn xray_inject_flow_and_host_free_injection() {
        // flow present; ws host unset → filled from endpoint at build time
        let cfg = config(parse(&format!(
            "vless://{UUID}@example.com:8443?security=tls&encryption=none&type=ws&path=%2Fws&flow=xtls-rprx-vision"
        )));
        let mut conf = serde_json::json!({});
        cfg.inject_to(
            &mut conf,
            CoreTarget::Xray,
            Some(&EndpointEssentials::new("example.com", 8443)),
            InjectOptions::default(),
        )
        .expect("vless inject");
        assert_eq!(
            conf["settings"]["vnext"][0]["users"][0]["flow"],
            "xtls-rprx-vision"
        );
        assert_eq!(conf["streamSettings"]["wsSettings"]["host"], "example.com");
    }

    #[test]
    fn xray_inject_skip_cert_verify_forces_allow_insecure() {
        let cfg = config(parse(&format!(
            "vless://{UUID}@example.com:443?security=tls&encryption=none&type=tcp"
        )));
        assert_eq!(cfg.security.insecure(), None);
        let mut conf = serde_json::json!({});
        cfg.inject_to(
            &mut conf,
            CoreTarget::Xray,
            Some(&EndpointEssentials::new("example.com", 443)),
            InjectOptions {
                skip_cert_verify: true,
            },
        )
        .expect("vless inject");
        assert_eq!(conf["streamSettings"]["security"], "tls");
        assert_eq!(conf["streamSettings"]["tlsSettings"]["allowInsecure"], true);
    }

    #[test]
    fn xray_inject_reality_without_public_key_is_rejected() {
        // Restores the T13-flipped reality semantics at the proto level:
        // reality without publicKey/serverName must fail at build time.
        let cfg = config(parse(&format!(
            "vless://{UUID}@example.com:443?security=reality&encryption=none&type=tcp&flow=xtls-rprx-vision"
        )));
        let mut conf = serde_json::json!({});
        let err = cfg
            .inject_to(
                &mut conf,
                CoreTarget::Xray,
                Some(&endpoint()),
                InjectOptions::default(),
            )
            .expect_err("reality without pbk/sni must be rejected");
        assert!(
            err.to_string().contains("reality"),
            "error must mention reality: {err}"
        );
    }

    #[rstest]
    #[case::xray(CoreTarget::Xray)]
    #[case::singbox(CoreTarget::SingBox)]
    fn inject_without_endpoint_is_rejected(#[case] core: CoreTarget) {
        let cfg = vless_ws_tls();
        let mut conf = serde_json::json!({});
        let err = cfg
            .inject_to(&mut conf, core, None, InjectOptions::default())
            .expect_err("orphan vless must be rejected");
        assert!(matches!(err, SupportError::MissingField("server", "vless")));
    }

    #[test]
    fn singbox_inject_writes_proxy_outbound() {
        let cfg = vless_ws_tls();
        let mut conf = serde_json::json!({});
        cfg.inject_to(
            &mut conf,
            CoreTarget::SingBox,
            Some(&endpoint()),
            InjectOptions::default(),
        )
        .expect("vless sing-box inject");
        assert_eq!(conf["tag"], "proxy");
        assert_eq!(conf["type"], "vless");
        assert_eq!(conf["server"], "159.223.24.65");
        assert_eq!(conf["server_port"], 443);
        assert_eq!(conf["uuid"], UUID);
        assert!(conf.get("flow").is_none(), "no flow -> key omitted");
        // tls via the shared helper: sni from the config.
        assert_eq!(conf["tls"]["enabled"], true);
        assert_eq!(conf["tls"]["server_name"], "test.ir");
    }

    #[test]
    fn singbox_inject_flow_and_skip_cert_verify() {
        let cfg = config(parse(&format!(
            "vless://{UUID}@example.com:8443?security=tls&encryption=none&type=tcp&flow=xtls-rprx-vision"
        )));
        let mut conf = serde_json::json!({});
        cfg.inject_to(
            &mut conf,
            CoreTarget::SingBox,
            Some(&EndpointEssentials::new("example.com", 8443)),
            InjectOptions {
                skip_cert_verify: true,
            },
        )
        .expect("vless sing-box inject");
        assert_eq!(conf["flow"], "xtls-rprx-vision");
        // skip_cert_verify forces tls.insecure; server_name falls back to the
        // endpoint host at build time.
        assert_eq!(conf["tls"]["insecure"], true);
        assert_eq!(conf["tls"]["server_name"], "example.com");
    }

    #[test]
    fn singbox_inject_reality_block() {
        let cfg = config(parse(&format!(
            "vless://{UUID}@example.com:443?security=reality&encryption=none&type=tcp&flow=xtls-rprx-vision&pbk=REALITY_PUBLIC_KEY&sid=abc123&fp=chrome&spx=%2Fpath"
        )));
        let mut conf = serde_json::json!({});
        cfg.inject_to(
            &mut conf,
            CoreTarget::SingBox,
            Some(&endpoint()),
            InjectOptions::default(),
        )
        .expect("vless sing-box inject");
        assert_eq!(conf["tls"]["reality"]["enabled"], true);
        assert_eq!(conf["tls"]["reality"]["public_key"], "REALITY_PUBLIC_KEY");
        assert_eq!(conf["tls"]["reality"]["short_id"], "abc123");
        // NO spider_x: sing-box OutboundRealityOptions has no such field.
        assert!(
            conf["tls"]["reality"].get("spider_x").is_none(),
            "spider_x must never be emitted: {conf}"
        );
        assert_eq!(conf["tls"]["utls"]["fingerprint"], "chrome");
    }

    #[test]
    fn singbox_inject_ws_transport_with_endpoint_host() {
        // ws host unset by the host-free parse mandate -> endpoint host fills
        // the sing-box headers.Host at build time (V2RayTransportOptions ws).
        let cfg = config(parse(&format!(
            "vless://{UUID}@example.com:8443?security=tls&encryption=none&type=ws&path=%2Fws"
        )));
        let mut conf = serde_json::json!({});
        cfg.inject_to(
            &mut conf,
            CoreTarget::SingBox,
            Some(&EndpointEssentials::new("example.com", 8443)),
            InjectOptions::default(),
        )
        .expect("vless ws sing-box inject");
        let transport = &conf["transport"];
        assert_eq!(transport["type"], "ws");
        assert_eq!(transport["path"], "/ws");
        assert_eq!(transport["headers"]["Host"], "example.com");
    }

    #[test]
    fn singbox_inject_httpupgrade_transport() {
        let cfg = config(parse(&format!(
            "vless://{UUID}@example.com:443?type=httpupgrade&path=%2Fup&host=cdn.example.com"
        )));
        let mut conf = serde_json::json!({});
        cfg.inject_to(
            &mut conf,
            CoreTarget::SingBox,
            Some(&EndpointEssentials::new("example.com", 443)),
            InjectOptions::default(),
        )
        .expect("vless httpupgrade sing-box inject");
        let transport = &conf["transport"];
        assert_eq!(transport["type"], "httpupgrade");
        assert_eq!(transport["path"], "/up");
        // explicit host param is a protocol parameter (not overwritten by the
        // endpoint host).
        assert_eq!(transport["host"], "cdn.example.com");
    }

    #[test]
    fn singbox_inject_quic_transport() {
        let cfg = config(parse(&format!("vless://{UUID}@example.com:443?type=quic")));
        let mut conf = serde_json::json!({});
        cfg.inject_to(
            &mut conf,
            CoreTarget::SingBox,
            Some(&EndpointEssentials::new("example.com", 443)),
            InjectOptions::default(),
        )
        .expect("vless quic sing-box inject");
        assert_eq!(conf["transport"]["type"], "quic");
    }

    #[test]
    fn singbox_inject_tcp_omits_transport() {
        // Tcp is the sing-box default — no transport key (like the old
        // builder and the v2ray-core "no TCP transport" doc note).
        let cfg = config(parse(&format!(
            "vless://{UUID}@example.com:443?security=tls&encryption=none&type=tcp"
        )));
        let mut conf = serde_json::json!({});
        cfg.inject_to(
            &mut conf,
            CoreTarget::SingBox,
            Some(&EndpointEssentials::new("example.com", 443)),
            InjectOptions::default(),
        )
        .expect("vless tcp sing-box inject");
        assert!(
            conf.get("transport").is_none(),
            "tcp must not emit a transport key: {conf}"
        );
    }

    #[test]
    fn singbox_inject_kcp_is_rejected() {
        // mKCP is not in the vendored sing-box transport set — build-time
        // refusal so the config is never written invalid.
        let cfg = config(parse(&format!(
            "vless://{UUID}@example.com:443?type=kcp&path=seed"
        )));
        let mut conf = serde_json::json!({});
        let err = cfg
            .inject_to(
                &mut conf,
                CoreTarget::SingBox,
                Some(&EndpointEssentials::new("example.com", 443)),
                InjectOptions::default(),
            )
            .expect_err("kcp must be refused by sing-box");
        assert!(
            err.to_string().contains("kcp"),
            "error must mention kcp: {err}"
        );
        assert!(matches!(err, SupportError::Config(_)));
    }

    /// xray-core REMOVED the `http`/`h2` and `quic` transports, and refuses a
    /// config that names them at LOAD time (`PrintRemovedFeatureError` returns
    /// an error, not a warning). Before this, the build happily emitted
    /// `network: "http"` and handed the core a config it would not start — a
    /// failure with nothing to do with the link's quality. The refusal is
    /// what lets the connect path route the link to the native engine (which
    /// serves both) instead.
    #[test]
    fn xray_build_refuses_the_removed_http_and_quic_transports() {
        for (url, named) in [
            (
                format!("vless://{UUID}@example.com:443?type=http&path=/x&security=tls"),
                "http",
            ),
            (
                format!("vless://{UUID}@example.com:443?type=h2&path=/x&security=tls"),
                "http",
            ),
            (
                format!("vless://{UUID}@example.com:443?type=quic&security=tls"),
                "quic",
            ),
        ] {
            let cfg = config(parse(&url));
            let mut conf = serde_json::json!({});
            let err = cfg
                .inject_to(
                    &mut conf,
                    CoreTarget::Xray,
                    Some(&EndpointEssentials::new("example.com", 443)),
                    InjectOptions::default(),
                )
                .expect_err("xray must refuse a transport it removed");
            assert!(matches!(err, SupportError::Config(_)), "{url}: {err:?}");
            assert!(
                err.to_string().contains(named),
                "the reason must name the transport: {err}"
            );
            // And nothing was written: a half-built config must not survive.
            assert_eq!(conf, serde_json::json!({}), "{url} left a partial config");
        }
    }

    /// The same transports stay BUILDABLE for sing-box, which still implements
    /// both — so the refusal is scoped to the core that removed them, not to
    /// the transport.
    #[test]
    fn the_removed_transports_are_still_buildable_for_singbox() {
        let cfg = config(parse(&format!(
            "vless://{UUID}@example.com:443?type=http&path=/x&security=tls"
        )));
        let mut conf = serde_json::json!({});
        cfg.inject_to(
            &mut conf,
            CoreTarget::SingBox,
            Some(&EndpointEssentials::new("example.com", 443)),
            InjectOptions::default(),
        )
        .expect("sing-box still implements the http transport");
    }

    #[test]
    fn singbox_inject_xhttp_is_rejected() {
        // XHTTP is not in the vendored sing-box transport set — build-time
        // refusal.
        let cfg = config(parse(&format!(
            "vless://{UUID}@example.com:443?type=xhttp&path=%2Fs"
        )));
        let mut conf = serde_json::json!({});
        let err = cfg
            .inject_to(
                &mut conf,
                CoreTarget::SingBox,
                Some(&EndpointEssentials::new("example.com", 443)),
                InjectOptions::default(),
            )
            .expect_err("xhttp must be refused by sing-box");
        assert!(
            err.to_string().contains("xhttp"),
            "error must mention xhttp: {err}"
        );
        assert!(matches!(err, SupportError::Config(_)));
    }

    // ── mlkem768x25519plus encryption parser (xray infra/conf/vless.go) ──

    use super::MlkemMode;
    use super::parse_mlkem_encryption;
    use base64::Engine as _;

    /// The documented example from the xray VLESS outbound docs
    /// (`mlkem768x25519plus.native.0rtt.<padding>.<32-byte key>`).
    const DOC_EXAMPLE: &str = "mlkem768x25519plus.native.0rtt.100-111-1111.75-0-111.50-0-3333.ptjHQxBQxTJ9MWr2cd5qWIflBSACHOevTauCQwa_71U";

    fn key32() -> String {
        base64::prelude::BASE64_URL_SAFE_NO_PAD.encode([7u8; 32])
    }

    fn key1184() -> String {
        base64::prelude::BASE64_URL_SAFE_NO_PAD.encode([9u8; 1184])
    }

    /// A canonical `xtls-rprx-vision` prefix carrying repeated `-udp443`
    /// suffixes is feed junk (mihomo truncates the value to 16 bytes and
    /// compares, so the repetition describes no wire) — collapsed at parse, so
    /// the row stays dialable instead of being refused by `capability`.
    #[rstest]
    #[case::vision("xtls-rprx-vision", Some("xtls-rprx-vision"))]
    #[case::vision_udp443("xtls-rprx-vision-udp443", Some("xtls-rprx-vision-udp443"))]
    #[case::doubled("xtls-rprx-vision-udp443-udp443", Some("xtls-rprx-vision-udp443"))]
    #[case::tripled(
        "xtls-rprx-vision-udp443-udp443-udp443",
        Some("xtls-rprx-vision-udp443")
    )]
    #[case::prefix_case_is_kept("XTLS-RPRX-VISION", Some("XTLS-RPRX-VISION"))]
    #[case::direct_is_untouched("xtls-rprx-direct", Some("xtls-rprx-direct"))]
    #[case::direct_udp443_is_untouched("xtls-rprx-direct-udp443", Some("xtls-rprx-direct-udp443"))]
    #[case::truncated_is_untouched("xtls-rprx-visi", Some("xtls-rprx-visi"))]
    #[case::trailing_junk_is_untouched(
        "xtls-rprx-vision-udp443-x",
        Some("xtls-rprx-vision-udp443-x")
    )]
    #[case::none_alias("none", None)]
    #[case::empty("", None)]
    fn normalize_flow_collapses_repeated_udp443(#[case] raw: &str, #[case] want: Option<&str>) {
        let got = super::normalize_flow(raw);
        assert_eq!(got.as_deref(), want, "{raw}");
    }

    #[test]
    fn mlkem_parses_documented_example() {
        let parsed = parse_mlkem_encryption(DOC_EXAMPLE)
            .expect("parses")
            .expect("is mlkem");
        assert_eq!(parsed.mode, MlkemMode::Native);
        assert_eq!(parsed.seconds, 1); // 0rtt → Seconds = 1
        assert_eq!(parsed.padding, "100-111-1111.75-0-111.50-0-3333");
        assert_eq!(parsed.keys, "ptjHQxBQxTJ9MWr2cd5qWIflBSACHOevTauCQwa_71U");
    }

    #[test]
    fn mlkem_modes_and_windows() {
        for (mode_str, mode, window, seconds) in [
            ("native", MlkemMode::Native, "1rtt", 0),
            ("xorpub", MlkemMode::XorPub, "0rtt", 1),
            ("random", MlkemMode::Random, "1rtt", 0),
        ] {
            let value = format!("mlkem768x25519plus.{mode_str}.{window}.{}", key32());
            let parsed = parse_mlkem_encryption(&value)
                .expect("parses")
                .expect("is mlkem");
            assert_eq!(parsed.mode, mode);
            assert_eq!(parsed.seconds, seconds);
            assert_eq!(parsed.padding, "");
            assert_eq!(parsed.keys, key32());
        }
    }

    #[test]
    fn mlkem_multiple_keys_32_and_1184() {
        let keys = format!("{}.{}.{}", key32(), key1184(), key32());
        let value = format!("mlkem768x25519plus.random.1rtt.{keys}");
        let parsed = parse_mlkem_encryption(&value)
            .expect("parses")
            .expect("is mlkem");
        assert_eq!(parsed.keys, keys);
    }

    #[test]
    fn mlkem_padding_split_boundaries() {
        // Two padding segments then a key: the padding slice is the joined
        // segments without the trailing dot; keys start right after it.
        let value = format!(
            "mlkem768x25519plus.native.1rtt.100-111-1111.75-0-111.{}",
            key32()
        );
        let parsed = parse_mlkem_encryption(&value)
            .expect("parses")
            .expect("is mlkem");
        assert_eq!(parsed.padding, "100-111-1111.75-0-111");
        assert_eq!(parsed.keys, key32());
    }

    #[test]
    fn mlkem_non_mlkem_values_are_none() {
        for value in ["", "none", "auto", "mlkem768x25519plus.native.1rtt"] {
            let parsed = parse_mlkem_encryption(value).expect("no error");
            assert!(parsed.is_none(), "not an mlkem value: {value}");
        }
    }

    #[test]
    fn mlkem_rejects_bad_mode_and_window() {
        assert!(
            parse_mlkem_encryption(&format!("mlkem768x25519plus.xor.1rtt.{}", key32())).is_err()
        );
        assert!(
            parse_mlkem_encryption(&format!("mlkem768x25519plus.native.0-100s.{}", key32()))
                .is_err()
        );
        assert!(
            parse_mlkem_encryption(&format!("mlkem768x25519plus.native.rtts.{}", key32())).is_err()
        );
    }

    #[test]
    fn mlkem_rejects_bad_key_segments() {
        // A ≥20-char segment that does not decode to 32 or 1184 bytes.
        let short_key = base64::prelude::BASE64_URL_SAFE_NO_PAD.encode([1u8; 16]);
        assert!(
            parse_mlkem_encryption(&format!("mlkem768x25519plus.native.1rtt.{short_key}")).is_err()
        );
        // Invalid base64url characters in a long segment.
        assert!(
            parse_mlkem_encryption("mlkem768x25519plus.native.1rtt.!!!!invalid-base64-segment!!!")
                .is_err()
        );
    }

    #[test]
    fn vless_encryption_restores_and_rejects() {
        for enc in ["none", "auto", "AUTO", "none=/@Telegram-|-@x"] {
            let url = format!("vless://{UUID}@h.example:443?security=tls&encryption={enc}");
            let cfg = config(parse(&url));
            assert_eq!(cfg.encryption, None, "`{enc}` must restore to none");
        }

        let key = base64::prelude::BASE64_URL_SAFE_NO_PAD.encode([7u8; 32]);
        let mlkem = format!("mlkem768x25519plus.native.1rtt.{key}");
        let url = format!("vless://{UUID}@h.example:443?security=tls&encryption={mlkem}");
        let cfg = config(parse(&url));
        assert_eq!(cfg.encryption.as_deref(), Some(mlkem.as_str()));

        for bad in ["aes-128-gcm", "nonefoo", ""] {
            let url = format!("vless://{UUID}@h.example:443?security=tls&encryption={bad}");
            assert!(
                VlessConfig::try_parse_proto(&RawUrlX::from(url.as_str())).is_err(),
                "`{bad}` must be rejected"
            );
        }
    }

    #[test]
    fn clash_vless_encryption_uses_the_same_normaliser() {
        use crate::clash::ClashProxy;
        let proxy = |enc: &str| -> ClashProxy {
            serde_json::from_value(serde_json::json!({
                "type": "vless",
                "name": "t",
                "server": "h.example",
                "port": 443,
                "uuid": UUID,
                "encryption": enc,
            }))
            .expect("clash proxy")
        };
        for enc in ["none", "auto"] {
            let parsed = VlessConfig::try_from_clash_proto(&proxy(enc)).expect("clash parse");
            let ProtocolConfig::Vless(cfg) = parsed.protocol.config else {
                panic!("expected vless");
            };
            assert_eq!(cfg.encryption, None, "`{enc}` must restore through Clash");
        }
        assert!(VlessConfig::try_from_clash_proto(&proxy("aes-128-gcm")).is_err());
    }

    #[test]
    fn validate_names_the_bad_value() {
        use crate::urlx::TinyText;
        let mut cfg = config(parse(&format!("vless://{UUID}@h.example:443?security=tls")));
        cfg.encryption = Some(TinyText::from("aes-128-gcm"));
        let reason = cfg.validate().expect_err("bad value").to_string();
        assert!(
            reason.contains("aes-128-gcm"),
            "reason names the value: {reason}"
        );

        for ok in ["none", "auto", "AUTO"] {
            cfg.encryption = Some(TinyText::from(ok));
            assert!(cfg.validate().is_ok(), "`{ok}` is valid");
        }
    }

    #[test]
    fn mlkem_rejects_padding_violating_xray_rules() {
        // Every segment here is shorter than 20 chars, so the parser treats it
        // as a padding block; the codec rules the parser must enforce are the
        // first block `prob >= 100 && min >= 35`, numeric triples, and a total
        // max padding of 65553.
        for pad in [
            "1-2-3",
            "100-20-40",
            "100-40-20",
            "a-b-c",
            "100-70000-70000",
        ] {
            let value = format!("mlkem768x25519plus.native.1rtt.{pad}.{}", key32());
            assert!(
                parse_mlkem_encryption(&value).is_err(),
                "padding block `{pad}` must be rejected"
            );
        }
    }

    #[test]
    fn mlkem_padding_sum_cannot_wrap() {
        use super::parse_padding_spec;
        // Two length blocks whose max values overflow a `usize` if summed
        // naively: the wrap would land below the 65553 bound and accept the
        // spec (then the handshake would allocate from a wrapped total).
        let huge = "100-18446744073709551615-18446744073709551615.0-0-1.100-1-1";
        assert!(parse_padding_spec(huge).is_err());
    }

    #[test]
    fn mlkem_too_short_value_errors_without_panicking() {
        // Shorter than the 27+len(window) strip: an error, not a panic
        // (upstream Go would panic on the slice).
        assert!(parse_mlkem_encryption("mlkem768x25519plus.native.1rtt.a.b").is_err());
    }
}

#[cfg(test)]
mod mux_tests {
    use super::*;

    fn mux_of(url: &str) -> Option<VlessMux> {
        let parsed = VlessConfig::try_parse_proto(&RawUrlX::from(url)).expect("vless parses");
        let ProtocolConfig::Vless(cfg) = parsed.protocol.config else {
            panic!("expected a vless config");
        };
        cfg.mux
    }

    const BASE: &str =
        "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?type=ws&security=tls";

    /// The spellings the captured feeds carry, each with the cap it must resolve
    /// to. `m1n1-5ub-13:5855` / `-15:6208` (`mux=8`), `-14:946` / `-18:7707`
    /// (`mux=true&muxConcurrency=8`), `-18:7717` (lowercase `muxconcurrency`), and the
    /// `-1` case spec row 28 names.
    #[test]
    fn the_feed_mux_spellings_resolve_to_the_right_cap() {
        assert_eq!(mux_of(&format!("{BASE}&mux=8")), Some(VlessMux::Limited(8)));
        assert_eq!(
            mux_of(&format!("{BASE}&mux=true")),
            Some(VlessMux::Limited(8))
        );
        assert_eq!(
            mux_of(&format!("{BASE}&mux=true&muxConcurrency=8")),
            Some(VlessMux::Limited(8))
        );
        assert_eq!(
            mux_of(&format!("{BASE}&mux=true&muxconcurrency=8")),
            Some(VlessMux::Limited(8))
        );
        // Unlimited is ACTIVE, and a `u32` could not have held it.
        assert_eq!(
            mux_of(&format!("{BASE}&mux=true&muxConcurrency=-1")),
            Some(VlessMux::Unlimited)
        );
        assert!(VlessMux::Unlimited.is_active());
        // An explicit "no" is a request that is NOT active — and it is still a
        // request, so it must not be the same row as one that never said.
        assert_eq!(
            mux_of(&format!("{BASE}&mux=false")),
            Some(VlessMux::Limited(0))
        );
        assert!(!VlessMux::Limited(0).is_active());
        // Absent: no mux at all.
        assert_eq!(mux_of(BASE), None);
        // A cap alone is not a request — `muxConcurrency` only caps one.
        assert_eq!(mux_of(&format!("{BASE}&muxConcurrency=8")), None);
    }

    /// `muxtype=smux` (corpus `-6:277`, `-15:6680`, `-33:5087`) is a DIFFERENT
    /// multiplexer, and an unusable `mux` value is equally unusable. Both are
    /// **stored verbatim and refused at connect** — never dropped to "absent":
    /// storing absent would dial without frames AND hash identically to a plain
    /// non-mux row, merging two rows into one `Protocol`, which is the collision
    /// decision 11 exists to prevent. The refusal itself lives in `capability`
    /// (`vless_reason`), so the row keeps the `[untestable]` marker and stays
    /// purge-safe — a parse error would drop it from the feed before it could
    /// ever be named.
    #[test]
    fn an_unusable_mux_spelling_is_stored_not_dropped() {
        // A named multiplexer is a real request now (spec 2026-11-17 D5): the
        // wire is stored and the cap follows `mux`, defaulting to 8.
        let named = mux_of(&format!("{BASE}&muxtype=smux")).expect("stored");
        assert_eq!(
            named,
            VlessMux::Named {
                wire: MuxWire::Smux,
                cap: 8
            }
        );
        assert!(named.is_active(), "a named multiplexer requests mux");
        assert_eq!(named.as_key(), "mux");

        let capped = mux_of(&format!("{BASE}&muxtype=yamux&mux=4")).expect("stored");
        assert_eq!(
            capped,
            VlessMux::Named {
                wire: MuxWire::Yamux,
                cap: 4
            }
        );

        // An UNKNOWN wire is still preserved as an unusable spelling.
        let unknown = mux_of(&format!("{BASE}&muxtype=quantum")).expect("stored");
        assert_eq!(
            unknown,
            VlessMux::Invalid {
                key: "muxtype".into(),
                value: "quantum".into()
            }
        );
        assert!(!unknown.is_active());

        // An unusable VALUE is equally unusable, and equally preserved.
        let unusable = mux_of(&format!("{BASE}&mux=many")).expect("stored");
        assert_eq!(
            unusable,
            VlessMux::Invalid {
                key: "mux".into(),
                value: "many".into()
            }
        );
        assert!(!unusable.is_active());
        assert_eq!(unusable.as_key(), "mux");

        // Neither may collapse onto a row that never mentioned mux: storing
        // "absent" would dial without frames AND hash identically, merging two
        // rows into one `Protocol`.
        assert_ne!(mux_of(BASE), Some(unusable));
        assert_ne!(mux_of(BASE), Some(named));
    }

    /// Identity records the mux REQUEST's presence, not its magnitude: `mux=-1`
    /// and `mux=8` are both "multiplexes", and neither may collapse onto a row
    /// that never mentioned mux.
    #[test]
    fn identity_distinguishes_mux_presence_from_absence() {
        let uid = |opts: &str| {
            let url = format!("{BASE}{opts}");
            let parsed =
                VlessConfig::try_parse_proto(&RawUrlX::from(url.as_str())).expect("vless parses");
            parsed.identity_once().2
        };
        let absent = uid("");
        assert_ne!(
            uid("&mux=8"),
            absent,
            "a mux row is not the same row as a non-mux one"
        );
        // The cap IS identity. It is stored configuration, it is exported, and it
        // re-imports to itself — collapsing `unlimited` into `cap:8` would merge
        // two rows whose stored configs differ, leaving whichever imported first
        // to supply the config for both (decision 11(d)'s collision). "Same way
        // configured servers" means the stored shape, not just the wire's framing.
        assert_ne!(
            uid("&mux=true&muxConcurrency=-1"),
            uid("&mux=8"),
            "an unlimited cap and a bounded one are two stored rows"
        );
        // An explicit "no" is a stated request about how the row dials, so it is a
        // distinct row from one that never said — exactly as the plugin family's
        // `MuxSetting::Off` is distinct from absent (spec §5.2 item 9).
        assert_ne!(
            uid("&mux=false"),
            absent,
            "an explicit 'no' behaves as no mux"
        );
    }

    fn clash_vless(mux: Option<bool>) -> crate::clash::ClashProxy {
        crate::clash::ClashProxy::Vless(crate::clash::ClashVless {
            name: String::new(),
            server: "1.2.3.4".into(),
            port: 443,
            uuid: "11111111-2222-3333-4444-555555555555".into(),
            udp: None,
            tfo: None,
            network: None,
            flow: None,
            encryption: None,
            tls: None,
            servername: None,
            skip_cert_verify: None,
            alpn: None,
            reality_opts: None,
            ws_opts: None,
            grpc_opts: None,
            xhttp_opts: None,
            mux,
        })
    }

    /// The export fixed point for a mux row: a re-imported URL must be the same
    /// row, so the request survives `reconstruct_proto` — including the
    /// *unlimited* cap, which a naive `mux=8` would flatten, and the
    /// `muxtype=smux` spelling, which must come back under its own key.
    #[test]
    fn a_mux_row_survives_export_and_reimport() {
        for opts in [
            "&mux=8",
            "&mux=true&muxConcurrency=-1",
            "&mux=false",
            "&muxtype=smux",
        ] {
            let url = format!("{BASE}{opts}");
            let first = VlessConfig::try_parse_proto(&RawUrlX::from(url.as_str())).expect("parse");
            let ProtocolConfig::Vless(cfg) = first.protocol.config.clone() else {
                panic!("expected vless");
            };
            let exported = cfg
                .reconstruct_proto(&first.endpoints[0])
                .expect("reconstruct");
            let second =
                VlessConfig::try_parse_proto(&RawUrlX::from(exported.as_str())).expect("reparse");
            assert_eq!(
                first.identity_once(),
                second.identity_once(),
                "{opts} → {exported} must re-import as the SAME row"
            );
        }
    }

    /// row, so the request survives `reconstruct_proto` — including the
    /// *unlimited* cap, which a naive `mux=8` would flatten, and the
    /// `muxtype=smux` spelling, which must come back under its OWN key. That
    /// second half is what §3.1 rule 2 is about: exporting it as `mux=smux`
    /// would re-import as a different stored state — a different uid — so the
    /// exported row would duplicate instead of matching.
    ///
    /// Row 31's CLASH leg, which had no test at all: the form leg was covered
    /// and the Clash arm was implemented, but nothing asserted the bool → stored
    /// cap mapping, so a swapped `Limited(0)`/`Limited(8)` would have been
    /// invisible.
    #[test]
    fn a_clash_mux_bool_maps_to_the_stated_cap_in_both_directions() {
        for (clash_mux, expected) in [
            (Some(true), VlessMux::Limited(8)),
            (Some(false), VlessMux::Limited(0)),
        ] {
            let proxy = clash_vless(clash_mux);
            let round = VlessConfig::try_from_clash_proto(&proxy).expect("clash → config");
            let ProtocolConfig::Vless(parsed) = round.protocol.config else {
                panic!("expected vless");
            };
            assert_eq!(
                parsed.mux,
                Some(expected.clone()),
                "clash `mux: {clash_mux:?}` stores `{expected:?}`"
            );

            // …and back out. `Limited(0)` is inactive, so it exports as `false`;
            // an active cap exports as `true` (the documented lossiness: a bool
            // cannot carry `-1` or any cap other than the default).
            let exported = parsed
                .to_clash_proto(&EndpointEssentials::new("1.2.3.4", 443))
                .expect("config → clash");
            let crate::clash::ClashProxy::Vless(back) = exported else {
                panic!("expected a vless clash proxy");
            };
            assert_eq!(
                back.mux, clash_mux,
                "`{expected:?}` exports as `mux: {clash_mux:?}`"
            );
        }
    }

    /// The absent case, which must NOT become a stated "no".
    #[test]
    fn a_clash_row_without_mux_stores_absent() {
        let round = VlessConfig::try_from_clash_proto(&clash_vless(None)).expect("clash → config");
        let ProtocolConfig::Vless(parsed) = round.protocol.config else {
            panic!("expected vless");
        };
        assert_eq!(
            parsed.mux, None,
            "a Clash row that never mentions mux stores NO mux, not a stated \"no\""
        );
        assert_eq!(
            match parsed
                .to_clash_proto(&EndpointEssentials::new("1.2.3.4", 443))
                .expect("export")
            {
                crate::clash::ClashProxy::Vless(p) => p.mux,
                _ => panic!("expected a vless clash proxy"),
            },
            None,
            "and exports back as absent"
        );
    }

    #[test]
    fn an_unusable_mux_spelling_round_trips_under_its_own_key() {
        let url = format!("{BASE}&muxtype=smux");
        let first = VlessConfig::try_parse_proto(&RawUrlX::from(url.as_str())).expect("parse");
        let ProtocolConfig::Vless(cfg) = first.protocol.config.clone() else {
            panic!("expected vless");
        };
        let exported = cfg
            .reconstruct_proto(&first.endpoints[0])
            .expect("reconstruct");
        assert!(
            exported.contains("muxtype=smux"),
            "the export kept the key the row arrived with, got {exported}"
        );
        let second =
            VlessConfig::try_parse_proto(&RawUrlX::from(exported.as_str())).expect("reparse");
        assert_eq!(
            first.identity_once(),
            second.identity_once(),
            "a muxtype=smux row must re-import as the SAME row, not a duplicate"
        );
    }

    /// Vision × mux is refused by name. Xray's vless inbound rejects a vision
    /// account that receives a *plain* mux request (`isMuxAndNotXUDP`,
    /// `thirdparty/Xray-core/proxy/vless/inbound/inbound.go:180-184`, used in the
    /// flow branch at `:593`), and its XRV outbound turns vision UDP into
    /// `command=Mux` with port **666** (`outbound.go:315-319`) — i.e. mux under
    /// vision is XUDP-only, a shape we do not implement. Checked every corpus row
    /// the spec cites for the mux spellings (`13:5855`, `15:6208`, `14:946`,
    /// `18:7707`, `18:7717`, `6:277`, `15:6680`, `33:5087`): **none carries a
    /// vision flow alongside a mux request**, so this combination is synthetic —
    /// the test below constructs it deliberately rather than quoting a feed row.
    ///
    /// Vision × mux is **stored**, not parse-refused, and
    /// `capability::vless_reason` refuses it by name. The two-layer rule (§3)
    /// exists so an unusable combination stays importable, exportable and
    /// `[untestable]` — a parse error would drop the row from the feed before
    /// `capability` could ever name it, which is the fate the neighbouring
    /// unusable `muxtype`/`mux` spellings were deliberately spared.
    #[test]
    fn vision_with_mux_stores_both_so_capability_can_name_it() {
        let url = concat!(
            "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?type=tcp&security=reality",
            "&pbk=AAAA&sid=1111&spx=%2F&fp=chrome&flow=xtls-rprx-vision&mux=8"
        );
        let parsed = VlessConfig::try_parse_proto(&RawUrlX::from(url))
            .expect("the combination imports so the verdict can name it");
        let ProtocolConfig::Vless(cfg) = parsed.protocol.config else {
            panic!("expected vless");
        };
        assert!(
            cfg.flow
                .as_deref()
                .is_some_and(|f| f.contains("xtls-rprx-vision")),
            "the vision flow is retained"
        );
        assert!(
            cfg.mux.as_ref().is_some_and(VlessMux::is_active),
            "the mux request is retained, so capability sees the pair"
        );
    }
}
