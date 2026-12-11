//! Parse boundary types.
//!
//! Parsing produces a [`ParsedProto`]: 0..N [`EndpointEssentials`] plus one
//! [`ProtocolEssentials`]. Identity (`sig`/`cred_hash`/`uid`) is computed over
//! the serialized protocol payload only — endpoints (host/port) never
//! influence a profile's uid, so the same protocol pointed at different
//! servers dedups to one identity.
//!
//! Later tasks (T4/T5) rework every protocol parser to produce this shape; the
//! db crate (phase B) stores these types.

use super::ProtoIdentity;
use super::identity::{IdentityWriter, tag};
use crate::proto_spec::{ProtocolConfig, ProtocolKind};
use serde::{Deserialize, Serialize};

/// Endpoint host kind. Plain enum (this crate); the db crate has its own
/// `toasty::Embed` copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostKind {
    Ipv4,
    Ipv6,
    Dns,
    Undefined,
}

/// Server endpoint, normalized for the parse boundary: host + port(s) only.
///
/// Never participates in identity hashing — only [`ProtocolEssentials`] does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointEssentials {
    pub host: String,
    pub host_type: HostKind,
    pub port: u16,       // primary port
    pub ports: Vec<u16>, // full port spec; empty when single-port
}

impl EndpointEssentials {
    /// Create a single-port endpoint. `ports` is seeded with `vec![port]`
    /// unless later overridden by a multi-port parse.
    #[must_use]
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            host_type: HostKind::Undefined,
            port,
            ports: vec![port],
        }
    }
}

/// The parse-boundary protocol identity: kind, config shape, core, and the
/// exact serializable protocol definition (sans host/port).
///
/// `config` is the identity-hashed payload — `sig`/`cred_hash`/`uid` hash its
/// canonical serialized form — so it MUST NOT carry endpoint-derived values
/// (host/port). The host-free parse mandate (T4/T5) enforces this: parsers
/// never call `TransportConfig::with_host`, so the ws/http/grpc host fields
/// and `SecurityConfig::sni` hold only explicit protocol parameters. The db
/// crate's cached transport/security columns are derived from `config` at
/// write time via config accessors, not stored here.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub struct ProtocolEssentials {
    pub proto_kind: ProtocolKind,
    /// The exact serializable protocol definition (config struct sans
    /// host/port). This is the identity-hashed payload.
    pub config: ProtocolConfig,
}

/// The parse boundary: 0..N endpoints (may be empty for encrypted configs) +
/// exactly one [`ProtocolEssentials`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub struct ParsedProto {
    pub endpoints: Vec<EndpointEssentials>,
    pub protocol: ProtocolEssentials,
}

impl ProtocolEssentials {
    /// Write the parse-boundary discriminators, then delegate to the typed
    /// config's per-kind writer.
    ///
    /// `proto_kind` is load-bearing beyond the config enum: `Redirect`, `TProxy`
    /// and `Mixed` share one `PlaceholderConfig` type, so the variant is only
    /// distinguishable here. The core choice is NOT part of the identity
    /// (`IDENTITY_VERSION` 4): the client is native-only and a profile no longer
    /// stores who used to dial it.
    /// `config_type` (`ShareUrl` vs `Form`) was dropped (db-rewamp D9): the
    /// origin of a config does not change what it is.
    pub(crate) fn write_identity(&self, w: &mut IdentityWriter) {
        w.str(tag::PROTO_KIND, self.proto_kind.as_str());
        self.config.write_identity(w);
    }
}

/// Reinterpret a 64-bit hash as `i64` (`from_le_bytes`, never clamping — a
/// clamp would collide every hash above `i64::MAX`).
const fn as_i64(v: u64) -> i64 {
    i64::from_le_bytes(v.to_le_bytes())
}

impl ParsedProto {
    /// `sig`, `cred_hash` and `uid` from ONE per-kind binary traversal.
    ///
    /// The identity is computed over the typed [`ProtocolConfig`] fields, never
    /// over serialized JSON: no `Value` tree, no intermediate `Vec<u8>`, no
    /// per-call serialization. `sig` hashes non-credential fields only,
    /// `cred_hash` is 0 when there are no credentials (and then `uid == sig`).
    #[must_use]
    pub fn identity_once(&self) -> (i64, i64, i64) {
        let mut w = IdentityWriter::new();
        self.protocol.write_identity(&mut w);
        let id = w.finish();
        (as_i64(id.sig), as_i64(id.cred_hash), as_i64(id.uid))
    }

    /// Deterministic signature over the non-credential protocol fields: two
    /// configs differing only in credentials share a `sig`.
    #[must_use]
    pub fn sig(&self) -> i64 {
        self.identity_once().0
    }

    /// Credential-only hash; 0 when the config carries no credentials.
    #[must_use]
    pub fn cred_hash(&self) -> i64 {
        self.identity_once().1
    }

    /// `sig ^ cred_hash`, never zero.
    #[must_use]
    pub fn uid(&self) -> i64 {
        self.identity_once().2
    }

    /// The first endpoint, if any.
    #[must_use]
    pub fn first_endpoint(&self) -> Option<&EndpointEssentials> {
        self.endpoints.first()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto_spec::PlaceholderConfig;
    use crate::proto_spec::ProtoSpec;
    use crate::proto_spec::common::{TransportConfig, WebSocketConfig};
    use crate::urlx::RawUrlX;

    const VLESS_WS_URL: &str = "vless://6202b230-417c-4d8e-b624-0f71afa9c75d@159.223.24.65:443?path=/?ed=2560&security=tls&encryption=none&sni=test.ir&type=ws";
    const SS_URL: &str = "ss://Y2xlb2Y6cGFzc3dvcmQ@1.2.3.4:8080";
    const TROJAN_URL: &str = "trojan://humanity@172.64.152.23:443?security=tls&type=ws&path=/assignment&sni=www.creationlong.org";
    const SOCKS_URL: &str = "socks://user:pass@1.2.3.4:1080";
    const HY2_URL: &str =
        "hy2://linux.do@[2a01:4f9:4b:f378::1]:13599?security=tls&insecure=1&sni=www.bing.com";

    fn config_from(url: &str) -> ProtocolConfig {
        ProtocolConfig::try_parse(&RawUrlX::from(url))
            .unwrap_or_else(|e| panic!("parse failed for {url}: {e}"))
    }

    fn proto(kind: ProtocolKind, config: ProtocolConfig) -> ProtocolEssentials {
        ProtocolEssentials {
            proto_kind: kind,
            config,
        }
    }

    /// One representative config per dispatchable kind for the
    /// identity-format stability lock. Kinds with a share-URL form are parsed
    /// from it; `tor`/`ssh`/`tailscale`/placeholders have none and are built
    /// the way the app builds them (Clash conversion / `PlaceholderConfig`).
    fn identity_goldens() -> Vec<(ProtocolKind, ProtocolConfig, &'static str)> {
        use crate::clash::{ClashProxy, ClashSsh, ClashTailscale, ClashTor};

        let mut out = Vec::new();
        let clash = |proxy: &ClashProxy, kind: ProtocolKind, label: &'static str| {
            let cfg = ProtocolConfig::try_from_clash(proxy)
                .unwrap_or_else(|e| panic!("clash parse for {label}: {e}"));
            (kind, cfg, label)
        };
        out.push((
            ProtocolKind::Vless,
            config_from(VLESS_WS_URL),
            "vless-ws-tls",
        ));
        out.push((
            ProtocolKind::Vless,
            config_from(
                "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=reality&pbk=AAAA&sid=1111&spx=%2F&fp=chrome&flow=xtls-rprx-vision",
            ),
            "vless-reality",
        ));
        // A mux-bearing row, so the `ID_MUX` write is pinned at the BYTE level
        // like every other tag: the rows above carry no mux, so nothing else in
        // this table would notice a change to it.
        out.push((
            ProtocolKind::Vless,
            config_from(
                "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?type=ws&security=tls&mux=8",
            ),
            "vless-ws-mux",
        ));
        out.push((
            ProtocolKind::Vmess,
            config_from(
                "vmess://eyJ2IjoiMiIsInBzIjoieCIsImFkZCI6IjEuMi4zLjQiLCJwb3J0IjoiNDQzIiwiaWQiOiI2MjAyYjIzMC00MTdjLTRkOGUtYjYyNC0wZjcxYWZhOWM3NWQiLCJhaWQiOiIwIiwic2N5IjoiYXV0byIsIm5ldCI6IndzIiwidHlwZSI6Im5vbmUiLCJob3N0IjoiYS5leGFtcGxlIiwicGF0aCI6Ii93cyIsInRscyI6InRscyJ9",
            ),
            "vmess-ws-tls",
        ));
        out.push((
            ProtocolKind::Trojan,
            config_from(TROJAN_URL),
            "trojan-ws-tls",
        ));
        out.push((
            ProtocolKind::Shadowsocks,
            config_from(SS_URL),
            "shadowsocks",
        ));
        // The plugin identity block, pinned at the BYTE level: one row per
        // family. The fixed-point test asserts `PluginSpec` equality, which is
        // stronger for behaviour but is not a pin of a format whose doctrine
        // is that it is order-sensitive and that changing it re-keys rows.
        out.push((
            ProtocolKind::Shadowsocks,
            config_from(
                "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@1.2.3.4:8080?plugin=obfs-local%3Bobfs%3Dtls%3Bobfs-host%3DIsiBugSendiri",
            ),
            "shadowsocks-obfs-tls",
        ));
        out.push((
            ProtocolKind::Shadowsocks,
            config_from(
                "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@1.2.3.4:8080?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Bhost%3Dcdn.example%3Btls%3Bmux%3D1",
            ),
            "shadowsocks-v2ray-ws-tls",
        ));
        out.push((
            ProtocolKind::Shadowsocks2022,
            config_from("ss://MjAyMi1ibGFrZTMtYWVzLTEyOC1nY206cGFzcw@1.2.3.4:8388"),
            "shadowsocks-2022",
        ));
        out.push((
            ProtocolKind::ShadowsocksR,
            config_from(
                "ssr://ZXhhbXBsZS5jb206NDQzOm9yaWdpbjpyYzQtbWQ1OnBsYWluOmNHRnpjM2R2Y21RLz9ncm91cD1WR1Z6ZEVkeWIzVncmcmVtYXJrcz1WR1Z6ZEZObGNuWmxjZw",
            ),
            "ssr",
        ));
        out.push((ProtocolKind::Socks, config_from(SOCKS_URL), "socks5"));
        out.push((
            ProtocolKind::Http,
            config_from("http://user:pass@1.2.3.4:8080"),
            "http",
        ));
        out.push((
            ProtocolKind::Naive,
            config_from("naive+https://user:pass@example.com:443"),
            "naive",
        ));
        out.push((
            ProtocolKind::AnyTls,
            config_from("anytls://1.2.3.4:8080?password=secret"),
            "anytls",
        ));
        out.push((
            ProtocolKind::ShadowTls,
            config_from("shadowtls://1.2.3.4:443?password=pass123&version=1&sni=example.com"),
            "shadowtls",
        ));
        out.push((
            ProtocolKind::Hysteria2,
            config_from(
                "hysteria2://pw@1.2.3.4:443?sni=a.example&obfs=salamander&obfs-password=x&alpn=h3",
            ),
            "hysteria2",
        ));
        out.push((
            ProtocolKind::Hysteria,
            config_from(
                "hysteria://example.com:443?protocol=udp&obfs=xplus&up_mbps=200&down_mbps=200&insecure=1&sni=real.example.com",
            ),
            "hysteria1",
        ));
        out.push((
            ProtocolKind::Tuic,
            config_from(
                "tuic://36106e0f-4d9a-470b-a3fd-535f3b7a1e92:dongtaiwang.com@5.178.101.117:30006?congestion_control=cubic&udp_relay_mode=native&alpn=h3",
            ),
            "tuic",
        ));
        out.push((
            ProtocolKind::WireGuard,
            config_from(
                "wireguard://eERuOncn22jnY3uYp8WLcy0SCuOkEbSDa0j%2BwAPSEH4%3D@162.159.192.1:2408?address=172.16.0.2%2F32&presharedkey=&reserved=236%2C163%2C162&publickey=bmXOC%2BF1FxEMF9dyiK2H5%2F1SUtzH0JuVo51h2wPfgyo%3D&mtu=1280",
            ),
            "wireguard",
        ));
        out.push(clash(
            &ClashProxy::Tor(ClashTor {
                name: "tor-node".into(),
                server: "127.0.0.1".into(),
                port: 9050,
            }),
            ProtocolKind::Tor,
            "tor",
        ));
        out.push(clash(
            &ClashProxy::Ssh(ClashSsh {
                name: "ssh-box".into(),
                server: "example.com".into(),
                port: 22,
                user: "root".into(),
                password: Some("sekrit".into()),
                private_key: None,
                private_key_path: Some("~/.ssh/id_ed25519".into()),
                host_key: Some(vec!["ssh-ed25519 AAA".into()]),
                host_key_algorithms: Some(vec!["ssh-ed25519".into()]),
                client_version: Some("SSH-2.0-myclient".into()),
            }),
            ProtocolKind::Ssh,
            "ssh",
        ));
        out.push(clash(
            &ClashProxy::Tailscale(ClashTailscale {
                name: "ts-node".into(),
                server: "100.64.0.1".into(),
                port: 100,
                hostname: "node1".into(),
                auth_key: Some("tskey-auth-abc".into()),
                control_url: Some("https://control.example.com".into()),
                state_dir: Some("/var/lib/tailscale".into()),
                ephemeral: true,
                accept_routes: true,
                exit_node: Some("100.64.0.2".into()),
                exit_node_allow_lan_access: Some(true),
            }),
            ProtocolKind::Tailscale,
            "tailscale",
        ));
        let body = serde_json::to_vec(&serde_json::json!({"protocol_settings": {}})).unwrap();
        for (kind, name) in [
            (ProtocolKind::Redirect, "redirect"),
            (ProtocolKind::TProxy, "tproxy"),
            (ProtocolKind::Mixed, "mixed"),
        ] {
            let pc = PlaceholderConfig::new(name.to_string(), body.clone());
            let config = match kind {
                ProtocolKind::Redirect => ProtocolConfig::Redirect(pc),
                ProtocolKind::TProxy => ProtocolConfig::TProxy(pc),
                _ => ProtocolConfig::Mixed(pc),
            };
            out.push((kind, config, name));
        }
        // 22 dispatchable kinds + 2 plugin-bearing Shadowsocks rows, whose bytes
        // pin the plugin identity block.
        assert_eq!(
            out.len(),
            25,
            "every dispatchable kind is covered, plus plugin- and mux-bearing rows"
        );
        out
    }

    fn parsed(endpoints: Vec<EndpointEssentials>, protocol: ProtocolEssentials) -> ParsedProto {
        ParsedProto {
            endpoints,
            protocol,
        }
    }

    #[test]
    fn uid_is_equal_for_identical_protocol_with_different_endpoints() {
        let protocol = proto(ProtocolKind::Vless, config_from(VLESS_WS_URL));
        let a = parsed(
            vec![EndpointEssentials::new("1.2.3.4", 443)],
            protocol.clone(),
        );
        let b = parsed(
            vec![
                EndpointEssentials::new("example.com", 443),
                EndpointEssentials::new("10.0.0.1", 8443),
            ],
            protocol,
        );
        assert_eq!(a.sig(), b.sig(), "sig ignores endpoints");
        assert_eq!(a.cred_hash(), b.cred_hash(), "cred_hash ignores endpoints");
        assert_eq!(a.uid(), b.uid(), "uid ignores endpoints");
    }

    #[test]
    fn credentials_move_uid_not_sig() {
        // Different vless uuid -> different credential hash -> different uid,
        // but the SAME sig: sig is the "same way configured" grouping key and
        // must not see credentials.
        let uuid_a = parsed(
            vec![],
            proto(
                ProtocolKind::Vless,
                config_from(
                    "vless://6202b230-417c-4d8e-b624-0f71afa9c75d@159.223.24.65:443?type=tcp",
                ),
            ),
        );
        let uuid_b = parsed(
            vec![],
            proto(
                ProtocolKind::Vless,
                config_from(
                    "vless://22222222-3333-4444-5555-666666666666@159.223.24.65:443?type=tcp",
                ),
            ),
        );
        assert_eq!(
            uuid_a.sig(),
            uuid_b.sig(),
            "uuid is a credential: sig ignores it"
        );
        assert_ne!(
            uuid_a.cred_hash(),
            uuid_b.cred_hash(),
            "uuid changes cred_hash"
        );
        assert_ne!(uuid_a.uid(), uuid_b.uid(), "uuid changes uid");

        // Same kind, different transport config must also differ in sig.
        let ws = parsed(
            vec![],
            proto(ProtocolKind::Vless, config_from(VLESS_WS_URL)),
        );
        assert_ne!(uuid_a.sig(), ws.sig(), "transport config changes sig");
        assert_ne!(uuid_a.uid(), ws.uid(), "transport config changes uid");
    }

    #[test]
    fn explicitly_declared_defaults_do_not_move_identity() {
        // `type=tcp` and `security=none` are the values the builder uses when
        // the parameter is absent, so spelling them out must not split a row.
        let bare = parsed(
            vec![],
            proto(
                ProtocolKind::Vless,
                config_from("vless://6202b230-417c-4d8e-b624-0f71afa9c75d@1.2.3.4:443"),
            ),
        );
        let spelled = parsed(
            vec![],
            proto(
                ProtocolKind::Vless,
                config_from(
                    "vless://6202b230-417c-4d8e-b624-0f71afa9c75d@1.2.3.4:443?type=tcp&security=none&encryption=none",
                ),
            ),
        );
        assert_eq!(bare.uid(), spelled.uid(), "explicit defaults are elided");
    }

    #[test]
    fn proto_kind_is_in_identity() {
        let config = || config_from(VLESS_WS_URL);
        let base = parsed(vec![], proto(ProtocolKind::Vless, config()));

        let mut mixed = base.protocol.clone();
        mixed.proto_kind = ProtocolKind::Mixed;
        let mixed = parsed(vec![], mixed);
        assert_ne!(base.uid(), mixed.uid(), "proto_kind is part of identity");
    }

    #[test]
    fn uid_never_zero() {
        for (kind, url) in [
            (ProtocolKind::Vless, VLESS_WS_URL),
            (ProtocolKind::Shadowsocks, SS_URL),
            (ProtocolKind::Trojan, TROJAN_URL),
            (ProtocolKind::Socks, SOCKS_URL),
            (ProtocolKind::Hysteria2, HY2_URL),
        ] {
            let p = parsed(
                vec![EndpointEssentials::new("1.2.3.4", 443)],
                proto(kind, config_from(url)),
            );
            assert_ne!(p.sig(), 0, "sig must never be zero for {kind:?}");
            assert_ne!(p.uid(), 0, "uid must never be zero for {kind:?}");
        }
    }

    #[test]
    fn first_endpoint_none_when_endpoints_empty() {
        let p = parsed(
            vec![],
            proto(ProtocolKind::Vless, config_from(VLESS_WS_URL)),
        );
        assert_eq!(p.first_endpoint(), None);

        let p = parsed(
            vec![EndpointEssentials::new("1.2.3.4", 443)],
            proto(ProtocolKind::Vless, config_from(VLESS_WS_URL)),
        );
        let e = p.first_endpoint().expect("first endpoint present");
        assert_eq!(e.host, "1.2.3.4");
        assert_eq!(e.port, 443);
    }

    #[test]
    fn endpoint_new_seeds_ports_with_primary_port() {
        let e = EndpointEssentials::new("example.com", 8443);
        assert_eq!(e.host, "example.com");
        assert_eq!(e.host_type, HostKind::Undefined);
        assert_eq!(e.port, 8443);
        assert_eq!(e.ports, vec![8443]);
    }

    #[test]
    fn identity_hash_is_canonical_across_hashmap_insertion_order() {
        // Regression: `TransportConfig` carries `headers: Option<HashMap<..>>`,
        // and serde's direct `to_vec` iterates a HashMap in per-instance
        // random order, so value-equal protocols used to hash differently.
        // The canonical Value form (sorted keys) makes them equal.
        let mk = |headers: &[(&str, &str)]| {
            let mut map = std::collections::HashMap::new();
            for (k, v) in headers {
                map.insert((*k).to_string(), (*v).to_string());
            }
            let ProtocolConfig::Vless(mut cfg) = config_from(VLESS_WS_URL) else {
                unreachable!("vless URL parses to VlessConfig")
            };
            cfg.transport = TransportConfig::Ws(WebSocketConfig {
                headers: Some(map),
                ..Default::default()
            });
            parsed(
                vec![],
                proto(ProtocolKind::Vless, ProtocolConfig::Vless(cfg)),
            )
        };
        let a = mk(&[("X-A", "1"), ("X-B", "2")]);
        let b = mk(&[("X-B", "2"), ("X-A", "1")]);
        assert_eq!(a.protocol, b.protocol, "protocols are value-equal");
        assert_eq!(
            a.sig(),
            b.sig(),
            "sig canonical across HashMap insertion order"
        );
        assert_eq!(
            a.cred_hash(),
            b.cred_hash(),
            "cred_hash canonical across HashMap insertion order"
        );
        assert_eq!(
            a.uid(),
            b.uid(),
            "uid canonical across HashMap insertion order"
        );
    }

    #[test]
    fn transport_host_field_is_hashed_today() {
        // Pins current behavior: the ws transport's `host` field — an explicit
        // URL-level `host=` parameter, which per the host-free parse mandate
        // IS a protocol parameter that stays in the config — is part of the
        // hashed payload today, so differing hosts change the uid. T4/T5 only
        // removes endpoint-derived hosts from parse paths.
        let mk = |host: &str| {
            let url = format!(
                "vless://6202b230-417c-4d8e-b624-0f71afa9c75d@159.223.24.65:443?type=ws&security=tls&host={host}&path=%2Fws"
            );
            parsed(vec![], proto(ProtocolKind::Vless, config_from(&url)))
        };
        assert_ne!(
            mk("cdn-a.example.com").uid(),
            mk("cdn-b.example.com").uid(),
            "transport host is part of identity today"
        );
    }

    #[test]
    fn protocol_essentials_serde_roundtrip() {
        let p = proto(ProtocolKind::Vless, config_from(VLESS_WS_URL));
        let bytes = serde_json::to_vec(&p).unwrap();
        let back: ProtocolEssentials = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(back, p);
    }

    #[test]
    fn identity_format_is_frozen_for_every_kind() {
        const GOLDEN: &[(&str, i64, i64, i64)] = &[
            // Re-keyed with IDENTITY_VERSION 6: the endpoint identity moved to a
            // specified hash, and the shared marker recomputes every protocol uid
            // once more. Pinned values, never regenerated silently.
            (
                "vless-ws-tls",
                -4_089_488_969_768_198_800,
                1_080_973_641_960_276_918,
                -4_017_399_167_024_570_682,
            ),
            (
                "vless-reality",
                5_690_129_147_784_148_753,
                4_666_630_633_447_815_327,
                1_023_537_134_819_725_198,
            ),
            (
                "vless-ws-mux",
                -5_085_661_277_267_394_127,
                4_666_630_633_447_815_327,
                -455_099_040_454_379_218,
            ),
            (
                "vmess-ws-tls",
                8_335_258_923_408_186_973,
                5_335_288_101_408_545_732,
                4_154_018_248_602_764_697,
            ),
            (
                "trojan-ws-tls",
                -771_703_539_609_090_372,
                4_413_414_434_285_466_410,
                -4_002_078_618_257_001_066,
            ),
            (
                "shadowsocks",
                8_607_856_161_948_148_027,
                -3_563_209_424_780_359_351,
                -5_045_772_682_718_140_302,
            ),
            (
                "shadowsocks-obfs-tls",
                7_397_084_516_119_210_783,
                1_051_053_953_802_410_690,
                7_507_959_271_015_477_725,
            ),
            (
                "shadowsocks-v2ray-ws-tls",
                5_161_066_521_447_678_470,
                1_051_053_953_802_410_690,
                5_262_969_261_594_597_572,
            ),
            (
                "shadowsocks-2022",
                529_112_988_421_314_646,
                -2_103_664_061_439_959_282,
                -1_902_346_589_386_029_224,
            ),
            (
                "ssr",
                1_638_422_952_131_578_879,
                3_319_836_583_021_391_239,
                4_084_401_159_747_430_008,
            ),
            (
                "socks5",
                -8_871_892_130_532_214_782,
                -6_348_942_421_019_578_714,
                2_523_339_179_294_922_404,
            ),
            (
                "http",
                -549_902_418_607_252_869,
                -1_062_044_983_643_594_373,
                656_541_616_701_012_736,
            ),
            (
                "naive",
                2_450_253_666_491_354_719,
                9_114_912_353_991_346_826,
                6_665_222_739_129_369_813,
            ),
            (
                "anytls",
                -7_316_002_182_667_697_195,
                -5_190_440_092_249_609_555,
                3_282_997_661_692_078_456,
            ),
            (
                "shadowtls",
                8_800_914_177_219_721_868,
                521_184_091_064_248_829,
                9_014_164_643_682_800_497,
            ),
            (
                "hysteria2",
                5_737_038_249_938_526_864,
                6_702_856_506_984_573_251,
                1_340_763_852_187_438_035,
            ),
            (
                "hysteria1",
                -5_136_313_372_229_642_830,
                0,
                -5_136_313_372_229_642_830,
            ),
            (
                "tuic",
                7_964_718_823_355_365_825,
                1_575_141_666_953_499_088,
                8_886_827_547_826_366_481,
            ),
            (
                "wireguard",
                -7_932_900_383_904_395_224,
                -1_575_323_383_283_453_478,
                8_920_503_429_279_015_410,
            ),
            (
                "tor",
                -4_288_853_608_295_446_968,
                0,
                -4_288_853_608_295_446_968,
            ),
            // ssh: tuple updated for the scrubbed dummy key path above
            // (`~/...`); format proven unchanged (old literal + old tuple passes).
            (
                "ssh",
                4_039_670_803_073_390_130,
                4_125_092_121_540_531_759,
                85_724_922_744_881_181,
            ),
            (
                "tailscale",
                -4_773_328_308_429_238_979,
                1_732_798_014_144_425_729,
                -6_499_369_717_183_618_500,
            ),
            (
                "redirect",
                -313_064_354_358_087_621,
                0,
                -313_064_354_358_087_621,
            ),
            (
                "tproxy",
                6_017_637_578_150_504_243,
                0,
                6_017_637_578_150_504_243,
            ),
            (
                "mixed",
                -8_641_427_863_030_325_300,
                0,
                -8_641_427_863_030_325_300,
            ),
        ];
        let goldens = identity_goldens();
        for (kind, config, label) in goldens {
            let (_, sig, cred_hash, uid) = GOLDEN
                .iter()
                .find(|(name, ..)| *name == label)
                .unwrap_or_else(|| panic!("no golden for {label}"));
            let p = parsed(vec![], proto(kind, config));
            assert_eq!(
                p.identity_once(),
                (*sig, *cred_hash, *uid),
                "identity drift for {label} — the frozen format changed (schema bump required)"
            );
        }
    }

    #[test]
    fn identity_once_matches_separate_calls() {
        // Byte-identity gate for the production identity path: one
        // serialization must equal three separate `sig()`/`cred_hash()`/
        // `uid()` calls, or stored uids re-key and rows duplicate.
        let parsed = ParsedProto {
            endpoints: vec![],
            protocol: proto(ProtocolKind::Vless, config_from(VLESS_WS_URL)),
        };
        let (sig, cred, uid) = parsed.identity_once();
        assert_eq!(
            (sig, cred, uid),
            (parsed.sig(), parsed.cred_hash(), parsed.uid())
        );
    }
}
