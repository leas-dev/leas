//! Typed per-core server-config and client-param builders. Both core dialects
//! live in one place per protocol; a variant only supplies the security
//! strings (see `variant.rs`).

use std::net::SocketAddr;

use base64::Engine as _;
use leas_proto::proto_spec::ProtocolConfig;
use leas_proto::proto_spec::endpoint::EndpointEssentials;
use ring::rand::SecureRandom as _;
use std::fmt::Write as _;
use yaml_rust2::{Yaml, YamlEmitter};

use super::{CoreKind, Flow, ServerEnv, TlsVariant};
use leas_native::NativeConnectParams;
use leas_native::addr::{Host, TargetAddr};

pub const UUID: &str = "00000000-0000-0000-0000-000000000000";
pub const BODY: &str = "hello native core";

// ── mihomo (third oracle core) ────────────────────────────────────────────

/// mihomo's config is YAML and has no separate "outbound" object: egress is
/// decided by the rule set, so every harness server ends in `MATCH,DIRECT` —
/// the loopback passthrough the echo target needs.
fn mihomo_config(listeners: Vec<yaml_rust2::yaml::Hash>) -> String {
    let mut doc = yaml_rust2::yaml::Hash::new();
    doc.insert(
        Yaml::String("log-level".into()),
        Yaml::String("warning".into()),
    );
    doc.insert(
        Yaml::String("listeners".into()),
        Yaml::Array(listeners.into_iter().map(Yaml::Hash).collect()),
    );
    doc.insert(
        Yaml::String("rules".into()),
        Yaml::Array(vec![Yaml::String("MATCH,DIRECT".into())]),
    );
    let mut out = String::new();
    YamlEmitter::new(&mut out)
        .dump(&Yaml::Hash(doc))
        .expect("emit mihomo config");
    out
}

/// Loud trap for a row that reaches a core with no server builder: the gate is
/// `with_single_core`, and a row that forgets it should fail with this message
/// rather than dial a config the core would reject.
fn mihomo_unsupported(protocol: &str) -> ! {
    panic!(
        "mihomo: no {protocol} server builder yet — keep the row on the cores that serve it \
         (with_single_core) until the builder lands"
    )
}

/// The keys every `listeners:` entry carries.
fn mihomo_listener(name: &str, kind: &str, env: &ServerEnv) -> yaml_rust2::yaml::Hash {
    let mut l = yaml_rust2::yaml::Hash::new();
    l.insert(Yaml::String("name".into()), Yaml::String(name.into()));
    l.insert(Yaml::String("type".into()), Yaml::String(kind.into()));
    l.insert(
        Yaml::String("listen".into()),
        Yaml::String("127.0.0.1".into()),
    );
    l.insert(
        Yaml::String("port".into()),
        Yaml::Integer(i64::from(env.port)),
    );
    l
}

// ── REALITY keypair / short-id generation ─────────────────────────────────

/// Generate a fresh REALITY keypair: `(server private key, client `pbk`)`,
/// both base64url-encoded (Xray's `privateKey` encoding).
///
/// ring 0.17 cannot serialize the private half of a generated
/// `EphemeralPrivateKey` (its `bytes()` is test-gated — see the Task 13
/// report, concern 2), so the private key is drawn as 32 raw bytes and the
/// public half is derived with x25519-dalek (the same X25519 math both cores
/// run). The client only ever sees `pbk`; the server inbound needs the raw
/// private key.
#[must_use]
pub fn reality_keypair() -> (String, String) {
    let mut private = [0u8; 32];
    ring::rand::SystemRandom::new()
        .fill(&mut private)
        .expect("x25519 private key rng");
    let public = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(private));
    let enc = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    (enc.encode(private), enc.encode(public.as_bytes()))
}

/// A fresh REALITY short id: 8 hex chars (4 random bytes).
#[must_use]
pub fn reality_sid() -> String {
    let mut bytes = [0u8; 4];
    ring::rand::SystemRandom::new()
        .fill(&mut bytes)
        .expect("short id rng");
    let mut out = String::with_capacity(8);
    for b in bytes {
        write!(out, "{b:02x}").expect("writing to a String never fails");
    }
    out
}

/// Fresh VLESS `mlkem768x25519plus` account key material.
///
/// Returns `(client encryption, server decryption)` strings sharing one
/// keypair set — an X25519 keypair plus an ML-KEM-768 keypair derived from a
/// random 64-byte FIPS 203 seed (`d || z`, Go `mlkem.NewDecapsulationKey768`'s
/// format). The client string carries the PUBLIC halves (32-B X25519 pub +
/// 1184-B encapsulation key); the server string the PRIVATE halves (32-B
/// X25519 priv + the 64-B seed) — exactly the segment lengths xray's
/// parsers accept (infra/conf/vless.go: 32/1184 outbound, 32/64 inbound).
///
/// Padding: the documented example triplets (first block probability ≥100,
/// min ≥35 per `ParsePadding`); identical on both sides (each side pads its
/// own output from its own spec).
#[must_use]
pub fn mlkem_enc_pair() -> (String, String) {
    const PAD: &str = "100-111-1111.75-0-111.50-0-3333";
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let b64 = |b: &[u8]| URL_SAFE_NO_PAD.encode(b);
    let mut x_priv = [0u8; 32];
    ring::rand::SystemRandom::new()
        .fill(&mut x_priv)
        .expect("x25519 private key rng");
    let x_pub = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(x_priv));
    let mut seed = [0u8; 64];
    ring::rand::SystemRandom::new()
        .fill(&mut seed)
        .expect("mlkem seed rng");
    let (ek, _) = leas_tls::crypto::mlkem::Mlkem768::keypair_from_seed(&seed);
    let client = format!(
        "mlkem768x25519plus.native.1rtt.{PAD}.{}.{}",
        b64(x_pub.as_bytes()),
        b64(ek.as_bytes())
    );
    let server = format!(
        "mlkem768x25519plus.native.0.{PAD}.{}.{}",
        b64(&x_priv),
        b64(&seed)
    );
    (client, server)
}

/// Inject the VLESS flow name into an inbound server JSON: xray's
/// `settings.clients[0].flow`, sing-box's `users[0].flow`.
///
/// The server validates the flow against the request's wire addon, which
/// is always `xtls-rprx-vision` (the udp443 suffix truncates away at
/// encode time — spec §4.3), so [`Flow::server_str`] is emitted here, not
/// the client-facing [`Flow::as_str`].
fn set_flow(json: &mut serde_json::Value, core: CoreKind, flow: Flow) {
    match core {
        CoreKind::Mihomo => mihomo_unsupported("flow"),
        CoreKind::TrojanGo => panic!("flow rows do not run on trojan-go"),
        CoreKind::Xray => {
            json["inbounds"][0]["settings"]["clients"][0]["flow"] =
                serde_json::json!(flow.server_str());
        }
        CoreKind::SingBox => {
            json["inbounds"][0]["users"][0]["flow"] = serde_json::json!(flow.server_str());
        }
    }
}

// ── Server configs ────────────────────────────────────────────────────────

/// `VMess` inbound JSON for `core`.
///
/// `security` is the xray user security string (mirrors intent; cosmetic for
/// AEAD); sing-box never receives it. `tls` selects certificate TLS vs
/// REALITY; `network` selects the transport (tcp/ws/grpc/httpupgrade/xhttp/h2).
/// For REALITY the transport runs inside the reality tunnel (xray-core serves
/// reality over raw/grpc/xhttp only; sing-box also over ws).
#[must_use]
pub fn vmess_inbound(
    core: CoreKind,
    env: &ServerEnv,
    security: Option<&str>,
    tls: &dyn TlsVariant,
    network: &str,
) -> String {
    if let Some(private_key) = tls.reality_private_key() {
        let sid = tls
            .reality_sid()
            .expect("reality variant carries a short id");
        return vmess_reality_inbound(core, env, security, tls.sni(), private_key, sid, network);
    }
    // Configs below reference the PEM FILES on disk, not the byte buffers.
    let cert_path = env.tmp.join("server.crt").to_string_lossy().into_owned();
    let key_path = env.tmp.join("server.key").to_string_lossy().into_owned();
    // grpc, xhttp and v2rayhttp ("h2") ride HTTP/2 (need h2 ALPN);
    // ws/httpupgrade upgrade with http/1.1 (the default below).
    let alpn = match network {
        "grpc" | "xhttp" | "h2" => serde_json::json!(["h2"]),
        // xhttp/h3 (SP5): exactly-one ALPN "h3" flips xray's splithttp
        // listener to the QUIC/HTTP-3 mode (hub.go `isH3`).
        // Bare `quic` transport (sing-box only): the QUIC listener
        // negotiates the same `h3` ALPN.
        "xhttp3" | "quic" => serde_json::json!(["h3"]),
        _ => serde_json::json!(["http/1.1"]),
    };
    let json = match core {
        CoreKind::Mihomo => mihomo_unsupported("vmess"),
        CoreKind::TrojanGo => panic!("vmess rows do not run on trojan-go"),
        CoreKind::Xray => {
            let mut stream = serde_json::json!({
                "network": network,
                "security": "tls",
                "tlsSettings": {
                    "certificates": [
                        { "certificateFile": cert_path, "keyFile": key_path }
                    ],
                    "alpn": alpn
                }
            });
            if let Some(curves) = tls.curves() {
                stream["tlsSettings"]["curvePreferences"] = serde_json::json!([curves]);
            }
            match network {
                "ws" => {
                    stream["wsSettings"] = serde_json::json!({ "path": "/ws" });
                }
                "grpc" => {
                    stream["grpcSettings"] = serde_json::json!({ "serviceName": "gun" });
                }
                "httpupgrade" => {
                    stream["httpupgradeSettings"] =
                        serde_json::json!({ "path": "/hu", "host": "localhost" });
                }
                // xray's splithttp dialect: network "splithttp" + settings
                // key "splithttpSettings". Server mode defaults to auto
                // (accepts packet-up + stream-up POSTs).
                "xhttp" | "xhttp3" => {
                    stream["network"] = serde_json::json!("splithttp");
                    stream["splithttpSettings"] =
                        serde_json::json!({ "path": "/x", "host": "localhost" });
                }
                // xray-core removed the h2 transport in 26.x — these rows
                // are sing-box single-core, so this arm is unreachable; a
                // loud panic beats emitting a broken config.
                "h2" => panic!("h2 (v2rayhttp) transport is sing-box only"),
                "quic" => panic!("quic transport is sing-box only"),
                // mKCP: network "kcp" is already set by the template; an
                // empty kcpSettings exercises the server's getter defaults
                // (mtu 1350, tti 50, … — spec §4.5) exactly like omitting
                // the key.
                "kcp" => {
                    stream["kcpSettings"] = serde_json::json!({});
                }
                _ => {}
            }
            serde_json::json!({
                "inbounds": [{
                    "listen": "127.0.0.1", "port": env.port, "protocol": "vmess",
                    "settings": { "clients": [{
                        "id": UUID,
                        "security": security.unwrap_or("aes-128-gcm")
                    }] },
                    "streamSettings": stream
                }],
                // freedom blocks private targets by default since 26.10.31.
                "outbounds": [{ "protocol": "freedom", "settings": { "finalRules": [{ "action": "allow", "ip": ["127.0.0.0/8", "::1/128"] }] } }]
            })
        }
        CoreKind::SingBox => {
            let mut inbound = serde_json::json!({
                "type": "vmess", "listen": "127.0.0.1", "listen_port": env.port,
                "users": [{ "uuid": UUID }],
                "tls": { "enabled": true, "certificate_path": cert_path, "key_path": key_path,
                    "alpn": alpn }
            });
            if let Some(curves) = tls.curves() {
                inbound["tls"]["curve_preferences"] = serde_json::json!([curves]);
            }
            match network {
                "ws" => {
                    inbound["transport"] = serde_json::json!({ "type": "ws", "path": "/ws" });
                }
                "grpc" => {
                    inbound["transport"] =
                        serde_json::json!({ "type": "grpc", "service_name": "gun" });
                }
                "httpupgrade" => {
                    inbound["transport"] = serde_json::json!({
                        "type": "httpupgrade", "path": "/hu", "host": "localhost"
                    });
                }
                // v2rayhttp: sing-box `type: http`, the h2 single-stream
                // tunnel (xray-core dropped the h2 transport in 26.x).
                "h2" => {
                    inbound["transport"] = serde_json::json!({
                        "type": "http", "path": "/h2", "host": "localhost"
                    });
                }
                "quic" => {
                    inbound["transport"] = serde_json::json!({ "type": "quic" });
                }
                _ => {}
            }
            serde_json::json!({
                "log": { "level": "warn" },
                "inbounds": [inbound],
                "outbounds": [{ "type": "direct" }]
            })
        }
    };
    serde_json::to_string(&json).expect("vmess server config serializes")
}

/// Add xray's mKCP obfuscation (`finalmask.udp`) to a kcp server config.
///
/// Since the 26.7 refactor the only mKCP UDP mask is `mkcp-legacy`
/// (`infra/conf/transport_finalmask.go`, `MkcpLegacy.Build`): `header` names
/// the camouflage frame (`dns`/`dtls`/`srtp`/`utp`/`wechat`/`wireguard`) and
/// `value` is the `aes128gcm` seed, or the DNS domain when `header` is `dns`.
/// The old `mkcp-original`, `mkcp-aes128gcm` and `header-*` types no longer
/// decode.
///
/// Masks are innermost first: `finalmask/finalmask.go` reverses the array and
/// wraps the transports in that order, so `[header, envelope]` writes
/// `envelope(header || payload)` — exactly what `transport::kcp::mask` frames
/// and the oracle vectors in that module pin. (The pre-refactor managers took
/// an explicit level, which is why the older config emitted the reverse.)
/// `""` means the knob is absent; with no seed the envelope is the bare
/// `mkcp-legacy` entry.
#[must_use]
pub fn apply_kcp_mask(config: &str, header: &str, seed: &str) -> String {
    let mut json: serde_json::Value =
        serde_json::from_str(config).expect("generated server config is JSON");
    let mut masks = Vec::with_capacity(2);
    if !header.is_empty() {
        // The core's names are the finalmask ones: `wechat`, not the
        // share-link spelling `wechat-video`.
        let name = if header == "wechat-video" {
            "wechat"
        } else {
            header
        };
        let mut entry =
            serde_json::json!({ "type": "mkcp-legacy", "settings": { "header": name } });
        if header == "dns" {
            // The client frames the core's default domain; name it so the row
            // pins the bytes instead of the default.
            entry["settings"]["value"] = serde_json::json!("www.baidu.com");
        }
        masks.push(entry);
    }
    masks.push(if seed.is_empty() {
        serde_json::json!({ "type": "mkcp-legacy" })
    } else {
        serde_json::json!({
            "type": "mkcp-legacy",
            "settings": { "value": seed }
        })
    });
    let stream = &mut json["inbounds"][0]["streamSettings"];
    stream["finalmask"] = serde_json::json!({ "udp": masks });
    serde_json::to_string(&json).expect("server config serializes")
}

/// VLESS inbound JSON for `core` (no payload security dimension).
///
/// `flow` selects the VLESS flow control: `Flow::Vision` emits
/// `"flow": "xtls-rprx-vision"` in xray's `settings.clients[0]` /
/// sing-box's `users[0]`, `None` omits it. `tls` selects certificate TLS vs
/// REALITY — or [`NoTls`] for a genuinely plain row (server `streamSettings`
/// without `tlsSettings`, client params without a `security` key); `network`
/// selects the transport (tcp/ws/grpc/httpupgrade/xhttp/h2). For REALITY
/// the transport runs inside the reality tunnel (reality over raw/grpc/xhttp;
/// the ws/httpupgrade reality arms are sing-box-gated).
#[must_use]
pub fn vless_inbound(
    core: CoreKind,
    env: &ServerEnv,
    flow: Option<Flow>,
    tls: &dyn TlsVariant,
    network: &str,
    // The inbound `settings.decryption` value; `None` → `"none"`. The
    // `mlkem768x25519plus` string (pq-enc row) carries the server's
    // PRIVATE key segments (xray-only — sing-box has no VLESS account
    // encryption).
    decryption: Option<&str>,
    // An sbox mux request: the server must opt in (`multiplex` on sing-box,
    // `mux-option` on mihomo). MUX.Cool needs no server config.
    mux: Option<(leas_proto::proto_spec::MuxWire, bool)>,
) -> String {
    if let Some(private_key) = tls.reality_private_key() {
        let sid = tls
            .reality_sid()
            .expect("reality variant carries a short id");
        return vless_reality_inbound(core, env, flow, tls.sni(), private_key, sid, network);
    }
    // Configs below reference the PEM FILES on disk, not the byte buffers.
    let cert_path = env.tmp.join("server.crt").to_string_lossy().into_owned();
    let key_path = env.tmp.join("server.key").to_string_lossy().into_owned();
    // grpc, xhttp and v2rayhttp ("h2") ride HTTP/2 (need h2 ALPN);
    // ws/httpupgrade upgrade with http/1.1 (the default below).
    let alpn = match network {
        "grpc" | "xhttp" | "h2" => serde_json::json!(["h2"]),
        // xhttp/h3 (SP5): exactly-one ALPN "h3" flips xray's splithttp
        // listener to the QUIC/HTTP-3 mode (hub.go `isH3`).
        // Bare `quic` transport (sing-box only): the QUIC listener
        // negotiates the same `h3` ALPN.
        "xhttp3" | "quic" => serde_json::json!(["h3"]),
        _ => serde_json::json!(["http/1.1"]),
    };
    if core == CoreKind::Mihomo {
        // mihomo serves VLESS from `listeners:` (inline PEM, not file paths).
        // Only the plain TCP arm is wired: ws/grpc/xhttp rows stay on the
        // JSON cores until a row needs them.
        assert!(
            network == "tcp",
            "mihomo's vless listener builder covers tcp only"
        );
        let mut l = mihomo_listener("vless", "vless", env);
        let mut user = yaml_rust2::yaml::Hash::new();
        user.insert(Yaml::String("uuid".into()), Yaml::String(UUID.into()));
        if let Some(flow) = flow {
            user.insert(
                Yaml::String("flow".into()),
                Yaml::String(flow.server_str().into()),
            );
        }
        l.insert(
            Yaml::String("users".into()),
            Yaml::Array(vec![Yaml::Hash(user)]),
        );
        if tls.tls_enabled() {
            l.insert(
                Yaml::String("certificate".into()),
                Yaml::String(env.certs.cert_pem.clone()),
            );
            l.insert(
                Yaml::String("private-key".into()),
                Yaml::String(env.certs.key_pem.clone()),
            );
        }
        if let Some((wire, padding)) = mux
            && wire != leas_proto::proto_spec::MuxWire::MuxCool
        {
            let mut option = yaml_rust2::yaml::Hash::new();
            option.insert(Yaml::String("padding".into()), Yaml::Boolean(padding));
            l.insert(Yaml::String("mux-option".into()), Yaml::Hash(option));
        }
        return mihomo_config(vec![l]);
    }
    let json = match core {
        CoreKind::Mihomo => unreachable!("mihomo's vless listener is built above"),
        CoreKind::TrojanGo => panic!("vless rows do not run on trojan-go"),
        CoreKind::Xray => {
            // `NoTls` (the kcp_plain row) emits streamSettings WITHOUT
            // tlsSettings — genuinely no security layer, not cert TLS.
            let mut stream = if tls.tls_enabled() {
                serde_json::json!({
                    "network": network,
                    "security": "tls",
                    "tlsSettings": {
                        "certificates": [
                            { "certificateFile": cert_path, "keyFile": key_path }
                        ],
                        "alpn": alpn
                    }
                })
            } else {
                serde_json::json!({ "network": network })
            };
            if let Some(curves) = tls.curves() {
                stream["tlsSettings"]["curvePreferences"] = serde_json::json!([curves]);
            }
            match network {
                "ws" => {
                    stream["wsSettings"] = serde_json::json!({ "path": "/ws" });
                }
                "grpc" => {
                    stream["grpcSettings"] = serde_json::json!({ "serviceName": "gun" });
                }
                "httpupgrade" => {
                    stream["httpupgradeSettings"] =
                        serde_json::json!({ "path": "/hu", "host": "localhost" });
                }
                // xray's splithttp dialect: network "splithttp" + settings
                // key "splithttpSettings". Server mode defaults to auto
                // (accepts packet-up + stream-up POSTs).
                "xhttp" | "xhttp3" => {
                    stream["network"] = serde_json::json!("splithttp");
                    stream["splithttpSettings"] =
                        serde_json::json!({ "path": "/x", "host": "localhost" });
                }
                // xray-core removed the h2 transport in 26.x — these rows
                // are sing-box single-core, so this arm is unreachable; a
                // loud panic beats emitting a broken config.
                "h2" => panic!("h2 (v2rayhttp) transport is sing-box only"),
                "quic" => panic!("quic transport is sing-box only"),
                // mKCP: network "kcp" is already set by the template; an
                // empty kcpSettings exercises the server's getter defaults
                // (mtu 1350, tti 50, … — spec §4.5) exactly like omitting
                // the key.
                "kcp" => {
                    stream["kcpSettings"] = serde_json::json!({});
                }
                _ => {}
            }
            serde_json::json!({
                "inbounds": [{
                    "listen": "127.0.0.1", "port": env.port, "protocol": "vless",
                    "settings": {
                        "clients": [{ "id": UUID }],
                        "decryption": decryption.unwrap_or("none")
                    },
                    "streamSettings": stream
                }],
                // freedom blocks private targets by default since 26.10.31.
                "outbounds": [{ "protocol": "freedom", "settings": { "finalRules": [{ "action": "allow", "ip": ["127.0.0.0/8", "::1/128"] }] } }]
            })
        }
        CoreKind::SingBox => {
            // NoTls: no `tls` object at all — the raw transport stream.
            let mut inbound = if tls.tls_enabled() {
                serde_json::json!({
                    "type": "vless", "listen": "127.0.0.1", "listen_port": env.port,
                    "users": [{ "uuid": UUID }],
                    "tls": { "enabled": true, "certificate_path": cert_path, "key_path": key_path,
                        "alpn": alpn }
                })
            } else {
                serde_json::json!({
                    "type": "vless", "listen": "127.0.0.1", "listen_port": env.port,
                    "users": [{ "uuid": UUID }]
                })
            };
            if let Some(curves) = tls.curves() {
                inbound["tls"]["curve_preferences"] = serde_json::json!([curves]);
            }
            match network {
                "ws" => {
                    inbound["transport"] = serde_json::json!({ "type": "ws", "path": "/ws" });
                }
                "grpc" => {
                    inbound["transport"] =
                        serde_json::json!({ "type": "grpc", "service_name": "gun" });
                }
                "httpupgrade" => {
                    inbound["transport"] = serde_json::json!({
                        "type": "httpupgrade", "path": "/hu", "host": "localhost"
                    });
                }
                // v2rayhttp: sing-box `type: http`, the h2 single-stream
                // tunnel (xray-core dropped the h2 transport in 26.x).
                "h2" => {
                    inbound["transport"] = serde_json::json!({
                        "type": "http", "path": "/h2", "host": "localhost"
                    });
                }
                "quic" => {
                    inbound["transport"] = serde_json::json!({ "type": "quic" });
                }
                _ => {}
            }
            if let Some((wire, padding)) = mux
                && wire != leas_proto::proto_spec::MuxWire::MuxCool
            {
                inbound["multiplex"] = serde_json::json!({
                    "enabled": true,
                    "padding": padding
                });
            }
            serde_json::json!({
                "log": { "level": "warn" },
                "inbounds": [inbound],
                "outbounds": [{ "type": "direct" }]
            })
        }
    };
    if let Some((wire, _)) = mux
        && wire != leas_proto::proto_spec::MuxWire::MuxCool
    {
        assert_ne!(
            core,
            CoreKind::Xray,
            "xray-core serves MUX.Cool only; sbox rows are single-core"
        );
    }
    let mut json = json;
    if let Some(flow) = flow {
        set_flow(&mut json, core, flow);
    }
    serde_json::to_string(&json).expect("vless server config serializes")
}

/// The REALITY block per core dialect: xray's `streamSettings` object,
/// sing-box's `tls.reality` object. `dest`/`handshake` point at the local
/// TLS echo server — xtls/reality borrows the dest's TLS 1.3 `ServerHello`
/// flight for its own handshake, so a plain-HTTP echo cannot serve as the
/// fallback. (sing-box ≥1.13 nests reality inside `tls`; a top-level
/// `reality` field is rejected with "unknown field".)
fn reality_stream(
    core: CoreKind,
    env: &ServerEnv,
    sni: &str,
    private_key: &str,
    sid: &str,
) -> serde_json::Value {
    match core {
        CoreKind::Mihomo => mihomo_unsupported("vless/reality"),
        CoreKind::TrojanGo => panic!("reality rows do not run on trojan-go"),
        CoreKind::Xray => serde_json::json!({
            "network": "tcp", "security": "reality",
            "realitySettings": {
                "show": false,
                "dest": format!("{}:{}", env.tls_echo.ip(), env.tls_echo.port()),
                "serverNames": [sni],
                "privateKey": private_key,
                "shortIds": [sid]
            }
        }),
        CoreKind::SingBox => serde_json::json!({
            "enabled": true,
            "server_name": sni,
            "reality": {
                "enabled": true,
                "handshake": {
                    "server": env.tls_echo.ip().to_string(),
                    "server_port": env.tls_echo.port()
                },
                "private_key": private_key,
                "short_id": [sid]
            }
        }),
    }
}

/// VLESS REALITY inbound JSON for `core`. `flow` selects the VLESS flow
/// control (see [`vless_inbound`]). `network` selects the transport
/// declared INSIDE the reality tunnel (tcp/ws/grpc/httpupgrade/xhttp/h2) —
/// reality is the outermost layer, the transport framing runs beneath it.
/// Reality serves over raw/grpc/xhttp; the ws/httpupgrade reality arms are
/// sing-box-gated (xray-core: "REALITY only supports RAW, XHTTP and gRPC").
fn vless_reality_inbound(
    core: CoreKind,
    env: &ServerEnv,
    flow: Option<Flow>,
    sni: &str,
    private_key: &str,
    sid: &str,
    network: &str,
) -> String {
    let mut stream = reality_stream(core, env, sni, private_key, sid);
    let mut transport = None;
    match network {
        "ws" if core == CoreKind::SingBox => {
            transport = Some(serde_json::json!({ "type": "ws", "path": "/ws" }));
        }
        // xray-core refuses reality over httpupgrade ("REALITY only supports
        // RAW, XHTTP and gRPC"), so the httpupgrade reality row runs on
        // sing-box only.
        "httpupgrade" if core == CoreKind::SingBox => {
            transport = Some(serde_json::json!({
                "type": "httpupgrade", "path": "/hu", "host": "localhost"
            }));
        }
        "grpc" => {
            transport = Some(serde_json::json!({ "type": "grpc", "service_name": "gun" }));
            if core == CoreKind::Xray {
                stream["network"] = serde_json::json!("grpc");
                stream["grpcSettings"] = serde_json::json!({ "serviceName": "gun" });
            }
        }
        // xray reality serves splithttp (XHTTP is in its allowlist).
        "xhttp" if core == CoreKind::Xray => {
            stream["network"] = serde_json::json!("splithttp");
            stream["splithttpSettings"] = serde_json::json!({ "path": "/x", "host": "localhost" });
        }
        _ => {}
    }
    let json = match core {
        CoreKind::Mihomo => mihomo_unsupported("vless/reality"),
        CoreKind::TrojanGo => panic!("vless reality rows do not run on trojan-go"),
        CoreKind::Xray => serde_json::json!({
            "inbounds": [{
                "listen": "127.0.0.1", "port": env.port, "protocol": "vless",
                "settings": { "clients": [{ "id": UUID }], "decryption": "none" },
                "streamSettings": stream
            }],
            // freedom blocks private targets by default since 26.10.31.
            "outbounds": [{ "protocol": "freedom", "settings": { "finalRules": [{ "action": "allow", "ip": ["127.0.0.0/8", "::1/128"] }] } }]
        }),
        CoreKind::SingBox => {
            let mut inbound = serde_json::json!({
                "type": "vless", "listen": "127.0.0.1", "listen_port": env.port,
                "users": [{ "uuid": UUID }],
                "tls": stream
            });
            if let Some(t) = transport {
                inbound["transport"] = t;
            }
            serde_json::json!({
                "log": { "level": "warn" },
                "inbounds": [inbound],
                "outbounds": [{ "type": "direct" }]
            })
        }
    };
    let mut json = json;
    if let Some(flow) = flow {
        set_flow(&mut json, core, flow);
    }
    serde_json::to_string(&json).expect("vless reality server config serializes")
}

/// `VMess` REALITY inbound JSON for `core`. `network` selects the transport
/// declared INSIDE the reality tunnel (tcp/ws/grpc/xhttp) — reality is the
/// outermost layer, the transport framing runs beneath it. xray-core only
/// accepts reality over raw/grpc/xhttp ("REALITY only supports RAW, XHTTP
/// and gRPC for now"), so xray's reality inbound stays tcp-only for
/// ws/httpupgrade; sing-box serves reality+ws.
fn vmess_reality_inbound(
    core: CoreKind,
    env: &ServerEnv,
    security: Option<&str>,
    sni: &str,
    private_key: &str,
    sid: &str,
    network: &str,
) -> String {
    let mut stream = reality_stream(core, env, sni, private_key, sid);
    let mut transport = None;
    match network {
        "ws" if core == CoreKind::SingBox => {
            transport = Some(serde_json::json!({ "type": "ws", "path": "/ws" }));
        }
        // xray-core refuses reality over httpupgrade ("REALITY only supports
        // RAW, XHTTP and gRPC"), so the httpupgrade reality row runs on
        // sing-box only.
        "httpupgrade" if core == CoreKind::SingBox => {
            transport = Some(serde_json::json!({
                "type": "httpupgrade", "path": "/hu", "host": "localhost"
            }));
        }
        "grpc" => {
            transport = Some(serde_json::json!({ "type": "grpc", "service_name": "gun" }));
            if core == CoreKind::Xray {
                stream["network"] = serde_json::json!("grpc");
                stream["grpcSettings"] = serde_json::json!({ "serviceName": "gun" });
            }
        }
        // xray reality serves splithttp (XHTTP is in its allowlist).
        "xhttp" if core == CoreKind::Xray => {
            stream["network"] = serde_json::json!("splithttp");
            stream["splithttpSettings"] = serde_json::json!({ "path": "/x", "host": "localhost" });
        }
        _ => {}
    }
    let json = match core {
        CoreKind::Mihomo => mihomo_unsupported("vmess/reality"),
        CoreKind::TrojanGo => panic!("vmess reality rows do not run on trojan-go"),
        CoreKind::Xray => serde_json::json!({
            "inbounds": [{
                "listen": "127.0.0.1", "port": env.port, "protocol": "vmess",
                "settings": { "clients": [{
                    "id": UUID,
                    "security": security.unwrap_or("aes-128-gcm")
                }] },
                "streamSettings": stream
            }],
            // freedom blocks private targets by default since 26.10.31.
            "outbounds": [{ "protocol": "freedom", "settings": { "finalRules": [{ "action": "allow", "ip": ["127.0.0.0/8", "::1/128"] }] } }]
        }),
        CoreKind::SingBox => {
            let mut inbound = serde_json::json!({
                "type": "vmess", "listen": "127.0.0.1", "listen_port": env.port,
                "users": [{ "uuid": UUID }],
                "tls": stream
            });
            if let Some(t) = transport {
                inbound["transport"] = t;
            }
            serde_json::json!({
                "log": { "level": "warn" },
                "inbounds": [inbound],
                "outbounds": [{ "type": "direct" }]
            })
        }
    };
    serde_json::to_string(&json).expect("vmess reality server config serializes")
}

// ── Client params ─────────────────────────────────────────────────────────

/// The `security` object for `tls`: `reality` (with pbk/sid) when the
/// variant is REALITY, else plain `tls` with an optional `fp`.
fn client_security(tls: &dyn TlsVariant, network: &str) -> serde_json::Value {
    tls.reality_pbk().map_or_else(
        || plain_client_security(tls, network),
        |pbk| reality_client_security(tls, pbk),
    )
}

/// The plain-TLS client `security` object, with an optional `fp`. ALPN is
/// transport-aware: grpc rides h2, everything else upgrades with http/1.1.
fn plain_client_security(tls: &dyn TlsVariant, network: &str) -> serde_json::Value {
    let alpn = match network {
        "grpc" | "xhttp" | "h2" => "h2",
        // xhttp/h3 (SP5): the h3 ALPN is the QUIC trigger client-side
        // (`http_version` == "3" → `connect_quic`).
        "xhttp3" | "quic" => "h3",
        // ws and httpupgrade both upgrade over HTTP/1.1 (the default below).
        _ => "http/1.1",
    };
    let mut security = serde_json::json!({
        "type": "tls", "sni": tls.sni(), "alpn": alpn
    });
    if let Some(fp) = tls.fingerprint() {
        security["fp"] = serde_json::json!(fp);
    }
    if let Some(curves) = tls.curves() {
        security["curves"] = serde_json::json!(curves);
    }
    security
}

/// The REALITY client `security` object: pbk/sid with the Chrome provisioner.
fn reality_client_security(tls: &dyn TlsVariant, pbk: &str) -> serde_json::Value {
    // The client presents its own sid when the variant overrides it (the
    // wrong-sid fallback scenario), else the server's sid.
    let sid = tls
        .reality_client_sid()
        .or_else(|| tls.reality_sid())
        .expect("reality variant carries a short id");
    serde_json::json!({
        "type": "reality",
        "sni": tls.sni(),
        "pbk": pbk,
        "sid": sid,
        "fp": "chrome"
    })
}

/// Native client params dialing a `VMess` listener with payload security `enc`.
///
/// `xhttp_mode` selects the client-side xhttp dialect ("stream-up"; `None` →
/// auto (packet-up, stream-one under reality)) — ignored for non-xhttp networks.
#[must_use]
pub fn client_params_vmess(
    enc: &str,
    port: u16,
    target: SocketAddr,
    tls: &dyn TlsVariant,
    network: &str,
    xhttp_mode: Option<&'static str>,
) -> NativeConnectParams {
    let transport = match network {
        "ws" => serde_json::json!({ "type": "ws", "path": "/ws" }),
        "grpc" => serde_json::json!({ "type": "grpc", "service_name": "gun" }),
        // The proto's `TransportConfig` serde tag is snake_case
        // (`http_upgrade`); `transport_type()` reports the wire name
        // `httpupgrade` that the dispatch arms match on.
        "httpupgrade" => {
            serde_json::json!({ "type": "http_upgrade", "path": "/hu", "host": "localhost" })
        }
        // Same snake_case tag for xhttp: the variant parses as `x_http`
        // (wire/type_str name `xhttp`). The xray server dialect is
        // `splithttp`; the CLIENT mode drives the client-side dialect.
        // An explicit mode is passed through; no mode → the key is omitted
        // and the native dial auto-selects (xray `dialer.go`, spec §4.1):
        // no reality → packet-up, reality → stream-one, + download settings
        // → stream-up.
        "xhttp" | "xhttp3" => {
            let mut x = serde_json::json!({
                "type": "x_http", "path": "/x", "host": "localhost"
            });
            if let Some(m) = xhttp_mode {
                x["mode"] = serde_json::json!(m);
            }
            x
        }
        // v2rayhttp: proto `type: http` (the `h2` network string is only
        // for the test rows/dispatch; the wire name is `http`).
        "h2" => serde_json::json!({ "type": "http", "path": "/h2", "host": "localhost" }),
        // mKCP: proto `type: kcp`; all params None → the native dial's
        // spec §4.5 defaults (mtu 1350, tti 50).
        "kcp" => serde_json::json!({ "type": "kcp" }),
        "quic" => serde_json::json!({ "type": "quic" }),
        _ => serde_json::json!({ "type": "tcp" }),
    };
    let mut security = client_security(tls, network);
    security["enc"] = serde_json::json!(enc);
    let protocol: ProtocolConfig = serde_json::from_value(serde_json::json!({
        "schema": "Vmess",
        "uuid": UUID,
        "security": security,
        "transport": transport
    }))
    .expect("vmess client config parses");
    let server = EndpointEssentials::new("127.0.0.1", port);
    NativeConnectParams::new(
        protocol,
        server,
        TargetAddr::new(Host::Ip(target.ip()), target.port()),
    )
}

/// Native client params dialing a VLESS listener.
///
/// `flow` selects the VLESS flow control: `Flow::Vision` emits
/// `"flow": "xtls-rprx-vision"` in the outbound (the native client
/// dispatches on `VlessConfig.flow`), `None` omits it. `xhttp_mode` selects
/// the client-side xhttp dialect ("stream-up"; `None` → auto (packet-up,
/// stream-one under reality)) — ignored for non-xhttp networks.
#[must_use]
pub fn client_params_vless(
    port: u16,
    target: SocketAddr,
    flow: Option<Flow>,
    tls: &dyn TlsVariant,
    network: &str,
    xhttp_mode: Option<&'static str>,
    mux_wire: Option<leas_proto::proto_spec::MuxWire>,
    mux: bool,
) -> NativeConnectParams {
    let transport = match network {
        "ws" => serde_json::json!({ "type": "ws", "path": "/ws" }),
        "grpc" => serde_json::json!({ "type": "grpc", "service_name": "gun" }),
        // The proto's `TransportConfig` serde tag is snake_case
        // (`http_upgrade`); `transport_type()` reports the wire name
        // `httpupgrade` that the dispatch arms match on.
        "httpupgrade" => {
            serde_json::json!({ "type": "http_upgrade", "path": "/hu", "host": "localhost" })
        }
        // Same snake_case tag for xhttp: the variant parses as `x_http`
        // (wire/type_str name `xhttp`). The xray server dialect is
        // `splithttp`; the CLIENT mode drives the client-side dialect.
        // An explicit mode is passed through; no mode → the key is omitted
        // and the native dial auto-selects (xray `dialer.go`, spec §4.1):
        // no reality → packet-up, reality → stream-one, + download settings
        // → stream-up.
        "xhttp" | "xhttp3" => {
            let mut x = serde_json::json!({
                "type": "x_http", "path": "/x", "host": "localhost"
            });
            if let Some(m) = xhttp_mode {
                x["mode"] = serde_json::json!(m);
            }
            x
        }
        // v2rayhttp: proto `type: http` (the `h2` network string is only
        // for the test rows/dispatch; the wire name is `http`).
        "h2" => serde_json::json!({ "type": "http", "path": "/h2", "host": "localhost" }),
        // mKCP: proto `type: kcp`; all params None → the native dial's
        // spec §4.5 defaults (mtu 1350, tti 50).
        "kcp" => serde_json::json!({ "type": "kcp" }),
        "quic" => serde_json::json!({ "type": "quic" }),
        _ => serde_json::json!({ "type": "tcp" }),
    };
    let mut protocol_value = serde_json::json!({
        "schema": "Vless",
        "uuid": UUID,
        "transport": transport
    });
    // NoTls omits the `security` key entirely (`SecurityConfig` has no null
    // representation) — the native `wrap` passthrough (`None => Ok(stream)`)
    // leaves the transport stream raw, so the row is genuinely no-TLS.
    if tls.tls_enabled() {
        protocol_value["security"] = client_security(tls, network);
    }
    if let Some(flow) = flow {
        protocol_value["flow"] = serde_json::json!(flow.as_str());
    }
    let mut protocol: ProtocolConfig =
        serde_json::from_value(protocol_value).expect("vless client config parses");
    if let ProtocolConfig::Vless(cfg) = &mut protocol {
        cfg.mux = match mux_wire {
            Some(wire) => Some(leas_proto::proto_spec::VlessMux::Named { wire, cap: 8 }),
            None if mux => Some(leas_proto::proto_spec::VlessMux::Limited(8)),
            None => None,
        };
    }
    let server = EndpointEssentials::new("127.0.0.1", port);
    NativeConnectParams::new(
        protocol,
        server,
        TargetAddr::new(Host::Ip(target.ip()), target.port()),
    )
}

/// The trojan outbound password shared by the serve-side configs and the
/// client params.
pub const TROJAN_PASSWORD: &str = "trojan-test-password";
/// The classic Shadowsocks password (arbitrary string; both cores derive the
/// key with MD5 `EVP_BytesToKey`).
pub const SS_PASSWORD: &str = "ss-test-password";
/// The 2022-blake3 PSK for the 32-byte key length methods
/// (`2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305`): 32 zero
/// bytes, base64.
pub const SS_2022_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
/// The 2022-blake3 PSK for `2022-blake3-aes-128-gcm` (16-byte key length).
pub const SS_2022_KEY_128: &str = "AAAAAAAAAAAAAAAAAAAAAA==";
/// Multi-user EIH: the user PSK (the client's LAST list element, the
/// server's `users[].password`), distinct from the server identity PSK.
pub const SS_2022_USER_KEY: &str = "IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI=";
pub const SS_2022_USER_KEY_128: &str = "EREREREREREREREREREREQ==";

/// The password a Shadowsocks row must carry for `method`: the method's key
/// length is fixed by the 2022 spec (16 B AES-128, 32 B AES-256/ChaCha20), so
/// a 2022 row needs a base64 PSK of exactly that length while classic AEAD
/// rows take an arbitrary string.
///
/// An explicit table over the known 2022 names, not a `2022-blake3-` prefix
/// test: an unknown `2022-blake3-*` name must not silently receive a
/// plausible-looking key. It falls through to [`SS_PASSWORD`], which is not a
/// valid PSK, so `password_key` fails closed at connect/gate time.
fn ss_password(method: &str) -> &'static str {
    match method {
        "2022-blake3-aes-128-gcm" => SS_2022_KEY_128,
        "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305" => SS_2022_KEY,
        _ => SS_PASSWORD,
    }
}

/// The hysteria2 auth password shared by the server config and client params.
pub const HYSTERIA2_AUTH: &str = "hy2-test-auth-token";
/// The salamander obfuscation PSK (≥4 bytes) for the obfs row.
pub const HYSTERIA2_OBFS_PSK: &str = "obfs-shared-secret";

/// Trojan-Go server JSON (the fourth oracle): its own `run_type: server`
/// schema, TLS cert/key from the harness, optional ws transport, and the
/// extra shadowsocks layer at the root.
///
/// `enc` is `(method, password)` for a layered row; `None` is plain Trojan.
/// The keys come from `config.FromContext`'s merged config registrations:
/// `local_addr`/`local_port` (transport), `remote_addr`/`remote_port`
/// (tunnel + shadowsocks), `password` (statistic, an array), `ssl`
/// (tunnel/tls), `websocket` (tunnel/websocket), `shadowsocks`
/// (tunnel/shadowsocks).
#[must_use]
pub fn trojan_go_server(env: &ServerEnv, network: &str, enc: Option<(&str, &str)>) -> String {
    let cert_path = env.tmp.join("server.crt").to_string_lossy().into_owned();
    let key_path = env.tmp.join("server.key").to_string_lossy().into_owned();
    let mut server = serde_json::json!({
        "run_type": "server",
        "local_addr": "127.0.0.1",
        "local_port": env.port,
        "remote_addr": env.echo.ip().to_string(),
        "remote_port": env.echo.port(),
        "password": [TROJAN_PASSWORD],
        "ssl": { "cert": cert_path, "key": key_path },
        "log_level": 0,
    });
    if network == "ws" {
        server["websocket"] = serde_json::json!({
            "enabled": true,
            "host": "localhost",
            "path": "/ws",
        });
    }
    if let Some((method, password)) = enc {
        server["shadowsocks"] = serde_json::json!({
            "enabled": true,
            "method": method,
            "password": password,
        });
    }
    server.to_string()
}

/// Trojan inbound JSON for `core` (`protocol`/`type` "trojan", password
/// `clients[0]`/`users[0]`, `tls`/`streamSettings` per dialect).
#[must_use]
pub fn trojan_inbound(core: CoreKind, env: &ServerEnv, network: &str) -> String {
    let cert_path = env.tmp.join("server.crt").to_string_lossy().into_owned();
    let key_path = env.tmp.join("server.key").to_string_lossy().into_owned();
    let alpn = match network {
        "grpc" => serde_json::json!(["h2"]),
        // Bare `quic` transport (sing-box only): negotiate `h3`.
        "quic" => serde_json::json!(["h3"]),
        _ => serde_json::json!(["http/1.1"]),
    };
    let json = match core {
        CoreKind::Mihomo => mihomo_unsupported("trojan"),
        CoreKind::TrojanGo => unreachable!("trojan-go rows use trojan_go_server"),
        CoreKind::Xray => {
            let mut stream = serde_json::json!({
                "network": network,
                "security": "tls",
                "tlsSettings": {
                    "certificates": [
                        { "certificateFile": cert_path, "keyFile": key_path }
                    ],
                    "alpn": alpn
                }
            });
            match network {
                "ws" => {
                    stream["wsSettings"] = serde_json::json!({ "path": "/ws" });
                }
                "grpc" => {
                    stream["grpcSettings"] = serde_json::json!({ "serviceName": "gun" });
                }
                "httpupgrade" => {
                    stream["httpupgradeSettings"] =
                        serde_json::json!({ "path": "/hu", "host": "localhost" });
                }
                "quic" => panic!("quic transport is sing-box only"),
                _ => {}
            }
            serde_json::json!({
                "inbounds": [{
                    "listen": "127.0.0.1", "port": env.port, "protocol": "trojan",
                    "settings": { "clients": [{ "password": TROJAN_PASSWORD }] },
                    "streamSettings": stream
                }],
                // freedom blocks private targets by default since 26.10.31.
                "outbounds": [{ "protocol": "freedom", "settings": { "finalRules": [{ "action": "allow", "ip": ["127.0.0.0/8", "::1/128"] }] } }]
            })
        }
        CoreKind::SingBox => {
            let mut inbound = serde_json::json!({
                "type": "trojan", "listen": "127.0.0.1", "listen_port": env.port,
                "users": [{ "password": TROJAN_PASSWORD }],
                "tls": { "enabled": true, "certificate_path": cert_path, "key_path": key_path,
                    "alpn": alpn }
            });
            match network {
                "ws" => {
                    inbound["transport"] = serde_json::json!({ "type": "ws", "path": "/ws" });
                }
                "grpc" => {
                    inbound["transport"] =
                        serde_json::json!({ "type": "grpc", "service_name": "gun" });
                }
                "httpupgrade" => {
                    inbound["transport"] = serde_json::json!({
                        "type": "httpupgrade", "path": "/hu", "host": "localhost"
                    });
                }
                "quic" => {
                    inbound["transport"] = serde_json::json!({ "type": "quic" });
                }
                _ => {}
            }
            serde_json::json!({
                "log": { "level": "warn" },
                "inbounds": [inbound],
                "outbounds": [{ "type": "direct" }]
            })
        }
    };
    serde_json::to_string(&json).expect("trojan server config serializes")
}

/// Native client params dialing a Trojan listener (TCP stream family; the
/// transport + security ride the uniform pipeline).
#[must_use]
pub fn client_params_trojan(
    port: u16,
    target: SocketAddr,
    tls: &dyn TlsVariant,
    network: &str,
    trojan_enc: Option<(&'static str, &'static str)>,
) -> NativeConnectParams {
    let transport = match network {
        "ws" => serde_json::json!({ "type": "ws", "path": "/ws" }),
        "grpc" => serde_json::json!({ "type": "grpc", "service_name": "gun" }),
        "httpupgrade" => {
            serde_json::json!({ "type": "http_upgrade", "path": "/hu", "host": "localhost" })
        }
        "quic" => serde_json::json!({ "type": "quic" }),
        _ => serde_json::json!({ "type": "tcp" }),
    };
    let mut protocol_value = serde_json::json!({
        "schema": "Trojan",
        "password": TROJAN_PASSWORD,
        "transport": transport
    });
    if tls.tls_enabled() {
        protocol_value["security"] = client_security(tls, network);
    }
    if let Some((method, password)) = trojan_enc {
        protocol_value["encryption"] = serde_json::json!({
            "ss": { "method": method, "password": password }
        });
    }
    let protocol: ProtocolConfig =
        serde_json::from_value(protocol_value).expect("trojan client config parses");
    let server = EndpointEssentials::new("127.0.0.1", port);
    NativeConnectParams::new(
        protocol,
        server,
        TargetAddr::new(Host::Ip(target.ip()), target.port()),
    )
}

/// Hysteria2 obfuscation for an oracle row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hy2Obfs {
    /// No obfuscation.
    None,
    /// Salamander with this pre-shared key.
    Salamander(&'static str),
    /// Gecko with this pre-shared key and packet-size window.
    Gecko {
        psk: &'static str,
        min: u16,
        max: u16,
    },
}

impl Hy2Obfs {
    /// The label suffix for a row (stable across runs; sizes only when
    /// explicit).
    #[must_use]
    pub fn label_suffix(self) -> String {
        match self {
            Self::None => String::new(),
            Self::Salamander(_) => "/obfs-salamander".to_owned(),
            Self::Gecko { psk: _, min, max } => format!("/obfs-gecko-{min}x{max}"),
        }
    }

    /// The typed config fields (client side).
    fn apply_client(self, value: &mut serde_json::Value) {
        match self {
            Self::None => {}
            Self::Salamander(psk) => {
                value["obfs"] = serde_json::json!("salamander");
                value["obfs_password"] = serde_json::json!(psk);
            }
            Self::Gecko { psk, min, max } => {
                value["obfs"] = serde_json::json!("gecko");
                value["obfs_password"] = serde_json::json!(psk);
                value["obfs_min_packet_size"] = serde_json::json!(min);
                value["obfs_max_packet_size"] = serde_json::json!(max);
            }
        }
    }

    /// The sing-box inbound `obfs` object (server side).
    fn apply_server(self, inbound: &mut serde_json::Value) {
        let mut obfs = match self {
            Self::None => return,
            Self::Salamander(psk) => serde_json::json!({ "type": "salamander", "password": psk }),
            Self::Gecko { psk, .. } => serde_json::json!({ "type": "gecko", "password": psk }),
        };
        if let Self::Gecko { min, max, .. } = self {
            if min != leas_proto::proto_spec::GECKO_DEFAULT_MIN_PACKET_SIZE {
                obfs["min_packet_size"] = serde_json::json!(min);
            }
            if max != leas_proto::proto_spec::GECKO_DEFAULT_MAX_PACKET_SIZE {
                obfs["max_packet_size"] = serde_json::json!(max);
            }
        }
        inbound["obfs"] = obfs;
    }
}

/// Hysteria2 inbound JSON — sing-box only (xray-core has no hysteria2
/// inbound). `obfs` selects the obfuscator.
#[must_use]
pub fn hysteria2_inbound(env: &ServerEnv, obfs: Hy2Obfs) -> String {
    let cert_path = env.tmp.join("server.crt").to_string_lossy().into_owned();
    let key_path = env.tmp.join("server.key").to_string_lossy().into_owned();
    let mut inbound = serde_json::json!({
        "type": "hysteria2", "listen": "127.0.0.1", "listen_port": env.port,
        "users": [{ "password": HYSTERIA2_AUTH }],
        "tls": { "enabled": true, "certificate_path": cert_path, "key_path": key_path }
    });
    obfs.apply_server(&mut inbound);
    let json = serde_json::json!({
        "log": { "level": "warn" },
        "inbounds": [inbound],
        "outbounds": [{ "type": "direct" }]
    });
    serde_json::to_string(&json).expect("hysteria2 server config serializes")
}

/// Native client params dialing a Hysteria2 listener (QUIC dial; requires
/// TLS — hysteria2 has no no-TLS mode). `obfs` selects the obfuscator.
#[must_use]
pub fn client_params_hysteria2(
    port: u16,
    target: SocketAddr,
    obfs: Hy2Obfs,
) -> NativeConnectParams {
    let mut protocol_value = serde_json::json!({
        "schema": "Hysteria2",
        "auth": HYSTERIA2_AUTH,
        "security": { "tls": { "enabled": true, "insecure": false } }
    });
    obfs.apply_client(&mut protocol_value);
    let protocol: ProtocolConfig =
        serde_json::from_value(protocol_value).expect("hysteria2 client config parses");
    let server = EndpointEssentials::new("127.0.0.1", port);
    NativeConnectParams::new(
        protocol,
        server,
        TargetAddr::new(Host::Ip(target.ip()), target.port()),
    )
}

/// Shadowsocks inbound JSON for `core`.
///
/// The password is method-derived ([`ss_password`]): classic AEAD rows take
/// [`SS_PASSWORD`], 2022 rows a base64 PSK of exactly the method's key length.
/// `udp` widens xray's `settings.network` to `tcp,udp` (the default is
/// TCP-only); sing-box serves both by default. `tls` adds the stream/TLS layer
/// — xray only: sing-box 1.13's shadowsocks inbound has no `tls` field
/// (`inbounds[0].tls: json: unknown field "tls"`), so a TLS SS row is
/// single-cored to xray (see `tests/shadowsocks.rs`).
#[must_use]
pub fn ss_inbound(
    core: CoreKind,
    env: &ServerEnv,
    tls: &dyn TlsVariant,
    network: &str,
    method: &str,
    udp: bool,
) -> String {
    ss_inbound_with_user(core, env, tls, network, method, udp, None)
}

/// [`ss_inbound`] for a 2022 multi-user row: `password` stays the server
/// identity PSK and `user` becomes the single entry of `users[]`.
#[must_use]
pub fn ss_inbound_multi(
    env: &ServerEnv,
    network: &str,
    method: &str,
    udp: bool,
    user: &str,
) -> String {
    ss_inbound_with_user(
        CoreKind::SingBox,
        env,
        &super::variant::NoTls,
        network,
        method,
        udp,
        Some(user),
    )
}

fn ss_inbound_with_user(
    core: CoreKind,
    env: &ServerEnv,
    tls: &dyn TlsVariant,
    network: &str,
    method: &str,
    udp: bool,
    user: Option<&str>,
) -> String {
    let cert_path = env.tmp.join("server.crt").to_string_lossy().into_owned();
    let key_path = env.tmp.join("server.key").to_string_lossy().into_owned();
    let password = ss_password(method);
    if user.is_some() && core != CoreKind::SingBox {
        panic!("only sing-box's shadowsocks inbound serves multi-user EIH");
    }
    if core == CoreKind::Mihomo {
        // mihomo's shadowsocks listener has no plain-TLS layer (it offers
        // `shadow-tls`, a different protocol); the TLS SS row stays xray-only.
        assert!(
            !tls.tls_enabled(),
            "mihomo's shadowsocks listener cannot serve a TLS stream"
        );
        let mut l = mihomo_listener("ss", "shadowsocks", env);
        l.insert(Yaml::String("cipher".into()), Yaml::String(method.into()));
        l.insert(
            Yaml::String("password".into()),
            Yaml::String(password.to_owned()),
        );
        l.insert(Yaml::String("udp".into()), Yaml::Boolean(udp));
        return mihomo_config(vec![l]);
    }
    let alpn = match network {
        "grpc" => serde_json::json!(["h2"]),
        _ => serde_json::json!(["http/1.1"]),
    };
    // mihomo returned above; the arm exists only to keep the match exhaustive
    // and to fail loudly if that early return is ever dropped.
    let json = match core {
        CoreKind::Mihomo => unreachable!("mihomo's shadowsocks listener is built above"),
        CoreKind::TrojanGo => panic!("shadowsocks rows do not run on trojan-go"),
        CoreKind::Xray => {
            let mut stream = serde_json::json!({ "network": network });
            if tls.tls_enabled() {
                stream["security"] = serde_json::json!("tls");
                stream["tlsSettings"] = serde_json::json!({
                    "certificates": [
                        { "certificateFile": cert_path, "keyFile": key_path }
                    ],
                    "alpn": alpn
                });
            }
            serde_json::json!({
                "inbounds": [{
                    "listen": "127.0.0.1", "port": env.port, "protocol": "shadowsocks",
                    "settings": {
                        "method": method,
                        "password": password,
                        "network": if udp { "tcp,udp" } else { "tcp" }
                    },
                    "streamSettings": stream
                }],
                // freedom blocks private targets by default since 26.10.31.
                "outbounds": [{ "protocol": "freedom", "settings": { "finalRules": [{ "action": "allow", "ip": ["127.0.0.0/8", "::1/128"] }] } }]
            })
        }
        CoreKind::SingBox => {
            let mut inbound = serde_json::json!({
                "type": "shadowsocks", "listen": "127.0.0.1", "listen_port": env.port,
                "method": method, "password": password
            });
            if let Some(user) = user {
                inbound["users"] = serde_json::json!([
                    { "name": "oracle", "password": user }
                ]);
            }
            if tls.tls_enabled() {
                inbound["tls"] = serde_json::json!({
                    "enabled": true,
                    "certificate_path": cert_path,
                    "key_path": key_path,
                    "alpn": alpn
                });
            }
            serde_json::json!({
                "log": { "level": "warn" },
                "inbounds": [inbound],
                "outbounds": [{ "type": "direct" }]
            })
        }
    };
    serde_json::to_string(&json).expect("shadowsocks server config serializes")
}

/// Native client params dialing a Shadowsocks listener.
///
/// `SsConfig` has no transport field: the row is a plain TCP dial, plus the
/// optional TLS layer the chain applies when `tls.tls_enabled()` (the SS UDP
/// relay dials the server's own UDP port, so a UDP row never carries a
/// security layer — `ss::udp::connect_udp` refuses one).
#[must_use]
pub fn client_params_ss(
    port: u16,
    target: SocketAddr,
    tls: &dyn TlsVariant,
    network: &str,
    method: &str,
) -> NativeConnectParams {
    client_params_ss_with_user(port, target, tls, network, method, None)
}

/// [`client_params_ss`] for a 2022 multi-user row: the password becomes
/// `serverPSK:userPSK`.
#[must_use]
pub fn client_params_ss_multi(
    port: u16,
    target: SocketAddr,
    method: &str,
    user: &str,
) -> NativeConnectParams {
    client_params_ss_with_user(
        port,
        target,
        &super::variant::NoTls,
        "tcp",
        method,
        Some(user),
    )
}

fn client_params_ss_with_user(
    port: u16,
    target: SocketAddr,
    tls: &dyn TlsVariant,
    network: &str,
    method: &str,
    user: Option<&str>,
) -> NativeConnectParams {
    let password = match user {
        Some(user) => format!("{}:{user}", ss_password(method)),
        None => ss_password(method).to_owned(),
    };
    let mut protocol_value = serde_json::json!({
        "schema": "Ss",
        "method": method,
        "password": password
    });
    if tls.tls_enabled() {
        protocol_value["security"] = client_security(tls, network);
    }
    let protocol: ProtocolConfig =
        serde_json::from_value(protocol_value).expect("ss client config parses");
    let server = EndpointEssentials::new("127.0.0.1", port);
    NativeConnectParams::new(
        protocol,
        server,
        TargetAddr::new(Host::Ip(target.ip()), target.port()),
    )
}

#[cfg(test)]
mod tests {
    use super::super::harness::generate_certs;
    use super::super::variant::{FingerprintTls, NoTls, RealityTls, StandardTls};
    use super::*;
    use leas_proto::proto_spec::{ProtoSpec, SecurityConfig};
    use rstest::rstest;

    /// The boxed TLS input the `client_params_security_per_tls_variant` table
    /// carries, so one case list can hold the heterogeneous fixtures
    /// (`RealityTls::fresh`, `FingerprintTls`, `StandardTls`, `NoTls`).
    type Tls = Box<dyn TlsVariant>;

    #[test]
    fn reality_keypair_round_trips() {
        let (private, pbk) = reality_keypair();
        let priv_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&private)
            .unwrap();
        let pbk_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&pbk)
            .unwrap();
        assert_eq!(priv_bytes.len(), 32);
        assert_eq!(pbk_bytes.len(), 32);
        // The public key must be the X25519 of the private key (base point).
        let expected = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(
            <[u8; 32]>::try_from(priv_bytes.as_slice()).unwrap(),
        ));
        assert_eq!(expected.as_bytes().as_slice(), pbk_bytes.as_slice());
    }

    #[test]
    fn reality_sid_is_8_hex_chars() {
        let sid = reality_sid();
        assert_eq!(sid.len(), 8);
        assert!(sid.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn kcp_mask_config_is_innermost_first() {
        // `finalmask.udp` is reversed before the transports are wrapped
        // (`finalmask/finalmask.go`, `NewFinalMask`), so the first entry is
        // the innermost one: the camouflage header must come before the
        // envelope, or the server reads the header bytes as envelope framing
        // ("mkcp/original: invalid auth") and drops every datagram.
        let out = apply_kcp_mask(r#"{"inbounds":[{"streamSettings":{}}]}"#, "srtp", "seed");
        let config: serde_json::Value = serde_json::from_str(&out).unwrap();
        let masks = config["inbounds"][0]["streamSettings"]["finalmask"]["udp"]
            .as_array()
            .expect("udp mask array")
            .clone();
        assert_eq!(masks.len(), 2);
        assert_eq!(masks[0]["settings"]["header"], "srtp");
        assert_eq!(masks[1]["settings"]["value"], "seed");
        // One type for both entries: the old `mkcp-original`/`header-*` ids
        // no longer decode.
        assert!(
            masks.iter().all(|m| m["type"] == "mkcp-legacy"),
            "{masks:?}"
        );
    }

    #[test]
    fn reality_inbound_serializes_per_core_dialect() {
        let tls = RealityTls::fresh();
        let env = ServerEnv {
            port: 12345,
            certs: &generate_certs(),
            tmp: std::path::Path::new("/tmp"),
            echo: "127.0.0.1:9999".parse().unwrap(),
            tls_echo: "127.0.0.1:9443".parse().unwrap(),
            inner_tls_echo: None,
            udp_echo: None,
        };
        let xray: serde_json::Value = serde_json::from_str(&vless_inbound(
            CoreKind::Xray,
            &env,
            None,
            &tls,
            "tcp",
            None,
            None,
        ))
        .unwrap();
        let settings = &xray["inbounds"][0]["streamSettings"]["realitySettings"];
        assert_eq!(settings["show"], false);
        assert_eq!(settings["dest"], "127.0.0.1:9443");
        assert_eq!(settings["serverNames"][0], "localhost");
        assert_eq!(settings["privateKey"], tls.reality_private_key().unwrap());
        assert_eq!(settings["shortIds"][0], tls.reality_sid().unwrap());

        let sing: serde_json::Value = serde_json::from_str(&vless_inbound(
            CoreKind::SingBox,
            &env,
            None,
            &tls,
            "tcp",
            None,
            None,
        ))
        .unwrap();
        let tls_block = &sing["inbounds"][0]["tls"];
        let reality = &tls_block["reality"];
        assert_eq!(tls_block["server_name"], "localhost");
        assert_eq!(reality["enabled"], true);
        assert_eq!(reality["handshake"]["server"], "127.0.0.1");
        assert_eq!(reality["handshake"]["server_port"], 9443);
        assert_eq!(reality["private_key"], tls.reality_private_key().unwrap());
        assert_eq!(reality["short_id"][0], tls.reality_sid().unwrap());
    }

    /// Every `TlsVariant` drives the client `security` object: REALITY carries
    /// the server's pbk/sid, the fingerprint engine sets `fp`, stock TLS leaves
    /// it unset, and `NoTls` omits the object entirely.
    #[rstest]
    #[case::reality(Box::new(RealityTls::fresh()) as Tls, Some("reality"), Some("chrome"))]
    #[case::fingerprint(Box::new(FingerprintTls("chrome")) as Tls, Some("tls"), Some("chrome"))]
    #[case::standard(Box::new(StandardTls) as Tls, Some("tls"), None)]
    #[case::no_tls(Box::new(NoTls) as Tls, None, None)]
    fn client_params_security_per_tls_variant(
        #[case] tls: Tls,
        #[case] expected_type: Option<&str>,
        #[case] expected_fp: Option<&str>,
    ) {
        let target = "1.2.3.4:80".parse().unwrap();
        // `NoTls` omits the `security` key entirely, so the object is absent;
        // every other variant carries its own security object (kcp vs tcp does
        // not matter for the non-reality ALPN dialect here).
        let network = if tls.tls_enabled() { "tcp" } else { "kcp" };
        let params = client_params_vless(12345, target, None, &*tls, network, None, None, false);
        let sec = params.protocol.security();
        assert_eq!(sec.and_then(SecurityConfig::type_str), expected_type);
        assert_eq!(sec.and_then(SecurityConfig::fp), expected_fp);
        // REALITY carries the server's pbk/sid pair (the client consumes it).
        if expected_type == Some("reality") {
            let sec = sec.expect("reality params carry a security object");
            assert_eq!(sec.pbk(), tls.reality_pbk());
            assert_eq!(sec.sid(), tls.reality_sid());
        }
    }

    #[test]
    fn client_params_xhttp_mode_drives_dialect() {
        use leas_native::context::LinkContext;

        let target = "1.2.3.4:80".parse().unwrap();
        let dest = TargetAddr::new(Host::Domain("dest.test".into()), 80);
        let mode_of = |params: NativeConnectParams| {
            LinkContext::new(params, dest.clone())
                .transport_xhttp()
                .and_then(|c| c.mode.as_deref())
                .map(str::to_string)
        };
        // Default (None) → the mode key is omitted (the native dial
        // auto-selects: packet-up, stream-one under reality); an explicit
        // mode passes through.
        let packet = client_params_vless(
            12345,
            target,
            None,
            &StandardTls,
            "xhttp",
            None,
            None,
            false,
        );
        assert_eq!(mode_of(packet).as_deref(), None);
        let stream = client_params_vless(
            12345,
            target,
            None,
            &StandardTls,
            "xhttp",
            Some("stream-up"),
            None,
            false,
        );
        assert_eq!(mode_of(stream).as_deref(), Some("stream-up"));
    }

    #[test]
    fn xhttp3_emits_h3_alpn_both_sides_and_dispatches_quic() {
        use leas_native::transport::xhttp::e2e_http_version;

        // Server: xray splithttp listener with exactly-one ALPN "h3" → the
        // QUIC/HTTP-3 mode (hub.go isH3; no quic_settings needed).
        let env = ServerEnv {
            port: 12345,
            certs: &generate_certs(),
            tmp: std::path::Path::new("/tmp"),
            echo: "127.0.0.1:9999".parse().unwrap(),
            tls_echo: "127.0.0.1:9443".parse().unwrap(),
            inner_tls_echo: None,
            udp_echo: None,
        };
        let server: serde_json::Value = serde_json::from_str(&vless_inbound(
            CoreKind::Xray,
            &env,
            None,
            &StandardTls,
            "xhttp3",
            None,
            None,
        ))
        .unwrap();
        assert_eq!(
            server["inbounds"][0]["streamSettings"]["network"],
            "splithttp"
        );
        assert_eq!(
            server["inbounds"][0]["streamSettings"]["tlsSettings"]["alpn"],
            serde_json::json!(["h3"])
        );

        // Client: xhttp transport + the h3 ALPN → the QUIC dispatch decision.
        let target = "1.2.3.4:80".parse().unwrap();
        let params = client_params_vless(
            12345,
            target,
            None,
            &StandardTls,
            "xhttp3",
            None,
            None,
            false,
        );
        assert_eq!(params.protocol.transport_type(), Some("xhttp"));
        let sec = params.protocol.security().unwrap();
        assert_eq!(sec.alpn(), Some("h3"));
        assert_eq!(e2e_http_version(Some(sec)), "3");
    }

    /// A `Flow::Vision` row lands the flow in xray's `settings.clients[0].flow`.
    #[test]
    fn vless_flow_in_xray_clients() {
        let env = ServerEnv {
            port: 12345,
            certs: &generate_certs(),
            tmp: std::path::Path::new("/tmp"),
            echo: "127.0.0.1:9999".parse().unwrap(),
            tls_echo: "127.0.0.1:9443".parse().unwrap(),
            inner_tls_echo: None,
            udp_echo: None,
        };
        let xray: serde_json::Value = serde_json::from_str(&vless_inbound(
            CoreKind::Xray,
            &env,
            Some(Flow::Vision),
            &StandardTls,
            "tcp",
            None,
            None,
        ))
        .unwrap();
        assert_eq!(
            xray["inbounds"][0]["settings"]["clients"][0]["flow"],
            "xtls-rprx-vision"
        );
    }

    /// The same row lands the flow in sing-box's `users[0].flow`.
    #[test]
    fn vless_flow_in_sing_box_users() {
        let env = ServerEnv {
            port: 12345,
            certs: &generate_certs(),
            tmp: std::path::Path::new("/tmp"),
            echo: "127.0.0.1:9999".parse().unwrap(),
            tls_echo: "127.0.0.1:9443".parse().unwrap(),
            inner_tls_echo: None,
            udp_echo: None,
        };
        let sing: serde_json::Value = serde_json::from_str(&vless_inbound(
            CoreKind::SingBox,
            &env,
            Some(Flow::Vision),
            &StandardTls,
            "tcp",
            None,
            None,
        ))
        .unwrap();
        assert_eq!(sing["inbounds"][0]["users"][0]["flow"], "xtls-rprx-vision");
    }

    /// The REALITY inbound carries the flow too.
    #[test]
    fn vless_flow_in_reality_inbound() {
        let env = ServerEnv {
            port: 12345,
            certs: &generate_certs(),
            tmp: std::path::Path::new("/tmp"),
            echo: "127.0.0.1:9999".parse().unwrap(),
            tls_echo: "127.0.0.1:9443".parse().unwrap(),
            inner_tls_echo: None,
            udp_echo: None,
        };
        let reality = RealityTls::fresh();
        let xray_reality: serde_json::Value = serde_json::from_str(&vless_inbound(
            CoreKind::Xray,
            &env,
            Some(Flow::Vision),
            &reality,
            "tcp",
            None,
            None,
        ))
        .unwrap();
        assert_eq!(
            xray_reality["inbounds"][0]["settings"]["clients"][0]["flow"],
            "xtls-rprx-vision"
        );
    }

    /// Client JSON: the flow reaches the native client's `VlessConfig`.
    #[test]
    fn vless_flow_in_client_params() {
        let target = "1.2.3.4:80".parse().unwrap();
        let params = client_params_vless(
            12345,
            target,
            Some(Flow::Vision),
            &StandardTls,
            "tcp",
            None,
            None,
            false,
        );
        let ProtocolConfig::Vless(vless) = &params.protocol else {
            panic!("expected a vless client config");
        };
        assert_eq!(vless.flow.as_deref(), Some("xtls-rprx-vision"));
    }

    #[test]
    fn udp443_flow_server_truncates_client_full() {
        let env = ServerEnv {
            port: 12345,
            certs: &generate_certs(),
            tmp: std::path::Path::new("/tmp"),
            echo: "127.0.0.1:9999".parse().unwrap(),
            tls_echo: "127.0.0.1:9443".parse().unwrap(),
            inner_tls_echo: None,
            udp_echo: None,
        };
        let target = "1.2.3.4:80".parse().unwrap();

        // Server JSON: the udp443 suffix is client-side only — the server
        // validates the request's wire addon (`xtls-rprx-vision`, the
        // truncated form — spec §4.3), so both cores get the truncated
        // flow (xray clients[] / sing-box users[]).
        for core in [CoreKind::Xray, CoreKind::SingBox] {
            let server: serde_json::Value = serde_json::from_str(&vless_inbound(
                core,
                &env,
                Some(Flow::Udp443),
                &StandardTls,
                "tcp",
                None,
                None,
            ))
            .unwrap();
            let flow = &server["inbounds"][0]["settings"]["clients"][0]["flow"];
            let flow_sing = &server["inbounds"][0]["users"][0]["flow"];
            let emitted = match core {
                CoreKind::Xray => flow,
                CoreKind::SingBox => flow_sing,
                CoreKind::Mihomo => unreachable!("the loop covers the two JSON cores"),
                CoreKind::TrojanGo => unreachable!("flow rows never run on trojan-go"),
            };
            assert_eq!(emitted, "xtls-rprx-vision");
        }

        // Client JSON: the native client's VlessConfig keeps the full
        // udp443 name — connect_udp dispatches on it (mux-forced XUDP).
        let params = client_params_vless(
            12345,
            target,
            Some(Flow::Udp443),
            &StandardTls,
            "tcp",
            None,
            None,
            false,
        );
        let ProtocolConfig::Vless(vless) = &params.protocol else {
            panic!("expected a vless client config");
        };
        assert_eq!(vless.flow.as_deref(), Some("xtls-rprx-vision-udp443"));
    }

    #[test]
    fn vless_flow_omitted_when_none() {
        let env = ServerEnv {
            port: 12345,
            certs: &generate_certs(),
            tmp: std::path::Path::new("/tmp"),
            echo: "127.0.0.1:9999".parse().unwrap(),
            tls_echo: "127.0.0.1:9443".parse().unwrap(),
            inner_tls_echo: None,
            udp_echo: None,
        };
        let target = "1.2.3.4:80".parse().unwrap();

        // Neither xray's clients[0] nor sing-box's users[0] carry a flow key.
        for core in [CoreKind::Xray, CoreKind::SingBox] {
            let server: serde_json::Value = serde_json::from_str(&vless_inbound(
                core,
                &env,
                None,
                &StandardTls,
                "tcp",
                None,
                None,
            ))
            .unwrap();
            assert!(server["inbounds"][0]["settings"]["clients"][0]["flow"].is_null());
            assert!(server["inbounds"][0]["users"][0]["flow"].is_null());
        }

        let params =
            client_params_vless(12345, target, None, &StandardTls, "tcp", None, None, false);
        let ProtocolConfig::Vless(vless) = &params.protocol else {
            panic!("expected a vless client config");
        };
        assert!(vless.flow.is_none());
    }

    #[test]
    fn no_tls_inbound_has_no_security_layer() {
        // The kcp_plain row's server config must be GENUINELY no-TLS: xray
        // streamSettings without `security`/`tlsSettings`, sing-box without
        // a `tls` object — not cert TLS in disguise.
        let env = ServerEnv {
            port: 12345,
            certs: &generate_certs(),
            tmp: std::path::Path::new("/tmp"),
            echo: "127.0.0.1:9999".parse().unwrap(),
            tls_echo: "127.0.0.1:9443".parse().unwrap(),
            inner_tls_echo: None,
            udp_echo: None,
        };
        let xray: serde_json::Value = serde_json::from_str(&vless_inbound(
            CoreKind::Xray,
            &env,
            None,
            &NoTls,
            "kcp",
            None,
            None,
        ))
        .unwrap();
        let stream = &xray["inbounds"][0]["streamSettings"];
        assert_eq!(stream["network"], "kcp");
        assert!(stream.get("security").is_none());
        assert!(stream.get("tlsSettings").is_none());
        assert!(stream.get("kcpSettings").is_some());

        let sing: serde_json::Value = serde_json::from_str(&vless_inbound(
            CoreKind::SingBox,
            &env,
            None,
            &NoTls,
            "kcp",
            None,
            None,
        ))
        .unwrap();
        let inbound = &sing["inbounds"][0];
        assert!(inbound.get("tls").is_none());
        assert!(inbound["users"][0]["uuid"].is_string());
    }

    #[test]
    fn ss_password_matches_the_method_key_length() {
        // Classic rows take an arbitrary string (MD5 EVP_BytesToKey); a 2022
        // row's PSK must decode to exactly the method's key length — any
        // other length is a fatal `password_key` error in the connect path.
        let len = |pw: &str| {
            base64::engine::general_purpose::STANDARD
                .decode(pw)
                .map(|b| b.len())
        };
        assert_eq!(ss_password("aes-128-gcm"), SS_PASSWORD);
        assert_eq!(ss_password("xchacha20-ietf-poly1305"), SS_PASSWORD);
        assert_eq!(len(ss_password("2022-blake3-aes-128-gcm")), Ok(16));
        assert_eq!(len(ss_password("2022-blake3-aes-256-gcm")), Ok(32));
        assert_eq!(len(ss_password("2022-blake3-chacha20-poly1305")), Ok(32));
        // Fail-closed, not prefix-matched: an unknown 2022 name does NOT get
        // a plausible 32-byte PSK — it gets the non-base64 classic password,
        // so `password_key` refuses it.
        assert_eq!(ss_password("2022-blake3-aes-192-gcm"), SS_PASSWORD);
    }

    /// Plain TCP row, xray dialect: `settings.{method,password,network}` and a
    /// streamSettings WITHOUT a security layer.
    #[test]
    fn ss_xray_inbound_omits_the_security_layer() {
        let env = ServerEnv {
            port: 12345,
            certs: &generate_certs(),
            tmp: std::path::Path::new("/tmp"),
            echo: "127.0.0.1:9999".parse().unwrap(),
            tls_echo: "127.0.0.1:9443".parse().unwrap(),
            inner_tls_echo: None,
            udp_echo: None,
        };
        let xray: serde_json::Value = serde_json::from_str(&ss_inbound(
            CoreKind::Xray,
            &env,
            &NoTls,
            "tcp",
            "aes-128-gcm",
            false,
        ))
        .unwrap();
        let settings = &xray["inbounds"][0]["settings"];
        assert_eq!(settings["method"], "aes-128-gcm");
        assert_eq!(settings["password"], SS_PASSWORD);
        assert_eq!(settings["network"], "tcp");
        let stream = &xray["inbounds"][0]["streamSettings"];
        assert!(stream.get("security").is_none());
        assert!(stream.get("tlsSettings").is_none());
    }

    /// Plain TCP row, sing-box dialect: the same values top-level and no `tls`
    /// object.
    #[test]
    fn ss_sing_box_inbound_takes_the_values_top_level() {
        let env = ServerEnv {
            port: 12345,
            certs: &generate_certs(),
            tmp: std::path::Path::new("/tmp"),
            echo: "127.0.0.1:9999".parse().unwrap(),
            tls_echo: "127.0.0.1:9443".parse().unwrap(),
            inner_tls_echo: None,
            udp_echo: None,
        };
        let sing: serde_json::Value = serde_json::from_str(&ss_inbound(
            CoreKind::SingBox,
            &env,
            &NoTls,
            "tcp",
            "aes-128-gcm",
            false,
        ))
        .unwrap();
        let inbound = &sing["inbounds"][0];
        assert_eq!(inbound["type"], "shadowsocks");
        assert_eq!(inbound["method"], "aes-128-gcm");
        assert_eq!(inbound["password"], SS_PASSWORD);
        assert!(inbound.get("tls").is_none());
    }

    /// Client params parse as an Ss config: the method/password pair and the
    /// omitted-vs-present `security` key.
    #[test]
    fn ss_client_params_round_trip_the_security_key() {
        let target = "1.2.3.4:80".parse().unwrap();
        let params = client_params_ss(12345, target, &NoTls, "tcp", "2022-blake3-aes-256-gcm");
        match &params.protocol {
            ProtocolConfig::Ss(cfg) => {
                assert_eq!(cfg.method.as_str(), "2022-blake3-aes-256-gcm");
                assert_eq!(cfg.password, SS_2022_KEY);
                assert!(cfg.security.is_empty());
            }
            other => panic!("expected an Ss config, got {other:?}"),
        }
        let tls_params = client_params_ss(12345, target, &StandardTls, "tcp", "aes-128-gcm");
        match &tls_params.protocol {
            ProtocolConfig::Ss(cfg) => {
                assert_eq!(cfg.security.type_str(), Some("tls"));
            }
            other => panic!("expected an Ss config, got {other:?}"),
        }
    }

    /// The UDP row widens ONLY xray's `network` to `tcp,udp` (sing-box serves
    /// both networks by default) and the 2022 method carries its PSK.
    #[test]
    fn ss_udp_row_widens_only_xray_network() {
        let env = ServerEnv {
            port: 12345,
            certs: &generate_certs(),
            tmp: std::path::Path::new("/tmp"),
            echo: "127.0.0.1:9999".parse().unwrap(),
            tls_echo: "127.0.0.1:9443".parse().unwrap(),
            inner_tls_echo: None,
            udp_echo: None,
        };
        let udp: serde_json::Value = serde_json::from_str(&ss_inbound(
            CoreKind::Xray,
            &env,
            &NoTls,
            "tcp",
            "2022-blake3-aes-256-gcm",
            true,
        ))
        .unwrap();
        assert_eq!(udp["inbounds"][0]["settings"]["network"], "tcp,udp");
        assert_eq!(udp["inbounds"][0]["settings"]["password"], SS_2022_KEY);
        // sing-box is UDP-capable by default and carries no `network` field.
        let sing: serde_json::Value = serde_json::from_str(&ss_inbound(
            CoreKind::SingBox,
            &env,
            &NoTls,
            "tcp",
            "2022-blake3-aes-256-gcm",
            true,
        ))
        .unwrap();
        assert!(sing["inbounds"][0].get("network").is_none());
    }
}

/// The AnyTLS password shared by the server configs and the client params.
pub const ANYTLS_PASSWORD: &str = "anytls-test-password";
/// TUIC v5 user identity shared by the server config and client params.
pub const TUIC_UUID: &str = "36106e0f-4d9a-470b-a3fd-535f3b7a1e92";
pub const TUIC_PASSWORD: &str = "tuic-test-password";

/// AnyTLS inbound for `core`.
///
/// sing-box: `type: "anytls"` with a `users` array and an explicit TLS block
/// (`protocol/anytls/inbound.go`). mihomo: an `anytls` listener whose `users`
/// map is `user -> password` and whose certificate keys are
/// `certificate`/`private-key` (`listener/config/anytls.go`). xray-core has no
/// AnyTLS inbound.
#[must_use]
pub fn anytls_inbound(core: CoreKind, env: &ServerEnv) -> String {
    let cert_path = env.tmp.join("server.crt").to_string_lossy().into_owned();
    let key_path = env.tmp.join("server.key").to_string_lossy().into_owned();
    match core {
        CoreKind::SingBox => {
            let inbound = serde_json::json!({
                "type": "anytls", "listen": "127.0.0.1", "listen_port": env.port,
                "users": [{ "password": ANYTLS_PASSWORD }],
                "tls": {
                    "enabled": true,
                    "certificate_path": cert_path,
                    "key_path": key_path
                }
            });
            let json = serde_json::json!({
                "log": { "level": "warn" },
                "inbounds": [inbound],
                "outbounds": [{ "type": "direct" }]
            });
            serde_json::to_string(&json).expect("anytls server config serializes")
        }
        CoreKind::Mihomo => {
            let mut listener = mihomo_listener("anytls", "anytls", env);
            let mut users = yaml_rust2::yaml::Hash::new();
            users.insert(
                Yaml::String("leas".into()),
                Yaml::String(ANYTLS_PASSWORD.into()),
            );
            listener.insert(Yaml::String("users".into()), Yaml::Hash(users));
            listener.insert(Yaml::String("certificate".into()), Yaml::String(cert_path));
            listener.insert(Yaml::String("private-key".into()), Yaml::String(key_path));
            mihomo_config(vec![listener])
        }
        CoreKind::Xray => {
            panic!("xray-core has no anytls inbound — keep the row on sing-box/mihomo")
        }
        CoreKind::TrojanGo => panic!("anytls rows do not run on trojan-go"),
    }
}

/// TUIC v5 inbound for `core` (sing-box JSON or mihomo `listeners:` YAML).
/// The harness cert is the server identity; ALPN is `h3`. `zero_rtt` is
/// sing-box-only (mihomo's listener surface has no early-data switch).
#[must_use]
pub fn tuic_inbound(core: CoreKind, env: &ServerEnv, zero_rtt: bool) -> String {
    let cert_path = env.tmp.join("server.crt").to_string_lossy().into_owned();
    let key_path = env.tmp.join("server.key").to_string_lossy().into_owned();
    match core {
        CoreKind::SingBox => {
            let mut inbound = serde_json::json!({
                "type": "tuic", "listen": "127.0.0.1", "listen_port": env.port,
                "users": [{ "uuid": TUIC_UUID, "password": TUIC_PASSWORD }],
                "congestion_control": "cubic",
                "tls": {
                    "enabled": true,
                    "certificate_path": cert_path,
                    "key_path": key_path,
                    "alpn": ["h3"]
                }
            });
            if zero_rtt {
                inbound["zero_rtt_handshake"] = serde_json::json!(true);
            }
            let json = serde_json::json!({
                "log": { "level": "warn" },
                "inbounds": [inbound],
                "outbounds": [{ "type": "direct" }]
            });
            serde_json::to_string(&json).expect("tuic server config serializes")
        }
        CoreKind::Mihomo => {
            assert!(
                !zero_rtt,
                "mihomo TUIC listener exposes no zero_rtt_handshake switch"
            );
            let mut listener = mihomo_listener("tuic", "tuic", env);
            let mut users = yaml_rust2::yaml::Hash::new();
            users.insert(
                Yaml::String(TUIC_UUID.into()),
                Yaml::String(TUIC_PASSWORD.into()),
            );
            listener.insert(Yaml::String("users".into()), Yaml::Hash(users));
            listener.insert(Yaml::String("certificate".into()), Yaml::String(cert_path));
            listener.insert(Yaml::String("private-key".into()), Yaml::String(key_path));
            listener.insert(
                Yaml::String("alpn".into()),
                Yaml::Array(vec![Yaml::String("h3".into())]),
            );
            mihomo_config(vec![listener])
        }
        CoreKind::Xray => panic!("xray-core has no TUIC inbound — keep the row on sing-box/mihomo"),
        CoreKind::TrojanGo => panic!("tuic rows do not run on trojan-go"),
    }
}

/// Native client params dialing a TUIC listener. `mode` is the row's
/// `udp_relay_mode` (`native` or `quic`); TCP rows carry `native`.
#[must_use]
pub fn client_params_tuic(port: u16, target: SocketAddr, mode: &str) -> NativeConnectParams {
    let protocol_value = serde_json::json!({
        "schema": "Tuic",
        "uuid": TUIC_UUID,
        "password": TUIC_PASSWORD,
        "congestion_control": "cubic",
        "udp_relay_mode": mode,
        "security": { "tls": { "enabled": true, "insecure": false, "alpn": "h3" } }
    });
    let protocol: ProtocolConfig =
        serde_json::from_value(protocol_value).expect("tuic client config parses");
    let server = EndpointEssentials::new("127.0.0.1", port);
    NativeConnectParams::new(
        protocol,
        server,
        TargetAddr::new(Host::Ip(target.ip()), target.port()),
    )
}

/// Native client params dialing an AnyTLS listener.
///
/// The typed config carries no TLS block: AnyTLS's TLS is implicit in the
/// protocol, and the native dial supplies the default (cert-verified) one.
#[must_use]
pub fn client_params_anytls(port: u16, target: SocketAddr) -> NativeConnectParams {
    let protocol_value = serde_json::json!({
        "schema": "AnyTls",
        "password": ANYTLS_PASSWORD
    });
    let protocol: ProtocolConfig =
        serde_json::from_value(protocol_value).expect("anytls client config parses");
    NativeConnectParams::new(
        protocol,
        EndpointEssentials::new("127.0.0.1", port),
        TargetAddr::new(Host::Ip(target.ip()), target.port()),
    )
}
