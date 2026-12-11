//! `VMess` — native client (modern AEAD, xtls dialect).
//!
//! Wire contract: `thirdparty/Xray-core/proxy/vmess/encoding/{client,encoding,server}.go`
//! and `proxy/vmess/aead/` (MIT). Payload security: AES-128-GCM or
//! chacha20-poly1305; xray-core 26.x refuses `none`/`zero`/`auto` body
//! streams server-side.

use leas_proto::proto_spec::VmessConfig;

use crate::BoxStream;
use crate::context::LinkContext;
use crate::error::NativeError;
use crate::protocol::first_flight::HeaderFirst;
use crate::protocol::vmess::header::{
    SECURITY_AES128_GCM, SECURITY_CHACHA20_POLY1305, Session, encode_request, encode_request_legacy,
};
use crate::protocol::vmess::keys::cmd_key;
use crate::protocol::vmess::stream::VmessClientStream;

pub mod header;
pub mod keys;
pub mod legacy;
pub mod pad;
pub mod stream;
pub mod udp;

/// Parsed `alterId` (`0` = the AEAD wire). A non-zero value selects the
/// pre-AEAD header, and it bounds the derived-ID chain the header's `idHash`
/// authenticates with.
#[must_use]
pub fn alter_id(cfg: &VmessConfig) -> u32 {
    cfg.alter_id
        .as_deref()
        .and_then(|v| v.trim().parse::<u32>().ok())
        .unwrap_or(0)
}

/// True when the config asks for the legacy (`alterId > 0`) wire.
#[must_use]
pub fn is_legacy(cfg: &VmessConfig) -> bool {
    alter_id(cfg) > 0
}

/// Validate the `VMess` payload security the config requests.
pub fn check_security(cfg: &VmessConfig) -> Result<(), NativeError> {
    security_byte(cfg).map(|_| ())
}

/// Map the requested `security.enc` to the header security byte.
pub fn security_byte(cfg: &VmessConfig) -> Result<u8, NativeError> {
    match cfg.security.enc.as_deref() {
        None | Some("" | "auto" | "aes-128-gcm") => Ok(SECURITY_AES128_GCM),
        Some("chacha20-poly1305") => Ok(SECURITY_CHACHA20_POLY1305),
        Some(other) => Err(NativeError::Config(format!(
            "vmess payload security {other:?} not supported (native core: aes-128-gcm, chacha20-poly1305)"
        ))),
    }
}

/// Write the AEAD request header for `command` and wrap the stream in the
/// record tunnel — the ONE `VMess` handshake, shared by [`connect`]
/// (command 1) and [`connect_udp`] (command 2).
// Kept async: its two callers are async arms of the same dispatch shape, and
// the header write no longer needs to await anything.
#[allow(clippy::unused_async)]
async fn handshake(
    ctx: &LinkContext,
    stream: BoxStream,
    cfg: &VmessConfig,
    command: u8,
) -> Result<VmessClientStream, NativeError> {
    check_security(cfg)?;
    let uuid = crate::protocol::vless::header::uuid_bytes(&cfg.uuid)?;
    let ck = cmd_key(&uuid);
    let alters = alter_id(cfg);
    // The legacy response keys are md5(request key/iv), not sha256[:16].
    let mut session = if alters > 0 {
        Session::new_legacy()
    } else {
        Session::new()
    };
    session.security = security_byte(cfg)?;

    let mut entropy = |out: &mut [u8]| {
        use ring::rand::{SecureRandom, SystemRandom};
        SystemRandom::new().fill(out).expect("rng failure");
    };
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0);
    if alters > 0 {
        // Legacy (`alterId > 0`) wire: plaintext idHash prefix, CFB-encrypted
        // header. The CFB on the read side covers only the 4-byte response
        // peel — `VmessRead` owns it — so the tunnel wraps the raw stream.
        let request = encode_request_legacy(
            &uuid,
            alters,
            &ck,
            &session,
            &ctx.target,
            command,
            ts,
            &mut entropy,
        )?;
        // Header waits for the first payload (see `first_flight`).
        let framed: BoxStream = Box::new(HeaderFirst::new(stream, request));
        return Ok(VmessClientStream::with_ack_slot_legacy(
            framed,
            session,
            ctx.ack.clone(),
        ));
    }
    let request = encode_request(&ck, &session, &ctx.target, command, ts, &mut entropy)?;
    // Header waits for the first payload (see `first_flight`).
    let framed: BoxStream = Box::new(HeaderFirst::new(stream, request));
    Ok(VmessClientStream::with_ack_slot(
        framed,
        session,
        ctx.ack.clone(),
    ))
}

/// Connect through a `VMess` outbound over an already-secured stream.
pub async fn connect(
    ctx: &LinkContext,
    stream: BoxStream,
    cfg: &VmessConfig,
) -> Result<BoxStream, NativeError> {
    let tunnel = handshake(ctx, stream, cfg, header::COMMAND_TCP).await?;
    Ok(Box::new(tunnel))
}

/// Connect through a `VMess` outbound with a UDP datagram tunnel (command
/// 0x02).
///
/// The request header carries command `0x02` and the destination; each
/// datagram is one AEAD record over the tunnel (no per-packet address) —
/// the `udp::PacketConn` view over the [`VmessClientStream`], which keeps
/// the header destination so a `send` naming a different one is refused
/// rather than mis-routed.
pub async fn connect_udp(
    ctx: &LinkContext,
    stream: BoxStream,
    cfg: &VmessConfig,
) -> Result<udp::PacketConn<BoxStream>, NativeError> {
    let tunnel = handshake(ctx, stream, cfg, header::COMMAND_UDP).await?;
    Ok(udp::PacketConn::new(tunnel, &ctx.target))
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use leas_proto::proto_spec::endpoint::EndpointEssentials;
    use rstest::rstest;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::addr::{Host, TargetAddr};
    use crate::context::NativeConnectParams;

    fn vcfg(enc: &str) -> VmessConfig {
        serde_json::from_value(serde_json::json!({
            "schema": "Vmess",
            "uuid": "00000000-0000-0000-0000-000000000000",
            "security": { "enc": enc },
            "transport": { "type": "tcp" }
        }))
        .expect("vmess config parses")
    }

    fn cfg_with_alter_id(alter_id: Option<&str>) -> VmessConfig {
        let mut obj = serde_json::json!({
            "schema": "Vmess",
            "uuid": "00000000-0000-0000-0000-000000000000",
            "transport": { "type": "tcp" }
        });
        if let Some(v) = alter_id {
            obj["alter_id"] = serde_json::json!(v);
        }
        serde_json::from_value(obj).expect("vmess config parses")
    }

    /// `alter_id` is what selects the wire: a parseable non-zero value is the
    /// legacy (`alterId > 0`) branch, while absent, empty, zero and
    /// unparseable values stay on the AEAD wire.
    #[rstest]
    #[case::legacy(Some("4"), 4, true)]
    #[case::zero(Some("0"), 0, false)]
    #[case::empty(Some(""), 0, false)]
    #[case::absent(None, 0, false)]
    #[case::unparseable(Some("abc"), 0, false)]
    fn alter_id_selects_the_wire(
        #[case] alter_id: Option<&str>,
        #[case] expected: u32,
        #[case] legacy: bool,
    ) {
        let cfg = cfg_with_alter_id(alter_id);
        assert_eq!(super::alter_id(&cfg), expected);
        assert_eq!(is_legacy(&cfg), legacy);
    }

    /// The selection reaches the wire: an `alterId = 4` dial emits the
    /// alter-ID HMAC-MD5 idHash prefix, not the AEAD authentication prefix.
    ///
    /// The header carries the handshake's own timestamp, so the prefix is
    /// matched against a small window around `now` — a regression to the AEAD
    /// header cannot match any candidate (the AEAD auth ID is AES-ECB over a
    /// ts/rand/CRC block, not this HMAC).
    #[test]
    fn legacy_alter_id_dial_writes_the_alter_id_hmac_prefix() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let (client_side, mut server_side) = tokio::io::duplex(8192);
            let cfg = cfg_with_alter_id(Some("4"));
            let target = TargetAddr::new(Host::Ip("127.0.0.1".parse().unwrap()), 80);
            let ctx = LinkContext::with_auth_ack(
                NativeConnectParams::new(
                    leas_proto::proto_spec::ProtocolConfig::Vmess(cfg.clone()),
                    EndpointEssentials::new("127.0.0.1", 443),
                    target.clone(),
                ),
                target,
            );
            let mut tunnel = handshake(
                &ctx,
                Box::new(client_side) as BoxStream,
                &cfg,
                header::COMMAND_TCP,
            )
            .await
            .expect("legacy handshake");
            // The request header waits for the first payload (`first_flight`).
            tunnel.write_all(b"x").await.unwrap();
            drop(tunnel);

            let mut wire = Vec::new();
            server_side.read_to_end(&mut wire).await.unwrap();
            assert!(wire.len() > 16, "header plus one record on the wire");

            let uuid = crate::protocol::vless::header::uuid_bytes(&cfg.uuid).unwrap();
            let id = crate::protocol::vmess::legacy::derived_id(&uuid, alter_id(&cfg));
            let now = i64::try_from(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or(Duration::ZERO)
                    .as_secs(),
            )
            .unwrap();
            assert!(
                (now - 10..=now + 10)
                    .any(|ts| crate::protocol::vmess::legacy::id_hash(&id, ts)[..] == wire[..16]),
                "the alterId dial must send the alter-ID HMAC prefix"
            );
        });
    }

    #[test]
    fn rejects_none_zero_payload_security() {
        for enc in ["none", "zero"] {
            let cfg = vcfg(enc);
            assert!(
                matches!(check_security(&cfg), Err(NativeError::Config(_))),
                "{enc}"
            );
        }
    }

    /// The security gate accepts the AEAD names plus the `auto`/absent
    /// spellings; chacha20 maps to its wire byte (AES is the default).
    #[rstest]
    #[case::aes128_gcm(Some("aes-128-gcm"), None)]
    #[case::auto(Some("auto"), None)]
    #[case::empty_enc(Some(""), None)]
    #[case::absent_key(None, None)]
    #[case::chacha20(Some("chacha20-poly1305"), Some(SECURITY_CHACHA20_POLY1305))]
    fn security_acceptance(#[case] enc: Option<&str>, #[case] expected_byte: Option<u8>) {
        let mut obj = serde_json::json!({
            "schema": "Vmess",
            "uuid": "00000000-0000-0000-0000-000000000000",
            "transport": { "type": "tcp" }
        });
        if let Some(enc) = enc {
            obj["security"] = serde_json::json!({ "enc": enc });
        }
        let cfg: VmessConfig = serde_json::from_value(obj).expect("vmess config parses");
        // The absent-key case parses to no `enc` at all, and every case is
        // accepted by the gate.
        if enc.is_none() {
            assert!(cfg.security.enc.is_none());
        }
        assert!(check_security(&cfg).is_ok());
        if let Some(byte) = expected_byte {
            assert_eq!(security_byte(&cfg).unwrap(), byte);
        }
    }

    #[test]
    fn aes128_security_still_default() {
        let cfg = vcfg("aes-128-gcm");
        assert_eq!(security_byte(&cfg).unwrap(), SECURITY_AES128_GCM);
        // absent/auto still map to the AES default
        let auto: VmessConfig = serde_json::from_value(serde_json::json!({
            "schema": "Vmess", "uuid": "00000000-0000-0000-0000-000000000000",
            "security": { "enc": "auto", "type": "tls", "sni": "localhost", "alpn": "http/1.1" },
            "transport": { "type": "tcp" }
        }))
        .unwrap();
        assert_eq!(security_byte(&auto).unwrap(), SECURITY_AES128_GCM);
    }
}
