//! E2E: legacy (`alterId > 0`) VMess wire against the pinned sing-box.
//!
//! sing-box is the only pinned core that still SERVES the pre-AEAD wire
//! (xray-core dropped it); its inbound enables the legacy MD5 handshake when
//! the user's `alterId` is non-zero. The client params are built inline (not
//! via `CaseSpec`) because the case matrix has no `alter_id` knob yet — this
//! row proves only the wire: one dial, plain TCP (no TLS layer), one AEAD
//! payload security.

use std::time::Duration;

use leas_native::addr::{Host, TargetAddr};
use leas_native::{NativeConnectParams, connect};
use leas_oracles::e2e::config::{BODY, UUID};
use leas_oracles::e2e::{
    CoreKind, CoreUnderTest, SINGBOX_VERSION, free_port, probe, spawn_core, spawn_echo,
};
use leas_proto::proto_spec::ProtocolConfig;
use leas_proto::proto_spec::endpoint::EndpointEssentials;

/// Flaky-segment retries, mirroring the harness (`run_against`).
const ATTEMPTS: u32 = 5;

#[tokio::test]
async fn legacy_alter_id_vmess_carries_bytes_both_ways() {
    let core = CoreUnderTest::resolve(CoreKind::SingBox, SINGBOX_VERSION)
        .expect("resolve pinned sing-box");
    let echo = spawn_echo();
    let dir = tempfile::tempdir().expect("tempdir");
    let port = free_port();
    let config = serde_json::json!({
        "log": { "level": "debug" },
        "inbounds": [{
            "type": "vmess", "listen": "127.0.0.1", "listen_port": port,
            "users": [{ "name": "legacy", "uuid": UUID, "alterId": 4 }]
        }],
        "outbounds": [{ "type": "direct" }]
    });
    let config_path = dir.path().join("config.json");
    std::fs::write(&config_path, config.to_string()).expect("write config");
    let _core = spawn_core(&core.bin, core.kind, &config_path, port, false);

    // `alter_id: "4"` selects the legacy header on the client side
    // (`vmess::is_legacy`); the security object carries no TLS layer.
    let protocol: ProtocolConfig = serde_json::from_value(serde_json::json!({
        "schema": "Vmess",
        "uuid": UUID,
        "security": { "enc": "aes-128-gcm" },
        "transport": { "type": "tcp" },
        "alter_id": "4"
    }))
    .expect("legacy vmess params parse");

    for attempt in 1..=ATTEMPTS {
        let params = NativeConnectParams::new(
            protocol.clone(),
            EndpointEssentials::new("127.0.0.1", port),
            TargetAddr::new(Host::Ip(echo.addr.ip()), echo.addr.port()),
        );
        let mut tunnel = match connect(params).await {
            Ok(tunnel) => tunnel,
            Err(e) => {
                eprintln!("[legacy-vmess] attempt {attempt}/{ATTEMPTS}: connect failed: {e}");
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        let (status, body) = probe(&mut tunnel).await;
        if status == 200 && body == BODY {
            return;
        }
        eprintln!("[legacy-vmess] attempt {attempt}/{ATTEMPTS}: probe {status} {body:?}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("legacy vmess row never carried a full request/response");
}
