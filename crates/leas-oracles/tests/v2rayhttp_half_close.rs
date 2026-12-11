//! E2E: does a client write half-close reach the DESTINATION as EOF over
//! v2rayhttp (sing-box `type: http`, the h2 single-stream tunnel)?
//!
//! Issue 108, second arm: the native `V2rayStream::poll_shutdown` was
//! flush-only, so the h2 request body never carried `END_STREAM`. sing-box
//! hands that request body to the destination as its reader, so a target
//! that reads until EOF never sees one and the row hangs until `RELAY_IDLE`
//! (90s).
//!
//! This is the oracle the fix needs: a plain TCP target that reads to EOF and
//! THEN answers. GREEN = the server turned the client's `END_STREAM` into a
//! destination EOF; RED = no `END_STREAM` crossed the transport, or sing-box
//! tore the response down when the upload ended.
//!
//! Configs are built inline (not via `CaseSpec`): the case matrix has no
//! half-close app kind and no EOF-waiting target. sing-box's `http` transport
//! rides TLS + h2 (ALPN `h2`), the same shape as the matrix's h2 rows.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use leas_native::{NativeConnectParams, connect};
use leas_oracles::e2e::config::{client_params_vmess, vmess_inbound};
use leas_oracles::e2e::{
    CoreKind, CoreUnderTest, SINGBOX_VERSION, ServerEnv, StandardTls, TlsVariant, free_port,
    generate_certs, spawn_core,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Far below `RELAY_IDLE` (90s): a passing row answers at once.
const READ_AFTER_HALF_CLOSE: Duration = Duration::from_secs(10);
const MARKER: &[u8] = b"TARGET-SAW-EOF";
/// The tunnel payload: exactly the bytes the destination must see before EOF.
const PAYLOAD: &[u8] = b"half-close-payload";

/// Accept one connection, read until EOF, then answer the marker. `seen`
/// counts the payload bytes the destination received, for the failure report.
async fn spawn_eof_target() -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind eof target");
    let addr = listener.local_addr().expect("eof target addr");
    let seen = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&seen);
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.expect("accept destination");
        let mut buf = [0u8; 4096];
        loop {
            let n = sock.read(&mut buf).await.expect("destination read");
            if n == 0 {
                break;
            }
            counter.fetch_add(n, Ordering::SeqCst);
        }
        sock.write_all(MARKER).await.expect("marker write");
        sock.shutdown().await.expect("destination shutdown");
    });
    (addr, seen)
}

#[tokio::test]
async fn v2rayhttp_half_close_reaches_destination_eof() {
    let core = CoreUnderTest::resolve(CoreKind::SingBox, SINGBOX_VERSION)
        .expect("resolve pinned sing-box");
    let (target, seen) = spawn_eof_target().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let certs = generate_certs();
    std::fs::write(dir.path().join("server.crt"), &certs.cert_pem).expect("write cert");
    std::fs::write(dir.path().join("server.key"), &certs.key_pem).expect("write key");
    let port = free_port();
    let env = ServerEnv {
        port,
        certs: &certs,
        tmp: dir.path(),
        echo: target,
        tls_echo: target,
        inner_tls_echo: None,
        udp_echo: None,
    };
    // sing-box `type: http` transport (the v2rayhttp h2 tunnel) on TLS + h2.
    let mut config: serde_json::Value = serde_json::from_str(&vmess_inbound(
        CoreKind::SingBox,
        &env,
        None,
        &StandardTls,
        "h2",
    ))
    .expect("server config parses");
    // The builder's level is `warn`; `LEAS_CORE_LOG=1` then records nothing on
    // a green run. Debug keeps the connection evidence in the core log.
    config["log"] = serde_json::json!({ "level": "debug" });
    let config_path = dir.path().join("config.json");
    std::fs::write(&config_path, config.to_string()).expect("write config");
    StandardTls.client_trust(&certs);
    let _core = spawn_core(&core.bin, core.kind, &config_path, port, false);

    let params: NativeConnectParams =
        client_params_vmess("aes-128-gcm", port, target, &StandardTls, "h2", None);
    let mut tunnel = connect(params).await.expect("dial v2rayhttp tunnel");

    tunnel.write_all(PAYLOAD).await.expect("write payload");
    tunnel.flush().await.expect("flush payload");
    tunnel.shutdown().await.expect("half-close write side");

    let mut marker = [0u8; MARKER.len()];
    let read = tokio::time::timeout(READ_AFTER_HALF_CLOSE, tunnel.read_exact(&mut marker)).await;
    let seen = seen.load(Ordering::SeqCst);
    match read {
        Ok(Ok(_)) => assert_eq!(&marker, MARKER, "target marker after EOF"),
        Ok(Err(e)) => panic!(
            "[issue-108] v2rayhttp: read after half-close failed: {e}; destination saw {seen} \
             payload bytes"
        ),
        Err(elapsed) => panic!(
            "[issue-108] v2rayhttp: no END_STREAM after client shutdown(Write); destination saw \
             {seen} of {} payload bytes and never reached EOF within \
             {READ_AFTER_HALF_CLOSE:?} ({elapsed:?}; RELAY_IDLE is 90s). Re-run with \
             LEAS_CORE_LOG=1 for the core log.",
            PAYLOAD.len()
        ),
    }
}
