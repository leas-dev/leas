//! E2E: does a client write half-close reach the DESTINATION as EOF over
//! xhttp (splithttp)?
//!
//! Issue 108: the native `XhttpStream::poll_shutdown` is flush-only, so the
//! `V3Body::Pipe`/`PipeFull` upload body never ends. xray's splithttp `hub.go`
//! hands that request body to the destination as its reader, so a target that
//! reads until EOF never sees one and the row hangs until `RELAY_IDLE` (90s).
//!
//! **STATUS: IGNORED — upstream evidence, not a test bug.** The client-side
//! drop of the body sender (a `Option<mpsc::Sender>` taken in
//! `poll_shutdown`) IS correct: request-body `END_STREAM` reaches the server and
//! the response half stays readable (proven with a hermetic h2 fake). Against
//! pinned xray 26.11.9 the server then tears the whole tunnel down: the
//! inbound worker closes the connection once `Process` returns
//! (`app/proxyman/inbound/worker.go`), and freedom has no `CloseWrite` path
//! (`proxy/freedom` `buf.Copy` never closes the destination write half), so
//! the destination never sees a FIN either. With the drop these cases fail
//! `early eof` after the destination received the payload — the download dies,
//! which is worse than the stalled EOF target. Per the user gate (2026-12-10)
//! the xhttp arm therefore keeps its flush-only no-op and is documented in
//! `crates/leas-native/src/transport/xhttp.rs`.
//!
//! Per-arm divergence: the v2rayhttp arm landed and is GREEN
//! (`crates/leas-oracles/tests/v2rayhttp_half_close.rs`, pinned sing-box
//! 1.15.0-alpha.13); only the xray xhttp arm is upstream-blocked.
//!
//! Configs are built inline (not via `CaseSpec`): the case matrix has no
//! half-close app kind and no EOF-waiting target. TLS + h2 mirrors the matrix's
//! stream-up rows — xray only flushes the upload's 200 promptly over h2.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use leas_native::{NativeConnectParams, connect};
use leas_oracles::e2e::config::{client_params_vless, vless_inbound};
use leas_oracles::e2e::{
    CoreKind, CoreUnderTest, ServerEnv, StandardTls, TlsVariant, XRAY_VERSION, free_port,
    generate_certs, spawn_core,
};
use rstest::rstest;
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

#[rstest]
#[case::stream_up("stream-up")]
#[case::stream_one("stream-one")]
#[ignore = "upstream (xray 26.11.9) cannot half-close: inbound worker closes the connection when Process returns and freedom's buf.Copy has no CloseWrite, so the client's END_STREAM kills the download (early eof after the destination saw the payload); the client side is sound hermetically. Kept as evidence; xhttp poll_shutdown stays no-op (user gate 2026-12-10), v2rayhttp arm landed green"]
#[tokio::test]
async fn xhttp_half_close_reaches_destination_eof(#[case] mode: &'static str) {
    let core = CoreUnderTest::resolve(CoreKind::Xray, XRAY_VERSION).expect("resolve pinned xray");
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
    // TLS + h2 (the matrix's xhttp stream-up shape); the server mode is
    // `auto`, so it accepts the stream-up POST and the stream-one duplex
    // request alike.
    let mut config: serde_json::Value = serde_json::from_str(&vless_inbound(
        CoreKind::Xray,
        &env,
        None,
        &StandardTls,
        "xhttp",
        None,
        None,
    ))
    .expect("server config parses");
    config["log"] = serde_json::json!({ "loglevel": "debug" });
    let config_path = dir.path().join("config.json");
    std::fs::write(&config_path, config.to_string()).expect("write config");
    StandardTls.client_trust(&certs);
    let _core = spawn_core(&core.bin, core.kind, &config_path, port, false);

    let params: NativeConnectParams = client_params_vless(
        port,
        target,
        None,
        &StandardTls,
        "xhttp",
        Some(mode),
        None,
        false,
    );
    let mut tunnel = connect(params).await.expect("dial xhttp tunnel");

    tunnel.write_all(PAYLOAD).await.expect("write payload");
    tunnel.flush().await.expect("flush payload");
    tunnel.shutdown().await.expect("half-close write side");

    let mut marker = [0u8; MARKER.len()];
    let read = tokio::time::timeout(READ_AFTER_HALF_CLOSE, tunnel.read_exact(&mut marker)).await;
    let seen = seen.load(Ordering::SeqCst);
    match read {
        Ok(Ok(_)) => assert_eq!(&marker, MARKER, "target marker after EOF"),
        Ok(Err(e)) => panic!(
            "[issue-108] {mode}: read after half-close failed: {e}; destination saw {seen} \
             payload bytes"
        ),
        Err(elapsed) => panic!(
            "[issue-108] {mode}: no END_STREAM after client shutdown(Write); destination saw \
             {seen} of {} payload bytes and never reached EOF within \
             {READ_AFTER_HALF_CLOSE:?} ({elapsed:?}; RELAY_IDLE is 90s). Re-run with \
             LEAS_CORE_LOG=1 for the core log.",
            PAYLOAD.len()
        ),
    }
}
