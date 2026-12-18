#![cfg(feature = "compio-tests")]
#![allow(clippy::future_not_send)]

use std::io::ErrorKind;
use std::net::SocketAddr;

use leas_net::adapters::compio::{
    AdapterError, BufferClass, OwnedBufferPool, ShardRuntime, StreamConn, StreamListener, sleep_ns,
};
use leas_net::contract::LeaseSource;

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().expect("loopback addr")
}

#[test]
fn connect_refused_is_typed_io_error() {
    let placeholder = std::net::TcpListener::bind(loopback()).expect("bind std listener");
    let addr = placeholder.local_addr().expect("addr");
    drop(placeholder);
    let runtime = ShardRuntime::new().expect("runtime");
    let result = runtime.block_on(async { StreamConn::connect(addr).await });
    assert!(
        matches!(result, Err(AdapterError::Io(kind)) if kind == ErrorKind::ConnectionRefused || kind == ErrorKind::ConnectionReset),
        "unexpected connect result: {result:?}"
    );
}

#[test]
fn peer_reset_fails_pending_read_and_returns_lease_once() {
    let runtime = ShardRuntime::new().expect("runtime");
    runtime.block_on(async {
        let listener = StreamListener::bind(loopback()).await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let mut client = StreamConn::connect(addr).await.expect("connect");
        let server = listener.accept().await.expect("accept");
        let mut pool = OwnedBufferPool::new(&[BufferClass::new(32, 2)]).expect("pool");
        let lease = pool.try_acquire(16).expect("lease");
        server.set_zero_linger().expect("zero linger");
        server.reset().await.expect("reset");
        let (result, lease) = client.read_from_lease(lease).await;
        assert!(
            matches!(result, Err(AdapterError::Io(kind)) if kind == ErrorKind::ConnectionReset || kind == ErrorKind::ConnectionAborted),
            "unexpected reset read result: {result:?}"
        );
        drop(lease);
        assert_eq!(pool.active_count(), 0);
        assert_eq!(pool.lost_count(), 0);
        client.close().await.expect("close client");
    });
}

#[test]
fn shutdown_while_read_is_pending_resolves_and_returns_lease() {
    let runtime = ShardRuntime::new().expect("runtime");
    runtime.block_on(async {
        let listener = StreamListener::bind(loopback()).await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let client = StreamConn::connect(addr).await.expect("connect");
        let server = listener.accept().await.expect("accept");
        let mut pool = OwnedBufferPool::new(&[BufferClass::new(32, 2)]).expect("pool");
        let lease = pool.try_acquire(16).expect("lease");
        let task = runtime.spawn(async move {
            let mut client = client;
            let (result, lease) = client.read_from_lease(lease).await;
            (result, lease, client)
        });
        // Give the spawned read a chance to enter the pending state.
        sleep_ns(1_000_000).await;
        server
            .reset()
            .await
            .expect("server reset while read pending");
        let (result, lease, client) = task.join().await.expect("task join");
        assert!(
            matches!(result, Err(_) | Ok(0)),
            "pending read must finish with EOF or typed error: {result:?}"
        );
        drop(lease);
        assert_eq!(pool.active_count(), 0);
        assert_eq!(pool.lost_count(), 0);
        client.close().await.expect("close client");
    });
}
