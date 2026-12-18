#![cfg(feature = "perf-lab")]
#![allow(clippy::cast_precision_loss)]

use std::net::SocketAddr;
use std::time::Instant;

use leas_net::adapters::compio::{
    BufferClass, DatagramConn, OwnedBufferPool, ShardRuntime, StreamConn, StreamListener,
};
use leas_net::contract::Lease;

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().expect("loopback addr")
}

#[test]
#[ignore = "manual W1 perf baseline; run with --features perf-lab --run-ignored all"]
fn w1_loopback_stream_and_datagram_baseline() {
    const ITERATIONS: usize = 4096;
    const PAYLOAD: usize = 1024;
    let runtime = ShardRuntime::new().expect("runtime");
    runtime.block_on(async {
        let listener = StreamListener::bind(loopback()).await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let mut client = StreamConn::connect(addr).await.expect("connect");
        let mut server = listener.accept().await.expect("accept");
        let pool = OwnedBufferPool::<PAYLOAD, 2>::new(&[BufferClass::new(PAYLOAD, 2)])
            .expect("pool");
        let payload = [0x5a_u8; PAYLOAD];

        let mut lease = pool.try_acquire(PAYLOAD).expect("lease");
        lease.with_mut(|bytes| bytes[..PAYLOAD].copy_from_slice(&payload));
        let start = Instant::now();
        for _ in 0..ITERATIONS {
            let mut lease = pool.try_acquire(PAYLOAD).expect("write lease");
            lease.with_mut(|bytes| bytes[..PAYLOAD].copy_from_slice(&payload));
            let (result, lease) = client.write_from_lease(lease, PAYLOAD).await;
            assert_eq!(result, Ok(PAYLOAD));
            let (result, lease) = server.read_from_lease(lease).await;
            assert_eq!(result, Ok(PAYLOAD));
            drop(lease);
        }
        let stream_elapsed = start.elapsed();

        let server_udp = DatagramConn::bind(loopback()).await.expect("udp server");
        let client_udp = DatagramConn::bind(loopback()).await.expect("udp client");
        let server_addr = server_udp.local_addr().expect("udp addr");
        let start = Instant::now();
        for _ in 0..ITERATIONS {
            let mut lease = pool.try_acquire(PAYLOAD).expect("send lease");
            lease.with_mut(|bytes| bytes[..PAYLOAD].copy_from_slice(&payload));
            let (result, lease) = client_udp
                .send_to_lease(lease, PAYLOAD, server_addr)
                .await;
            assert_eq!(result, Ok(PAYLOAD));
            let (result, lease) = server_udp.recv_from_lease(lease).await;
            let (read, _) = result.expect("recv");
            assert_eq!(read, PAYLOAD);
            drop(lease);
        }
        let udp_elapsed = start.elapsed();
        let stream_mib = (ITERATIONS * PAYLOAD) as f64 / (1024.0 * 1024.0);
        let stream_seconds = stream_elapsed.as_secs_f64();
        let udp_seconds = udp_elapsed.as_secs_f64();
        println!(
            "W1 BASELINE stream: {ITERATIONS} x {PAYLOAD} B in {stream_elapsed:?} ({:.1} MiB/s, {:.1} req/s)",
            stream_mib / stream_seconds,
            ITERATIONS as f64 / stream_seconds
        );
        println!(
            "W1 BASELINE datagram: {ITERATIONS} x {PAYLOAD} B in {udp_elapsed:?} ({:.1} MiB/s, {:.1} req/s)",
            stream_mib / udp_seconds,
            ITERATIONS as f64 / udp_seconds
        );
        let mut lease = lease;
        lease.with_mut(|bytes| bytes[0] = 1);
        assert!(pool.active_count() >= 1);
        drop(lease);
        client.close().await.expect("close tcp client");
        server.close().await.expect("close tcp server");
        server_udp.close().await.expect("close udp server");
        client_udp.close().await.expect("close udp client");
        assert_eq!(pool.active_count(), 0);
    });
}
