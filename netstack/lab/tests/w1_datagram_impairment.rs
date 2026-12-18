#![cfg(feature = "compio-tests")]
#![allow(clippy::future_not_send)]

use std::net::SocketAddr;

use leas_net::adapters::compio::{
    BufferClass, DatagramConn, OwnedBufferPool, ShardRuntime, sleep_ns,
};
use leas_net::contract::{Lease, Timestamp};
use leas_net_lab::path::{Direction, PathConfig, PathDecision, PathModel, PathStats};

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().expect("loopback addr")
}

fn schedule_packets(
    config: PathConfig,
    seed: u64,
    packets: &[(&[u8], u64)],
) -> (PathStats, Vec<(Timestamp, Vec<u8>)>) {
    let mut model = PathModel::new(config, seed);
    let mut deliveries = Vec::new();
    for (bytes, now_ns) in packets {
        if let PathDecision::Deliver {
            at,
            duplicate_at,
            delivered_len,
        } = model.send(Direction::Up, Timestamp::new(*now_ns), bytes.len())
        {
            let payload = bytes[..delivered_len].to_vec();
            deliveries.push((at, payload.clone()));
            if let Some(duplicate_at) = duplicate_at {
                deliveries.push((duplicate_at, payload));
            }
        }
    }
    deliveries.sort_by_key(|(at, _)| at.as_nanos());
    (*model.stats(), deliveries)
}

async fn send_planned<const CAP: usize, const SLOTS: usize>(
    client: &DatagramConn,
    server_addr: SocketAddr,
    pool: &OwnedBufferPool<CAP, SLOTS>,
    deliveries: &[(Timestamp, Vec<u8>)],
) {
    let mut previous = Timestamp::ZERO;
    for (at, payload) in deliveries {
        let wait = at.saturating_since(previous);
        if wait > 0 {
            sleep_ns(wait).await;
        }
        previous = *at;
        let len = payload.len();
        let mut lease = pool.try_acquire(len.max(1)).expect("send lease");
        lease.with_mut(|bytes| bytes[..len].copy_from_slice(payload));
        let (result, lease) = client.send_to_lease(lease, len, server_addr).await;
        assert_eq!(result, Ok(len));
        drop(lease);
    }
}

async fn receive_planned<const CAP: usize, const SLOTS: usize>(
    server: &DatagramConn,
    pool: &OwnedBufferPool<CAP, SLOTS>,
    count: usize,
) -> Vec<Vec<u8>> {
    let mut received = Vec::new();
    for _ in 0..count {
        let lease = pool.try_acquire(1).expect("recv lease");
        let (result, lease) = server.recv_from_lease(lease).await;
        let (read, _source) = result.expect("recv");
        let bytes = lease.with_slice(|data| data[..read].to_vec());
        drop(lease);
        received.push(bytes);
    }
    received
}

#[test]
fn seeded_pump_applies_loss_duplicate_delay_reorder_truncate_and_rate_limit() {
    let config = PathConfig {
        delay_ns: 1_000_000,
        jitter_ns: 0,
        loss_up_ppm: 0,
        duplicate_ppm: 1_000_000,
        reorder_ppm: 1_000_000,
        reorder_extra_ns: 2_000_000,
        duplicate_delay_ns: 500_000,
        max_qps: 2,
        max_payload: 16,
        truncate_to: Some(4),
        ..PathConfig::default()
    };
    let (stats, deliveries) = schedule_packets(
        config,
        55,
        &[
            (&b"abcdefgh"[..], 0_u64),
            (&b"ijklmnop"[..], 1),
            (&b"qrstuvwx"[..], 2),
        ],
    );
    let runtime = ShardRuntime::new().expect("runtime");
    let received = runtime.block_on(async {
        let server = DatagramConn::bind(loopback()).await.expect("server");
        let client = DatagramConn::bind(loopback()).await.expect("client");
        let server_addr = server.local_addr().expect("addr");
        let pool = OwnedBufferPool::<128, 16>::new(&[BufferClass::new(128, 16)]).expect("pool");
        send_planned(&client, server_addr, &pool, &deliveries).await;
        let received = receive_planned(&server, &pool, deliveries.len()).await;
        assert_eq!(pool.active_count(), 0);
        assert_eq!(pool.lost_count(), 0);
        server.close().await.expect("close server");
        client.close().await.expect("close client");
        received
    });
    assert_eq!(stats.truncated, 2);
    assert_eq!(stats.duplicated, 2);
    assert_eq!(stats.reordered, 2);
    assert_eq!(stats.dropped_rate_limit, 1);
    assert_eq!(stats.sent, 3);
    assert_eq!(received.len(), 4);
    assert_eq!(received[0], b"abcd");
    assert_eq!(received[1], b"ijkl");
    assert_eq!(received[2], b"abcd");
    assert_eq!(received[3], b"ijkl");
    assert!(received.iter().all(|packet| packet.len() == 4));
}

#[test]
fn seeded_pump_loss_and_oversize_drop_produce_no_datagram() {
    let config = PathConfig {
        loss_up_ppm: 1_000_000,
        max_payload: 8,
        ..PathConfig::default()
    };
    let (stats, deliveries) =
        schedule_packets(config, 7, &[(&b"123456789"[..], 0_u64), (&b"1234"[..], 0)]);
    assert_eq!(deliveries.len(), 0);
    let runtime = ShardRuntime::new().expect("runtime");
    let received = runtime.block_on(async {
        let server = DatagramConn::bind(loopback()).await.expect("server");
        let client = DatagramConn::bind(loopback()).await.expect("client");
        let server_addr = server.local_addr().expect("addr");
        let pool = OwnedBufferPool::<32, 4>::new(&[BufferClass::new(32, 4)]).expect("pool");
        send_planned(&client, server_addr, &pool, &deliveries).await;
        // Exercise the real socket and pool even though no packet is delivered.
        let lease = pool.try_acquire(4).expect("lease");
        client
            .send_to_lease(lease, 0, server_addr)
            .await
            .0
            .expect("empty send");
        let received = receive_planned(&server, &pool, 1).await;
        server.close().await.expect("close server");
        client.close().await.expect("close client");
        received
    });
    assert_eq!(stats.dropped_too_large, 1);
    assert_eq!(stats.dropped_loss, 1);
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].len(), 0);
}
