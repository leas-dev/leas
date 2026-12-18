#![cfg(feature = "compio-tests")]
#![allow(clippy::future_not_send)]
mod support;

use std::future::Future;
use std::net::SocketAddr;

use leas_net::adapters::compio::{
    BufferClass, DatagramConn, OwnedBufferPool, ShardRuntime, StreamConn, StreamListener,
};
use leas_net::contract::{Lease, LeaseSource};

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().expect("loopback addr")
}

#[test]
fn compio_loopback_tcp_exchange_half_close_and_pool_reuse() {
    let runtime = ShardRuntime::new().expect("runtime");
    runtime.block_on(async {
        let listener = StreamListener::bind(loopback()).await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let mut client = StreamConn::connect(addr).await.expect("connect");
        let mut server = listener.accept().await.expect("accept");
        assert_eq!(
            client.peer_addr().expect("peer"),
            server.local_addr().expect("server local")
        );
        assert_eq!(
            server.peer_addr().expect("peer"),
            client.local_addr().expect("client local")
        );
        client.set_nodelay(true).expect("nodelay");

        let mut pool = OwnedBufferPool::new(&[BufferClass::new(64, 4)]).expect("pool");
        let mut lease = pool.try_acquire(32).expect("lease");
        lease.with_mut(|bytes| bytes[..5].copy_from_slice(b"hello"));
        let (result, lease) = client.write_from_lease(lease, 5).await;
        assert_eq!(result, Ok(5));
        let (result, lease) = server.read_from_lease(lease).await;
        assert_eq!(result, Ok(5));
        assert!(lease.with_slice(|bytes| bytes[..5] == *b"hello"));

        let mut lease = lease;
        lease.with_mut(|bytes| bytes[..2].copy_from_slice(b"ok"));
        let (result, lease) = server.write_from_lease(lease, 2).await;
        assert_eq!(result, Ok(2));
        let (result, lease) = client.read_from_lease(lease).await;
        assert_eq!(result, Ok(2));
        assert!(lease.with_slice(|bytes| bytes[..2] == *b"ok"));
        drop(lease);
        assert_eq!(pool.active_count(), 0);

        client.shutdown_write().await.expect("shutdown write");
        let lease = pool.try_acquire(32).expect("eof lease");
        let (result, lease) = server.read_from_lease(lease).await;
        assert_eq!(result, Ok(0));
        let mut lease = lease;
        lease.with_mut(|bytes| bytes[0] = b'z');
        let (result, lease) = server.write_from_lease(lease, 1).await;
        assert_eq!(result, Ok(1));
        let (result, lease) = client.read_from_lease(lease).await;
        assert_eq!(result, Ok(1));
        assert!(lease.with_slice(|bytes| bytes[0] == b'z'));
        drop(lease);
        assert_eq!(pool.active_count(), 0);
        assert_eq!(pool.lost_count(), 0);
        client.close().await.expect("close client");
        server.close().await.expect("close server");
    });
}

#[test]
fn compio_loopback_udp_datagram_exchange() {
    let runtime = ShardRuntime::new().expect("runtime");
    runtime.block_on(async {
        let server = DatagramConn::bind(loopback()).await.expect("server");
        let client = DatagramConn::bind(loopback()).await.expect("client");
        let server_addr = server.local_addr().expect("server addr");
        let client_addr = client.local_addr().expect("client addr");
        let mut pool = OwnedBufferPool::new(&[BufferClass::new(64, 4)]).expect("pool");

        let mut lease = pool.try_acquire(8).expect("lease");
        lease.with_mut(|bytes| bytes[..5].copy_from_slice(b"hello"));
        let (result, lease) = client.send_to_lease(lease, 5, server_addr).await;
        assert_eq!(result, Ok(5));
        let (result, lease) = server.recv_from_lease(lease).await;
        let (received, source) = result.expect("recv");
        assert_eq!(received, 5);
        assert_eq!(source, client_addr);
        assert!(lease.with_slice(|bytes| bytes[..5] == *b"hello"));

        let mut lease = lease;
        lease.with_mut(|bytes| bytes[..2].copy_from_slice(b"no"));
        let (result, lease) = server.send_to_lease(lease, 2, client_addr).await;
        assert_eq!(result, Ok(2));
        let (result, lease) = client.recv_from_lease(lease).await;
        let (received, source) = result.expect("reply");
        assert_eq!(received, 2);
        assert_eq!(source, server_addr);
        assert!(lease.with_slice(|bytes| bytes[..2] == *b"no"));
        drop(lease);
        assert_eq!(pool.active_count(), 0);
        assert_eq!(pool.lost_count(), 0);
        server.close().await.expect("close server");
        client.close().await.expect("close client");
    });
}

#[test]
fn pending_compio_read_cancellation_marks_slot_lost_and_shard_remains_usable() {
    let runtime = ShardRuntime::new().expect("runtime");
    runtime.block_on(async {
        let listener = StreamListener::bind(loopback()).await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let mut client = StreamConn::connect(addr).await.expect("connect");
        let mut server = listener.accept().await.expect("accept");
        let mut pool = OwnedBufferPool::new(&[BufferClass::new(32, 3)]).expect("pool");

        {
            let lease = pool.try_acquire(16).expect("lease");
            let mut pending = std::pin::pin!(client.read_from_lease(lease));
            let waker = std::task::Waker::noop();
            let mut context = std::task::Context::from_waker(waker);
            assert!(pending.as_mut().poll(&mut context).is_pending());
        }
        assert_eq!(pool.lost_count(), 1);
        assert_eq!(pool.active_count(), 0);
        assert_eq!(pool.available_slots(), 2);

        // The shard and pool remain usable with the two untouched slots.
        let mut write_lease = pool.try_acquire(16).expect("write lease");
        write_lease.with_mut(|bytes| bytes[..2].copy_from_slice(b"ok"));
        let (result, write_lease) = client.write_from_lease(write_lease, 2).await;
        assert_eq!(result, Ok(2));
        let (result, read_lease) = server.read_from_lease(write_lease).await;
        assert_eq!(result, Ok(2));
        assert!(read_lease.with_slice(|bytes| bytes[..2] == *b"ok"));
        drop(read_lease);
        assert_eq!(pool.active_count(), 0);
        assert_eq!(pool.lost_count(), 1);
        client.close().await.expect("close client");
        server.close().await.expect("close server");
        // A short bounded compio sleep proves the runtime still polls after cancellation.
        leas_net::adapters::compio::sleep_ns(1_000_000).await;
    });
}
