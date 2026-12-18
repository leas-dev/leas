#![cfg(feature = "compio-tests")]
#![allow(clippy::future_not_send)]

use std::net::SocketAddr;

use leas_net::adapters::compio::{
    BufferClass, CompioShard, OwnedBufferPool, StreamConn, StreamListener,
};
use leas_net::contract::{
    Action, ActionSink, ConnCtx, Deadline, Disposition, FlowCtx, Layer, LayerId, Lease,
    LeaseSource, OutputSpan, StepError, StepFlags, StepInput, StepResult, Timestamp,
};
use leas_net::health::{HealthCounters, HealthEvent, HealthKind, HealthSink};

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().expect("loopback addr")
}

struct EchoLayer {
    layer: LayerId,
    idle_deadline_ns: Option<u64>,
}

impl EchoLayer {
    const fn new(idle_deadline_ns: Option<u64>) -> Self {
        Self {
            layer: LayerId::new(1).expect("layer"),
            idle_deadline_ns,
        }
    }
}

impl Layer for EchoLayer {
    type ConnState = u64;
    type FlowState = u32;
    type Action = Action;
    type Error = StepError;

    fn step(
        &mut self,
        now: Timestamp,
        input: StepInput<'_>,
        conn: &mut ConnCtx<Self::ConnState>,
        _flow: Option<&mut FlowCtx<Self::FlowState>>,
        mut out: OutputSpan<'_>,
        actions: &mut ActionSink<'_, Self::Action>,
        events: &mut HealthSink<'_>,
        counters: &mut HealthCounters,
    ) -> StepResult<Self::Error> {
        conn.mark_step(now);
        let seq = conn.next_event_seq();
        if input.flags().contains(StepFlags::TIMEOUT) {
            let expected = *conn.state();
            let timed_out = expected != 0 && now.as_nanos() >= expected;
            let kind = if timed_out {
                HealthKind::Timeout
            } else {
                HealthKind::ProtocolError
            };
            let event = HealthEvent::new(self.layer, conn.conn_id(), seq, now, kind, 8);
            let _ = events.emit(event, counters);
            counters.record_step(self.layer, 0, 0);
            conn.set_deadline(None);
            if timed_out {
                return StepResult::new(0, 0, Disposition::LocalLimit, None);
            }
            return StepResult::new(0, 0, Disposition::ProtocolError, None)
                .with_error(StepError::DeadlineExceeded);
        }
        if input.flags().contains(StepFlags::RESET) {
            let event =
                HealthEvent::new(self.layer, conn.conn_id(), seq, now, HealthKind::Reset, 9);
            let _ = events.emit(event, counters);
            counters.record_step(self.layer, 0, 0);
            conn.set_deadline(None);
            return StepResult::new(0, 0, Disposition::Reset, None);
        }
        if input.flags().contains(StepFlags::END_OF_STREAM) {
            let event = HealthEvent::new(
                self.layer,
                conn.conn_id(),
                seq,
                now,
                HealthKind::Progress,
                4,
            );
            let _ = events.emit(event, counters);
            counters.record_step(self.layer, 0, 0);
            conn.set_deadline(None);
            *conn.state_mut() = 0;
            return StepResult::new(0, 0, Disposition::EndOfStream, None);
        }

        let data = input.data();
        let written = out.write_prefix(data.as_slice());
        if written > 0 {
            let _ = actions.push(Action::Write {
                layer: self.layer,
                len: u32::try_from(written).unwrap_or(u32::MAX),
            });
        }
        let event = HealthEvent::new(
            self.layer,
            conn.conn_id(),
            seq,
            now,
            HealthKind::Progress,
            1,
        )
        .with_bytes(u32::try_from(written).unwrap_or(u32::MAX));
        let _ = events.emit(event, counters);
        counters.record_step(self.layer, written, written);
        if written > 0 {
            conn.note_progress(now);
        }
        let deadline = self
            .idle_deadline_ns
            .and_then(|delay| Deadline::after(now, delay));
        conn.set_deadline(deadline);
        *conn.state_mut() = deadline.map_or(0, |value| value.at().as_nanos());
        let disposition = if written == data.len() {
            Disposition::Progress
        } else {
            Disposition::Partial
        };
        StepResult::new(written, written, disposition, deadline)
    }
}

#[test]
fn compio_shard_drives_real_loopback_echo_with_layer_step_and_actions() {
    let mut shard = CompioShard::new(
        EchoLayer::new(Some(50_000_000)),
        8,
        2,
        2,
        &[BufferClass::new(4096, 4)],
    )
    .expect("shard");
    let (mut client, mut server) = shard.runtime().block_on(async {
        let listener = StreamListener::bind(loopback()).await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let mut client = StreamConn::connect(addr).await.expect("connect");
        let server = listener.accept().await.expect("accept");
        let mut pool = OwnedBufferPool::new(&[BufferClass::new(64, 2)]).expect("pool");
        let mut lease = pool.try_acquire(32).expect("lease");
        lease.with_mut(|bytes| bytes[..5].copy_from_slice(b"hello"));
        let (result, lease) = client.write_from_lease(lease, 5).await;
        assert_eq!(result, Ok(5));
        drop(lease);
        client.shutdown_write().await.expect("shutdown write");
        (client, server)
    });
    let report = shard
        .run_stream(&mut server, 0_u64, 0_u32, 16)
        .expect("shard stream");
    assert!(report.steps >= 3, "initial + data + EOF steps expected");
    assert_eq!(report.bytes_read, 5);
    assert_eq!(report.bytes_written, 5);
    assert_eq!(report.timeouts, 0);
    assert_eq!(report.last_disposition, Some(Disposition::EndOfStream));
    assert!(report.first_step_at.is_some());
    assert!(report.last_step_at.is_some());
    assert!(report.last_step_at.unwrap() >= report.first_step_at.unwrap());

    let reply = shard.runtime().block_on(async {
        let mut pool = OwnedBufferPool::new(&[BufferClass::new(64, 2)]).expect("pool");
        let lease = pool.try_acquire(32).expect("reply lease");
        let (result, lease) = client.read_from_lease(lease).await;
        let read = result.expect("reply read");
        let bytes = lease.with_slice(|data| data[..read].to_vec());
        drop(lease);
        client.close().await.expect("close client");
        bytes
    });
    assert_eq!(reply, b"hello");
    shard
        .runtime()
        .block_on(async { server.close().await.expect("close server") });
}

#[test]
fn compio_shard_multiplexes_multiple_connections_without_blocking_on_idle_peer() {
    let mut shard = CompioShard::new(
        EchoLayer::new(Some(20_000_000)),
        8,
        4,
        4,
        &[BufferClass::new(4096, 8)],
    )
    .expect("shard");
    let (mut clients, mut servers) = shard.runtime().block_on(async {
        let listener = StreamListener::bind(loopback()).await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let mut clients = Vec::with_capacity(3);
        let mut servers = Vec::with_capacity(3);
        for _ in 0..3 {
            let client = StreamConn::connect(addr).await.expect("connect");
            let server = listener.accept().await.expect("accept");
            clients.push(client);
            servers.push(server);
        }
        let mut pool = OwnedBufferPool::new(&[BufferClass::new(64, 2)]).expect("pool");
        for (index, byte) in [(0_usize, b'A'), (1_usize, b'B')] {
            let mut lease = pool.try_acquire(1).expect("send lease");
            lease.with_mut(|bytes| bytes[0] = byte);
            let (result, lease) = clients[index].write_from_lease(lease, 1).await;
            assert_eq!(result, Ok(1));
            drop(lease);
            clients[index]
                .shutdown_write()
                .await
                .expect("shutdown write");
        }
        (clients, servers)
    });

    let reports = shard
        .run_streams(&mut servers, 0_u64, 0_u32, 16)
        .expect("multi shard run");
    assert_eq!(reports.len(), 3);
    for report in &reports[..2] {
        assert_eq!(report.bytes_read, 1);
        assert_eq!(report.bytes_written, 1);
        assert_eq!(report.timeouts, 0);
        assert_eq!(report.last_disposition, Some(Disposition::EndOfStream));
    }
    let idle = reports[2];
    assert_eq!(idle.bytes_read, 0);
    assert_eq!(idle.bytes_written, 0);
    assert_eq!(idle.timeouts, 1);
    assert_eq!(idle.steps, 2);
    assert_eq!(idle.last_disposition, Some(Disposition::LocalLimit));
    let idle_first = idle.first_step_at.expect("idle first step");
    let idle_last = idle.last_step_at.expect("idle timeout step");
    assert!(
        idle_last.as_nanos() >= idle_first.as_nanos() + 20_000_000,
        "idle deadline must fire after its 20 ms deadline"
    );
    // Active connections completed before the idle peer's deadline expired.
    assert!(reports[0].last_step_at.expect("active last") < idle_last);
    assert!(reports[1].last_step_at.expect("active last") < idle_last);

    let replies = shard.runtime().block_on(async {
        let mut pool = OwnedBufferPool::new(&[BufferClass::new(64, 2)]).expect("pool");
        let mut replies = Vec::new();
        for client in &mut clients[..2] {
            let lease = pool.try_acquire(1).expect("reply lease");
            let (result, lease) = client.read_from_lease(lease).await;
            let read = result.expect("reply read");
            let bytes = lease.with_slice(|data| data[..read].to_vec());
            drop(lease);
            replies.push(bytes);
        }
        for client in clients {
            client.close().await.expect("close client");
        }
        for server in servers {
            server.close().await.expect("close server");
        }
        replies
    });
    assert_eq!(replies, vec![b"A".to_vec(), b"B".to_vec()]);
}

#[test]
fn compio_shard_fires_real_idle_deadline_with_explicit_step_now() {
    let mut shard = CompioShard::new(
        EchoLayer::new(Some(2_000_000)),
        8,
        1,
        1,
        &[BufferClass::new(4096, 2)],
    )
    .expect("shard");
    let (client, mut server) = shard.runtime().block_on(async {
        let listener = StreamListener::bind(loopback()).await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let client = StreamConn::connect(addr).await.expect("connect");
        let server = listener.accept().await.expect("accept");
        (client, server)
    });
    let report = shard
        .run_stream(&mut server, 0_u64, 0_u32, 8)
        .expect("idle shard run");
    assert_eq!(report.steps, 2, "initial arm step + timeout step");
    assert_eq!(report.timeouts, 1);
    assert_eq!(report.bytes_read, 0);
    assert_eq!(report.last_disposition, Some(Disposition::LocalLimit));
    let first = report.first_step_at.expect("first step now");
    let last = report.last_step_at.expect("timeout step now");
    assert!(
        last.as_nanos() >= first.as_nanos() + 2_000_000,
        "explicit step now must cross the armed deadline: first={first:?} last={last:?}"
    );
    shard.runtime().block_on(async {
        client.close().await.expect("close client");
        server.close().await.expect("close server");
    });
}
