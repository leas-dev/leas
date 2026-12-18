#![cfg(feature = "compio-tests")]
#![allow(clippy::future_not_send, clippy::large_futures)]

use std::net::SocketAddr;

use leas_net::adapters::compio::{
    BufferClass, CompioShard, OwnedBufferPool, ShardRunError, StreamConn, StreamListener,
};
use leas_net::contract::{
    Action, ActionSink, ConnCtx, Deadline, Disposition, FlowCtx, Layer, LayerId, Lease, LeaseError,
    OutputSpan, StepError, StepFlags, StepInput, StepResult, Timestamp,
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
    let mut shard = CompioShard::<_, 8, 2, 2, 4096, 4>::new(
        EchoLayer::new(Some(50_000_000)),
        &[BufferClass::new(4096, 4)],
    )
    .expect("shard");
    let (mut client, mut server) = shard.runtime().block_on(async {
        let listener = StreamListener::bind(loopback()).await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let mut client = StreamConn::connect(addr).await.expect("connect");
        let server = listener.accept().await.expect("accept");
        let pool = OwnedBufferPool::<64, 2>::new(&[BufferClass::new(64, 2)]).expect("pool");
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
        let pool = OwnedBufferPool::<64, 2>::new(&[BufferClass::new(64, 2)]).expect("pool");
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

struct SinkLayer {
    layer: LayerId,
}

impl SinkLayer {
    const fn new() -> Self {
        Self {
            layer: LayerId::new(1).expect("layer"),
        }
    }
}

impl Layer for SinkLayer {
    type ConnState = u32;
    type FlowState = u32;
    type Action = Action;
    type Error = StepError;

    fn step(
        &mut self,
        now: Timestamp,
        input: StepInput<'_>,
        conn: &mut ConnCtx<Self::ConnState>,
        _flow: Option<&mut FlowCtx<Self::FlowState>>,
        _out: OutputSpan<'_>,
        _actions: &mut ActionSink<'_, Self::Action>,
        events: &mut HealthSink<'_>,
        counters: &mut HealthCounters,
    ) -> StepResult<Self::Error> {
        conn.mark_step(now);
        let seq = conn.next_event_seq();
        if input.flags().contains(StepFlags::TIMEOUT) {
            let event =
                HealthEvent::new(self.layer, conn.conn_id(), seq, now, HealthKind::Timeout, 8);
            let _ = events.emit(event, counters);
            counters.record_step(self.layer, 0, 0);
            return StepResult::new(0, 0, Disposition::LocalLimit, None);
        }
        if input.flags().contains(StepFlags::RESET) {
            let event =
                HealthEvent::new(self.layer, conn.conn_id(), seq, now, HealthKind::Reset, 9);
            let _ = events.emit(event, counters);
            counters.record_step(self.layer, 0, 0);
            return StepResult::new(0, 0, Disposition::Reset, None);
        }
        if input.flags().contains(StepFlags::END_OF_STREAM) {
            counters.record_step(self.layer, 0, 0);
            return StepResult::new(0, 0, Disposition::EndOfStream, None);
        }
        let len = input.data().len();
        let event = HealthEvent::new(
            self.layer,
            conn.conn_id(),
            seq,
            now,
            HealthKind::Progress,
            1,
        )
        .with_bytes(u32::try_from(len).unwrap_or(u32::MAX));
        let _ = events.emit(event, counters);
        counters.record_step(self.layer, len, 0);
        if len > 0 {
            conn.note_progress(now);
        }
        StepResult::new(len, 0, Disposition::Progress, None)
    }
}

struct PartialLayer {
    layer: LayerId,
}

impl PartialLayer {
    const fn new() -> Self {
        Self {
            layer: LayerId::new(1).expect("layer"),
        }
    }
}

impl Layer for PartialLayer {
    type ConnState = u32;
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
            counters.record_step(self.layer, 0, 0);
            conn.set_deadline(None);
            return StepResult::new(0, 0, Disposition::LocalLimit, None);
        }
        if input.flags().contains(StepFlags::RESET) {
            counters.record_step(self.layer, 0, 0);
            conn.set_deadline(None);
            return StepResult::new(0, 0, Disposition::Reset, None);
        }
        if input.flags().contains(StepFlags::END_OF_STREAM) {
            counters.record_step(self.layer, 0, 0);
            conn.set_deadline(None);
            return StepResult::new(0, 0, Disposition::EndOfStream, None);
        }
        let data = input.data();
        if data.is_empty() {
            counters.record_step(self.layer, 0, 0);
            return StepResult::new(0, 0, Disposition::Progress, None);
        }
        let written = out.write_prefix(&data.as_slice()[..1]);
        let _ = actions.push(Action::Write {
            layer: self.layer,
            len: u32::try_from(written).unwrap_or(0),
        });
        let event = HealthEvent::new(
            self.layer,
            conn.conn_id(),
            seq,
            now,
            HealthKind::Progress,
            1,
        );
        let _ = events.emit(event, counters);
        counters.record_step(self.layer, written, written);
        if written > 0 {
            conn.note_progress(now);
        }
        StepResult::new(
            written,
            written,
            if written < data.len() {
                Disposition::Partial
            } else {
                Disposition::Progress
            },
            None,
        )
    }
}

#[derive(Clone, Copy)]
enum ActionBehavior {
    CloseWithWrite,
    Reset,
    SetDeadline,
}

struct ActionLayer {
    layer: LayerId,
    behavior: ActionBehavior,
}

impl ActionLayer {
    const fn new(behavior: ActionBehavior) -> Self {
        Self {
            layer: LayerId::new(1).expect("layer"),
            behavior,
        }
    }
}

impl Layer for ActionLayer {
    type ConnState = u32;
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
            let event =
                HealthEvent::new(self.layer, conn.conn_id(), seq, now, HealthKind::Timeout, 8);
            let _ = events.emit(event, counters);
            counters.record_step(self.layer, 0, 0);
            conn.set_deadline(None);
            return StepResult::new(0, 0, Disposition::LocalLimit, None);
        }
        if input.flags().contains(StepFlags::RESET) {
            counters.record_step(self.layer, 0, 0);
            return StepResult::new(0, 0, Disposition::Reset, None);
        }
        if input.flags().contains(StepFlags::END_OF_STREAM) {
            counters.record_step(self.layer, 0, 0);
            return StepResult::new(0, 0, Disposition::EndOfStream, None);
        }
        let data = input.data();
        if data.is_empty() {
            counters.record_step(self.layer, 0, 0);
            return StepResult::new(0, 0, Disposition::Progress, None);
        }
        match self.behavior {
            ActionBehavior::CloseWithWrite => {
                let _ = out.write_prefix(b"AB");
                let _ = actions.push(Action::Write {
                    layer: self.layer,
                    len: 1,
                });
                let _ = actions.push(Action::Close { layer: self.layer });
                let _ = actions.push(Action::Write {
                    layer: self.layer,
                    len: 2,
                });
            }
            ActionBehavior::Reset => {
                let _ = actions.push(Action::Reset { layer: self.layer });
            }
            ActionBehavior::SetDeadline => {
                let _ = actions.push(Action::SetDeadline {
                    layer: self.layer,
                    at_ns: 1_000_000,
                });
            }
        }
        counters.record_step(self.layer, data.len(), 0);
        StepResult::new(data.len(), 0, Disposition::Progress, None)
    }
}

struct ManyEventsLayer {
    layer: LayerId,
}

impl ManyEventsLayer {
    const fn new() -> Self {
        Self {
            layer: LayerId::new(1).expect("layer"),
        }
    }
}

impl Layer for ManyEventsLayer {
    type ConnState = u32;
    type FlowState = u32;
    type Action = Action;
    type Error = StepError;

    fn step(
        &mut self,
        now: Timestamp,
        _input: StepInput<'_>,
        conn: &mut ConnCtx<Self::ConnState>,
        _flow: Option<&mut FlowCtx<Self::FlowState>>,
        _out: OutputSpan<'_>,
        _actions: &mut ActionSink<'_, Self::Action>,
        events: &mut HealthSink<'_>,
        counters: &mut HealthCounters,
    ) -> StepResult<Self::Error> {
        conn.mark_step(now);
        for _ in 0..6_u64 {
            let seq = conn.next_event_seq();
            let event = HealthEvent::new(
                self.layer,
                conn.conn_id(),
                seq,
                now,
                HealthKind::Progress,
                1,
            );
            let _ = events.emit(event, counters);
        }
        counters.record_step(self.layer, 0, 0);
        StepResult::new(0, 0, Disposition::Progress, None)
    }
}

#[test]
fn compio_shard_preserves_unconsumed_partial_input() {
    let mut shard =
        CompioShard::<_, 8, 2, 2, 4096, 4>::new(PartialLayer::new(), &[BufferClass::new(4096, 4)])
            .expect("shard");
    let (mut client, server) = shard.runtime().block_on(async {
        let listener = StreamListener::bind(loopback()).await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let mut client = StreamConn::connect(addr).await.expect("connect");
        let server = listener.accept().await.expect("accept");
        let pool = OwnedBufferPool::<64, 2>::new(&[BufferClass::new(64, 2)]).expect("pool");
        let mut lease = pool.try_acquire(64).expect("lease");
        lease.with_mut(|bytes| bytes[..4].copy_from_slice(b"abcd"));
        let (result, lease) = client.write_from_lease(lease, 4).await;
        assert_eq!(result, Ok(4));
        drop(lease);
        client.shutdown_write().await.expect("shutdown write");
        (client, server)
    });
    let report = shard
        .run_streams(&mut [server], 0_u32, 0_u32, 20)
        .expect("partial shard run");
    assert_eq!(report[0].bytes_read, 4);
    assert_eq!(report[0].bytes_written, 4);
    assert_eq!(report[0].last_disposition, Some(Disposition::EndOfStream));
    let reply = shard.runtime().block_on(async {
        let pool = OwnedBufferPool::<64, 2>::new(&[BufferClass::new(64, 2)]).expect("pool");
        let lease = pool.try_acquire(64).expect("lease");
        let (result, lease) = client.read_from_lease(lease).await;
        let read = result.expect("reply");
        let bytes = lease.with_slice(|data| data[..read].to_vec());
        drop(lease);
        bytes
    });
    assert_eq!(reply, b"abcd");
}

struct DeadlinePartialLayer {
    layer: LayerId,
    armed: bool,
}

impl DeadlinePartialLayer {
    const fn new() -> Self {
        Self {
            layer: LayerId::new(1).expect("layer"),
            armed: false,
        }
    }
}

impl Layer for DeadlinePartialLayer {
    type ConnState = u32;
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
        if input.flags().contains(StepFlags::TIMEOUT) {
            counters.record_step(self.layer, 0, 0);
            return StepResult::new(0, 0, Disposition::LocalLimit, None);
        }
        if input.flags().contains(StepFlags::RESET) {
            counters.record_step(self.layer, 0, 0);
            return StepResult::new(0, 0, Disposition::Reset, None);
        }
        if input.flags().contains(StepFlags::END_OF_STREAM) {
            counters.record_step(self.layer, 0, 0);
            return StepResult::new(0, 0, Disposition::EndOfStream, None);
        }
        let data = input.data();
        if data.is_empty() {
            counters.record_step(self.layer, 0, 0);
            return StepResult::new(0, 0, Disposition::Progress, None);
        }
        let written = out.write_prefix(&data.as_slice()[..1]);
        if written > 0 {
            let _ = actions.push(Action::Write {
                layer: self.layer,
                len: u32::try_from(written).unwrap_or(0),
            });
        }
        let deadline = if self.armed {
            None
        } else {
            self.armed = true;
            Some(Deadline::new(now))
        };
        let _ = events;
        counters.record_step(self.layer, written, written);
        StepResult::new(written, written, Disposition::Partial, deadline)
    }
}

#[test]
fn compio_shard_read_limits_lease_capacity_above_read_buffer() {
    let mut shard =
        CompioShard::<_, 8, 1, 1, 8192, 1>::new(EchoLayer::new(None), &[BufferClass::new(8192, 1)])
            .expect("shard");
    let (mut client, server) = shard.runtime().block_on(async {
        let listener = StreamListener::bind(loopback()).await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let mut client = StreamConn::connect(addr).await.expect("connect");
        let server = listener.accept().await.expect("accept");
        let pool = OwnedBufferPool::<8192, 1>::new(&[BufferClass::new(8192, 1)]).expect("pool");
        let mut lease = pool.try_acquire(5000).expect("lease");
        lease.with_mut(|bytes| bytes[..5000].fill(b'z'));
        let (result, lease) = client.write_from_lease(lease, 5000).await;
        assert_eq!(result, Ok(5000));
        drop(lease);
        client.shutdown_write().await.expect("shutdown write");
        (client, server)
    });
    let report = shard
        .run_streams(&mut [server], 0_u64, 0_u32, 16)
        .expect("large lease run");
    assert_eq!(report[0].bytes_read, 5000);
    assert_eq!(report[0].bytes_written, 5000);
    assert_eq!(report[0].last_disposition, Some(Disposition::EndOfStream));
    let reply = shard.runtime().block_on(async {
        let pool = OwnedBufferPool::<8192, 1>::new(&[BufferClass::new(8192, 1)]).expect("pool");
        let mut received = Vec::new();
        while received.len() < 5000 {
            let lease = pool.try_acquire(8192).expect("reply lease");
            let (result, lease) = client.read_from_lease(lease).await;
            let read = result.expect("reply read");
            lease.with_slice(|data| received.extend_from_slice(&data[..read]));
            drop(lease);
            if read == 0 {
                break;
            }
        }
        client.close().await.expect("close client");
        received.len()
    });
    assert_eq!(reply, 5000);
}

#[test]
fn compio_shard_fires_due_timer_before_pending_input() {
    let mut shard = CompioShard::<_, 8, 1, 1, 4096, 2>::new(
        DeadlinePartialLayer::new(),
        &[BufferClass::new(4096, 2)],
    )
    .expect("shard");
    let (client, server) = shard.runtime().block_on(async {
        let listener = StreamListener::bind(loopback()).await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let mut client = StreamConn::connect(addr).await.expect("connect");
        let server = listener.accept().await.expect("accept");
        let pool = OwnedBufferPool::<64, 2>::new(&[BufferClass::new(64, 2)]).expect("pool");
        let mut lease = pool.try_acquire(4).expect("lease");
        lease.with_mut(|bytes| bytes[..4].copy_from_slice(b"abcd"));
        let (result, lease) = client.write_from_lease(lease, 4).await;
        assert_eq!(result, Ok(4));
        drop(lease);
        client.shutdown_write().await.expect("shutdown write");
        (client, server)
    });
    let mut server = server;
    let report = shard
        .run_stream(&mut server, 0_u32, 0_u32, 8)
        .expect("timer priority run");
    assert_eq!(report.timeouts, 1);
    assert_eq!(
        report.bytes_written, 1,
        "pending input must not starve due timer"
    );
    assert_eq!(report.last_disposition, Some(Disposition::LocalLimit));
    shard
        .runtime()
        .block_on(async { client.close().await.expect("close client") });
}

#[test]
fn compio_shard_close_action_flushes_and_stops_later_actions() {
    let mut shard = CompioShard::<_, 8, 2, 2, 4096, 4>::new(
        ActionLayer::new(ActionBehavior::CloseWithWrite),
        &[BufferClass::new(4096, 4)],
    )
    .expect("shard");
    let endpoint = shard.runtime().block_on(async {
        let listener = StreamListener::bind(loopback()).await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let mut client = StreamConn::connect(addr).await.expect("connect");
        let server = listener.accept().await.expect("accept");
        let pool = OwnedBufferPool::<64, 2>::new(&[BufferClass::new(64, 2)]).expect("pool");
        let mut lease = pool.try_acquire(1).expect("lease");
        lease.with_mut(|bytes| bytes[0] = b'x');
        let (result, lease) = client.write_from_lease(lease, 1).await;
        assert_eq!(result, Ok(1));
        drop(lease);
        (client, server)
    });
    let (mut client, server) = endpoint;
    let report = shard
        .run_streams(&mut [server], 0_u32, 0_u32, 8)
        .expect("close action");
    assert_eq!(report[0].last_disposition, Some(Disposition::Progress));
    let reply = shard.runtime().block_on(async {
        let pool = OwnedBufferPool::<64, 2>::new(&[BufferClass::new(64, 2)]).expect("pool");
        let lease = pool.try_acquire(64).expect("lease");
        let (result, lease) = client.read_from_lease(lease).await;
        let read = result.expect("first read");
        let bytes = lease.with_slice(|data| data[..read].to_vec());
        drop(lease);
        let lease = pool.try_acquire(64).expect("eof lease");
        let (eof, lease) = client.read_from_lease(lease).await;
        assert_eq!(eof, Ok(0));
        drop(lease);
        client.close().await.expect("close client");
        bytes
    });
    assert_eq!(reply, b"A");
}

#[test]
fn compio_shard_reset_action_reaches_peer() {
    let mut shard = CompioShard::<_, 8, 2, 2, 4096, 4>::new(
        ActionLayer::new(ActionBehavior::Reset),
        &[BufferClass::new(4096, 4)],
    )
    .expect("shard");
    let (mut client, server) = shard.runtime().block_on(async {
        let listener = StreamListener::bind(loopback()).await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let mut client = StreamConn::connect(addr).await.expect("connect");
        let server = listener.accept().await.expect("accept");
        let pool = OwnedBufferPool::<64, 2>::new(&[BufferClass::new(64, 2)]).expect("pool");
        let mut lease = pool.try_acquire(1).expect("lease");
        lease.with_mut(|bytes| bytes[0] = b'x');
        let (result, lease) = client.write_from_lease(lease, 1).await;
        assert_eq!(result, Ok(1));
        drop(lease);
        (client, server)
    });
    let report = shard
        .run_streams(&mut [server], 0_u32, 0_u32, 8)
        .expect("reset action");
    assert_eq!(report[0].last_disposition, Some(Disposition::Progress));
    let result = shard.runtime().block_on(async {
        let pool = OwnedBufferPool::<64, 2>::new(&[BufferClass::new(64, 2)]).expect("pool");
        let lease = pool.try_acquire(64).expect("lease");
        let (result, lease) = client.read_from_lease(lease).await;
        drop(lease);
        client.close().await.expect("close client");
        result
    });
    assert!(
        matches!(result, Err(_) | Ok(0)),
        "reset peer should observe error or EOF, got {result:?}"
    );
}

#[test]
fn compio_shard_relative_set_deadline_action_arms_timer() {
    let mut shard = CompioShard::<_, 8, 2, 2, 4096, 4>::new(
        ActionLayer::new(ActionBehavior::SetDeadline),
        &[BufferClass::new(4096, 4)],
    )
    .expect("shard");
    let (client, server) = shard.runtime().block_on(async {
        let listener = StreamListener::bind(loopback()).await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let mut client = StreamConn::connect(addr).await.expect("connect");
        let server = listener.accept().await.expect("accept");
        let pool = OwnedBufferPool::<64, 2>::new(&[BufferClass::new(64, 2)]).expect("pool");
        let mut lease = pool.try_acquire(1).expect("lease");
        lease.with_mut(|bytes| bytes[0] = b'x');
        let (result, lease) = client.write_from_lease(lease, 1).await;
        assert_eq!(result, Ok(1));
        drop(lease);
        (client, server)
    });
    let report = shard
        .run_streams(&mut [server], 0_u32, 0_u32, 8)
        .expect("deadline action");
    assert_eq!(report[0].timeouts, 1);
    assert_eq!(report[0].last_disposition, Some(Disposition::LocalLimit));
    let first = report[0].first_step_at.expect("first");
    let last = report[0].last_step_at.expect("last");
    assert!(last.as_nanos() >= first.as_nanos() + 1_000_000);
    shard
        .runtime()
        .block_on(async { client.close().await.expect("close client") });
}

#[test]
fn compio_shard_validates_pool_capacity_and_drains_events_with_drop_accounting() {
    assert!(matches!(
        CompioShard::<_, 4, 1, 1, 4096, 1>::new(EchoLayer::new(None), &[BufferClass::new(64, 1)],),
        Err(ShardRunError::Lease(LeaseError::InvalidRange))
    ));
    let mut shard = CompioShard::<_, 4, 1, 1, 4096, 2>::new(
        ManyEventsLayer::new(),
        &[BufferClass::new(4096, 2)],
    )
    .expect("shard");
    let (client, server) = shard.runtime().block_on(async {
        let listener = StreamListener::bind(loopback()).await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let client = StreamConn::connect(addr).await.expect("connect");
        let server = listener.accept().await.expect("accept");
        (client, server)
    });
    let mut observed = Vec::new();
    let reports = shard
        .run_streams_observing(&mut [server], 0_u32, 0_u32, 1, |index, event| {
            observed.push((index, event.kind));
        })
        .expect("observed run");
    assert_eq!(reports[0].events, 4);
    assert_eq!(reports[0].events_dropped, 2);
    assert_eq!(observed.len(), 4);
    assert!(
        observed
            .iter()
            .all(|(index, kind)| *index == 0 && *kind == HealthKind::Progress)
    );
    assert!(shard.counters().total().local_limits >= 1);
    shard
        .runtime()
        .block_on(async { client.close().await.expect("close client") });
}

#[test]
fn compio_shard_round_robin_prevents_continuous_peer_starvation() {
    const PAYLOAD: [u8; 4096] = [b'x'; 4096];
    let mut shard =
        CompioShard::<_, 8, 4, 4, 4096, 4>::new(SinkLayer::new(), &[BufferClass::new(4096, 4)])
            .expect("shard");
    let (client0, client1, server0, server1) = shard.runtime().block_on(async {
        let listener = StreamListener::bind(loopback()).await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let client0 = StreamConn::connect(addr).await.expect("connect c0");
        let server0 = listener.accept().await.expect("accept s0");
        let mut client1 = StreamConn::connect(addr).await.expect("connect c1");
        let server1 = listener.accept().await.expect("accept s1");
        let pool = OwnedBufferPool::<64, 2>::new(&[BufferClass::new(64, 2)]).expect("pool");
        let mut lease = pool.try_acquire(1).expect("lease");
        lease.with_mut(|bytes| bytes[0] = b'1');
        let (result, lease) = client1.write_from_lease(lease, 1).await;
        assert_eq!(result, Ok(1));
        drop(lease);
        client1.shutdown_write().await.expect("shutdown write c1");
        (client0, client1, server0, server1)
    });
    let writer = shard.runtime().spawn(async move {
        let mut client = client0;
        let pool = OwnedBufferPool::<4096, 2>::new(&[BufferClass::new(4096, 2)]).expect("pool");
        for _ in 0..10 {
            let mut lease = pool.try_acquire(4096).expect("write lease");
            lease.with_mut(|bytes| bytes.copy_from_slice(&PAYLOAD));
            let (result, lease) = client.write_from_lease(lease, 4096).await;
            assert_eq!(result, Ok(4096));
            drop(lease);
        }
        client.shutdown_write().await.expect("shutdown write c0");
        client
    });
    let mut server_pair = [server0, server1];
    let reports = shard
        .run_streams(&mut server_pair, 0_u32, 0_u32, 10)
        .expect("fair shard run");
    assert_eq!(reports.len(), 2);
    assert_eq!(reports[1].bytes_read, 1);
    assert_eq!(reports[1].last_disposition, Some(Disposition::EndOfStream));
    assert_eq!(
        reports[0].steps, 10,
        "continuous peer reaches its turn bound"
    );
    assert!(
        reports[1].last_step_at.expect("conn 1 last")
            < reports[0].last_step_at.expect("conn 0 last"),
        "background peer must finish before the continuously ready peer exhausts its turns"
    );
    let client0 = shard
        .runtime()
        .block_on(writer.join())
        .expect("writer join");
    shard.runtime().block_on(async {
        client0.close().await.expect("close c0");
        client1.close().await.expect("close c1");
        for server in server_pair {
            server.close().await.expect("close server");
        }
    });
}

#[test]
fn compio_shard_multiplexes_multiple_connections_without_blocking_on_idle_peer() {
    let mut shard = CompioShard::<_, 8, 4, 4, 4096, 4>::new(
        EchoLayer::new(Some(20_000_000)),
        &[BufferClass::new(4096, 4)],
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
        let pool = OwnedBufferPool::<64, 2>::new(&[BufferClass::new(64, 2)]).expect("pool");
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
        let pool = OwnedBufferPool::<64, 2>::new(&[BufferClass::new(64, 2)]).expect("pool");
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
    let mut shard = CompioShard::<_, 8, 1, 1, 4096, 2>::new(
        EchoLayer::new(Some(2_000_000)),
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
