//! Production shard execution path over compio.
//!
//! One shard owns its runtime, timer wheel, slot tables, and fixed inline
//! buffer pool. It drives a public [`Layer`] directly for one or many
//! connections in one event loop: waiting on real compio readiness for all
//! registered sockets or the next real deadline timer, preserving unconsumed
//! input per connection, performing nonblocking write attempts from
//! per-connection output buffers driven by write readiness, calling
//! `step(now, ...)` with an explicit timestamp, executing returned
//! [`Action`]s, and scheduling per-connection deadlines. No per-connection
//! task, channel, or crate-owned heap allocation is created.

use std::future::{Future, poll_fn};
use std::io::ErrorKind;
use std::pin::pin;
use std::task::{Context, Poll};
use std::time::Duration;

use heapless::Vec as HeaplessVec;

use crate::contract::{
    Action, ActionSink, BufferView, Credits, Deadline, Disposition, Layer, LayerId, Lease,
    LeaseError, OutputSpan, StepFlags, StepInput, Timestamp,
};
use crate::health::{HealthCounters, HealthEvent, HealthKind, HealthSink};
use crate::runtime::pool::{BufferClass, ShardBufferPool};
use crate::runtime::shard::{Shard, ShardError};
use crate::runtime::slot::{
    ConnSlotHandle, ConnSlotTable, FlowSlotHandle, FlowSlotTable, SlotError,
};
use crate::runtime::timer::TimerKey;

use super::AdapterError;
use super::net::{StreamConn, StreamReadiness};
use super::runtime::{RuntimeError, ShardRuntime};

const READ_BUFFER: usize = 4096;
const WRITE_BUFFER: usize = 4096;
const MAX_ACTIONS: usize = 8;
const MAX_EVENTS: usize = 4;

/// Error returned by the production compio shard path.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ShardRunError {
    /// Runtime creation failed.
    Runtime,
    /// Socket or adapter operation failed.
    Adapter(AdapterError),
    /// Connection/flow slot operation failed.
    Slot(SlotError),
    /// Buffer lease operation failed.
    Lease(LeaseError),
    /// Shard timer operation failed.
    Shard(ShardError),
    /// The layer reported a typed step error.
    LayerStep,
    /// Output exceeded the fixed shard write buffer.
    BufferTooSmall,
    /// A relative deadline action overflowed the timestamp space.
    DeadlineOverflow,
}

impl std::fmt::Display for ShardRunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "compio shard error: {self:?}")
    }
}

impl std::error::Error for ShardRunError {}

impl From<RuntimeError> for ShardRunError {
    fn from(_: RuntimeError) -> Self {
        Self::Runtime
    }
}

impl From<AdapterError> for ShardRunError {
    fn from(error: AdapterError) -> Self {
        Self::Adapter(error)
    }
}

impl From<SlotError> for ShardRunError {
    fn from(error: SlotError) -> Self {
        Self::Slot(error)
    }
}

impl From<LeaseError> for ShardRunError {
    fn from(error: LeaseError) -> Self {
        Self::Lease(error)
    }
}

impl From<ShardError> for ShardRunError {
    fn from(error: ShardError) -> Self {
        Self::Shard(error)
    }
}

/// Result of driving one stream through a [`CompioShard`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ShardStreamReport {
    /// Steps executed.
    pub steps: u64,
    /// Bytes read from the stream.
    pub bytes_read: u64,
    /// Bytes written to the stream from actions.
    pub bytes_written: u64,
    /// Deadline expiries delivered to the layer.
    pub timeouts: u64,
    /// Health events emitted by the layer.
    pub events: u64,
    /// Health events rejected because the per-step sink was full.
    pub events_dropped: u64,
    /// Disposition of the last step.
    pub last_disposition: Option<Disposition>,
    /// Timestamp passed to the first step.
    pub first_step_at: Option<Timestamp>,
    /// Timestamp passed to the last step.
    pub last_step_at: Option<Timestamp>,
}

struct ConnRun<const BUFFER_CAP: usize> {
    conn_handle: ConnSlotHandle,
    flow_handle: FlowSlotHandle,
    timer_key: TimerKey,
    readiness: Option<StreamReadiness>,
    report: ShardStreamReport,
    immediate: bool,
    active: bool,
    pending_input: [u8; BUFFER_CAP],
    pending_input_len: usize,
    write_buf: [u8; WRITE_BUFFER],
    write_offset: usize,
    write_len: usize,
    finish: PendingFinish,
}

impl<const BUFFER_CAP: usize> ConnRun<BUFFER_CAP> {
    const fn has_pending_write(&self) -> bool {
        self.write_offset < self.write_len
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PendingFinish {
    None,
    Close,
    Finish,
}

enum WaitEvent {
    Ready(usize),
    WriteReady(usize),
    Reset(usize),
    IoError(ErrorKind),
    Timer,
}

enum ReadAttempt {
    Retry,
    Input(StepFlags, usize),
}

enum WriteAttempt {
    Pending,
    Drained,
    PeerReset,
}

enum IoClass {
    Retry,
    Reset,
    Error,
}

const fn classify_io(kind: ErrorKind) -> IoClass {
    match kind {
        ErrorKind::WouldBlock | ErrorKind::Interrupted => IoClass::Retry,
        ErrorKind::ConnectionReset
        | ErrorKind::ConnectionAborted
        | ErrorKind::BrokenPipe
        | ErrorKind::UnexpectedEof
        | ErrorKind::NotConnected => IoClass::Reset,
        _ => IoClass::Error,
    }
}

/// Per-shard execution owner for one layer type.
pub struct CompioShard<
    L,
    const TIMER_CAP: usize,
    const CONN_CAP: usize,
    const FLOW_CAP: usize,
    const BUFFER_CAP: usize,
    const POOL_SLOTS: usize,
> where
    L: Layer<Action = Action>,
{
    runtime: ShardRuntime,
    layer: L,
    shard: Shard<TIMER_CAP>,
    conn_slots: ConnSlotTable<L::ConnState, CONN_CAP>,
    flow_slots: FlowSlotTable<L::FlowState, FLOW_CAP>,
    pool: ShardBufferPool<BUFFER_CAP, POOL_SLOTS>,
    counters: HealthCounters,
}

impl<
    L,
    const TIMER_CAP: usize,
    const CONN_CAP: usize,
    const FLOW_CAP: usize,
    const BUFFER_CAP: usize,
    const POOL_SLOTS: usize,
> CompioShard<L, TIMER_CAP, CONN_CAP, FLOW_CAP, BUFFER_CAP, POOL_SLOTS>
where
    L: Layer<Action = Action>,
{
    /// Construct a shard with compile-time bounded timers, slots, and buffers.
    ///
    /// The configured pool classes must cover `READ_BUFFER.max(WRITE_BUFFER)`
    /// and fit within `BUFFER_CAP`/`POOL_SLOTS`.
    pub fn new(layer: L, pool_classes: &[BufferClass]) -> Result<Self, ShardRunError> {
        if BUFFER_CAP < READ_BUFFER.max(WRITE_BUFFER) {
            return Err(ShardRunError::Lease(LeaseError::InvalidRange));
        }
        let pool = ShardBufferPool::<BUFFER_CAP, POOL_SLOTS>::new(pool_classes)?;
        if pool.max_capacity() < READ_BUFFER.max(WRITE_BUFFER) {
            return Err(ShardRunError::Lease(LeaseError::InvalidRange));
        }
        let runtime = ShardRuntime::new()?;
        Ok(Self {
            runtime,
            layer,
            shard: Shard::new(),
            conn_slots: ConnSlotTable::new(),
            flow_slots: FlowSlotTable::new(),
            pool,
            counters: HealthCounters::new(),
        })
    }

    /// Borrow the shard runtime for creating real sockets and timers.
    #[must_use]
    pub const fn runtime(&self) -> &ShardRuntime {
        &self.runtime
    }

    /// Borrow accumulated per-layer health counters.
    #[must_use]
    pub const fn counters(&self) -> &HealthCounters {
        &self.counters
    }

    /// Drive one real compio stream through the shard loop.
    pub fn run_stream(
        &mut self,
        stream: &mut StreamConn,
        conn_state: L::ConnState,
        flow_state: L::FlowState,
        max_turns: u32,
    ) -> Result<ShardStreamReport, ShardRunError>
    where
        L::ConnState: Clone,
        L::FlowState: Clone,
    {
        let reports = self.run_streams(
            std::slice::from_mut(stream),
            conn_state,
            flow_state,
            max_turns,
        )?;
        reports
            .first()
            .copied()
            .ok_or(ShardRunError::Slot(SlotError::Exhausted))
    }

    /// Drive many real compio streams concurrently in one shard event loop.
    ///
    /// Each connection gets its own connection/flow slot, timer key, pending
    /// input and output buffers, and readiness poller; all share the shard's
    /// timer wheel, buffer pool, and layer. Readiness and write readiness are
    /// scanned round-robin. Unconsumed input stays queued per connection;
    /// writes are nonblocking single-shot attempts driven by write readiness,
    /// so a slow peer cannot block other connections or timers. `max_turns` is
    /// a per-connection step cap; zero performs no steps.
    pub fn run_streams(
        &mut self,
        streams: &mut [StreamConn],
        conn_state: L::ConnState,
        flow_state: L::FlowState,
        max_turns: u32,
    ) -> Result<HeaplessVec<ShardStreamReport, CONN_CAP>, ShardRunError>
    where
        L::ConnState: Clone,
        L::FlowState: Clone,
    {
        self.run_streams_observing(streams, conn_state, flow_state, max_turns, |_, _| {})
    }

    /// Like [`run_streams`](Self::run_streams), and drains emitted typed health
    /// events to `on_event(connection_index, event)` before each step returns.
    pub fn run_streams_observing<F>(
        &mut self,
        streams: &mut [StreamConn],
        conn_state: L::ConnState,
        flow_state: L::FlowState,
        max_turns: u32,
        mut on_event: F,
    ) -> Result<HeaplessVec<ShardStreamReport, CONN_CAP>, ShardRunError>
    where
        F: FnMut(usize, HealthEvent),
        L::ConnState: Clone,
        L::FlowState: Clone,
    {
        if streams.len() > CONN_CAP {
            return Err(ShardRunError::Slot(SlotError::Exhausted));
        }
        let Self {
            runtime,
            layer,
            shard,
            conn_slots,
            flow_slots,
            pool,
            counters,
        } = self;
        let read_capacity = pool.max_capacity().max(READ_BUFFER);
        let mut conns: HeaplessVec<ConnRun<BUFFER_CAP>, CONN_CAP> = HeaplessVec::new();
        let result = runtime.block_on(async {
            let layer_id = LayerId::new(1).ok_or(ShardRunError::Slot(SlotError::Overflow))?;
            let placeholder_action = Action::Flush { layer: layer_id };
            for stream in streams.iter() {
                let conn_handle = conn_slots
                    .alloc(conn_state.clone())
                    .map_err(ShardRunError::Slot)?;
                let conn_id = conn_handle.token().conn_id;
                let started = runtime.now();
                let flow_handle = match flow_slots.alloc(conn_id, started, flow_state.clone()) {
                    Ok(handle) => handle,
                    Err(error) => {
                        let _ = conn_slots.release(conn_handle);
                        return Err(ShardRunError::Slot(error));
                    }
                };
                let readiness = match stream.readiness() {
                    Ok(readiness) => readiness,
                    Err(error) => {
                        let _ = flow_slots.release(flow_handle);
                        let _ = conn_slots.release(conn_handle);
                        return Err(ShardRunError::Adapter(error));
                    }
                };
                let flow_id = flow_handle.token().flow_id;
                conns
                    .push(ConnRun {
                        conn_handle,
                        flow_handle,
                        timer_key: TimerKey::new(conn_id, Some(flow_id), 0),
                        readiness: Some(readiness),
                        report: ShardStreamReport {
                            steps: 0,
                            bytes_read: 0,
                            bytes_written: 0,
                            timeouts: 0,
                            events: 0,
                            events_dropped: 0,
                            last_disposition: None,
                            first_step_at: None,
                            last_step_at: None,
                        },
                        immediate: true,
                        active: true,
                        pending_input: [0_u8; BUFFER_CAP],
                        pending_input_len: 0,
                        write_buf: [0_u8; WRITE_BUFFER],
                        write_offset: 0,
                        write_len: 0,
                        finish: PendingFinish::None,
                    })
                    .map_err(|_| ShardRunError::Slot(SlotError::Exhausted))?;
            }

            if max_turns == 0 {
                for conn in &mut conns {
                    conn.active = false;
                }
            }

            let mut read_buf = [0_u8; BUFFER_CAP];
            let mut next_start = 0_usize;

            while conns.iter().any(|conn| conn.active) {
                let (index, flags, read_len, step_now) = if let Some(index) =
                    next_immediate(conns.as_slice(), next_start)
                {
                    conns[index].immediate = false;
                    next_start = next_index(conns.len(), index);
                    (index, StepFlags::empty(), 0_usize, runtime.now())
                } else {
                    let now = runtime.now();
                    let due = shard
                        .next_deadline()
                        .filter(|deadline| deadline.is_due(now));
                    if due.is_some() {
                        let Some(key) = shard.fire_due(now).map_err(ShardRunError::Shard)? else {
                            continue;
                        };
                        let Some(index) = conns
                            .iter()
                            .position(|conn| conn.active && conn.timer_key == key)
                        else {
                            continue;
                        };
                        conns[index].report.timeouts =
                            conns[index].report.timeouts.saturating_add(1);
                        next_start = next_index(conns.len(), index);
                        (
                            index,
                            StepFlags::from_bits(StepFlags::TIMEOUT),
                            0_usize,
                            runtime.now(),
                        )
                    } else if let Some(index) = next_pending(conns.as_slice(), next_start) {
                        next_start = next_index(conns.len(), index);
                        let len = conns[index].pending_input_len;
                        read_buf[..len].copy_from_slice(&conns[index].pending_input[..len]);
                        (
                            index,
                            StepFlags::from_bits(StepFlags::READABLE),
                            len,
                            runtime.now(),
                        )
                    } else {
                        match wait_for_event(runtime, shard, conns.as_slice(), next_start).await? {
                            WaitEvent::Timer => continue,
                            WaitEvent::IoError(kind) => {
                                return Err(ShardRunError::Adapter(AdapterError::Io(kind)));
                            }
                            WaitEvent::Reset(index) => {
                                next_start = next_index(conns.len(), index);
                                (
                                    index,
                                    StepFlags::from_bits(StepFlags::RESET),
                                    0_usize,
                                    runtime.now(),
                                )
                            }
                            WaitEvent::WriteReady(index) => {
                                next_start = next_index(conns.len(), index);
                                match attempt_pending_write(&mut conns[index])? {
                                    WriteAttempt::Pending => {}
                                    WriteAttempt::PeerReset => {
                                        let conn = &mut conns[index];
                                        conn.write_offset = 0;
                                        conn.write_len = 0;
                                        conn.active = false;
                                        conn.finish = PendingFinish::None;
                                        let _ = shard.reset_connection(conn.timer_key.conn);
                                    }
                                    WriteAttempt::Drained => {
                                        let conn = &mut conns[index];
                                        conn.write_offset = 0;
                                        conn.write_len = 0;
                                        let finish = conn.finish;
                                        conn.finish = PendingFinish::None;
                                        match finish {
                                            PendingFinish::None => {}
                                            PendingFinish::Close => {
                                                finish_connection(
                                                    conn,
                                                    &mut streams[index],
                                                    false,
                                                )?;
                                                let _ = shard.reset_connection(conn.timer_key.conn);
                                            }
                                            PendingFinish::Finish => {
                                                conn.active = false;
                                                let _ = shard.reset_connection(conn.timer_key.conn);
                                            }
                                        }
                                    }
                                }
                                continue;
                            }
                            WaitEvent::Ready(index) => {
                                next_start = next_index(conns.len(), index);
                                match read_ready_conn(
                                    &mut streams[index],
                                    pool,
                                    &mut read_buf,
                                    &mut conns[index].report,
                                )
                                .await?
                                {
                                    ReadAttempt::Retry => continue,
                                    ReadAttempt::Input(read_flags, len) => {
                                        if read_flags.contains(StepFlags::READABLE) && len > 0 {
                                            conns[index].pending_input[..len]
                                                .copy_from_slice(&read_buf[..len]);
                                            conns[index].pending_input_len = len;
                                        }
                                        (index, read_flags, len, runtime.now())
                                    }
                                }
                            }
                        }
                    }
                };

                let conn_handle = conns[index].conn_handle;
                let flow_handle = conns[index].flow_handle;
                let timer_key = conns[index].timer_key;
                let conn_id = conn_handle.token().conn_id;
                let mut out = [0_u8; WRITE_BUFFER];
                let mut actions = [placeholder_action; MAX_ACTIONS];
                let mut events = [HealthEvent::new(
                    layer_id,
                    conn_id,
                    0,
                    Timestamp::ZERO,
                    HealthKind::Progress,
                    0,
                ); MAX_EVENTS];
                let mut action_sink = ActionSink::new(&mut actions);
                let mut event_sink = HealthSink::new(&mut events);
                let input = StepInput::new(
                    BufferView::new(&read_buf[..read_len]),
                    Credits::new(u32::try_from(read_capacity).unwrap_or(u32::MAX)),
                    flags,
                );
                let result = {
                    let conn_ctx = conn_slots
                        .get_mut(conn_handle)
                        .map_err(ShardRunError::Slot)?;
                    let flow_ctx = flow_slots
                        .get_mut(flow_handle)
                        .map_err(ShardRunError::Slot)?;
                    layer.step(
                        step_now,
                        input,
                        conn_ctx,
                        Some(flow_ctx),
                        OutputSpan::new(&mut out),
                        &mut action_sink,
                        &mut event_sink,
                        counters,
                    )
                };
                let emitted_events = event_sink.as_slice().len();
                let dropped_events = event_sink.dropped();
                for event in event_sink.as_slice() {
                    on_event(index, *event);
                }
                if dropped_events > 0 {
                    let dropped_event =
                        HealthEvent::new(layer_id, conn_id, 0, step_now, HealthKind::LocalLimit, 1)
                            .with_count(dropped_events);
                    counters.record_event(&dropped_event);
                }
                {
                    let conn = &mut conns[index];
                    conn.report.steps = conn.report.steps.saturating_add(1);
                    conn.report.events = conn
                        .report
                        .events
                        .saturating_add(u64::try_from(emitted_events).unwrap_or(u64::MAX));
                    conn.report.events_dropped = conn
                        .report
                        .events_dropped
                        .saturating_add(u64::from(dropped_events));
                    if conn.report.first_step_at.is_none() {
                        conn.report.first_step_at = Some(step_now);
                    }
                    conn.report.last_step_at = Some(step_now);
                    conn.report.last_disposition = Some(result.disposition);
                }
                if result.error.is_some() {
                    conns[index].active = false;
                    let _ = shard.reset_connection(conn_id);
                    return Err(ShardRunError::LayerStep);
                }

                let consumed = result.consumed.min(read_len);
                {
                    let conn = &mut conns[index];
                    if conn.pending_input_len > 0 && consumed > 0 {
                        if consumed < conn.pending_input_len {
                            conn.pending_input
                                .copy_within(consumed..conn.pending_input_len, 0);
                        }
                        conn.pending_input_len -= consumed;
                    }
                }

                if let Some(deadline) = result.next_deadline {
                    shard
                        .arm_timer(timer_key, deadline)
                        .map_err(ShardRunError::Shard)?;
                } else {
                    let _ = shard.cancel_timer(timer_key);
                }

                let mut reset_requested = false;
                let mut action_stop = false;
                for action in action_sink.as_slice() {
                    match *action {
                        Action::Write { len, .. } => {
                            let len = usize::try_from(len).unwrap_or(usize::MAX);
                            if len > out.len() {
                                return Err(ShardRunError::BufferTooSmall);
                            }
                            if len > 0 {
                                let conn = &mut conns[index];
                                let start = conn.write_len;
                                let end = start
                                    .checked_add(len)
                                    .ok_or(ShardRunError::BufferTooSmall)?;
                                if end > conn.write_buf.len() {
                                    return Err(ShardRunError::BufferTooSmall);
                                }
                                conn.write_buf[start..end].copy_from_slice(&out[..len]);
                                conn.write_len = end;
                            }
                        }
                        Action::Close { .. } => {
                            action_stop = true;
                        }
                        Action::Reset { .. } => {
                            reset_requested = true;
                            action_stop = true;
                        }
                        Action::SetDeadline { at_ns, .. } => {
                            let deadline = Deadline::after(step_now, at_ns)
                                .ok_or(ShardRunError::DeadlineOverflow)?;
                            shard
                                .arm_timer(timer_key, deadline)
                                .map_err(ShardRunError::Shard)?;
                        }
                        Action::ClearDeadline { .. } => {
                            let _ = shard.cancel_timer(timer_key);
                        }
                        Action::Flush { .. } | Action::Drop { .. } | Action::Retry { .. } => {}
                    }
                    if action_stop {
                        break;
                    }
                }

                let close_requested = action_sink
                    .as_slice()
                    .iter()
                    .any(|action| matches!(action, Action::Close { .. }));
                let max_reached = conns[index].report.steps >= u64::from(max_turns);
                let terminal = matches!(
                    result.disposition,
                    Disposition::Closed
                        | Disposition::EndOfStream
                        | Disposition::Reset
                        | Disposition::ProtocolError
                        | Disposition::LocalLimit
                );

                if reset_requested {
                    finish_connection(&mut conns[index], &mut streams[index], true)?;
                    let _ = shard.reset_connection(conn_id);
                } else if close_requested {
                    if conns[index].has_pending_write() {
                        if max_reached {
                            conns[index].active = false;
                            conns[index].write_offset = 0;
                            conns[index].write_len = 0;
                            conns[index].finish = PendingFinish::None;
                            let _ = shard.reset_connection(conn_id);
                        } else {
                            conns[index].finish = PendingFinish::Close;
                        }
                    } else {
                        finish_connection(&mut conns[index], &mut streams[index], false)?;
                        let _ = shard.reset_connection(conn_id);
                    }
                } else if max_reached {
                    conns[index].active = false;
                    conns[index].write_offset = 0;
                    conns[index].write_len = 0;
                    conns[index].finish = PendingFinish::None;
                    let _ = shard.reset_connection(conn_id);
                } else if terminal {
                    if conns[index].has_pending_write() {
                        if conns[index].finish == PendingFinish::None {
                            conns[index].finish = PendingFinish::Finish;
                        }
                    } else {
                        conns[index].active = false;
                        let _ = shard.reset_connection(conn_id);
                    }
                }
            }
            Ok(())
        });

        for conn in &conns {
            let _ = self.flow_slots.release(conn.flow_handle);
            let _ = self.conn_slots.release(conn.conn_handle);
            let _ = self
                .shard
                .reset_connection(conn.conn_handle.token().conn_id);
        }
        result?;
        let mut reports = HeaplessVec::new();
        for conn in &conns {
            reports
                .push(conn.report)
                .map_err(|_| ShardRunError::Slot(SlotError::Exhausted))?;
        }
        Ok(reports)
    }
}

const fn next_index(count: usize, index: usize) -> usize {
    if count == 0 { 0 } else { (index + 1) % count }
}

fn next_immediate<const BUFFER_CAP: usize>(
    conns: &[ConnRun<BUFFER_CAP>],
    start: usize,
) -> Option<usize> {
    let count = conns.len();
    if count == 0 {
        return None;
    }
    (0..count)
        .map(|offset| (start + offset) % count)
        .find(|&index| conns[index].active && conns[index].immediate)
}

fn next_pending<const BUFFER_CAP: usize>(
    conns: &[ConnRun<BUFFER_CAP>],
    start: usize,
) -> Option<usize> {
    let count = conns.len();
    if count == 0 {
        return None;
    }
    (0..count)
        .map(|offset| (start + offset) % count)
        .find(|&index| {
            let conn = &conns[index];
            conn.active
                && !conn.has_pending_write()
                && conn.pending_input_len > 0
                && conn.finish == PendingFinish::None
        })
}

async fn wait_for_event<const TIMER_CAP: usize, const BUFFER_CAP: usize>(
    runtime: &ShardRuntime,
    shard: &Shard<TIMER_CAP>,
    conns: &[ConnRun<BUFFER_CAP>],
    start_index: usize,
) -> Result<WaitEvent, ShardRunError> {
    let next = shard.next_deadline();
    if let Some(deadline) = next {
        let remaining = deadline.remaining_ns(runtime.now());
        let mut sleep = pin!(compio::time::sleep(Duration::from_nanos(remaining)));
        Ok(poll_fn(
            |cx: &mut Context<'_>| match poll_readiness(cx, conns, start_index) {
                Poll::Ready(event) => Poll::Ready(event),
                Poll::Pending => match sleep.as_mut().poll(cx) {
                    Poll::Ready(()) => Poll::Ready(WaitEvent::Timer),
                    Poll::Pending => Poll::Pending,
                },
            },
        )
        .await)
    } else {
        Ok(poll_fn(|cx: &mut Context<'_>| poll_readiness(cx, conns, start_index)).await)
    }
}

fn poll_readiness<const BUFFER_CAP: usize>(
    cx: &mut Context<'_>,
    conns: &[ConnRun<BUFFER_CAP>],
    start_index: usize,
) -> Poll<WaitEvent> {
    let count = conns.len();
    if count > 0 {
        for offset in 0..count {
            let index = (start_index + offset) % count;
            let conn = &conns[index];
            if !conn.active {
                continue;
            }
            let Some(readiness) = conn.readiness.as_ref() else {
                continue;
            };
            let poll = if conn.has_pending_write() {
                readiness.poll_write_ready(cx)
            } else {
                readiness.poll_read_ready(cx)
            };
            match poll {
                Poll::Ready(Ok(())) => {
                    return Poll::Ready(if conn.has_pending_write() {
                        WaitEvent::WriteReady(index)
                    } else {
                        WaitEvent::Ready(index)
                    });
                }
                Poll::Ready(Err(error)) => match classify_io(error.kind()) {
                    IoClass::Retry => {}
                    IoClass::Reset => return Poll::Ready(WaitEvent::Reset(index)),
                    IoClass::Error => {
                        return Poll::Ready(WaitEvent::IoError(error.kind()));
                    }
                },
                Poll::Pending => {}
            }
        }
    }
    Poll::Pending
}

async fn read_ready_conn<const BUFFER_CAP: usize, const POOL_SLOTS: usize>(
    stream: &mut StreamConn,
    pool: &ShardBufferPool<BUFFER_CAP, POOL_SLOTS>,
    read_buf: &mut [u8; BUFFER_CAP],
    report: &mut ShardStreamReport,
) -> Result<ReadAttempt, ShardRunError> {
    let lease = pool
        .try_acquire(READ_BUFFER)
        .map_err(ShardRunError::Lease)?;
    let (read_result, lease) = stream.read_from_lease(lease).await;
    match read_result {
        Ok(0) => {
            drop(lease);
            Ok(ReadAttempt::Input(
                StepFlags::from_bits(StepFlags::END_OF_STREAM),
                0,
            ))
        }
        Ok(read) => {
            if read > read_buf.len() {
                drop(lease);
                return Err(ShardRunError::BufferTooSmall);
            }
            lease.with_slice(|data| read_buf[..read].copy_from_slice(&data[..read]));
            drop(lease);
            report.bytes_read = report
                .bytes_read
                .saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
            Ok(ReadAttempt::Input(
                StepFlags::from_bits(StepFlags::READABLE),
                read,
            ))
        }
        Err(AdapterError::Io(kind)) => {
            drop(lease);
            match classify_io(kind) {
                IoClass::Retry => Ok(ReadAttempt::Retry),
                IoClass::Reset => Ok(ReadAttempt::Input(
                    StepFlags::from_bits(StepFlags::RESET),
                    0,
                )),
                IoClass::Error => Err(ShardRunError::Adapter(AdapterError::Io(kind))),
            }
        }
        Err(error) => {
            drop(lease);
            Err(ShardRunError::Adapter(error))
        }
    }
}

fn attempt_pending_write<const BUFFER_CAP: usize>(
    conn: &mut ConnRun<BUFFER_CAP>,
) -> Result<WriteAttempt, ShardRunError> {
    if !conn.has_pending_write() {
        return Ok(WriteAttempt::Drained);
    }
    let Some(readiness) = conn.readiness.as_ref() else {
        return Err(ShardRunError::Adapter(AdapterError::Closed));
    };
    let waker = std::task::Waker::noop();
    let mut cx = Context::from_waker(waker);
    let poll_result =
        readiness.poll_write(&mut cx, &conn.write_buf[conn.write_offset..conn.write_len]);
    match poll_result {
        Poll::Pending => Ok(WriteAttempt::Pending),
        Poll::Ready(Ok(0)) => Err(ShardRunError::Adapter(AdapterError::Io(
            ErrorKind::WriteZero,
        ))),
        Poll::Ready(Ok(written)) => {
            let remaining = conn.write_len.saturating_sub(conn.write_offset);
            let written = written.min(remaining);
            conn.write_offset = conn.write_offset.saturating_add(written);
            conn.report.bytes_written = conn
                .report
                .bytes_written
                .saturating_add(u64::try_from(written).unwrap_or(u64::MAX));
            if conn.write_offset >= conn.write_len {
                Ok(WriteAttempt::Drained)
            } else {
                Ok(WriteAttempt::Pending)
            }
        }
        Poll::Ready(Err(error)) => match classify_io(error.kind()) {
            IoClass::Retry => Ok(WriteAttempt::Pending),
            IoClass::Reset => Ok(WriteAttempt::PeerReset),
            IoClass::Error => Err(ShardRunError::Adapter(AdapterError::Io(error.kind()))),
        },
    }
}

fn finish_connection<const BUFFER_CAP: usize>(
    conn: &mut ConnRun<BUFFER_CAP>,
    stream: &mut StreamConn,
    reset: bool,
) -> Result<(), ShardRunError> {
    if reset {
        if let Some(readiness) = conn.readiness.as_ref() {
            readiness
                .set_zero_linger()
                .map_err(ShardRunError::Adapter)?;
            let _ = readiness.shutdown_both();
        }
    } else if let Some(readiness) = conn.readiness.as_ref() {
        let _ = readiness.shutdown_both();
    }
    conn.readiness.take();
    stream
        .close_in_place(reset)
        .map_err(ShardRunError::Adapter)?;
    conn.active = false;
    conn.immediate = false;
    conn.pending_input_len = 0;
    conn.write_offset = 0;
    conn.write_len = 0;
    conn.finish = PendingFinish::None;
    Ok(())
}
