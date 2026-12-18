//! Production shard execution path over compio.
//!
//! One shard owns its runtime, timer wheel, slot tables, and buffer pool. It
//! drives a public [`Layer`] directly for one or many connections in one
//! event loop: waiting on real compio readiness for all registered sockets or
//! the next real deadline timer, loading readable input into pooled leases,
//! calling `step(now, ...)` with an explicit timestamp, executing returned
//! [`Action`]s, and scheduling per-connection deadlines. No per-connection
//! task or channel is created.

use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use crate::contract::{
    Action, ActionSink, BufferView, Credits, Deadline, Disposition, Layer, LayerId, Lease,
    LeaseSource, OutputSpan, StepFlags, StepInput, Timestamp,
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

type SleepFuture = Pin<Box<dyn Future<Output = ()>>>;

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
    Lease(crate::contract::LeaseError),
    /// Shard timer operation failed.
    Shard(ShardError),
    /// The layer reported a typed step error.
    LayerStep,
    /// Output exceeded the fixed shard write buffer.
    BufferTooSmall,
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

impl From<crate::contract::LeaseError> for ShardRunError {
    fn from(error: crate::contract::LeaseError) -> Self {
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
    /// Disposition of the last step.
    pub last_disposition: Option<Disposition>,
    /// Timestamp passed to the first step.
    pub first_step_at: Option<Timestamp>,
    /// Timestamp passed to the last step.
    pub last_step_at: Option<Timestamp>,
}

struct ConnRun {
    conn_handle: ConnSlotHandle,
    flow_handle: FlowSlotHandle,
    timer_key: TimerKey,
    readiness: StreamReadiness,
    report: ShardStreamReport,
    immediate: bool,
    active: bool,
}

enum WaitEvent {
    Ready(usize),
    Reset(usize),
    Timer,
}

/// Per-shard execution owner for one layer type.
pub struct CompioShard<L>
where
    L: Layer<Action = Action>,
{
    runtime: ShardRuntime,
    layer: L,
    shard: Shard,
    conn_slots: ConnSlotTable<L::ConnState>,
    flow_slots: FlowSlotTable<L::FlowState>,
    pool: ShardBufferPool,
    counters: HealthCounters,
}

impl<L> CompioShard<L>
where
    L: Layer<Action = Action>,
{
    /// Construct a shard with bounded timers, slots, and buffer classes.
    pub fn new(
        layer: L,
        timer_capacity: usize,
        conn_capacity: usize,
        flow_capacity: usize,
        pool_classes: &[BufferClass],
    ) -> Result<Self, ShardRunError> {
        let runtime = ShardRuntime::new()?;
        let pool = ShardBufferPool::new(pool_classes)?;
        Ok(Self {
            runtime,
            layer,
            shard: Shard::new(timer_capacity),
            conn_slots: ConnSlotTable::new(conn_capacity),
            flow_slots: FlowSlotTable::new(flow_capacity),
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
        let mut reports = self.run_streams(
            std::slice::from_mut(stream),
            conn_state,
            flow_state,
            max_turns,
        )?;
        reports
            .pop()
            .ok_or(ShardRunError::Slot(SlotError::Exhausted))
    }

    /// Drive many real compio streams concurrently in one shard event loop.
    ///
    /// Each connection gets its own connection/flow slot, timer key, and
    /// readiness poller; all share the shard's timer wheel, buffer pool, and
    /// layer. Whenever any connection is readable or any deadline expires, the
    /// loop reads the one ready stream (without holding a lease during the
    /// readiness wait), calls `step(now, ...)`, executes returned actions, and
    /// continues with the next ready connection or timer. A slow or idle
    /// connection never blocks ready connections.
    pub fn run_streams(
        &mut self,
        streams: &mut [StreamConn],
        conn_state: L::ConnState,
        flow_state: L::FlowState,
        max_turns: u32,
    ) -> Result<Vec<ShardStreamReport>, ShardRunError>
    where
        L::ConnState: Clone,
        L::FlowState: Clone,
    {
        let Self {
            runtime,
            layer,
            shard,
            conn_slots,
            flow_slots,
            pool,
            counters,
        } = self;
        let mut conns: Vec<ConnRun> = Vec::with_capacity(streams.len());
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
                conns.push(ConnRun {
                    conn_handle,
                    flow_handle,
                    timer_key: TimerKey::new(conn_id, Some(flow_id), 0),
                    readiness,
                    report: ShardStreamReport {
                        steps: 0,
                        bytes_read: 0,
                        bytes_written: 0,
                        timeouts: 0,
                        events: 0,
                        last_disposition: None,
                        first_step_at: None,
                        last_step_at: None,
                    },
                    immediate: true,
                    active: true,
                });
            }

            let mut read_buf = [0_u8; READ_BUFFER];
            let mut timer_future: Option<SleepFuture> = None;
            let mut timer_deadline: Option<Deadline> = None;
            let mut layer_error = false;

            while max_turns > 0 && conns.iter().any(|conn| conn.active) {
                let (index, flags, read_len, step_now) = if let Some(index) =
                    conns.iter().position(|conn| conn.active && conn.immediate)
                {
                    conns[index].immediate = false;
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
                        (
                            index,
                            StepFlags::from_bits(StepFlags::TIMEOUT),
                            0_usize,
                            runtime.now(),
                        )
                    } else {
                        match wait_for_event(
                            runtime,
                            shard,
                            &conns,
                            &mut timer_future,
                            &mut timer_deadline,
                        )
                        .await?
                        {
                            WaitEvent::Timer => continue,
                            WaitEvent::Reset(index) => (
                                index,
                                StepFlags::from_bits(StepFlags::RESET),
                                0_usize,
                                runtime.now(),
                            ),
                            WaitEvent::Ready(index) => {
                                let (read_flags, read_len) = read_ready_conn(
                                    &mut streams[index],
                                    pool,
                                    &mut read_buf,
                                    &mut conns[index].report,
                                )
                                .await?;
                                (index, read_flags, read_len, runtime.now())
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
                    Credits::new(u32::try_from(READ_BUFFER).unwrap_or(u32::MAX)),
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
                {
                    let conn = &mut conns[index];
                    conn.report.steps = conn.report.steps.saturating_add(1);
                    conn.report.events = conn
                        .report
                        .events
                        .saturating_add(u64::try_from(event_sink.len()).unwrap_or(u64::MAX));
                    if conn.report.first_step_at.is_none() {
                        conn.report.first_step_at = Some(step_now);
                    }
                    conn.report.last_step_at = Some(step_now);
                    conn.report.last_disposition = Some(result.disposition);
                }
                if result.error.is_some() {
                    layer_error = true;
                }

                if let Some(deadline) = result.next_deadline {
                    shard
                        .arm_timer(timer_key, deadline)
                        .map_err(ShardRunError::Shard)?;
                } else {
                    let _ = shard.cancel_timer(timer_key);
                }

                let mut stop = layer_error
                    || conns[index].report.steps >= u64::from(max_turns)
                    || matches!(
                        result.disposition,
                        Disposition::Closed
                            | Disposition::EndOfStream
                            | Disposition::Reset
                            | Disposition::ProtocolError
                            | Disposition::LocalLimit
                    );
                for action in action_sink.as_slice() {
                    match *action {
                        Action::Write { len, .. } => {
                            let len = usize::try_from(len).unwrap_or(usize::MAX);
                            if len > out.len() {
                                return Err(ShardRunError::BufferTooSmall);
                            }
                            if len == 0 {
                                continue;
                            }
                            let mut lease = pool.try_acquire(len).map_err(ShardRunError::Lease)?;
                            lease.with_mut(|bytes| bytes[..len].copy_from_slice(&out[..len]));
                            let (write_result, lease) =
                                streams[index].write_from_lease(lease, len).await;
                            drop(lease);
                            let written = write_result.map_err(ShardRunError::Adapter)?;
                            let conn = &mut conns[index];
                            conn.report.bytes_written = conn
                                .report
                                .bytes_written
                                .saturating_add(u64::try_from(written).unwrap_or(u64::MAX));
                        }
                        Action::Close { .. } => {
                            stop = true;
                            streams[index]
                                .shutdown_write()
                                .await
                                .map_err(ShardRunError::Adapter)?;
                        }
                        Action::Reset { .. } => {
                            stop = true;
                        }
                        Action::SetDeadline { at_ns, .. } => {
                            shard
                                .arm_timer(timer_key, Deadline::new(Timestamp::new(at_ns)))
                                .map_err(ShardRunError::Shard)?;
                        }
                        Action::ClearDeadline { .. } => {
                            let _ = shard.cancel_timer(timer_key);
                        }
                        Action::Flush { .. } | Action::Drop { .. } | Action::Retry { .. } => {}
                    }
                }
                if stop {
                    conns[index].active = false;
                    let _ = shard.reset_connection(conn_id);
                }
            }
            if layer_error {
                return Err(ShardRunError::LayerStep);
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
        Ok(conns.into_iter().map(|conn| conn.report).collect())
    }
}

async fn wait_for_event(
    runtime: &ShardRuntime,
    shard: &Shard,
    conns: &[ConnRun],
    timer_future: &mut Option<SleepFuture>,
    timer_deadline: &mut Option<Deadline>,
) -> Result<WaitEvent, ShardRunError> {
    let next = shard.next_deadline();
    if next != *timer_deadline {
        *timer_deadline = next;
        *timer_future = next.map(|deadline| {
            let remaining = deadline.remaining_ns(runtime.now());
            let future: SleepFuture =
                Box::pin(compio::time::sleep(Duration::from_nanos(remaining)));
            future
        });
    }
    let signal = poll_fn(|cx: &mut Context<'_>| {
        for (index, conn) in conns.iter().enumerate() {
            if !conn.active {
                continue;
            }
            match conn.readiness.poll_read_ready(cx) {
                Poll::Ready(Ok(())) => return Poll::Ready(WaitEvent::Ready(index)),
                Poll::Ready(Err(_)) => return Poll::Ready(WaitEvent::Reset(index)),
                Poll::Pending => {}
            }
        }
        if let Some(sleep) = timer_future.as_mut()
            && sleep.as_mut().poll(cx).is_ready()
        {
            return Poll::Ready(WaitEvent::Timer);
        }
        Poll::Pending
    })
    .await;
    if matches!(signal, WaitEvent::Timer) {
        *timer_future = None;
        *timer_deadline = None;
    }
    Ok(signal)
}

async fn read_ready_conn(
    stream: &mut StreamConn,
    pool: &mut ShardBufferPool,
    read_buf: &mut [u8; READ_BUFFER],
    report: &mut ShardStreamReport,
) -> Result<(StepFlags, usize), ShardRunError> {
    let lease = pool.try_acquire(1).map_err(ShardRunError::Lease)?;
    let (read_result, lease) = stream.read_from_lease(lease).await;
    match read_result {
        Ok(0) => {
            drop(lease);
            Ok((StepFlags::from_bits(StepFlags::END_OF_STREAM), 0))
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
            Ok((StepFlags::from_bits(StepFlags::READABLE), read))
        }
        Err(AdapterError::Io(_)) => {
            drop(lease);
            Ok((StepFlags::from_bits(StepFlags::RESET), 0))
        }
        Err(error) => {
            drop(lease);
            Err(ShardRunError::Adapter(error))
        }
    }
}
