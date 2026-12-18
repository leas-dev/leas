//! Production shard execution path over compio.
//!
//! One shard owns its runtime, timer wheel, slot tables, and buffer pool. It
//! drives a public [`Layer`] directly: waiting for compio socket readiness or
//! a real deadline timer, loading input into a pooled lease, calling
//! `step(now, ...)` with an explicit timestamp, executing returned
//! [`Action`]s, and scheduling the layer's next deadline. No per-connection
//! timer task or channel is created.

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
use super::net::StreamConn;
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
    ///
    /// The shard allocates connection/flow slots, calls `step(now, ...)` with
    /// an explicit injected timestamp, executes returned actions (writes,
    /// close, deadline updates), and parks on real compio readiness or the
    /// next deadline timer. It returns after the layer reports a terminal
    /// disposition, a close/reset action, a step error, or `max_turns`.
    pub fn run_stream(
        &mut self,
        stream: &mut StreamConn,
        conn_state: L::ConnState,
        flow_state: L::FlowState,
        max_turns: u32,
    ) -> Result<ShardStreamReport, ShardRunError> {
        let Self {
            runtime,
            layer,
            shard,
            conn_slots,
            flow_slots,
            pool,
            counters,
        } = self;
        let mut allocated_conn: Option<ConnSlotHandle> = None;
        let mut allocated_flow: Option<FlowSlotHandle> = None;
        let result = runtime.block_on(async {
            let layer_id = LayerId::new(1).ok_or(ShardRunError::Slot(SlotError::Overflow))?;
            let placeholder_action = Action::Flush { layer: layer_id };
            let conn_handle = conn_slots.alloc(conn_state).map_err(ShardRunError::Slot)?;
            allocated_conn = Some(conn_handle);
            let conn_id = conn_handle.token().conn_id;
            let started = runtime.now();
            let flow_handle = flow_slots
                .alloc(conn_id, started, flow_state)
                .map_err(ShardRunError::Slot)?;
            allocated_flow = Some(flow_handle);
            let flow_id = flow_handle.token().flow_id;
            let timer_key = TimerKey::new(conn_id, Some(flow_id), 0);

            let mut report = ShardStreamReport {
                steps: 0,
                bytes_read: 0,
                bytes_written: 0,
                timeouts: 0,
                events: 0,
                last_disposition: None,
                first_step_at: None,
                last_step_at: None,
            };
            let placeholder_event = HealthEvent::new(
                layer_id,
                conn_id,
                0,
                Timestamp::ZERO,
                HealthKind::Progress,
                0,
            );
            let mut read_buf = [0_u8; READ_BUFFER];
            let mut immediate = true;
            let mut layer_error = false;

            while report.steps < u64::from(max_turns) {
                let (flags, read_len, step_now) = if immediate {
                    immediate = false;
                    (StepFlags::empty(), 0_usize, runtime.now())
                } else {
                    inner_wait(
                        runtime,
                        shard,
                        stream,
                        pool,
                        &mut read_buf,
                        &mut report,
                        timer_key,
                    )
                    .await?
                };

                let mut out = [0_u8; WRITE_BUFFER];
                let mut actions = [placeholder_action; MAX_ACTIONS];
                let mut events = [placeholder_event; MAX_EVENTS];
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
                report.steps = report.steps.saturating_add(1);
                report.events = report
                    .events
                    .saturating_add(u64::try_from(event_sink.len()).unwrap_or(u64::MAX));
                if report.first_step_at.is_none() {
                    report.first_step_at = Some(step_now);
                }
                report.last_step_at = Some(step_now);
                report.last_disposition = Some(result.disposition);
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
                            let (write_result, lease) = stream.write_from_lease(lease, len).await;
                            drop(lease);
                            let written = write_result.map_err(ShardRunError::Adapter)?;
                            report.bytes_written = report
                                .bytes_written
                                .saturating_add(u64::try_from(written).unwrap_or(u64::MAX));
                        }
                        Action::Close { .. } => {
                            stop = true;
                            stream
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
                    break;
                }
            }
            if layer_error {
                return Err(ShardRunError::LayerStep);
            }
            Ok(report)
        });
        if let Some(handle) = allocated_conn {
            let _ = self.conn_slots.release(handle);
            let _ = self.shard.reset_connection(handle.token().conn_id);
        }
        if let Some(handle) = allocated_flow {
            let _ = self.flow_slots.release(handle);
        }
        result
    }
}

async fn inner_wait(
    runtime: &ShardRuntime,
    shard: &mut Shard,
    stream: &mut StreamConn,
    pool: &mut ShardBufferPool,
    read_buf: &mut [u8; READ_BUFFER],
    report: &mut ShardStreamReport,
    timer_key: TimerKey,
) -> Result<(StepFlags, usize, Timestamp), ShardRunError> {
    loop {
        let now = runtime.now();
        if let Some(deadline) = shard.next_deadline() {
            if deadline.is_due(now) {
                let fired = shard.fire_due(now).map_err(ShardRunError::Shard)?;
                if fired == Some(timer_key) {
                    report.timeouts = report.timeouts.saturating_add(1);
                    return Ok((StepFlags::from_bits(StepFlags::TIMEOUT), 0, now));
                }
                if fired.is_some() {
                    continue;
                }
                continue;
            }
            let remaining = deadline.remaining_ns(now);
            match compio::time::timeout(Duration::from_nanos(remaining), stream.read_ready()).await
            {
                Ok(Ok(())) => {}
                Ok(Err(_)) => {
                    return Ok((StepFlags::from_bits(StepFlags::RESET), 0, runtime.now()));
                }
                Err(_) => continue,
            }
        } else if stream.read_ready().await.is_err() {
            return Ok((StepFlags::from_bits(StepFlags::RESET), 0, runtime.now()));
        }

        let lease = pool.try_acquire(1).map_err(ShardRunError::Lease)?;
        let (read_result, lease) = stream.read_from_lease(lease).await;
        match read_result {
            Ok(0) => {
                drop(lease);
                return Ok((
                    StepFlags::from_bits(StepFlags::END_OF_STREAM),
                    0,
                    runtime.now(),
                ));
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
                return Ok((
                    StepFlags::from_bits(StepFlags::READABLE),
                    read,
                    runtime.now(),
                ));
            }
            Err(AdapterError::Io(_)) => {
                drop(lease);
                return Ok((StepFlags::from_bits(StepFlags::RESET), 0, runtime.now()));
            }
            Err(error) => {
                drop(lease);
                return Err(ShardRunError::Adapter(error));
            }
        }
    }
}
