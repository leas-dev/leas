//! Bounded deterministic trace records and replay verification.

use leas_net::contract::{Deadline, Disposition, Timestamp};
use leas_net::health::HealthEvent;

use crate::scenario::Fnv1a;
use crate::verdict::Verdict;

/// Maximum health events stored inline per trace entry.
pub const MAX_TRACE_EVENTS: usize = 4;

/// Current trace format version.
pub const TRACE_FORMAT_VERSION: u32 = 1;

/// Maximum entries retained by a bounded trace, even when a scenario allows
/// more steps.
pub const MAX_TRACE_CAPACITY: usize = 4096;

/// Trace storage is full.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct TraceFull;

/// Metadata-only record for one driven step.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TraceEntry {
    /// Step sequence number within the run.
    pub seq: u64,
    /// Injected virtual timestamp.
    pub timestamp: Timestamp,
    /// Input bytes offered.
    pub input_len: u32,
    /// Input bytes consumed.
    pub consumed: u32,
    /// Output bytes produced.
    pub produced: u32,
    /// Step disposition.
    pub disposition: Disposition,
    /// Deadline requested by the layer.
    pub next_deadline: Option<Deadline>,
    /// Number of actions pushed.
    pub actions: u16,
    /// Whether the layer returned an error.
    pub error: bool,
    /// Number of health events emitted in this step.
    pub events_total: u16,
    /// First `MAX_TRACE_EVENTS` events emitted in this step.
    pub events: [Option<HealthEvent>; MAX_TRACE_EVENTS],
}

/// Bounded trace with a stable hash and recorded verdict.
#[derive(Clone, Debug)]
pub struct Trace {
    /// Trace format version.
    pub format_version: u32,
    /// Scenario seed.
    pub seed: u64,
    /// Scenario config hash.
    pub config_hash: u64,
    /// `leas-net` crate version.
    pub net_version: &'static str,
    /// `leas-net-lab` crate version.
    pub lab_version: &'static str,
    capacity: usize,
    entries: Vec<TraceEntry>,
    dropped: u32,
    recorded_hash: Option<u64>,
    verdict: Option<Verdict>,
}

impl Trace {
    /// Create an empty bounded trace.
    #[must_use]
    pub fn new(seed: u64, config_hash: u64, capacity: usize) -> Self {
        Self {
            format_version: TRACE_FORMAT_VERSION,
            seed,
            config_hash,
            net_version: leas_net::VERSION,
            lab_version: env!("CARGO_PKG_VERSION"),
            capacity,
            entries: Vec::with_capacity(capacity),
            dropped: 0,
            recorded_hash: None,
            verdict: None,
        }
    }

    /// Append one entry, refusing overflow explicitly.
    pub fn record(&mut self, entry: TraceEntry) -> Result<(), TraceFull> {
        if self.entries.len() >= self.capacity {
            self.dropped = self.dropped.saturating_add(1);
            return Err(TraceFull);
        }
        self.entries.push(entry);
        Ok(())
    }

    /// Stored entries.
    #[must_use]
    pub fn entries(&self) -> &[TraceEntry] {
        &self.entries
    }

    /// Number of entries stored.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no entry is stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Configured trace capacity.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Entries rejected after the capacity was reached.
    #[must_use]
    pub const fn dropped(&self) -> u32 {
        self.dropped
    }

    /// Recorded verdict, if finalized.
    #[must_use]
    pub const fn verdict(&self) -> Option<Verdict> {
        self.verdict
    }

    /// Recorded hash, if finalized.
    #[must_use]
    pub const fn recorded_hash(&self) -> Option<u64> {
        self.recorded_hash
    }

    /// Finalize the trace with a verdict and store its hash.
    ///
    /// A trace that rejected entries because its capacity was full is always
    /// finalized as `Error` so overflow cannot masquerade as `Pass`.
    pub fn finalize(&mut self, verdict: Verdict) -> u64 {
        let stored = if self.dropped > 0 {
            Verdict::Error
        } else {
            verdict
        };
        self.verdict = Some(stored);
        let hash = self.hash();
        self.recorded_hash = Some(hash);
        hash
    }

    /// Deterministic FNV-1a hash over metadata, verdict, and entries.
    #[must_use]
    pub fn hash(&self) -> u64 {
        let mut hash = Fnv1a::new();
        hash.u32(self.format_version);
        hash.u64(self.seed);
        hash.u64(self.config_hash);
        hash.u64(u64::try_from(self.capacity).unwrap_or(u64::MAX));
        hash.u32(self.dropped);
        hash.bytes(self.net_version.as_bytes());
        hash.u8(0);
        hash.bytes(self.lab_version.as_bytes());
        hash.u8(0);
        hash.u8(match self.verdict {
            Some(Verdict::Pass) => 1,
            Some(Verdict::Fail) => 2,
            Some(Verdict::Inconclusive) => 3,
            Some(Verdict::Error) => 4,
            None => 0,
        });
        hash.u64(self.entries.len() as u64);
        for entry in &self.entries {
            hash_entry(&mut hash, entry);
        }
        hash.finish()
    }
}

fn hash_event(hash: &mut Fnv1a, event: &HealthEvent) {
    hash.u16(event.layer.get());
    hash.u64(event.conn_id.get());
    match event.flow_id {
        Some(flow) => {
            hash.u8(1);
            hash.u64(flow.get());
        }
        None => hash.u8(0),
    }
    hash.u64(event.seq);
    hash.u64(event.timestamp.as_nanos());
    hash.u16(event.kind.code());
    hash.u16(event.code);
    hash_option_u32(hash, event.bytes);
    hash_option_u32(hash, event.count);
    hash_option_u32(hash, event.rtt_ns);
}

fn hash_option_u32(hash: &mut Fnv1a, value: Option<u32>) {
    match value {
        Some(number) => {
            hash.u8(1);
            hash.u32(number);
        }
        None => hash.u8(0),
    }
}

const fn hash_disposition(disposition: Disposition) -> u8 {
    match disposition {
        Disposition::Progress => 1,
        Disposition::Partial => 2,
        Disposition::WouldBlock => 3,
        Disposition::EndOfStream => 4,
        Disposition::Closed => 5,
        Disposition::Reset => 6,
        Disposition::ProtocolError => 7,
        Disposition::LocalLimit => 8,
    }
}

fn hash_entry(hash: &mut Fnv1a, entry: &TraceEntry) {
    hash.u64(entry.seq);
    hash.u64(entry.timestamp.as_nanos());
    hash.u32(entry.input_len);
    hash.u32(entry.consumed);
    hash.u32(entry.produced);
    hash.u8(hash_disposition(entry.disposition));
    match entry.next_deadline {
        Some(deadline) => {
            hash.u8(1);
            hash.u64(deadline.at().as_nanos());
        }
        None => hash.u8(0),
    }
    hash.u16(entry.actions);
    hash.u8(u8::from(entry.error));
    hash.u16(entry.events_total);
    for event in &entry.events {
        match event {
            Some(value) => {
                hash.u8(1);
                hash_event(hash, value);
            }
            None => hash.u8(0),
        }
    }
}

/// Result of replaying a finalized trace.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ReplayResult {
    /// Reproduced verdict (or `Error` when the trace hash does not match).
    pub verdict: Verdict,
    /// Recomputed trace hash.
    pub trace_hash: u64,
    /// Whether the recorded hash matched the recomputed hash.
    pub verified: bool,
    /// Whether the trace rejected entries after reaching its capacity.
    pub overflowed: bool,
}

/// Verify a trace and reproduce its recorded verdict.
#[must_use]
pub fn replay(trace: &Trace) -> ReplayResult {
    let trace_hash = trace.hash();
    let overflowed = trace.dropped > 0;
    let verified = trace.recorded_hash == Some(trace_hash)
        && trace.verdict.is_some()
        && (!overflowed || trace.verdict == Some(Verdict::Error));
    let verdict = if verified {
        trace.verdict.unwrap_or(Verdict::Error)
    } else {
        Verdict::Error
    };
    ReplayResult {
        verdict,
        trace_hash,
        verified,
        overflowed,
    }
}
