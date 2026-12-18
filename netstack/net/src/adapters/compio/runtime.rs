//! Per-shard compio runtime ownership.

use std::future::Future;
use std::io;
use std::time::Instant;

use crate::contract::Timestamp;

/// Error creating a shard runtime.
#[derive(Debug)]
pub struct RuntimeError {
    source: io::Error,
}

impl std::fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "compio runtime creation failed: {}", self.source)
    }
}

impl std::error::Error for RuntimeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

impl From<io::Error> for RuntimeError {
    fn from(source: io::Error) -> Self {
        Self { source }
    }
}

/// One compio runtime owned by a single shard thread.
///
/// The type is intentionally `!Send` (compio's runtime is thread-local); each
/// shard constructs and uses its own instance and never shares it across
/// threads.
pub struct ShardRuntime {
    runtime: compio::runtime::Runtime,
    origin: Instant,
}

impl std::fmt::Debug for ShardRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShardRuntime")
            .field("driver", &self.runtime.driver_type())
            .field("elapsed", &self.origin.elapsed())
            .finish()
    }
}

impl ShardRuntime {
    /// Create a new per-shard runtime.
    pub fn new() -> Result<Self, RuntimeError> {
        let runtime = compio::runtime::Runtime::new()?;
        Ok(Self {
            runtime,
            origin: Instant::now(),
        })
    }

    /// Drive one future to completion on this shard runtime.
    pub fn block_on<F: Future>(&self, future: F) -> F::Output {
        self.runtime.block_on(future)
    }

    /// Monotonic timestamp relative to runtime origin.
    #[must_use]
    pub fn now(&self) -> Timestamp {
        let nanos = self.origin.elapsed().as_nanos();
        Timestamp::new(u64::try_from(nanos).unwrap_or(u64::MAX))
    }

    /// Runtime waker for manual future polling in cancellation tests.
    #[must_use]
    pub fn waker(&self) -> std::task::Waker {
        self.runtime.waker()
    }

    /// Spawn one shard-local task on this runtime.
    pub fn spawn<F: Future + 'static>(&self, future: F) -> TaskHandle<F::Output>
    where
        F::Output: 'static,
    {
        TaskHandle {
            inner: self.runtime.spawn(future),
        }
    }
}

/// Typed task join error.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum TaskError {
    /// The task was cancelled or panicked before producing a value.
    JoinFailed,
}

/// Opaque handle to one shard-local task.
pub struct TaskHandle<T> {
    inner: compio::runtime::JoinHandle<T>,
}

impl<T> TaskHandle<T> {
    /// Wait for the task to finish.
    pub async fn join(self) -> Result<T, TaskError> {
        self.inner.await.map_err(|_| TaskError::JoinFailed)
    }
}

/// Sleep for `nanos` nanoseconds on the current compio runtime.
///
/// Tests use short bounded durations; no unbounded wall sleep belongs in the
/// adapter test suite.
pub async fn sleep_ns(nanos: u64) {
    compio::time::sleep(std::time::Duration::from_nanos(nanos)).await;
}
