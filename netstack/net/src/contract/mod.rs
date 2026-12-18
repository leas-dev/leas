//! Runtime-free contract shared by layers, adapters, and Lab.

pub mod buf;
pub mod ctx;
pub mod event;
pub mod ids;
pub mod lease;
pub mod step;
pub mod time;

pub use buf::{BufferError, BufferView, ByteRange, Credits, OutputSpan};
pub use ctx::{ConnCtx, ConnToken, CtxError, FlowCtx, FlowToken};
pub use event::capability::{Capable, Datagram, Stream};
pub use event::{Action, Disposition, StepError, StepFlags};
pub use ids::{ConnId, FlowId, Generation, LayerId, MAX_LAYERS, StreamId};
pub use lease::{Lease, LeaseError, LeaseId, LeaseSource};
pub use step::{ActionSink, Layer, SinkFull, StepInput, StepResult};
pub use time::{Deadline, Timestamp};
