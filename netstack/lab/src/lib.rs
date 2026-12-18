#![forbid(unsafe_code)]

//! Deterministic Lab runner and in-memory network models.
//!
//! The default Lab build is std-only and depends on `leas-net` without its
//! runtime features. Scenario file encoding and external oracles are deferred.

pub mod clock;
pub mod path;
pub mod rng;
pub mod runner;
pub mod scenario;
pub mod slots;
pub mod trace;
pub mod verdict;
