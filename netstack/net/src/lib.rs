#![cfg_attr(not(any(test, feature = "std")), no_std)]
#![forbid(unsafe_code)]

//! Runtime-free networking foundation contract and health model.
//!
//! The default build is `no_std` and allocation-free. Runtime adapters and
//! pooled storage are opt-in features added by later implementation waves.

pub mod contract;
pub mod health;

#[cfg(feature = "std")]
pub mod runtime;

#[cfg(feature = "compio")]
pub mod adapters;

/// Crate version recorded in Lab traces.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
