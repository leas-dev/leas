//! The sing-box mux wire (`sing-mux@caf09fe`, pinned in `thirdparty/`): a
//! versioned request/padding handshake, per-stream request/response framing,
//! and the `smux`/`yamux`/`h2mux` session protocols.
//!
//! This module owns the handshake and the padding connection (spec
//! `docs/aegis/specs/2026-11-17-mux-carrier-reuse-design.md` §8). The session
//! protocols live beside it; nothing here allocates per frame beyond the
//! padded write buffer, and the request is released with the first payload
//! exactly like the MUX.Cool client's `HeaderFirst`.

pub mod h2mux;
pub mod padding;
pub mod protocol;
pub mod smux;
pub mod stream;
pub mod tunnel;
pub mod udp;
pub mod yamux;

pub use h2mux::H2Mux;
pub use padding::PaddingConn;
pub use protocol::{PROTOCOL_H2MUX, PROTOCOL_SMUX, PROTOCOL_YAMUX, VERSION0, VERSION1};
pub use smux::SmuxSession;
pub use tunnel::{SboxSession, SboxTunnel};
pub use udp::SboxUdpTunnel;
pub use yamux::YamuxSession;

/// Bounded frame queue shared by a session's writer task and streams: at most
/// `MAX_QUEUED_FRAMES` frames can wait, including control frames that bypass
/// the payload in-flight cap. Overflow marks the session dead and refuses the
/// send rather than growing the queue or silently dropping a frame.
pub(crate) const MAX_QUEUED_FRAMES: usize = 1024;

#[derive(Clone)]
pub(crate) struct FrameSender {
    tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    queued: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    dead: std::sync::Arc<std::sync::atomic::AtomicBool>,
    close: tokio::sync::watch::Sender<bool>,
    max: usize,
}

impl FrameSender {
    pub(crate) const fn new(
        tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
        queued: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        dead: std::sync::Arc<std::sync::atomic::AtomicBool>,
        close: tokio::sync::watch::Sender<bool>,
        max: usize,
    ) -> Self {
        Self {
            tx,
            queued,
            dead,
            close,
            max,
        }
    }

    pub(crate) fn is_dead(&self) -> bool {
        self.dead.load(std::sync::atomic::Ordering::Acquire)
    }

    pub(crate) fn send(&self, frame: Vec<u8>) -> Result<(), ()> {
        if self.is_dead() {
            return Err(());
        }
        let mut current = self.queued.load(std::sync::atomic::Ordering::Acquire);
        loop {
            if current >= self.max {
                self.dead.store(true, std::sync::atomic::Ordering::Release);
                let _ = self.close.send(true);
                return Err(());
            }
            match self.queued.compare_exchange_weak(
                current,
                current + 1,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(next) => current = next,
            }
        }
        if self.tx.send(frame).is_err() {
            self.queued
                .fetch_sub(1, std::sync::atomic::Ordering::Release);
            return Err(());
        }
        Ok(())
    }
}

#[cfg(test)]
mod frame_sender_tests {
    use super::{FrameSender, MAX_QUEUED_FRAMES};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[tokio::test]
    async fn frame_sender_bounds_queue_and_marks_dead() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let (close, close_rx) = tokio::sync::watch::channel(false);
        let queued = Arc::new(AtomicUsize::new(0));
        let dead = Arc::new(AtomicBool::new(false));
        let sender = FrameSender::new(tx, Arc::clone(&queued), Arc::clone(&dead), close, 2);

        assert!(sender.send(vec![1]).is_ok());
        assert!(sender.send(vec![2]).is_ok());
        assert_eq!(queued.load(Ordering::Acquire), 2);
        assert!(sender.send(vec![3]).is_err(), "queue cap refuses overflow");
        assert!(dead.load(Ordering::Acquire), "overflow marks session dead");
        assert!(
            close_rx.has_changed().is_ok(),
            "overflow signals session close"
        );
        assert_eq!(rx.recv().await, Some(vec![1]));
        assert!(sender.send(vec![4]).is_err(), "dead sender stays closed");
        assert_eq!(rx.recv().await, Some(vec![2]));
        assert_eq!(MAX_QUEUED_FRAMES, 1024);
    }
}
