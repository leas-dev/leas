//! mKCP transport: xray's fork of the KCP reliable-stream protocol over UDP
//! (SP4) — wire codec (Task 1), session (Task 2), dial + stream (Task 4).

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

use tokio::net::UdpSocket;

use crate::BoxStream;
use crate::context::LinkContext;
use crate::error::NativeError;
use mask::MaskChain;

pub mod mask;
pub mod session;
pub mod stream;
pub mod wire;

pub use session::{KcpSession, KcpSettings, State};
pub use stream::KcpStream;
pub use wire::{
    Command, DATAGRAM_CAP, Datagram, Segment, SegmentOption, encode_segment, parse_datagram,
};

/// Per-process conversation-id counter (spec §4.2): Go's
/// `globalConv = dice.RollUint16(); conv = ++globalConv`. Seeded once from
/// the wall clock (the `RollUint16` equivalent); `fetch_add(1)` per dial.
static GLOBAL_CONV: AtomicU16 = AtomicU16::new(0);

fn next_conv() -> u16 {
    static SEEDED: std::sync::Once = std::sync::Once::new();
    SEEDED.call_once(|| {
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0x4b4b, |d| {
                u16::try_from(d.as_secs() ^ u64::from(d.subsec_nanos())).unwrap_or(0x4b4b)
            });
        GLOBAL_CONV.store(seed, Ordering::Relaxed);
    });
    GLOBAL_CONV.fetch_add(1, Ordering::Relaxed)
}

/// Send attempts per datagram and the pause between them — xray's
/// `NewRetryableWriter(NewSegmentWriter(writer))` with `retry.Timed(5, 100)`
/// (`output.go:39-53`, wired at `connection.go:217`).
const SEND_ATTEMPTS: u32 = 5;
const SEND_RETRY: Duration = Duration::from_millis(100);

/// The datagram send seam: `UdpSocket` in the dial, a scripted sink in tests.
trait DatagramSink {
    fn try_send(&self, wire: &[u8]) -> std::io::Result<usize>;
    fn writable(&self) -> impl Future<Output = std::io::Result<()>> + Send;
}

impl DatagramSink for UdpSocket {
    fn try_send(&self, wire: &[u8]) -> std::io::Result<usize> {
        Self::try_send(self, wire)
    }

    async fn writable(&self) -> std::io::Result<()> {
        Self::writable(self).await
    }
}

/// Send one datagram, retrying genuine I/O errors up to [`SEND_ATTEMPTS`].
///
/// `WouldBlock` is NOT a failure: it is the socket's own backpressure on a
/// saturated uplink (`try_send` is the non-awaiting `send`). It waits for
/// writability without consuming the failure budget, so a busy but healthy
/// socket cannot abort the session; only real errors (network unreachable,
/// `EMSGSIZE`, …) count, and exhausting their budget returns the error so
/// the caller aborts the session (issue 087).
async fn send_with_retry(sink: &(impl DatagramSink + Sync), wire: &[u8]) -> std::io::Result<()> {
    let mut failures = 0u32;
    loop {
        match sink.try_send(wire) {
            Ok(_) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => sink.writable().await?,
            Err(e) => {
                failures += 1;
                if failures >= SEND_ATTEMPTS {
                    return Err(e);
                }
                tokio::time::sleep(SEND_RETRY).await;
            }
        }
    }
}

/// Dial the server's mKCP session over a fresh UDP socket (`base: None`).
///
/// `base: Some` is a config error — mKCP is always a fresh UDP dial (it
/// never tunnels over an existing stream; unlike TCP it is not an upgrade).
pub async fn connect(ctx: &LinkContext, base: Option<BoxStream>) -> Result<BoxStream, NativeError> {
    if base.is_some() {
        return Err(NativeError::Config(
            "kcp transport cannot run over an existing tunnel".into(),
        ));
    }
    let cfg = ctx
        .transport_kcp()
        .ok_or_else(|| NativeError::Config("kcp transport missing its transport config".into()))?;
    // Spec §4.5 defaults when the params omit mtu/tti; the capacity knobs are
    // the link's advertised Mbps (Go `GetSendingInFlightSize` formulas).
    // `mtu` is clamped at the dial (issue 109, user gate: a stored/imported
    // row may carry any value, so this warns instead of refusing the row).
    let raw_mtu = usize::try_from(cfg.mtu.unwrap_or(1350)).unwrap_or(1350);
    let settings = KcpSettings::with_capacities(
        raw_mtu,
        cfg.tti.unwrap_or(50),
        cfg.uplink_capacity.unwrap_or(5),
        cfg.downlink_capacity.unwrap_or(20),
    );
    if settings.mtu != raw_mtu {
        tracing::warn!(
            configured = raw_mtu,
            clamped = settings.mtu,
            "mKCP: mtu outside 19..=1460; clamping for this dial"
        );
    }
    // `header_type`/`seed` are wire format, not knobs: an unsupported header
    // name is refused here rather than producing datagrams the peer drops.
    // Two chains: the write half owns the per-connection counters, the read
    // half needs only the prefix width and the key, so the tasks share no lock.
    let build = |()| {
        MaskChain::from_settings(cfg.header_type.as_deref(), cfg.seed.as_deref())
            .map_err(|e| NativeError::Config(e.to_string()))
    };
    // Every resolved server answer is tried in turn (issue 129). A mask pair
    // is cheap to rebuild, so each attempt gets its own instead of consuming
    // one pair's state across attempts.
    ctx.dial_server(|addr| {
        let send_mask = build(());
        let read_mask = build(());
        async move { dial(addr, settings, send_mask?, read_mask?).await }
    })
    .await
}

/// Bind an ephemeral UDP socket, connect to the server, wire the session
/// (output closure → send task; recv task → `session.input`) and return the
/// stream adapter boxed. The socket error path follows spec §6: the input
/// task logs and stops; the session then EOFs via its own state machine.
async fn dial(
    addr: SocketAddr,
    settings: KcpSettings,
    mut send_mask: Option<MaskChain>,
    read_mask: Option<MaskChain>,
) -> Result<BoxStream, NativeError> {
    let sock = Arc::new(
        UdpSocket::bind("0.0.0.0:0")
            .await
            .map_err(|e| NativeError::Dial(format!("kcp udp bind: {e}")))?,
    );
    sock.connect(addr)
        .await
        .map_err(|e| NativeError::Dial(format!("{addr}: {e}")))?;

    // The session's output closure is sync (called from the driver task), so
    // datagrams cross an unbounded channel to a task that awaits `send`. The
    // closure hands the encoded buffer over (no clone, issue 088); a socket
    // failure is retried like the reference (`RetryableWriter`:
    // `retry.Timed(5, 100)`) and, once the retries are exhausted, aborts the
    // session so the stream reports EOF/BrokenPipe instead of silently
    // black-holing the upload (issue 087).
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Datagram>();
    let session = Arc::new(KcpSession::new(
        next_conv(),
        settings,
        move |buf: Datagram| {
            let _ = tx.send(buf);
            Ok(())
        },
    ));

    let send_sock = Arc::clone(&sock);
    // A weak handle only: a strong one is a cycle — the session owns the
    // output closure (hence the channel's sender), so the sender task
    // waiting on `rx.recv()` would keep the session alive forever and the
    // channel would never close (one leaked task + session + UDP fd per
    // dial). `upgrade` at the failure site is the only use.
    let send_session = Arc::downgrade(&session);
    tokio::spawn(async move {
        let mut masked_buf: Vec<u8> = Vec::with_capacity(DATAGRAM_CAP);
        while let Some(buf) = rx.recv().await {
            let wire = match &mut send_mask {
                Some(mask) => {
                    masked_buf.clear();
                    masked_buf.extend_from_slice(&buf);
                    masked_buf = mask.seal_into(std::mem::take(&mut masked_buf));
                    if let Ok(bounded) = Datagram::from_slice(&masked_buf) {
                        bounded
                    } else {
                        tracing::warn!("mKCP: masked datagram exceeds datagram buffer");
                        continue;
                    }
                }
                None => buf,
            };
            if let Err(e) = send_with_retry(&*send_sock, &wire).await {
                tracing::warn!(
                    %e,
                    "mKCP: udp send failed after retries; aborting session"
                );
                if let Some(session) = send_session.upgrade() {
                    session.abort();
                }
                break;
            }
        }
    });

    let recv_sock = Arc::clone(&sock);
    // Same cycle for the reader; it also has to leave `recv_from` when the
    // stream is gone, or it holds the socket fd for the process lifetime.
    // The session drop signals `closed` (a stored permit survives the race
    // where it fires before this task waits).
    let recv_session = Arc::downgrade(&session);
    let closed = session.closed_signal();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        loop {
            tokio::select! {
                () = closed.notified() => break,
                result = recv_sock.recv(&mut buf) => match result {
                    Ok(n) => {
                        let Some(recv_session) = recv_session.upgrade() else {
                            break;
                        };
                        let mut plain = &mut buf[..n];
                        if let Some(mask) = &read_mask {
                            let Ok(opened) = mask.open(plain) else {
                                continue; // not a mask datagram: drop, like Go
                            };
                            plain = opened;
                        }
                        recv_session.input(plain);
                        if recv_session.state() == State::Terminated {
                            break; // handshake done — no more datagrams matter
                        }
                    }
                    Err(e) => {
                        tracing::warn!(%e, "mKCP: udp recv failed; stopping input task");
                        break;
                    }
                },
            }
        }
    });

    Ok(Box::new(KcpStream::new(session)))
}

#[cfg(test)]
pub(crate) mod fake_peer;

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::{DatagramSink, KcpSettings, SEND_ATTEMPTS, dial, send_with_retry};

    /// Scripted sink: one outcome per `try_send`; `writable` always succeeds
    /// and counts its calls. `Sync` so the implementation satisfies the
    /// trait's `Send` future bound.
    struct ScriptedSink {
        outcomes: Mutex<VecDeque<io::Result<usize>>>,
        sends: AtomicU32,
        waits: AtomicU32,
    }

    impl ScriptedSink {
        fn new(outcomes: impl IntoIterator<Item = io::Result<usize>>) -> Self {
            Self {
                outcomes: Mutex::new(outcomes.into_iter().collect()),
                sends: AtomicU32::new(0),
                waits: AtomicU32::new(0),
            }
        }

        fn sends(&self) -> u32 {
            self.sends.load(Ordering::Relaxed)
        }

        fn waits(&self) -> u32 {
            self.waits.load(Ordering::Relaxed)
        }
    }

    impl DatagramSink for ScriptedSink {
        fn try_send(&self, _wire: &[u8]) -> io::Result<usize> {
            self.sends.fetch_add(1, Ordering::Relaxed);
            self.outcomes
                .lock()
                .expect("script lock")
                .pop_front()
                .expect("try_send past the script")
        }

        #[allow(clippy::unused_async_trait_impl)]
        async fn writable(&self) -> io::Result<()> {
            self.waits.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    /// Issue 087: a transient genuine error is retried, not fatal.
    #[tokio::test(start_paused = true)]
    async fn transient_send_error_recovers() {
        let sink = ScriptedSink::new([
            Err(io::Error::from(io::ErrorKind::ConnectionRefused)),
            Err(io::Error::from(io::ErrorKind::ConnectionRefused)),
            Ok(1),
        ]);
        send_with_retry(&sink, b"segment")
            .await
            .expect("two genuine failures are within budget");
        assert_eq!(sink.sends(), 3);
    }

    /// Review P1: `WouldBlock` is backpressure. More than `SEND_ATTEMPTS` of
    /// them must not consume the failure budget nor abort the session — each
    /// waits for writability instead.
    #[tokio::test(start_paused = true)]
    async fn would_block_waits_for_writability_without_consuming_budget() {
        let blocked = usize::try_from(SEND_ATTEMPTS + 3).expect("small");
        let sink = ScriptedSink::new(
            (0..blocked)
                .map(|_| Err(io::Error::from(io::ErrorKind::WouldBlock)))
                .chain(std::iter::once(Ok(1))),
        );
        send_with_retry(&sink, b"segment")
            .await
            .expect("a busy socket must not abort the session");
        assert_eq!(sink.sends(), u32::try_from(blocked + 1).expect("small"));
        assert_eq!(sink.waits(), u32::try_from(blocked).expect("small"));
    }

    /// Review P1: the detached sender/reader tasks must not keep the session
    /// alive. The old wiring captured `Arc<KcpSession>` in the sender — a
    /// cycle through the output closure's channel sender, so `rx.recv()`
    /// never returned `None` — and a dropped tunnel leaked the session, both
    /// tasks and the UDP fd.
    #[tokio::test]
    async fn dropping_the_tunnel_releases_the_session() {
        // A silent peer: nothing answers, so only teardown can free it.
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind peer");
        let addr = peer.local_addr().expect("peer addr");
        let stream = dial(addr, KcpSettings::new(1350, 50), None, None)
            .await
            .expect("dial");
        let weak = {
            let any: &dyn std::any::Any = &*stream;
            any.downcast_ref::<crate::transport::kcp::stream::KcpStream>()
                .expect("dial returns the kcp stream")
                .session_weak()
        };
        assert!(weak.upgrade().is_some(), "the stream owns the session");
        drop(stream);
        // Bounded poll, not a fixed sleep: release is expected as soon as
        // the drop chain runs; the deadline only fails the leak case.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while weak.upgrade().is_some() {
            assert!(
                std::time::Instant::now() < deadline,
                "the session outlived its stream: a detached task holds a strong Arc"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    /// Issue 087: genuine errors are bounded — the caller aborts the session.
    #[tokio::test(start_paused = true)]
    async fn exhausted_send_attempts_return_the_error() {
        let sink = ScriptedSink::new(
            (0..SEND_ATTEMPTS).map(|_| Err(io::Error::from(io::ErrorKind::NetworkUnreachable))),
        );
        let err = send_with_retry(&sink, b"segment")
            .await
            .expect_err("every attempt fails");
        assert_eq!(sink.sends(), SEND_ATTEMPTS);
        assert_eq!(err.kind(), io::ErrorKind::NetworkUnreachable);
    }
}
