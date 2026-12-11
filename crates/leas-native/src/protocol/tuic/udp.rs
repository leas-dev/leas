//! TUIC UDP association: QUIC DATAGRAM (`native`) or one PACKET frame per
//! unidirectional stream (`quic`), with one bounded defragmenter per driver.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use bytes::Bytes;
use quinn::{Connection, SendDatagramError};
use tokio::sync::{Semaphore, mpsc};

use leas_proto::proto_spec::TuicConfig;

use crate::addr::TargetAddr;
use crate::context::LinkContext;
use crate::error::NativeError;

use super::quic::{self, ConnectionGuard};
use super::wire::{self, Address, Defragger, FragmentPlan};

const MAX_STREAM_FRAME: usize = 128 * 1024;
const MAX_UDP_PAYLOAD: usize = 65_535;
/// Concurrent reply-stream readers. Accepted streams beyond this wait for a
/// permit in their own task instead of stalling the driver's select loop.
const MAX_REPLY_READERS: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Native,
    Quic,
}

enum Control {
    Dissociate(u16),
}

struct Session {
    conn: Connection,
    control: mpsc::Sender<Control>,
    _guard: ConnectionGuard,
    id: u16,
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.control.try_send(Control::Dissociate(self.id));
    }
}

struct Datagram {
    destination: Option<SocketAddr>,
    payload: Bytes,
}

pub struct UdpConn {
    reader: UdpReader,
    writer: UdpWriter,
}

impl UdpConn {
    pub(crate) async fn send(
        &mut self,
        dest: Option<SocketAddr>,
        payload: &[u8],
    ) -> io::Result<()> {
        self.writer.send(dest, payload).await
    }

    pub(crate) async fn recv(&mut self) -> io::Result<Option<(Option<SocketAddr>, Bytes)>> {
        self.reader.recv().await
    }

    #[must_use]
    pub(crate) fn split(self) -> (UdpReader, UdpWriter) {
        (self.reader, self.writer)
    }
}

pub struct UdpReader {
    rx: mpsc::Receiver<Datagram>,
    _session: Arc<Session>,
}

impl UdpReader {
    pub(crate) async fn recv(&mut self) -> io::Result<Option<(Option<SocketAddr>, Bytes)>> {
        Ok(self
            .rx
            .recv()
            .await
            .map(|datagram| (datagram.destination, datagram.payload)))
    }
}

pub struct UdpWriter {
    session: Arc<Session>,
    target: TargetAddr,
    mode: Mode,
    packet_id: u16,
    send_buf: Vec<u8>,
}

impl UdpWriter {
    pub(crate) async fn send(
        &mut self,
        dest: Option<SocketAddr>,
        payload: &[u8],
    ) -> io::Result<()> {
        if payload.len() > MAX_UDP_PAYLOAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("tuic udp datagram too large: {}", payload.len()),
            ));
        }
        let (address, port) = match dest {
            Some(dest) => (address_of_ip(dest.ip()), dest.port()),
            None => (
                Address::of_host(&self.target.host)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?,
                self.target.port,
            ),
        };
        let packet_id = self.packet_id;
        self.packet_id = self.packet_id.wrapping_add(1);

        let conn = &self.session.conn;
        let session = self.session.id;
        if self.mode == Mode::Quic {
            return send_stream(
                conn,
                session,
                &mut self.send_buf,
                packet_id,
                address,
                port,
                payload,
            )
            .await;
        }

        let Some(max) = conn.max_datagram_size() else {
            // The peer did not advertise DATAGRAM support; the quic lane is
            // the protocol's own fallback, not a second wire.
            self.mode = Mode::Quic;
            return send_stream(
                conn,
                session,
                &mut self.send_buf,
                packet_id,
                address,
                port,
                payload,
            )
            .await;
        };

        wire::encode_packet_into(
            session,
            packet_id,
            1,
            0,
            Some((address, port)),
            payload,
            &mut self.send_buf,
        )
        .map_err(wire_io)?;
        if self.send_buf.len() <= max {
            return send_datagram(conn, &self.send_buf);
        }

        let Some(plan) = wire::fragment_plan(max, address.wire_len(), payload.len()) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "tuic UDP payload does not fit the datagram budget",
            ));
        };
        send_fragments(
            conn,
            session,
            &mut self.send_buf,
            packet_id,
            address,
            port,
            payload,
            plan,
        )
    }
}

fn send_datagram(conn: &Connection, buf: &[u8]) -> io::Result<()> {
    match conn.send_datagram(Bytes::copy_from_slice(buf)) {
        Ok(()) => Ok(()),
        Err(SendDatagramError::UnsupportedByPeer | SendDatagramError::Disabled) => {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "tuic peer does not accept QUIC datagrams",
            ))
        }
        Err(SendDatagramError::TooLarge) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "tuic PACKET exceeds the datagram budget",
        )),
        Err(SendDatagramError::ConnectionLost(error)) => {
            Err(io::Error::other(format!("tuic datagram: {error}")))
        }
    }
}

fn send_fragments(
    conn: &Connection,
    session: u16,
    buf: &mut Vec<u8>,
    packet_id: u16,
    address: Address<'_>,
    port: u16,
    payload: &[u8],
    plan: FragmentPlan,
) -> io::Result<()> {
    let mut offset = 0;
    for index in 0..plan.total {
        let take = payload.len().saturating_sub(offset).min(if index == 0 {
            plan.first
        } else {
            plan.continuation
        });
        let destination = (index == 0).then_some((address, port));
        wire::encode_packet_into(
            session,
            packet_id,
            plan.total,
            index,
            destination,
            &payload[offset..offset + take],
            buf,
        )
        .map_err(wire_io)?;
        send_datagram(conn, buf)?;
        offset += take;
    }
    Ok(())
}

async fn send_stream(
    conn: &Connection,
    session: u16,
    buf: &mut Vec<u8>,
    packet_id: u16,
    address: Address<'_>,
    port: u16,
    payload: &[u8],
) -> io::Result<()> {
    wire::encode_packet_into(
        session,
        packet_id,
        1,
        0,
        Some((address, port)),
        payload,
        buf,
    )
    .map_err(wire_io)?;
    let mut stream = conn
        .open_uni()
        .await
        .map_err(|e| io::Error::other(format!("tuic PACKET stream: {e}")))?;
    tokio::io::AsyncWriteExt::write_all(&mut stream, buf)
        .await
        .map_err(|e| io::Error::other(format!("tuic PACKET write: {e}")))?;
    stream
        .finish()
        .map_err(|e| io::Error::other(format!("tuic PACKET finish: {e}")))
}

const fn address_of_ip(ip: IpAddr) -> Address<'static> {
    match ip {
        IpAddr::V4(ip) => Address::V4(ip.octets()),
        IpAddr::V6(ip) => Address::V6(ip.octets()),
    }
}

fn wire_io(error: wire::WireError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error.to_string())
}

/// Dial a TUIC UDP association. The QUIC handshake completes before the
/// association is returned: 0-RTT is a TCP CONNECT feature only (a rejected
/// early DATAGRAM would be silently lost).
pub(crate) async fn connect_udp(
    ctx: &LinkContext,
    cfg: &TuicConfig,
) -> Result<UdpConn, NativeError> {
    let mode = match cfg.udp_relay_mode.as_deref() {
        None | Some("native") => Mode::Native,
        Some("quic") => Mode::Quic,
        Some(other) => {
            return Err(NativeError::Config(format!(
                "unsupported TUIC udp_relay_mode: {other}"
            )));
        }
    };
    let dialed = quic::dial(ctx, cfg, false).await?;
    let session_id = 0;
    let (control, control_rx) = mpsc::channel(8);
    let (data_tx, data_rx) = mpsc::channel(64);
    spawn_driver(dialed.conn.clone(), control_rx, data_tx, session_id);
    let session = Arc::new(Session {
        conn: dialed.conn,
        control,
        _guard: dialed.guard,
        id: session_id,
    });
    Ok(UdpConn {
        reader: UdpReader {
            rx: data_rx,
            _session: Arc::clone(&session),
        },
        writer: UdpWriter {
            session,
            target: ctx.target.clone(),
            mode,
            packet_id: 0,
            send_buf: Vec::with_capacity(1500),
        },
    })
}

fn spawn_driver(
    conn: Connection,
    mut control: mpsc::Receiver<Control>,
    data: mpsc::Sender<Datagram>,
    _session: u16,
) {
    tokio::spawn(async move {
        let defrag = Arc::new(Mutex::new(Defragger::new()));
        let readers = Arc::new(Semaphore::new(MAX_REPLY_READERS));
        loop {
            tokio::select! {
                message = control.recv() => match message {
                    Some(Control::Dissociate(session)) => {
                        let _ = send_dissociate(&conn, session).await;
                    }
                    None => break,
                },
                uni = conn.accept_uni() => match uni {
                    // One reply stream is one short PACKET frame: read it in
                    // its own task, bounded by the semaphore, so a stream the
                    // peer never finishes cannot park the driver (issue 059).
                    Ok(stream) => spawn_reply_reader(&conn, stream, &data, &defrag, &readers),
                    Err(_) => break,
                },
                datagram = conn.read_datagram() => match datagram {
                    Ok(bytes) => {
                        let intact = {
                            let mut defrag = defrag
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            handle_datagram(&mut defrag, &data, &bytes)
                        };
                        if !intact {
                            conn.close(0_u32.into(), b"tuic malformed datagram");
                            break;
                        }
                    }
                    Err(_) => break,
                },
            }
        }
    });
}

/// Accept one reply stream: wait for a reader permit, read exactly one PACKET
/// frame, and cancel the stream instead of waiting for its FIN.
fn spawn_reply_reader(
    conn: &Connection,
    mut stream: quinn::RecvStream,
    data: &mpsc::Sender<Datagram>,
    defrag: &Arc<Mutex<Defragger>>,
    readers: &Arc<Semaphore>,
) {
    let conn = conn.clone();
    let data = data.clone();
    let defrag = Arc::clone(defrag);
    let readers = Arc::clone(readers);
    tokio::spawn(async move {
        let Ok(_permit) = readers.acquire_owned().await else {
            return;
        };
        let mut frame = Vec::with_capacity(1500);
        if read_packet_frame(&mut stream, &mut frame).await.is_err() {
            let _ = stream.stop(0_u32.into());
            return;
        }
        // One frame per stream; trailing bytes and the FIN are not part of it.
        let _ = stream.stop(0_u32.into());
        let intact = {
            let mut defrag = defrag
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            handle_frame(&mut defrag, &data, &frame)
        };
        if !intact {
            conn.close(0_u32.into(), b"tuic malformed PACKET");
        }
    });
}

/// Read exactly one self-delimiting PACKET frame from a reply stream. A TUIC
/// reply stream carries one frame; the peer's FIN is not the frame boundary
/// (issue 059).
async fn read_packet_frame<S>(stream: &mut S, frame: &mut Vec<u8>) -> io::Result<()>
where
    S: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt as _;

    let mut head = [0u8; wire::PACKET_HEADER_LEN];
    stream.read_exact(&mut head).await?;
    if head[0] != wire::VERSION {
        return Err(wire_io(wire::WireError::BadVersion(head[0])));
    }
    if head[1] != wire::PACKET {
        return Err(wire_io(wire::WireError::BadCommand(head[1])));
    }
    let payload_len = usize::from(u16::from_be_bytes([head[8], head[9]]));
    frame.clear();
    frame.reserve(wire::PACKET_HEADER_LEN + 20 + payload_len);
    frame.extend_from_slice(&head);
    if head[7] == 0 {
        let mut kind = [0u8; 1];
        stream.read_exact(&mut kind).await?;
        frame.push(kind[0]);
        let address = match kind[0] {
            0 => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).await?;
                frame.push(len[0]);
                usize::from(len[0])
            }
            1 => 4,
            2 => 16,
            other => return Err(wire_io(wire::WireError::BadAddress(other))),
        };
        read_exact_into(stream, frame, address).await?;
        // Port, part of the first fragment's destination.
        read_exact_into(stream, frame, 2).await?;
    } else {
        let mut marker = [0u8; 1];
        stream.read_exact(&mut marker).await?;
        if marker[0] != wire::CONTINUATION {
            return Err(wire_io(wire::WireError::BadFragment));
        }
        frame.push(marker[0]);
    }
    if frame.len() + payload_len > MAX_STREAM_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "tuic PACKET stream frame exceeds the frame cap",
        ));
    }
    read_exact_into(stream, frame, payload_len).await
}

/// Append exactly `len` bytes from `stream` to `frame`.
async fn read_exact_into<S>(stream: &mut S, frame: &mut Vec<u8>, len: usize) -> io::Result<()>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let start = frame.len();
    frame.resize(start + len, 0);
    tokio::io::AsyncReadExt::read_exact(stream, &mut frame[start..]).await?;
    Ok(())
}

async fn send_dissociate(conn: &Connection, session: u16) -> Result<(), ()> {
    let mut stream = conn.open_uni().await.map_err(|_| ())?;
    tokio::io::AsyncWriteExt::write_all(&mut stream, &wire::dissociate_frame(session))
        .await
        .map_err(|_| ())?;
    stream.finish().map_err(|_| ())
}

fn handle_datagram(defrag: &mut Defragger, data: &mpsc::Sender<Datagram>, bytes: &[u8]) -> bool {
    let Some(version) = bytes.first() else {
        return true;
    };
    if *version != wire::VERSION {
        return false;
    }
    match bytes.get(1).copied() {
        Some(wire::PACKET) => deliver(defrag, data, bytes),
        _ => true,
    }
}

fn handle_frame(defrag: &mut Defragger, data: &mpsc::Sender<Datagram>, bytes: &[u8]) -> bool {
    if bytes.len() < 2 {
        return true;
    }
    if bytes[0] != wire::VERSION {
        return false;
    }
    if bytes[1] == wire::PACKET {
        deliver(defrag, data, bytes)
    } else {
        true
    }
}

fn deliver(defrag: &mut Defragger, data: &mpsc::Sender<Datagram>, bytes: &[u8]) -> bool {
    let Ok(packet) = wire::parse_packet(bytes) else {
        return false;
    };
    let Some(assembled) = defrag.feed(packet, Instant::now()) else {
        return true;
    };
    let destination = assembled.destination.0.socket_addr(assembled.destination.1);
    let _ = data.try_send(Datagram {
        destination,
        payload: Bytes::from(assembled.payload),
    });
    true
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::AsyncWriteExt as _;

    use super::*;

    /// A loopback QUIC pair with datagrams enabled on the client side.
    async fn quic_pair() -> (Connection, Connection, quinn::Endpoint, quinn::Endpoint) {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let certified =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("cert");
        let cert_der = rustls::pki_types::CertificateDer::from(certified.cert.der().to_vec());
        let key_der =
            rustls::pki_types::PrivateKeyDer::try_from(certified.signing_key.serialize_der())
                .expect("key der");

        let mut server_tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .expect("server tls");
        server_tls.alpn_protocols = vec![b"h3".to_vec()];
        let server_ep = quinn::Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(
                quinn::crypto::rustls::QuicServerConfig::try_from(server_tls)
                    .expect("quic server config"),
            )),
            "127.0.0.1:0".parse().expect("bind addr"),
        )
        .expect("quic server endpoint");
        let server_addr = server_ep.local_addr().expect("server addr");

        let accepting = {
            let ep = server_ep.clone();
            tokio::spawn(async move {
                ep.accept()
                    .await
                    .expect("incoming conn")
                    .await
                    .expect("server handshake")
            })
        };

        let mut client_tls = rustls::ClientConfig::builder()
            .with_root_certificates({
                let mut roots = rustls::RootCertStore::empty();
                roots.add(cert_der).expect("root add");
                roots
            })
            .with_no_client_auth();
        client_tls.alpn_protocols = vec![b"h3".to_vec()];
        let mut transport = quinn::TransportConfig::default();
        transport.datagram_receive_buffer_size(Some(1 << 20));
        let mut client_config = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(client_tls)
                .expect("quic client config"),
        ));
        client_config.transport_config(Arc::new(transport));
        let client_ep = quinn::Endpoint::client("127.0.0.1:0".parse().expect("bind addr"))
            .expect("quic client endpoint");
        let client = client_ep
            .connect_with(client_config, server_addr, "localhost")
            .expect("connect")
            .await
            .expect("client handshake");
        let server = accepting.await.expect("accept task");
        (client, server, client_ep, server_ep)
    }

    /// Issue 059: one frame is a whole reply; the peer's FIN is not awaited.
    #[tokio::test]
    async fn one_frame_is_read_without_waiting_for_the_stream_fin() {
        let mut encoded = Vec::new();
        wire::encode_packet_into(
            0,
            7,
            1,
            0,
            Some((Address::V4([192, 0, 2, 1]), 53)),
            b"ping",
            &mut encoded,
        )
        .expect("encode");
        let (mut client, mut peer) = tokio::io::duplex(1024);
        peer.write_all(&encoded).await.expect("write frame");

        let mut frame = Vec::new();
        tokio::time::timeout(
            Duration::from_millis(500),
            read_packet_frame(&mut client, &mut frame),
        )
        .await
        .expect("one frame is enough")
        .expect("frame");
        assert_eq!(frame, encoded);
        // `peer` stays open (no FIN) until the end of the test.
        drop(peer);
    }

    /// A continuation fragment (`frag_id > 0`) has no destination: header,
    /// the `0xff` marker, then payload — no address, no port.
    #[tokio::test]
    async fn a_continuation_frame_carries_no_destination() {
        let mut encoded = Vec::new();
        wire::encode_packet_into(0, 9, 2, 1, None, b"tail", &mut encoded).expect("encode");
        let (mut client, mut peer) = tokio::io::duplex(1024);
        peer.write_all(&encoded).await.expect("write frame");

        let mut frame = Vec::new();
        tokio::time::timeout(
            Duration::from_millis(500),
            read_packet_frame(&mut client, &mut frame),
        )
        .await
        .expect("one frame is enough")
        .expect("frame");
        assert_eq!(frame, encoded);
        drop(peer);
    }

    /// Issue 059: a reply stream the peer opens and never finishes does not
    /// stop the driver from delivering datagrams.
    #[tokio::test]
    async fn a_stream_without_fin_does_not_stall_the_driver() {
        let (client, server, _client_ep, _server_ep) = quic_pair().await;
        let (control, control_rx) = mpsc::channel(8);
        let (data_tx, mut data_rx) = mpsc::channel(8);
        spawn_driver(client, control_rx, data_tx, 0);

        let mut stalled = server.open_uni().await.expect("uni stream");
        stalled
            .write_all(&[wire::VERSION, wire::PACKET, 0, 0])
            .await
            .expect("partial frame");

        let mut encoded = Vec::new();
        wire::encode_packet_into(
            0,
            1,
            1,
            0,
            Some((Address::V4([192, 0, 2, 1]), 53)),
            b"dns",
            &mut encoded,
        )
        .expect("encode");
        server
            .send_datagram(Bytes::copy_from_slice(&encoded))
            .expect("datagram");

        let datagram = tokio::time::timeout(Duration::from_secs(2), data_rx.recv())
            .await
            .expect("the driver keeps polling")
            .expect("datagram");
        assert_eq!(datagram.payload, Bytes::from_static(b"dns"));
        drop(control);
    }

    #[test]
    fn address_of_ip_matches_the_wire_families() {
        assert_eq!(
            address_of_ip("192.0.2.1".parse().expect("ipv4")),
            Address::V4([192, 0, 2, 1])
        );
        assert_eq!(
            address_of_ip("2001:db8::1".parse().expect("ipv6")),
            Address::V6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
        );
    }

    #[test]
    fn datagram_and_stream_classifiers_ignore_heartbeats() {
        let (tx, _rx) = mpsc::channel(1);
        let mut defrag = Defragger::new();
        assert!(handle_datagram(&mut defrag, &tx, &[5, 4]));
        assert!(handle_frame(&mut defrag, &tx, &[5, 4]));
        assert!(!handle_datagram(&mut defrag, &tx, &[4, 4]));
        assert!(!handle_datagram(&mut defrag, &tx, &[5, 2]));
    }
}
