//! Integration tests for the SOCKS5 inbound: full accept → route → outbound
//! flows over real TCP.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use leas_route::ir::{
    Action, Cond, DefaultRoute, MatchItem, RejectMethod, ResolveStrategy, Rule, RuleSet,
    SniffedProtocol,
};
use leas_route::{Engine, NetAddr, NetHost};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::http::HttpInboundConfig;
use super::outbound::OutboundKind;
use super::{
    MixedInbound, Outbound, ReverseNames, Socks5Inbound, Socks5InboundConfig, udp_reply_for,
};
use crate::addr::{Host, TargetAddr};

// Helpers
// *****************************************************************************

fn engine(rules: Vec<Rule>, default: DefaultRoute) -> Arc<Engine> {
    Arc::new(
        Engine::build(RuleSet {
            rules,
            default,
            resolve_strategy: ResolveStrategy::AsIs,
            probes: Vec::new(),
        })
        .expect("engine builds"),
    )
}

fn route_default(tag: &str) -> DefaultRoute {
    DefaultRoute::Route {
        tag: tag.to_owned(),
    }
}

fn block_domain(domain: &str) -> Rule {
    Rule {
        name: None,
        cond: Cond::All(vec![MatchItem::Domain {
            exact: vec![domain.to_owned()],
            suffix: Vec::new(),
            keywords: Vec::new(),
            regexes: Vec::new(),
            geosite: Vec::new(),
        }]),
        action: Action::Route {
            tag: "block".to_owned(),
            override_addr: None,
        },
    }
}

async fn spawn_inbound(config: Socks5InboundConfig) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let inbound = Socks5Inbound::bind(config).await.expect("bind inbound");
    let addr = inbound.local_addr().expect("local addr");
    let handle = tokio::spawn(async move {
        let _ = inbound.serve().await;
    });
    (addr, handle)
}

async fn spawn_mixed(
    socks: Socks5InboundConfig,
    http: HttpInboundConfig,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let inbound = MixedInbound::bind(socks, http)
        .await
        .expect("bind mixed inbound");
    let addr = inbound.local_addr().expect("local addr");
    let handle = tokio::spawn(async move {
        let _ = inbound.serve().await;
    });
    (addr, handle)
}

/// A TCP echo server; returns its bound address.
async fn spawn_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind echo listener");
    let addr = listener.local_addr().expect("echo addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let (mut r, mut w) = sock.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    addr
}

/// Outcome of a test SOCKS5 client connection attempt.
enum ClientResult {
    /// The server refused authentication (RFC 1929 status ≠ 0).
    AuthRejected,
    /// The server replied to the CONNECT request with `code`.
    Connected { code: u8, stream: TcpStream },
}

/// A minimal SOCKS5 client: greeting, optional RFC 1929 auth, CONNECT.
async fn client_connect(
    addr: SocketAddr,
    auth: Option<(&str, &str)>,
    target: &TargetAddr,
) -> ClientResult {
    let mut stream = TcpStream::connect(addr).await.expect("connect to inbound");
    let mut methods = vec![0x00u8];
    if auth.is_some() {
        methods.push(0x02);
    }
    stream
        .write_all(&[0x05, u8::try_from(methods.len()).expect("methods ≤ 255")])
        .await
        .expect("greeting header");
    stream.write_all(&methods).await.expect("greeting methods");
    let mut selection = [0u8; 2];
    stream
        .read_exact(&mut selection)
        .await
        .expect("method selection");
    assert_eq!(selection[0], 0x05, "method selection version");

    if selection[1] == 0x02 {
        let (user, pass) = auth.expect("auth offered but no credentials given");
        stream
            .write_all(&[0x01, u8::try_from(user.len()).expect("user ≤ 255")])
            .await
            .expect("auth header");
        stream.write_all(user.as_bytes()).await.expect("auth user");
        stream
            .write_all(&[u8::try_from(pass.len()).expect("pass ≤ 255")])
            .await
            .expect("auth pass len");
        stream.write_all(pass.as_bytes()).await.expect("auth pass");
        let mut status = [0u8; 2];
        stream.read_exact(&mut status).await.expect("auth status");
        assert_eq!(status[0], 0x01, "auth subnegotiation version");
        if status[1] != 0 {
            return ClientResult::AuthRejected;
        }
    }

    stream
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .expect("request head");
    write_target(&mut stream, target).await;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await.expect("reply head");
    assert_eq!(head[0], 0x05, "reply version");
    assert_eq!(head[2], 0x00, "reply reserved");
    skip_reply_addr(&mut stream, head[3]).await;
    ClientResult::Connected {
        code: head[1],
        stream,
    }
}

/// A no-auth SOCKS5 CONNECT that pipelines `payload` immediately behind the
/// request (before the reply), so the inbound can sniff it pre-decision.
async fn client_connect_pipelined(
    addr: SocketAddr,
    target: &TargetAddr,
    payload: &[u8],
) -> ClientResult {
    let mut stream = TcpStream::connect(addr).await.expect("connect to inbound");
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .expect("greeting");
    let mut selection = [0u8; 2];
    stream.read_exact(&mut selection).await.expect("selection");
    assert_eq!(selection, [0x05, 0x00], "no-auth selected");
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .expect("request head");
    write_target(&mut stream, target).await;
    stream.write_all(payload).await.expect("pipelined payload");
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await.expect("reply head");
    assert_eq!(head[0], 0x05, "reply version");
    skip_reply_addr(&mut stream, head[3]).await;
    ClientResult::Connected {
        code: head[1],
        stream,
    }
}

async fn write_target<S: tokio::io::AsyncWrite + Unpin>(stream: &mut S, target: &TargetAddr) {
    match &target.host {
        Host::Ip(IpAddr::V4(ip)) => {
            stream.write_all(&[0x01]).await.expect("atyp v4");
            stream.write_all(&ip.octets()).await.expect("ipv4");
        }
        Host::Ip(IpAddr::V6(ip)) => {
            stream.write_all(&[0x04]).await.expect("atyp v6");
            stream.write_all(&ip.octets()).await.expect("ipv6");
        }
        Host::Domain(domain) => {
            stream
                .write_all(&[0x03, u8::try_from(domain.len()).expect("domain ≤ 255")])
                .await
                .expect("atyp domain");
            stream.write_all(domain.as_bytes()).await.expect("domain");
        }
    }
    stream
        .write_all(&target.port.to_be_bytes())
        .await
        .expect("port");
}

async fn skip_reply_addr<S: tokio::io::AsyncRead + Unpin>(stream: &mut S, atyp: u8) {
    match atyp {
        0x01 => {
            let mut buf = [0u8; 4 + 2];
            stream.read_exact(&mut buf).await.expect("bnd v4");
        }
        0x04 => {
            let mut buf = [0u8; 16 + 2];
            stream.read_exact(&mut buf).await.expect("bnd v6");
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await.expect("bnd domain len");
            let mut buf = vec![0u8; usize::from(len[0]) + 2];
            stream.read_exact(&mut buf).await.expect("bnd domain");
        }
        other => panic!("unexpected reply atyp {other}"),
    }
}

// Tests
// *****************************************************************************

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_relay_echoes() {
    let echo = spawn_echo().await;
    let config = Socks5InboundConfig::new(
        "127.0.0.1:0".parse().expect("listen addr"),
        engine(Vec::new(), route_default("direct")),
        vec![Outbound {
            tag: "direct".into(),
            kind: OutboundKind::Direct,
        }],
    );
    let (addr, handle) = spawn_inbound(config).await;

    let target = TargetAddr::new(Host::new("127.0.0.1"), echo.port());
    let ClientResult::Connected { code, mut stream } = client_connect(addr, None, &target).await
    else {
        panic!("expected CONNECT success");
    };
    assert_eq!(code, 0x00, "reply code");

    stream.write_all(b"hello socks5").await.expect("write");
    let mut buf = [0u8; 12];
    stream.read_exact(&mut buf).await.expect("read echo");
    assert_eq!(&buf, b"hello socks5");

    handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mixed_port_serves_socks5_and_http_connect() {
    let echo = spawn_echo().await;
    let engine = engine(Vec::new(), route_default("direct"));
    let outbounds = vec![Outbound {
        tag: "direct".into(),
        kind: OutboundKind::Direct,
    }];
    let socks = Socks5InboundConfig::new(
        "127.0.0.1:0".parse().expect("listen addr"),
        engine.clone(),
        outbounds.clone(),
    );
    let http = HttpInboundConfig::new(
        "127.0.0.1:0".parse().expect("listen addr"),
        engine,
        outbounds,
    );
    let (addr, handle) = spawn_mixed(socks, http).await;

    // SOCKS5 leg.
    let target = TargetAddr::new(Host::new("127.0.0.1"), echo.port());
    let ClientResult::Connected { code, mut stream } = client_connect(addr, None, &target).await
    else {
        panic!("expected CONNECT success");
    };
    assert_eq!(code, 0x00, "socks reply code");
    stream.write_all(b"socks").await.expect("write socks");
    let mut socks_echo = [0u8; 5];
    stream
        .read_exact(&mut socks_echo)
        .await
        .expect("read socks echo");
    assert_eq!(&socks_echo, b"socks");

    // HTTP CONNECT leg on the SAME listener.
    let mut client = TcpStream::connect(addr).await.expect("connect inbound");
    client
        .write_all(format!("CONNECT 127.0.0.1:{} HTTP/1.1\r\n\r\n", echo.port()).as_bytes())
        .await
        .expect("write CONNECT");
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        client.read_exact(&mut byte).await.expect("read head");
        head.push(byte[0]);
    }
    assert!(
        head.starts_with(b"HTTP/1.1 200"),
        "expected 200, got: {}",
        String::from_utf8_lossy(&head)
    );
    client.write_all(b"http").await.expect("write http");
    let mut http_echo = [0u8; 4];
    client
        .read_exact(&mut http_echo)
        .await
        .expect("read http echo");
    assert_eq!(&http_echo, b"http");

    handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn block_outbound_replies_not_allowed() {
    let config = Socks5InboundConfig::new(
        "127.0.0.1:0".parse().expect("listen addr"),
        engine(Vec::new(), route_default("block")),
        vec![Outbound {
            tag: "block".into(),
            kind: OutboundKind::Block,
        }],
    );
    let (addr, handle) = spawn_inbound(config).await;

    let target = TargetAddr::new(Host::new("93.184.216.34"), 80);
    let ClientResult::Connected { code, .. } = client_connect(addr, None, &target).await else {
        panic!("expected a reply");
    };
    assert_eq!(code, 0x02, "ConnectionNotAllowed");

    handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn domain_rule_routes_block_and_direct() {
    let echo = spawn_echo().await;
    let config = Socks5InboundConfig::new(
        "127.0.0.1:0".parse().expect("listen addr"),
        engine(
            vec![block_domain("blocked.example")],
            route_default("direct"),
        ),
        vec![
            Outbound {
                tag: "direct".into(),
                kind: OutboundKind::Direct,
            },
            Outbound {
                tag: "block".into(),
                kind: OutboundKind::Block,
            },
        ],
    );
    let (addr, handle) = spawn_inbound(config).await;

    let blocked = TargetAddr::new(Host::Domain("blocked.example".into()), 80);
    let ClientResult::Connected { code, mut stream } = client_connect(addr, None, &blocked).await
    else {
        panic!("expected a reply for blocked domain");
    };
    // A domain rule makes the leg payload-dependent, so the reply is sent
    // before the sniff read; the post-reply refusal is a close, not a second
    // reply (review T1.12).
    assert_eq!(code, 0x00, "success precedes the sniff decision");
    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut byte))
        .await
        .expect("the refused leg closes");
    assert_eq!(read.expect("read close"), 0, "refusal is an EOF");

    let target = TargetAddr::new(Host::new("127.0.0.1"), echo.port());
    let ClientResult::Connected { code, mut stream } = client_connect(addr, None, &target).await
    else {
        panic!("expected CONNECT success for unblocked target");
    };
    assert_eq!(code, 0x00, "unblocked target");
    stream.write_all(b"ping").await.expect("write");
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.expect("read echo");
    assert_eq!(&buf, b"ping");

    handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reject_rule_replies_not_allowed() {
    let rule = Rule {
        name: None,
        cond: Cond::All(vec![MatchItem::Ports(vec![leas_route::addr::PortRange {
            start: 80,
            end: 80,
        }])]),
        action: Action::Reject {
            method: RejectMethod::Drop,
        },
    };
    let config = Socks5InboundConfig::new(
        "127.0.0.1:0".parse().expect("listen addr"),
        engine(vec![rule], route_default("direct")),
        vec![Outbound {
            tag: "direct".into(),
            kind: OutboundKind::Direct,
        }],
    );
    let (addr, handle) = spawn_inbound(config).await;

    let target = TargetAddr::new(Host::new("93.184.216.34"), 80);
    let ClientResult::Connected { code, .. } = client_connect(addr, None, &target).await else {
        panic!("expected a reply");
    };
    assert_eq!(code, 0x02, "ConnectionNotAllowed");

    handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn override_addr_rewrites_target() {
    let echo = spawn_echo().await;
    let rule = Rule {
        name: None,
        cond: Cond::All(vec![MatchItem::Domain {
            exact: vec!["rewritten.example".into()],
            suffix: Vec::new(),
            keywords: Vec::new(),
            regexes: Vec::new(),
            geosite: Vec::new(),
        }]),
        action: Action::Route {
            tag: "direct".into(),
            override_addr: Some(NetAddr {
                host: NetHost::Ip("127.0.0.1".parse().expect("ip")),
                port: echo.port(),
            }),
        },
    };
    let config = Socks5InboundConfig::new(
        "127.0.0.1:0".parse().expect("listen addr"),
        engine(vec![rule], route_default("block")),
        vec![
            Outbound {
                tag: "direct".into(),
                kind: OutboundKind::Direct,
            },
            Outbound {
                tag: "block".into(),
                kind: OutboundKind::Block,
            },
        ],
    );
    let (addr, handle) = spawn_inbound(config).await;

    // The request asks for rewritten.example:9999, but the rule rewrites the
    // target to the local echo server before dialing.
    let target = TargetAddr::new(Host::Domain("rewritten.example".into()), 9999);
    let ClientResult::Connected { code, mut stream } = client_connect(addr, None, &target).await
    else {
        panic!("expected CONNECT success");
    };
    assert_eq!(code, 0x00, "rewritten target dialed");
    stream.write_all(b"rewrite").await.expect("write");
    let mut buf = [0u8; 7];
    stream.read_exact(&mut buf).await.expect("read echo");
    assert_eq!(&buf, b"rewrite");

    handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_outbound_tag_replies_general_failure() {
    let config = Socks5InboundConfig::new(
        "127.0.0.1:0".parse().expect("listen addr"),
        engine(Vec::new(), route_default("missing")),
        Vec::new(), // no outbound tagged "missing"
    );
    let (addr, handle) = spawn_inbound(config).await;

    let target = TargetAddr::new(Host::new("127.0.0.1"), 1);
    let ClientResult::Connected { code, .. } = client_connect(addr, None, &target).await else {
        panic!("expected a reply");
    };
    assert_eq!(code, 0x01, "GeneralFailure");

    handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_required_accepts_good_credentials() {
    let echo = spawn_echo().await;
    let config = Socks5InboundConfig::new(
        "127.0.0.1:0".parse().expect("listen addr"),
        engine(Vec::new(), route_default("direct")),
        vec![Outbound {
            tag: "direct".into(),
            kind: OutboundKind::Direct,
        }],
    )
    .with_auth("user", "pass");
    let (addr, handle) = spawn_inbound(config).await;

    let target = TargetAddr::new(Host::new("127.0.0.1"), echo.port());
    let ClientResult::Connected { code, mut stream } =
        client_connect(addr, Some(("user", "pass")), &target).await
    else {
        panic!("expected CONNECT success");
    };
    assert_eq!(code, 0x00, "authenticated connect");
    stream.write_all(b"hi").await.expect("write");
    let mut buf = [0u8; 2];
    stream.read_exact(&mut buf).await.expect("read echo");
    assert_eq!(&buf, b"hi");

    handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_required_rejects_bad_credentials() {
    let config = Socks5InboundConfig::new(
        "127.0.0.1:0".parse().expect("listen addr"),
        engine(Vec::new(), route_default("direct")),
        vec![Outbound {
            tag: "direct".into(),
            kind: OutboundKind::Direct,
        }],
    )
    .with_auth("user", "pass");
    let (addr, handle) = spawn_inbound(config).await;

    let target = TargetAddr::new(Host::new("127.0.0.1"), 1);
    let result = client_connect(addr, Some(("user", "wrong")), &target).await;
    assert!(
        matches!(result, ClientResult::AuthRejected),
        "bad credentials must be refused"
    );

    handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bind_command_is_unsupported() {
    let config = Socks5InboundConfig::new(
        "127.0.0.1:0".parse().expect("listen addr"),
        engine(Vec::new(), route_default("direct")),
        vec![Outbound {
            tag: "direct".into(),
            kind: OutboundKind::Direct,
        }],
    );
    let (addr, handle) = spawn_inbound(config).await;

    let mut stream = TcpStream::connect(addr).await.expect("connect to inbound");
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .expect("greeting");
    let mut selection = [0u8; 2];
    stream.read_exact(&mut selection).await.expect("selection");
    assert_eq!(selection, [0x05, 0x00]);

    // BIND command to 127.0.0.1:0.
    stream
        .write_all(&[0x05, 0x02, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
        .await
        .expect("bind request");
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await.expect("reply head");
    assert_eq!(head[0], 0x05, "reply version");
    assert_eq!(head[1], 0x07, "CommandNotSupported");
    skip_reply_addr(&mut stream, head[3]).await;

    handle.abort();
}

// UDP ASSOCIATE tests
// *****************************************************************************

use std::time::Duration;
use tokio::net::UdpSocket;

use super::socks5;

/// A UDP echo server; returns its bound address.
async fn spawn_udp_echo() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp echo");
    let addr = sock.local_addr().expect("udp echo addr");
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        loop {
            let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                break;
            };
            let _ = sock.send_to(&buf[..n], from).await;
        }
    });
    addr
}

/// Open a no-auth SOCKS5 UDP ASSOCIATE with the inbound. Returns the
/// controlling TCP stream and the reply (client-facing) UDP address.
async fn udp_associate(inbound: SocketAddr) -> (TcpStream, SocketAddr) {
    let mut stream = TcpStream::connect(inbound)
        .await
        .expect("connect to inbound");
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .expect("greeting");
    let mut selection = [0u8; 2];
    stream.read_exact(&mut selection).await.expect("selection");
    assert_eq!(selection, [0x05, 0x00], "no-auth selected");
    // UDP ASSOCIATE with an all-zero DST (the server ignores it).
    stream
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .expect("associate request");
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await.expect("reply head");
    assert_eq!(head[0], 0x05, "reply version");
    assert_eq!(head[1], 0x00, "associate succeeded");
    assert_eq!(head[3], 0x01, "v4 bind address");
    let mut bnd = [0u8; 6];
    stream.read_exact(&mut bnd).await.expect("bnd addr");
    let ip = IpAddr::V4(std::net::Ipv4Addr::new(bnd[0], bnd[1], bnd[2], bnd[3]));
    let port = u16::from_be_bytes([bnd[4], bnd[5]]);
    assert_ne!(port, 0, "BND.PORT is the bound relay port");
    (stream, SocketAddr::new(ip, port))
}

/// The datagram wire bytes for one UDP datagram to `target`.
fn udp_datagram(target: &TargetAddr, frag: u8, payload: &[u8]) -> Vec<u8> {
    let mut packet = socks5::new_udp_header(target);
    packet[2] = frag;
    packet.extend_from_slice(payload);
    packet
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_associate_relays_datagrams_direct() {
    let echo = spawn_udp_echo().await;
    let config = Socks5InboundConfig::new(
        "127.0.0.1:0".parse().expect("listen addr"),
        engine(Vec::new(), route_default("direct")),
        vec![Outbound {
            tag: "direct".into(),
            kind: OutboundKind::Direct,
        }],
    );
    let (addr, handle) = spawn_inbound(config).await;
    let (stream, reply) = udp_associate(addr).await;

    let target = TargetAddr::new(Host::new("127.0.0.1"), echo.port());
    let sock = UdpSocket::bind("127.0.0.1:0").await.expect("client udp");
    let packet = udp_datagram(&target, 0, b"ping udp");
    sock.send_to(&packet, reply).await.expect("send datagram");

    let mut buf = vec![0u8; 2048];
    let (n, _from) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
        .await
        .expect("echo reply timed out")
        .expect("recv reply");
    let (frag, rtarget, payload) = socks5::parse_udp_request(&buf[..n]).expect("reply header");
    assert_eq!(frag, 0);
    assert_eq!(
        rtarget.port,
        echo.port(),
        "reply header names the echo server"
    );
    assert_eq!(payload, b"ping udp");

    drop(stream);
    handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_fragmented_datagram_is_dropped() {
    let echo = spawn_udp_echo().await;
    let config = Socks5InboundConfig::new(
        "127.0.0.1:0".parse().expect("listen addr"),
        engine(Vec::new(), route_default("direct")),
        vec![Outbound {
            tag: "direct".into(),
            kind: OutboundKind::Direct,
        }],
    );
    let (addr, handle) = spawn_inbound(config).await;
    let (stream, reply) = udp_associate(addr).await;
    let target = TargetAddr::new(Host::new("127.0.0.1"), echo.port());
    let sock = UdpSocket::bind("127.0.0.1:0").await.expect("client udp");

    // A fragmented datagram must be discarded, not forwarded.
    let packet = udp_datagram(&target, 1, b"drop me");
    sock.send_to(&packet, reply)
        .await
        .expect("send frag datagram");
    // Give a wrong-path forward time to surface; then a clean datagram still
    // relays (association is unaffected by the dropped fragment).
    let mut probe = vec![0u8; 64];
    let wrong = tokio::time::timeout(Duration::from_millis(150), sock.recv_from(&mut probe)).await;
    assert!(
        wrong.is_err(),
        "fragmented datagram must not produce a reply"
    );

    let clean = udp_datagram(&target, 0, b"ping");
    sock.send_to(&clean, reply)
        .await
        .expect("send clean datagram");
    let mut buf = vec![0u8; 2048];
    let (n, _from) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
        .await
        .expect("echo reply timed out")
        .expect("recv reply");
    let (_, _, payload) = socks5::parse_udp_request(&buf[..n]).expect("reply header");
    assert_eq!(payload, b"ping");

    drop(stream);
    handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_blocked_datagram_is_dropped_and_association_survives() {
    let echo = spawn_udp_echo().await;
    let config = Socks5InboundConfig::new(
        "127.0.0.1:0".parse().expect("listen addr"),
        engine(
            vec![block_domain("blocked.example")],
            route_default("direct"),
        ),
        vec![
            Outbound {
                tag: "direct".into(),
                kind: OutboundKind::Direct,
            },
            Outbound {
                tag: "block".into(),
                kind: OutboundKind::Block,
            },
        ],
    );
    let (addr, handle) = spawn_inbound(config).await;
    let (stream, reply) = udp_associate(addr).await;
    let sock = UdpSocket::bind("127.0.0.1:0").await.expect("client udp");

    // A datagram to the blocked domain is dropped.
    let blocked = TargetAddr::new(Host::Domain("blocked.example".into()), 53);
    let packet = udp_datagram(&blocked, 0, b"blocked query");
    sock.send_to(&packet, reply)
        .await
        .expect("send blocked datagram");
    let mut probe = vec![0u8; 64];
    let nothing =
        tokio::time::timeout(Duration::from_millis(150), sock.recv_from(&mut probe)).await;
    assert!(
        nothing.is_err(),
        "blocked datagram must not produce a reply"
    );

    // The association is still alive for a routed destination.
    let target = TargetAddr::new(Host::new("127.0.0.1"), echo.port());
    sock.send_to(&udp_datagram(&target, 0, b"ping"), reply)
        .await
        .expect("send datagram");
    let mut buf = vec![0u8; 2048];
    let (n, _from) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
        .await
        .expect("echo reply timed out")
        .expect("recv reply");
    let (_, _, payload) = socks5::parse_udp_request(&buf[..n]).expect("reply header");
    assert_eq!(payload, b"ping");

    drop(stream);
    handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_sniff_routes_an_ip_target_by_sni_after_the_reply() {
    // Issue 066 + review: a client waits for the SOCKS reply before sending
    // its ClientHello. The inbound must acknowledge first, then sniff, then
    // decide — a domain rule on the SNI still fires though the target is an
    // IP. The default is `block`, so a lost sniff closes the connection.
    const TLS_HELLO: &[u8] =
        include_bytes!("../../../leas-route/tests/fixtures/tls_hello_chrome.bin");
    let echo = spawn_echo().await;
    let direct_rule = Rule {
        name: None,
        cond: Cond::All(vec![MatchItem::Domain {
            exact: vec!["example.com".to_owned()],
            suffix: Vec::new(),
            keywords: Vec::new(),
            regexes: Vec::new(),
            geosite: Vec::new(),
        }]),
        action: Action::Route {
            tag: "direct".to_owned(),
            override_addr: None,
        },
    };
    let config = Socks5InboundConfig::new(
        "127.0.0.1:0".parse().expect("listen addr"),
        engine(vec![direct_rule], route_default("block")),
        vec![
            Outbound {
                tag: "direct".into(),
                kind: OutboundKind::Direct,
            },
            Outbound {
                tag: "block".into(),
                kind: OutboundKind::Block,
            },
        ],
    );
    let (addr, handle) = spawn_inbound(config).await;

    let target = TargetAddr::new(Host::Ip("127.0.0.1".parse().expect("ip")), echo.port());
    // `client_connect` reads the reply before any payload is written: exactly
    // the ordering the review requires.
    let ClientResult::Connected { code, mut stream } = client_connect(addr, None, &target).await
    else {
        panic!("expected a CONNECT reply");
    };
    assert_eq!(code, 0x00, "the reply precedes the sniff read");
    stream
        .write_all(TLS_HELLO)
        .await
        .expect("ClientHello after the reply");
    let mut back = vec![0u8; TLS_HELLO.len()];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut back))
        .await
        .expect("the direct rule must carry the sniffed leg to the echo")
        .expect("read echo");
    assert_eq!(
        back, TLS_HELLO,
        "the sniffed prefix reached the destination"
    );

    handle.abort();
}

/// A pipelined `ClientHello` still works under the new ordering: the inbound
/// acknowledges, reuses the bytes already read with the request, and routes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_sniff_reuses_a_pipelined_prefix() {
    const TLS_HELLO: &[u8] =
        include_bytes!("../../../leas-route/tests/fixtures/tls_hello_chrome.bin");
    let echo = spawn_echo().await;
    let direct_rule = Rule {
        name: None,
        cond: Cond::All(vec![MatchItem::Domain {
            exact: vec!["example.com".to_owned()],
            suffix: Vec::new(),
            keywords: Vec::new(),
            regexes: Vec::new(),
            geosite: Vec::new(),
        }]),
        action: Action::Route {
            tag: "direct".to_owned(),
            override_addr: None,
        },
    };
    let config = Socks5InboundConfig::new(
        "127.0.0.1:0".parse().expect("listen addr"),
        engine(vec![direct_rule], route_default("block")),
        vec![
            Outbound {
                tag: "direct".into(),
                kind: OutboundKind::Direct,
            },
            Outbound {
                tag: "block".into(),
                kind: OutboundKind::Block,
            },
        ],
    );
    let (addr, handle) = spawn_inbound(config).await;
    let target = TargetAddr::new(Host::Ip("127.0.0.1".parse().expect("ip")), echo.port());
    let ClientResult::Connected { code, mut stream } =
        client_connect_pipelined(addr, &target, TLS_HELLO).await
    else {
        panic!("expected a CONNECT reply");
    };
    assert_eq!(code, 0x00);
    let mut back = vec![0u8; TLS_HELLO.len()];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut back))
        .await
        .expect("echo")
        .expect("read echo");
    assert_eq!(back, TLS_HELLO);

    handle.abort();
}

/// Failed authentications are throttled per peer: after the budget, the
/// inbound refuses before reading another credential (issue 001).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_password_is_rate_limited_per_peer() {
    let config = Socks5InboundConfig::new(
        "127.0.0.1:0".parse().expect("listen addr"),
        engine(Vec::new(), route_default("direct")),
        vec![Outbound {
            tag: "direct".into(),
            kind: OutboundKind::Direct,
        }],
    )
    .with_auth("user", "good");
    let (addr, handle) = spawn_inbound(config).await;

    for attempt in 0..super::AUTH_FAILURE_LIMIT {
        let outcome = client_connect(
            addr,
            Some(("user", "wrong")),
            &TargetAddr::new(Host::Ip("127.0.0.1".parse().expect("ip")), 9),
        )
        .await;
        assert!(
            matches!(outcome, ClientResult::AuthRejected),
            "attempt {attempt} is answered 407"
        );
    }

    // Past the budget the server closes before the method selection.
    let mut stream = TcpStream::connect(addr).await.expect("connect inbound");
    stream
        .write_all(&[0x05, 0x01, 0x02])
        .await
        .expect("greeting");
    let mut selection = [0u8; 2];
    let read = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut selection))
        .await
        .expect("a throttled connection closes, not parks");
    match read {
        // EOF is the Linux close shape.
        Ok(0) => {}
        // Windows reports an abruptly closed peer as an abort/reset, not EOF.
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionAborted | std::io::ErrorKind::ConnectionReset
            ) => {}
        Ok(n) => panic!("throttle must close, got {n} bytes"),
        Err(error) => panic!("read throttled: {error}"),
    }

    handle.abort();
}

/// A failed lookup is remembered as a negative cache entry, so an
/// unresolvable name does not spawn a lookup per datagram (issue 028).
#[tokio::test]
async fn a_failed_lookup_is_negatively_cached() {
    let cache = super::DnsCache::default();
    // A label past the DNS limit fails immediately (no resolver wait).
    let domain = "a".repeat(64);
    assert!(matches!(
        super::lookup_domain(&cache, &domain, 53),
        super::DomainLookup::Miss
    ));
    assert!(
        super::resolve_domain(&cache, &domain, 53).await.is_none(),
        "the name cannot resolve"
    );
    assert!(
        matches!(
            super::lookup_domain(&cache, &domain, 53),
            super::DomainLookup::Negative
        ),
        "the failure is cached instead of re-resolved"
    );
}

/// The reverse map files a reply under the destination name the client asked
/// for, not the edge IP that answered (issue 082).
#[test]
fn replies_are_labeled_with_the_requested_name() {
    let names = super::ReverseNames::default();
    let ip: IpAddr = "93.184.216.34".parse().expect("ip");
    super::remember_name(&names, ip, "cdn.example");
    assert_eq!(
        super::name_for_ip(&names, ip).as_deref(),
        Some("cdn.example")
    );
    assert_eq!(
        super::name_for_ip(&names, "127.0.0.1".parse().expect("ip")),
        None
    );
}

/// Issue 056: a proxied UDP datagram reaches the carrier through ONE
/// accounting site. A seeded `MuxCool` carrier gives the leg a real wire with a
/// peer that only drains, so the uplink counter is observable while no reply
/// exists.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_proxied_udp_datagram_is_accounted_once() {
    use std::sync::Arc;

    use leas_proto::proto_spec::endpoint::EndpointEssentials;
    use leas_proto::proto_spec::{ProtocolConfig, ProtocolKind, VlessConfig, VlessMux};
    use tokio::io::{AsyncReadExt, duplex};

    use crate::inbound::outbound::ProxyOutbound;
    use crate::mux_pool::{MuxKey, MuxPolicy};
    use crate::protocol::MuxTunnel;
    use crate::protocol::vless::MuxClient;
    use crate::telemetry::{Telemetry, TraceKind, TraceSecurity};
    use crate::{BoxStream, NativeConnectParams};

    let mut vless: VlessConfig = serde_json::from_value(serde_json::json!({
        "uuid": "11111111-2222-3333-4444-555555555555",
        "transport": { "type": "tcp" }
    }))
    .expect("vless config");
    vless.mux = Some(VlessMux::Limited(8));
    let proxy = ProxyOutbound {
        protocol: ProtocolConfig::Vless(vless),
        kind: ProtocolKind::Vless,
        // Unreachable: a leg that dials instead of using the seed fails.
        server: EndpointEssentials::new("127.0.0.1", 1),
        resolved_ip: None,
    };
    let (telemetry, _events) = Telemetry::new(64);
    let mut config = Socks5InboundConfig::new(
        "127.0.0.1:0".parse().expect("listen addr"),
        engine(Vec::new(), route_default("proxy")),
        vec![Outbound {
            tag: "proxy".into(),
            kind: OutboundKind::Proxy(Box::new(proxy.clone())),
        }],
    );
    config.trace = Some(super::TraceCtx {
        telemetry: telemetry.clone(),
        kind: TraceKind::UdpAssoc,
        protocol: "vless".into(),
        transport: "tcp".into(),
        security: TraceSecurity::Plain,
    });
    config.mux_policy = MuxPolicy::production();

    let target = TargetAddr::new(Host::new("127.0.0.1"), 4444);
    let params: NativeConnectParams = super::outbound::proxy_params(&proxy, &target);
    let key = MuxKey::of(&params, &config.mux_policy);
    let (client, mut peer) = duplex(64 * 1024);
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while peer.read(&mut buf).await.unwrap_or(0) > 0 {}
    });
    config.mux_pool.seed_tunnel_for_test(
        key,
        MuxTunnel::Vless(Arc::new(MuxClient::new(Box::new(client) as BoxStream))),
    );

    let (addr, handle) = spawn_inbound(config).await;
    let (control, reply) = udp_associate(addr).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client udp");
    let payload = b"one-datagram";
    client
        .send_to(&udp_datagram(&target, 0, payload), reply)
        .await
        .expect("send datagram");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let up = telemetry
            .snapshot()
            .hosts
            .iter()
            .filter(|row| row.host == "127.0.0.1")
            .map(|row| row.up)
            .sum::<u64>();
        if up > 0 {
            // Give a duplicate site the chance to land before asserting.
            tokio::time::sleep(Duration::from_millis(100)).await;
            let up = telemetry
                .snapshot()
                .hosts
                .iter()
                .filter(|row| row.host == "127.0.0.1")
                .map(|row| row.up)
                .sum::<u64>();
            assert_eq!(
                up,
                u64::try_from(payload.len()).expect("len"),
                "the uplink is counted exactly once"
            );
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "proxied UDP uplink was never accounted"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    drop(control);
    handle.abort();
}

#[test]
fn credential_compare_is_constant_time_by_construction() {
    use super::credentials_equal;
    assert!(credentials_equal(b"user", b"user"));
    assert!(credentials_equal(b"", b""));
    assert!(!credentials_equal(b"user", b"users"));
    assert!(!credentials_equal(b"user", b"urer"));
    assert!(!credentials_equal(b"", b"x"));
    assert!(!credentials_equal(b"user", b""));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_cache_does_not_replay_a_decision_across_payloads() {
    // Issue 055: a plain first datagram must not cache "direct" for a later
    // QUIC Initial on the same (host, port) while a protocol rule is live.
    const QUIC_INITIAL: &[u8] =
        include_bytes!("../../../leas-route/tests/fixtures/quic_initial_google.bin");
    let echo = spawn_udp_echo().await;
    let rule = Rule {
        name: None,
        cond: Cond::All(vec![MatchItem::Protocol(SniffedProtocol::Quic)]),
        action: Action::Route {
            tag: "block".to_owned(),
            override_addr: None,
        },
    };
    let config = Socks5InboundConfig::new(
        "127.0.0.1:0".parse().expect("listen addr"),
        engine(vec![rule], route_default("direct")),
        vec![
            Outbound {
                tag: "direct".into(),
                kind: OutboundKind::Direct,
            },
            Outbound {
                tag: "block".into(),
                kind: OutboundKind::Block,
            },
        ],
    );
    let (addr, handle) = spawn_inbound(config).await;
    let (stream, reply) = udp_associate(addr).await;
    let sock = UdpSocket::bind("127.0.0.1:0").await.expect("client udp");
    let target = TargetAddr::new(Host::Ip("127.0.0.1".parse().expect("ip")), echo.port());

    // Plain payload first: no protocol matches, so it is forwarded direct.
    sock.send_to(&udp_datagram(&target, 0, b"not quic"), reply)
        .await
        .expect("send plain datagram");
    let mut buf = vec![0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
        .await
        .expect("echo reply timed out")
        .expect("recv reply");
    let (_, _, payload) = socks5::parse_udp_request(&buf[..n]).expect("reply header");
    assert_eq!(payload, b"not quic");

    // A QUIC Initial to the same destination must be blocked, not served by
    // the first datagram's cached decision.
    sock.send_to(&udp_datagram(&target, 0, QUIC_INITIAL), reply)
        .await
        .expect("send quic datagram");
    assert!(
        tokio::time::timeout(Duration::from_millis(200), sock.recv_from(&mut buf))
            .await
            .is_err(),
        "a protocol rule must see the QUIC payload of a later datagram"
    );

    drop(stream);
    handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_quic_hello_split_across_datagrams_is_sniffed() {
    // Issue 122: the fixture coalesces two Initial packets that together
    // carry one ClientHello. Delivered as two datagrams, no single probe can
    // see it; the association's per-flow reassembler must.
    const COALESCED: &[u8] =
        include_bytes!("../../../leas-route/tests/fixtures/quic_initial_play_full.bin");
    let (first, second) = COALESCED.split_at(1250);
    let echo = spawn_udp_echo().await;
    let rule = Rule {
        name: None,
        cond: Cond::All(vec![MatchItem::Protocol(SniffedProtocol::Quic)]),
        action: Action::Route {
            tag: "block".to_owned(),
            override_addr: None,
        },
    };
    let config = Socks5InboundConfig::new(
        "127.0.0.1:0".parse().expect("listen addr"),
        engine(vec![rule], route_default("direct")),
        vec![
            Outbound {
                tag: "direct".into(),
                kind: OutboundKind::Direct,
            },
            Outbound {
                tag: "block".into(),
                kind: OutboundKind::Block,
            },
        ],
    );
    let (addr, handle) = spawn_inbound(config).await;
    let (stream, reply) = udp_associate(addr).await;
    let sock = UdpSocket::bind("127.0.0.1:0").await.expect("client udp");
    let target = TargetAddr::new(Host::Ip("127.0.0.1".parse().expect("ip")), echo.port());

    // The leading half is not a complete hello: the datagram still routes by
    // its IP and reaches the echo.
    sock.send_to(&udp_datagram(&target, 0, first), reply)
        .await
        .expect("send first half");
    let mut buf = vec![0u8; 2048];
    tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
        .await
        .expect("echo reply timed out")
        .expect("recv reply");

    // The second half completes the reassembly: the flow is now QUIC and the
    // protocol rule blocks it.
    sock.send_to(&udp_datagram(&target, 0, second), reply)
        .await
        .expect("send second half");
    assert!(
        tokio::time::timeout(Duration::from_millis(200), sock.recv_from(&mut buf))
            .await
            .is_err(),
        "a ClientHello split across datagrams must be reassembled and routed"
    );

    drop(stream);
    handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_associate_ends_when_control_connection_closes() {
    let echo = spawn_udp_echo().await;
    let config = Socks5InboundConfig::new(
        "127.0.0.1:0".parse().expect("listen addr"),
        engine(Vec::new(), route_default("direct")),
        vec![Outbound {
            tag: "direct".into(),
            kind: OutboundKind::Direct,
        }],
    );
    let (addr, handle) = spawn_inbound(config).await;
    let (stream, reply) = udp_associate(addr).await;
    let target = TargetAddr::new(Host::new("127.0.0.1"), echo.port());
    let sock = UdpSocket::bind("127.0.0.1:0").await.expect("client udp");

    // Sanity: the association relays before the control connection closes.
    sock.send_to(&udp_datagram(&target, 0, b"ping"), reply)
        .await
        .expect("send datagram");
    let mut buf = vec![0u8; 2048];
    let (n, _from) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
        .await
        .expect("echo reply timed out")
        .expect("recv reply");
    let (_, _, payload) = socks5::parse_udp_request(&buf[..n]).expect("reply header");
    assert_eq!(payload, b"ping");

    // Close the controlling TCP connection: the relay must end and release
    // its client-facing socket. Waiting for the port to become bindable is
    // deterministic (no SO_REUSEADDR on a tokio `UdpSocket`) and a stronger
    // claim than "no reply arrived within N ms".
    drop(stream);
    assert!(
        wait_for_port_release(reply).await,
        "relay must release its udp socket after the control connection closes"
    );

    handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_off_keeps_command_not_supported_refusal() {
    let mut config = Socks5InboundConfig::new(
        "127.0.0.1:0".parse().expect("listen addr"),
        engine(Vec::new(), route_default("direct")),
        vec![Outbound {
            tag: "direct".into(),
            kind: OutboundKind::Direct,
        }],
    );
    config.udp = false;
    let (addr, handle) = spawn_inbound(config).await;

    let mut stream = TcpStream::connect(addr).await.expect("connect to inbound");
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .expect("greeting");
    let mut selection = [0u8; 2];
    stream.read_exact(&mut selection).await.expect("selection");
    assert_eq!(selection, [0x05, 0x00]);
    stream
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .expect("associate request");
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await.expect("reply head");
    assert_eq!(head[1], 0x07, "CommandNotSupported when udp is off");
    skip_reply_addr(&mut stream, head[3]).await;

    handle.abort();
}

/// Poll until `addr` can be bound again (the relay released it) or a deadline
/// passes. `true` = released.
async fn wait_for_port_release(addr: SocketAddr) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if UdpSocket::bind(addr).await.is_ok() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    false
}

/// An association whose client never sends a datagram must still be released
/// when the control connection closes — otherwise its TCP and UDP sockets leak
/// per association until the process runs out of descriptors.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_association_without_a_datagram_is_released_on_control_close() {
    let config = Socks5InboundConfig::new(
        "127.0.0.1:0".parse().expect("listen addr"),
        engine(Vec::new(), route_default("direct")),
        vec![Outbound {
            tag: "direct".into(),
            kind: OutboundKind::Direct,
        }],
    );
    let (addr, handle) = spawn_inbound(config).await;
    let (stream, reply) = udp_associate(addr).await;

    // No datagram was ever sent; closing the control connection must end the
    // relay anyway.
    drop(stream);
    assert!(
        wait_for_port_release(reply).await,
        "relay must not park waiting for a first datagram that never comes"
    );

    handle.abort();
}

/// Only the control connection's peer may drive the association: a datagram
/// from another source is ignored, and it does not steal the pin.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_datagrams_from_other_sources_are_ignored() {
    let echo = spawn_udp_echo().await;
    let config = Socks5InboundConfig::new(
        "127.0.0.1:0".parse().expect("listen addr"),
        engine(Vec::new(), route_default("direct")),
        vec![Outbound {
            tag: "direct".into(),
            kind: OutboundKind::Direct,
        }],
    );
    let (addr, handle) = spawn_inbound(config).await;
    let (stream, reply) = udp_associate(addr).await;
    let target = TargetAddr::new(Host::new("127.0.0.1"), echo.port());

    // Pin the association to this socket.
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client udp");
    client
        .send_to(&udp_datagram(&target, 0, b"first"), reply)
        .await
        .expect("send datagram");
    let mut buf = vec![0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
        .await
        .expect("echo reply timed out")
        .expect("recv reply");
    let (_, _, payload) = socks5::parse_udp_request(&buf[..n]).expect("reply header");
    assert_eq!(payload, b"first");

    // A different local socket (same host, different port) must be ignored.
    let intruder = UdpSocket::bind("127.0.0.1:0").await.expect("intruder udp");
    intruder
        .send_to(&udp_datagram(&target, 0, b"intruder"), reply)
        .await
        .expect("send intruder datagram");
    let mut probe = vec![0u8; 2048];
    let stolen =
        tokio::time::timeout(Duration::from_millis(200), intruder.recv_from(&mut probe)).await;
    assert!(stolen.is_err(), "an unpinned source must get no reply");

    // The pinned client still works.
    client
        .send_to(&udp_datagram(&target, 0, b"again"), reply)
        .await
        .expect("send datagram");
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
        .await
        .expect("echo reply timed out")
        .expect("recv reply");
    let (_, _, payload) = socks5::parse_udp_request(&buf[..n]).expect("reply header");
    assert_eq!(payload, b"again");

    drop(stream);
    handle.abort();
}

/// One association fans out per datagram: two destinations both receive their
/// traffic and both replies carry the right source address.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_association_fans_out_to_multiple_destinations() {
    let echo_a = spawn_udp_echo().await;
    let echo_b = spawn_udp_echo().await;
    let config = Socks5InboundConfig::new(
        "127.0.0.1:0".parse().expect("listen addr"),
        engine(Vec::new(), route_default("direct")),
        vec![Outbound {
            tag: "direct".into(),
            kind: OutboundKind::Direct,
        }],
    );
    let (addr, handle) = spawn_inbound(config).await;
    let (stream, reply) = udp_associate(addr).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client udp");

    let mut seen = Vec::new();
    for (echo, payload) in [(echo_a, b"to-a".as_slice()), (echo_b, b"to-b".as_slice())] {
        let target = TargetAddr::new(Host::new("127.0.0.1"), echo.port());
        client
            .send_to(&udp_datagram(&target, 0, payload), reply)
            .await
            .expect("send datagram");
        let mut buf = vec![0u8; 2048];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .expect("echo reply timed out")
            .expect("recv reply");
        let (_, src, body) = socks5::parse_udp_request(&buf[..n]).expect("reply header");
        assert_eq!(body, payload);
        seen.push(src.port);
    }
    assert_eq!(
        seen,
        vec![echo_a.port(), echo_b.port()],
        "each reply names the destination it came from"
    );

    drop(stream);
    handle.abort();
}

#[test]
fn v4_mapped_reply_addresses_are_unmapped() {
    let mapped: SocketAddr = "[::ffff:127.0.0.1]:53".parse().expect("mapped addr");
    let unmapped = super::unmap_v6(mapped);
    assert_eq!(unmapped, "127.0.0.1:53".parse::<SocketAddr>().unwrap());
    // A genuine v6 address is untouched.
    let v6: SocketAddr = "[2001:db8::1]:53".parse().expect("v6 addr");
    assert_eq!(super::unmap_v6(v6), v6);
    // v4 passes through.
    let v4: SocketAddr = "127.0.0.1:9".parse().expect("v4 addr");
    assert_eq!(super::unmap_v6(v4), v4);
}

/// Every mapped kind, including the ones whose verdict is a judgement call:
/// `0x02` is reserved for a policy refusal, so a reset or a local socket
/// problem must NOT claim it.
#[test]
fn reply_code_maps_io_kinds() {
    use crate::error::NativeError;
    use socks5::ReplyCode;
    use std::io::ErrorKind;

    for (kind, want) in [
        (ErrorKind::ConnectionRefused, ReplyCode::ConnectionRefused),
        (ErrorKind::ConnectionReset, ReplyCode::ConnectionRefused),
        (ErrorKind::PermissionDenied, ReplyCode::ConnectionNotAllowed),
        (ErrorKind::NetworkUnreachable, ReplyCode::NetworkUnreachable),
        (ErrorKind::HostUnreachable, ReplyCode::HostUnreachable),
        (ErrorKind::TimedOut, ReplyCode::HostUnreachable),
        (ErrorKind::AddrNotAvailable, ReplyCode::GeneralFailure),
        (ErrorKind::NotConnected, ReplyCode::GeneralFailure),
        (ErrorKind::Other, ReplyCode::GeneralFailure),
    ] {
        let error = NativeError::Io(std::io::Error::from(kind));
        assert_eq!(super::reply_for(&error), want, "{kind:?}");
    }

    let dial = NativeError::Dial("boom".into());
    assert_eq!(super::reply_for(&dial), ReplyCode::HostUnreachable);
    let timeout = NativeError::Timeout {
        step: "direct connect",
        limit: Duration::from_secs(1),
    };
    assert_eq!(super::reply_for(&timeout), ReplyCode::HostUnreachable);
    let unsupported = NativeError::NotImplemented {
        feature: "socks5 udp".into(),
    };
    assert_eq!(
        super::reply_for(&unsupported),
        ReplyCode::CommandNotSupported
    );
}

#[allow(clippy::large_futures, reason = "test drives the whole dial future")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_dial_disables_nagle() {
    use std::any::Any;
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind listener");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let _ = listener.accept().await;
    });
    let target = TargetAddr::new(Host::new("127.0.0.1"), addr.port());
    let pool = crate::mux_pool::MuxPool::new();
    let policy = crate::mux_pool::MuxPolicy::default();
    let stream = super::outbound::dial(&OutboundKind::Direct, &target, &pool, &policy)
        .await
        .expect("dial direct");
    let any = &*stream as &dyn Any;
    let tcp = any
        .downcast_ref::<TcpStream>()
        .expect("direct dial returns a TcpStream");
    assert!(tcp.nodelay().expect("nodelay getter"), "TCP_NODELAY set");
    server.abort();
}

/// A TCP server that answers every connection with `reply`, whatever it was
/// sent: the asymmetric counterpart to [`spawn_echo`], so a relayed leg has
/// `up != down` and a swapped direction cannot pass as correct.
async fn spawn_amplifier(reply: &'static [u8]) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind amplifier listener");
    let addr = listener.local_addr().expect("amplifier addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                if sock.read(&mut buf).await.is_ok() {
                    let _ = sock.write_all(reply).await;
                    let _ = sock.flush().await;
                }
                // Stay open until the client hangs up, so the test can read
                // the live counters while the leg is still running.
                let _ = sock.read(&mut buf).await;
            });
        }
    });
    addr
}

/// Telemetry: a relayed leg emits exactly one open/close trace pair, its close
/// row carries this leg's own per-direction totals, and the shared traffic
/// counters see those bytes AS THEY FLOW (not once the leg ends).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relayed_leg_emits_trace_events_and_traffic() {
    use super::TraceCtx;
    use crate::telemetry::{NativeEvent, Telemetry, TraceEvent, TraceKind, TraceSecurity};

    /// Longer than the request, so up and down can never be confused.
    const REPLY: &[u8] = b"asymmetric-reply-from-the-destination";

    let dest = spawn_amplifier(REPLY).await;
    let (telemetry, mut events) = Telemetry::new(64);

    let mut config = Socks5InboundConfig::new(
        "127.0.0.1:0".parse().expect("listen addr"),
        engine(Vec::new(), route_default("direct")),
        vec![Outbound {
            tag: "direct".to_owned(),
            kind: OutboundKind::Direct,
        }],
    );
    config.trace = Some(TraceCtx {
        telemetry: telemetry.clone(),
        kind: TraceKind::Tcp,
        protocol: "direct".into(),
        transport: "-".into(),
        security: TraceSecurity::Plain,
    });
    let (addr, handle) = spawn_inbound(config).await;

    let target = TargetAddr::new(Host::new("127.0.0.1"), dest.port());
    let ClientResult::Connected { code, mut stream } = client_connect(addr, None, &target).await
    else {
        panic!("connect refused");
    };
    assert_eq!(code, 0x00, "socks connect succeeds");
    let payload = b"up";
    stream.write_all(payload).await.expect("write payload");
    let mut back = vec![0u8; REPLY.len()];
    stream.read_exact(&mut back).await.expect("read reply");
    assert_eq!(back, REPLY, "destination answered");

    let opened = match events.recv().await.expect("event") {
        NativeEvent::Trace(TraceEvent::Opened(o)) => {
            assert_eq!(o.kind, TraceKind::Tcp);
            assert_eq!(&o.protocol[..], "direct");
            assert!(o.dest.contains(&dest.port().to_string()));
            o.conn_id
        }
        other => panic!("unexpected event before opened: {other:?}"),
    };

    // The leg is STILL OPEN: the shared counters must already hold both
    // directions. The old trailing `add_traffic` reported nothing until close,
    // so a long-running transfer looked idle for its whole lifetime.
    let live = telemetry.drain_traffic();
    assert_eq!(
        live,
        (payload.len() as u64, REPLY.len() as u64),
        "shared counters see both directions mid-leg"
    );

    drop(stream);
    match tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .expect("closed row within 5s")
        .expect("event")
    {
        NativeEvent::Trace(TraceEvent::Closed(c)) => {
            assert_eq!(c.conn_id, opened);
            assert!(c.error.is_none(), "relay succeeded: {:?}", c.error);
            assert_eq!(
                (c.up_bytes, c.down_bytes),
                (payload.len() as u64, REPLY.len() as u64),
                "the close row reports this leg's own asymmetric totals"
            );
        }
        other => panic!("unexpected event before closed: {other:?}"),
    }

    // Exactly one pair per leg: the drop guard must not double-emit.
    let extra = tokio::time::timeout(Duration::from_millis(200), events.recv()).await;
    assert!(extra.is_err(), "channel is empty after the pair: {extra:?}");
    // And the close row must not re-add the leg totals to the shared counters.
    assert_eq!(
        telemetry.drain_traffic(),
        (0, 0),
        "no second accounting of the same bytes"
    );

    handle.abort();
}

/// A leg cancelled by shutdown still reports its close row: an unmatched
/// `Opened` would sit in the TUI's connection table forever.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_during_a_live_leg_emits_closed() {
    use super::TraceCtx;
    use crate::telemetry::{NativeEvent, Telemetry, TraceEvent, TraceKind, TraceSecurity};

    let echo = spawn_echo().await;
    let (telemetry, mut events) = Telemetry::new(64);
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let mut config = Socks5InboundConfig::new(
        "127.0.0.1:0".parse().expect("listen addr"),
        engine(Vec::new(), route_default("direct")),
        vec![Outbound {
            tag: "direct".to_owned(),
            kind: OutboundKind::Direct,
        }],
    );
    config.trace = Some(TraceCtx {
        telemetry: telemetry.clone(),
        kind: TraceKind::Tcp,
        protocol: "direct".into(),
        transport: "-".into(),
        security: TraceSecurity::Plain,
    });
    config.shutdown = Some(shutdown_rx);
    let (addr, handle) = spawn_inbound(config).await;

    let target = TargetAddr::new(Host::new("127.0.0.1"), echo.port());
    let ClientResult::Connected { code, mut stream } = client_connect(addr, None, &target).await
    else {
        panic!("connect refused");
    };
    assert_eq!(code, 0x00, "socks connect succeeds");
    stream.write_all(b"live").await.expect("write payload");
    let mut back = [0u8; 4];
    stream.read_exact(&mut back).await.expect("read echo");

    let opened = match events.recv().await.expect("event") {
        NativeEvent::Trace(TraceEvent::Opened(o)) => o.conn_id,
        other => panic!("unexpected event before opened: {other:?}"),
    };

    // Both ends are still connected, so the relay is parked mid-leg: only the
    // shutdown signal ends it, by DROPPING the relay future.
    shutdown_tx.send(true).expect("shutdown");
    match tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .expect("closed row within 5s")
        .expect("event")
    {
        NativeEvent::Trace(TraceEvent::Closed(c)) => {
            assert_eq!(c.conn_id, opened);
            assert_eq!(
                c.error.as_deref(),
                Some("cancelled"),
                "the row says why the leg ended"
            );
            assert_eq!(
                (c.up_bytes, c.down_bytes),
                (4, 4),
                "a cancelled leg still reports the bytes it moved"
            );
        }
        other => panic!("expected the cancelled leg's Closed row: {other:?}"),
    }

    handle.abort();
}

/// Shutdown must end LIVE UDP associations. The association outlives its
/// accept-loop future (`run_udp_associate` spawns the relay and returns), so
/// without a shutdown arm of its own it kept forwarding datagrams through the
/// previous profile's outbound after a disconnect.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_ends_a_live_udp_association() {
    let echo = spawn_udp_echo().await;
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let mut config = Socks5InboundConfig::new(
        "127.0.0.1:0".parse().expect("listen addr"),
        engine(Vec::new(), route_default("direct")),
        vec![Outbound {
            tag: "direct".to_owned(),
            kind: OutboundKind::Direct,
        }],
    );
    config.shutdown = Some(shutdown_rx);
    let (addr, handle) = spawn_inbound(config).await;
    let (control, reply) = udp_associate(addr).await;

    // Pin the association with a real round-trip.
    let target = TargetAddr::new(Host::new("127.0.0.1"), echo.port());
    let sock = UdpSocket::bind("127.0.0.1:0").await.expect("client udp");
    sock.send_to(&udp_datagram(&target, 0, b"ping udp"), reply)
        .await
        .expect("send datagram");
    let mut buf = vec![0u8; 2048];
    let (n, _from) = tokio::time::timeout(Duration::from_secs(5), sock.recv_from(&mut buf))
        .await
        .expect("echo reply timed out")
        .expect("recv reply");
    assert!(n > 0, "the association is live");

    // The control connection stays OPEN: only shutdown may end this.
    shutdown_tx.send(true).expect("shutdown");
    assert!(
        wait_for_port_release(reply).await,
        "shutdown must release the association's client-facing socket"
    );

    drop(control);
    handle.abort();
}

/// A leg refused before the relay is a counted failure, not silent traffic.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_blocked_connect_emits_a_failure_trace_and_no_traffic() {
    use crate::telemetry::{
        NativeEvent, Telemetry, TraceEvent, TraceFailReason, TraceKind, TraceSecurity,
    };

    let (telemetry, mut events) = Telemetry::new(64);
    let mut config = Socks5InboundConfig::new(
        "127.0.0.1:0".parse().expect("listen addr"),
        engine(Vec::new(), route_default("block")),
        vec![Outbound {
            tag: "block".into(),
            kind: OutboundKind::Block,
        }],
    );
    config.trace = Some(super::TraceCtx {
        telemetry: telemetry.clone(),
        kind: TraceKind::Tcp,
        protocol: "vless".into(),
        transport: "tcp".into(),
        security: TraceSecurity::Plain,
    });
    let (addr, handle) = spawn_inbound(config).await;

    let target = TargetAddr::new(Host::Domain("blocked.example".into()), 443);
    let ClientResult::Connected { code, .. } = client_connect(addr, None, &target).await else {
        panic!("expected a reply");
    };
    assert_eq!(code, 0x02, "ConnectionNotAllowed");

    let failed = loop {
        match events.recv().await.expect("event") {
            NativeEvent::Trace(TraceEvent::Failed(failed)) => break failed,
            NativeEvent::Trace(_) | NativeEvent::Log { .. } | NativeEvent::Traffic { .. } => {}
        }
    };
    assert_eq!(failed.reason, TraceFailReason::Blocked);
    assert_eq!(failed.host, "blocked.example");

    let snap = telemetry.snapshot();
    assert_eq!(snap.failed, 1);
    assert_eq!(
        snap.hosts.iter().map(|h| h.up + h.down).sum::<u64>(),
        0,
        "a refusal carries no bytes"
    );
    let row = snap
        .hosts
        .iter()
        .find(|h| h.host == "blocked.example")
        .expect("the blocked host keeps its row");
    assert_eq!(
        row.outbound.as_deref(),
        Some("block"),
        "the marker names the outbound the route chose"
    );

    handle.abort();
}

/// UDP bytes are attributed to the destination host, one conn per association.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_datagrams_are_accounted_per_host_and_one_conn_per_association() {
    use crate::telemetry::{Telemetry, TraceKind, TraceSecurity};

    let echo_a = spawn_udp_echo().await;
    let echo_b = spawn_udp_echo().await;
    let (telemetry, _events) = Telemetry::new(64);
    let mut config = Socks5InboundConfig::new(
        "127.0.0.1:0".parse().expect("listen addr"),
        engine(Vec::new(), route_default("direct")),
        vec![Outbound {
            tag: "direct".into(),
            kind: OutboundKind::Direct,
        }],
    );
    config.trace = Some(super::TraceCtx {
        telemetry: telemetry.clone(),
        kind: TraceKind::UdpAssoc,
        protocol: "vless".into(),
        transport: "tcp".into(),
        security: TraceSecurity::Plain,
    });
    let (addr, handle) = spawn_inbound(config).await;
    let (stream, reply) = udp_associate(addr).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client udp");

    for (echo, payload) in [(echo_a, b"to-a".as_slice()), (echo_b, b"to-b".as_slice())] {
        let target = TargetAddr::new(Host::new("127.0.0.1"), echo.port());
        client
            .send_to(&udp_datagram(&target, 0, payload), reply)
            .await
            .expect("send datagram");
        let mut buf = vec![0u8; 2048];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .expect("echo reply timed out")
            .expect("recv reply");
        assert!(socks5::parse_udp_request(&buf[..n]).is_ok());
    }

    // The reply accounting runs after `send_to` on the relay task, so the
    // down count can land a moment after the client observes the datagram.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let row = loop {
        let snap = telemetry.snapshot();
        if let Some(row) = snap.hosts.iter().find(|h| h.host == "127.0.0.1")
            && row.down > 0
        {
            break row.clone();
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "UDP accounting never appeared: {snap:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert_eq!(row.conns, 1, "one association, two ports: one conn");
    assert_eq!(
        row.outbound.as_deref(),
        Some("direct"),
        "the association carries the route's outbound tag"
    );
    assert_eq!(row.up, 8, "both client payloads counted");
    assert!(row.down > 0, "reply bytes counted");
    drop(stream);
    handle.abort();
}

/// D4: a relayed association writes its OWN activity row — `Opened` naming
/// the first destination, `Closed` carrying the association's byte totals —
/// so the activity pane no longer shows TCP legs only. The row is emitted by
/// the association, not by the per-host Sniffer accounting beside it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_udp_association_writes_one_activity_row_with_its_totals() {
    use crate::telemetry::{NativeEvent, Telemetry, TraceEvent, TraceKind, TraceSecurity};

    let echo = spawn_udp_echo().await;
    let (telemetry, mut events) = Telemetry::new(64);
    let mut config = Socks5InboundConfig::new(
        "127.0.0.1:0".parse().expect("listen addr"),
        engine(Vec::new(), route_default("direct")),
        vec![Outbound {
            tag: "direct".into(),
            kind: OutboundKind::Direct,
        }],
    );
    config.trace = Some(super::TraceCtx {
        telemetry: telemetry.clone(),
        kind: TraceKind::Tcp,
        protocol: "vless".into(),
        transport: "tcp".into(),
        security: TraceSecurity::Plain,
    });
    let (addr, handle) = spawn_inbound(config).await;
    let (stream, reply) = udp_associate(addr).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client udp");
    let target = TargetAddr::new(Host::new("127.0.0.1"), echo.port());
    let payload = b"row-bytes";
    client
        .send_to(&udp_datagram(&target, 0, payload), reply)
        .await
        .expect("send datagram");
    let mut buf = vec![0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
        .await
        .expect("echo reply timed out")
        .expect("recv reply");
    assert!(socks5::parse_udp_request(&buf[..n]).is_ok());
    // Control EOF ends the association; its row closes then.
    drop(stream);

    let opened = loop {
        match tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .expect("association row never opened")
            .expect("event")
        {
            NativeEvent::Trace(TraceEvent::Opened(opened)) => break opened,
            NativeEvent::Trace(_) | NativeEvent::Log { .. } | NativeEvent::Traffic { .. } => {}
        }
    };
    assert_eq!(opened.kind, TraceKind::UdpAssoc);
    assert_eq!(opened.dest.as_ref(), format!("127.0.0.1:{}", echo.port()));

    let closed = loop {
        match tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .expect("association row never closed")
            .expect("event")
        {
            NativeEvent::Trace(TraceEvent::Closed(closed)) => break closed,
            NativeEvent::Trace(_) | NativeEvent::Log { .. } | NativeEvent::Traffic { .. } => {}
        }
    };
    assert_eq!(closed.conn_id, opened.conn_id);
    assert_eq!(
        closed.up_bytes,
        u64::try_from(payload.len()).expect("len"),
        "uplink is the client payload"
    );
    assert!(
        closed.down_bytes > 0 && closed.down_bytes == closed.up_bytes,
        "the echo returns one datagram of the same size: {closed:?}"
    );
    assert!(closed.error.is_none());
    handle.abort();
}

// ── Pooled carriers through the real inbound (spec A1/A10, hermetic) ─────────
// A fake carrier whose peer only drains frames stands in for the proxy
// server: the pool is seeded with it, so a successful SOCKS CONNECT proves the
// leg reused that carrier rather than dialing the (unreachable) server.
mod pooled_carrier {
    use std::sync::Arc;

    use leas_proto::proto_spec::endpoint::EndpointEssentials;
    use leas_proto::proto_spec::{ProtocolConfig, ProtocolKind, VlessConfig, VlessMux};
    use tokio::io::{AsyncReadExt, duplex};

    use super::*;
    use crate::inbound::outbound::ProxyOutbound;
    use crate::mux_pool::{MuxKey, MuxPolicy, MuxPool};
    use crate::protocol::MuxTunnel;
    use crate::protocol::vless::MuxClient;
    use crate::{BoxStream, NativeConnectParams};

    fn vless(mux: Option<VlessMux>) -> ProtocolConfig {
        let mut cfg: VlessConfig = serde_json::from_value(serde_json::json!({
            "uuid": "11111111-2222-3333-4444-555555555555",
            "transport": { "type": "tcp" }
        }))
        .expect("vless config");
        cfg.mux = mux;
        ProtocolConfig::Vless(cfg)
    }

    /// A tunnel whose peer drains frames: enough for `open_session`, which
    /// returns once the `New` frame is queued.
    fn draining_tunnel() -> MuxTunnel {
        let (client, mut peer) = duplex(64 * 1024);
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while peer.read(&mut buf).await.unwrap_or(0) > 0 {}
        });
        MuxTunnel::Vless(Arc::new(MuxClient::new(Box::new(client) as BoxStream)))
    }

    async fn run(
        mux: Option<VlessMux>,
        policy: MuxPolicy,
        connects: usize,
    ) -> (Vec<u8>, (usize, usize)) {
        let protocol = vless(mux);
        let proxy = ProxyOutbound {
            protocol: protocol.clone(),
            kind: ProtocolKind::Vless,
            // Unreachable on purpose: a leg that dials instead of reusing the
            // seeded carrier fails here.
            server: EndpointEssentials::new("127.0.0.1", 1),
            resolved_ip: None,
        };
        let engine = engine(Vec::new(), route_default("proxy"));
        let mut config = Socks5InboundConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            engine,
            vec![Outbound {
                tag: "proxy".to_owned(),
                kind: OutboundKind::Proxy(Box::new(proxy.clone())),
            }],
        );
        config.udp = false;
        config.mux_policy = policy.clone();

        let target = TargetAddr::new(Host::Domain("target.example".into()), 443);
        let params: NativeConnectParams = crate::inbound::outbound::proxy_params(&proxy, &target);
        let key = MuxKey::of(&params, &policy);
        config
            .mux_pool
            .seed_tunnel_for_test(key.clone(), draining_tunnel());
        let pool: Arc<MuxPool> = Arc::clone(&config.mux_pool);

        let (addr, handle) = spawn_inbound(config).await;
        let mut codes = Vec::new();
        let mut streams = Vec::new();
        for _ in 0..connects {
            match client_connect(addr, None, &target).await {
                ClientResult::Connected { code, stream } => {
                    codes.push(code);
                    streams.push(stream);
                }
                ClientResult::AuthRejected => codes.push(0xFF),
            }
        }
        let stats = pool.stats_for_test(&key);
        drop(streams);
        handle.abort();
        (codes, stats)
    }

    #[tokio::test]
    async fn pooled_socks_connects_reuse_one_carrier() {
        let (codes, (carriers, live)) =
            run(Some(VlessMux::Limited(8)), MuxPolicy::production(), 2).await;
        assert_eq!(
            codes,
            vec![0, 0],
            "both CONNECTs succeeded on the seeded carrier"
        );
        assert_eq!(carriers, 1, "one carrier for two legs");
        // Deterministic: `dial` increments the carrier's live count before the
        // SOCKS reply is written, and the test holds both client streams open.
        assert_eq!(live, 2, "both sessions counted on it");
    }

    #[tokio::test]
    async fn default_on_applies_only_when_the_row_says_nothing() {
        // Row with no mux key + production policy → pooled (seeded carrier).
        let (codes, (carriers, _)) = run(None, MuxPolicy::production(), 1).await;
        assert_eq!(codes, vec![0]);
        assert_eq!(carriers, 1);
    }

    #[tokio::test]
    async fn explicit_row_off_and_policy_off_dial_per_connection() {
        // Row `mux=false`: the pool is never asked; the unreachable server
        // fails the leg (no seeded carrier is used).
        let (codes, (carriers, _)) =
            run(Some(VlessMux::Limited(0)), MuxPolicy::production(), 1).await;
        assert_ne!(codes, vec![0], "explicit off must dial, not reuse");
        assert_eq!(carriers, 1, "the seeded carrier was not consumed");

        let (codes, _) = run(None, MuxPolicy::default(), 1).await;
        assert_ne!(codes, vec![0], "policy off must dial, not reuse");
    }
}

/// The admission gate bounds how many tunnels a session can have open, and a
/// refusal must be an immediate close rather than a parked connection: a
/// stalled peer holds a socket, both relay buffers and a proxy sub-stream
/// (issue 001/002).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admission_gate_refuses_past_the_cap() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let engine = engine(Vec::new(), route_default("direct"));
    let outbounds = vec![Outbound {
        tag: "direct".into(),
        kind: OutboundKind::Direct,
    }];
    let config = Socks5InboundConfig::new(
        "127.0.0.1:0".parse().expect("listen addr"),
        engine,
        outbounds,
    )
    .with_admission(crate::inbound::Admission::new(1));
    let (addr, handle) = spawn_inbound(config).await;

    // Hold the only permit with an idle connection.
    let first = TcpStream::connect(addr).await.expect("first connect");
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;

    // The second connection must be closed, not queued behind the gate.
    let mut second = TcpStream::connect(addr).await.expect("second connect");
    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(std::time::Duration::from_secs(2), second.read(&mut byte))
        .await
        .expect("a refused connection must close, not park");
    assert_eq!(read.expect("read refused"), 0, "refusal is an EOF");

    // Releasing the first admits the next client again (greeting answered).
    drop(first);
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    let mut third = TcpStream::connect(addr).await.expect("third connect");
    third
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .expect("greeting");
    let mut greet = [0u8; 2];
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        third.read_exact(&mut greet),
    )
    .await
    .expect("the freed permit admits the next client")
    .expect("greeting reply");
    assert_eq!(greet, [0x05, 0x00]);

    handle.abort();
}

/// The mixed listener's SOCKS and HTTP faces share ONE gate: a SOCKS client
/// holding the only permit must keep an HTTP CONNECT out (issue 001's cap is
/// per session, not per protocol).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mixed_listener_shares_one_admission_gate() {
    use tokio::io::AsyncReadExt;

    let engine = engine(Vec::new(), route_default("direct"));
    let outbounds = vec![Outbound {
        tag: "direct".into(),
        kind: OutboundKind::Direct,
    }];
    let admission = crate::inbound::Admission::new(1);
    let socks = Socks5InboundConfig::new(
        "127.0.0.1:0".parse().expect("listen addr"),
        engine.clone(),
        outbounds.clone(),
    )
    .with_admission(admission.clone());
    let http = HttpInboundConfig::new(
        "127.0.0.1:0".parse().expect("listen addr"),
        engine,
        outbounds,
    )
    .with_admission(admission);
    let (addr, handle) = spawn_mixed(socks, http).await;

    // SOCKS face takes the only permit and keeps it (no greeting sent).
    let socks_conn = TcpStream::connect(addr).await.expect("socks connect");
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;

    // HTTP face on the same socket must be refused immediately.
    let mut http_conn = TcpStream::connect(addr).await.expect("http connect");
    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(std::time::Duration::from_secs(2), http_conn.read(&mut byte))
        .await
        .expect("a refused connection must close, not park");
    assert_eq!(read.expect("read refused"), 0, "refusal is an EOF");

    drop(socks_conn);
    handle.abort();
}

/// A carrier that reports no per-packet address (`VMess`, VLESS raw) still gets
/// a reply for an IP or domain session target; the requested target is written
/// verbatim, never resolved on the host (issues 081/082).
#[test]
fn addressless_reply_uses_the_requested_target() {
    let names = ReverseNames::default();
    let mut packet = Vec::new();
    let target = TargetAddr::new(Host::Ip("1.2.3.4".parse().expect("ip")), 53);
    assert_eq!(
        udp_reply_for(None, &target, b"xy", &mut packet, &names),
        "1.2.3.4"
    );
    assert_eq!(
        packet,
        vec![0, 0, 0, 1, 1, 2, 3, 4, 0, 53, b'x', b'y'],
        "ATYP=IPv4, the requested address/port, then the payload"
    );

    let mut packet = Vec::new();
    let target = TargetAddr::new(Host::Domain("example.com".into()), 53);
    assert_eq!(
        udp_reply_for(None, &target, b"z", &mut packet, &names),
        "example.com"
    );
    assert_eq!(&packet[..4], &[0, 0, 0, 3], "ATYP=domain");
    assert_eq!(packet[4], 11);
    assert_eq!(&packet[5..16], b"example.com");
    assert_eq!(&packet[16..18], &53u16.to_be_bytes());
    assert_eq!(packet[18], b'z');
}

// *****************************************************************************
// Issues 100/101/102/131/016 regressions
// *****************************************************************************

/// A `ClientHello` split across two socket reads is sniffed whole: the prefix
/// read accumulates and re-probes (issue 100), and the value the tunnel keeps
/// is exactly the bytes that arrived, not the pooled buffer's capacity
/// (issue 101).
#[tokio::test]
async fn sniff_prefix_accumulates_a_split_client_hello() {
    const TLS_HELLO: &[u8] =
        include_bytes!("../../../leas-route/tests/fixtures/tls_hello_chrome.bin");
    let (mut client, mut server) = tokio::io::duplex(64 * 1024);
    // Split after the record header, mid-handshake: the one read that used to
    // happen could only ever see one of the two writes.
    let split = 40;
    tokio::spawn(async move {
        client
            .write_all(&TLS_HELLO[..split])
            .await
            .expect("first segment");
        tokio::time::sleep(Duration::from_millis(5)).await;
        client
            .write_all(&TLS_HELLO[split..])
            .await
            .expect("second segment");
    });
    let prefix = super::read_sniff_prefix(&mut server)
        .await
        .expect("the split hello is accumulated");
    assert_eq!(
        prefix.len(),
        TLS_HELLO.len(),
        "the retained prefix is exactly the bytes read"
    );
    let sniffed = leas_route::sniff::probe(&prefix).expect("the split hello sniffs");
    assert_eq!(sniffed.sni_as_str(), "example.com");
}

/// A first-contact burst reserves the name once; a different name is
/// unaffected, and the answer releases the reservation (issue 102).
#[tokio::test]
async fn a_name_in_flight_owns_one_lookup() {
    let cache = super::DnsCache::default();
    assert!(super::mark_pending(&cache, "burst.example", 443));
    assert!(
        !super::mark_pending(&cache, "burst.example", 443),
        "the burst's second datagram joins the running lookup"
    );
    assert!(matches!(
        super::lookup_domain(&cache, "burst.example", 443),
        super::DomainLookup::Pending
    ));
    assert!(
        super::resolve_domain(&cache, "burst.example", 443)
            .await
            .is_none(),
        "a datagram that joins a reservation must not start a lookup"
    );
    assert!(
        super::mark_pending(&cache, "other.example", 443),
        "a different name still reserves — the cap is per name"
    );
    super::store_domain(
        &cache,
        "burst.example",
        443,
        vec![SocketAddr::from(([127, 0, 0, 1], 443))],
    );
    assert!(matches!(
        super::lookup_domain(&cache, "burst.example", 443),
        super::DomainLookup::Hit(_)
    ));
    assert!(
        super::mark_pending(&cache, "burst.example", 443),
        "the answer released the reservation"
    );
}

/// Only ICMP-shaped `recv_from` errors belong to one datagram; every other
/// kind still ends the association (issue 131).
#[test]
fn transient_udp_recv_error_classification() {
    use std::io::ErrorKind;
    for kind in [ErrorKind::ConnectionReset, ErrorKind::ConnectionRefused] {
        assert!(
            super::transient_udp_recv_error(kind),
            "{kind:?} is transient"
        );
    }
    for kind in [
        ErrorKind::NotConnected,
        ErrorKind::AddrNotAvailable,
        ErrorKind::PermissionDenied,
        ErrorKind::Other,
    ] {
        assert!(!super::transient_udp_recv_error(kind), "{kind:?} is fatal");
    }
}

/// Every transient upstream error drops just that datagram; a run of them
/// never ends the association (issue 131), and the next real reply flows.
#[tokio::test]
async fn a_transient_upstream_recv_error_drops_only_that_datagram() {
    use std::io::ErrorKind;

    use crate::telemetry::{TraceKind, TraceSecurity};

    let (telemetry, _events) = crate::telemetry::Telemetry::new(64);
    let mut relay = test_relay_with(Some(super::TraceCtx {
        telemetry: telemetry.clone(),
        kind: TraceKind::UdpAssoc,
        protocol: "vless".into(),
        transport: "tcp".into(),
        security: TraceSecurity::Plain,
    }))
    .await;
    relay.source = Some("127.0.0.1:9".parse().expect("source"));

    // A QUIC/DNS retry pattern can reset a dozen datagrams with no reply in
    // between; none of them may end the association.
    for attempt in 0..12 {
        let kind = if attempt % 2 == 0 {
            ErrorKind::ConnectionReset
        } else {
            ErrorKind::ConnectionRefused
        };
        assert!(
            relay
                .reply_to_client(Err(std::io::Error::from(kind)), attempt % 2 == 0)
                .await,
            "transient error {attempt} drops the datagram, not the association"
        );
    }
    assert_eq!(
        telemetry.snapshot().dropped_datagrams,
        12,
        "every dropped datagram is accounted"
    );
    assert!(
        !relay
            .reply_to_client(Err(std::io::Error::from(ErrorKind::NotConnected)), true)
            .await,
        "a dead socket still ends it"
    );

    // A real reply still flows after the reset run.
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client");
    relay.source = Some(client.local_addr().expect("client addr"));
    assert!(
        relay
            .reply_to_client(Ok((0, "127.0.0.1:53".parse().expect("src"))), true)
            .await,
        "the association is alive"
    );
    let mut buf = [0u8; 64];
    tokio::time::timeout(Duration::from_secs(1), client.recv_from(&mut buf))
        .await
        .expect("the reply reaches the client")
        .expect("recv reply");
}

/// A minimal relay for the error-policy tests: no row, no sockets beyond the
/// client-facing one the reply path writes to.
async fn test_relay_with(trace: Option<super::TraceCtx>) -> super::UdpRelay {
    let client_udp = UdpSocket::bind("127.0.0.1:0").await.expect("client udp");
    super::UdpRelay {
        config: Arc::new(Socks5InboundConfig {
            trace,
            ..Socks5InboundConfig::new(
                "127.0.0.1:0".parse().expect("listen addr"),
                engine(Vec::new(), route_default("direct")),
                vec![Outbound {
                    tag: "direct".into(),
                    kind: OutboundKind::Direct,
                }],
            )
        }),
        peer: "127.0.0.1:1".parse().expect("peer"),
        source: None,
        client_udp: Arc::new(client_udp),
        out_v4: None,
        out_v6: None,
        out4_buf: Vec::new(),
        out6_buf: Vec::new(),
        dns_cache: Arc::new(super::DnsCache::default()),
        names: Arc::new(ReverseNames::default()),
        resolving: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        reply_buf: Vec::new(),
        proxy: None,
        proxy_retry_at: None,
        bind_retry_at: None,
        hijack_warned: false,
        seen: smallvec::SmallVec::new(),
        row: None,
        route_cache: std::collections::HashMap::new(),
        quic_sniffers: std::collections::HashMap::new(),
    }
}

/// A cache-hit datagram performs NO DNS lookup: the engine's `IfNonMatch`
/// answer rides in the route cache, so the direct leg never re-resolves the
/// name (issue 016). Without the pinned answer the second datagram's lookup
/// misses (the name is `.invalid`) and no reply arrives.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cache_hit_datagram_performs_no_dns_lookup() {
    use std::sync::atomic::Ordering;

    use leas_route::RouteError;
    use leas_route::resolve::DnsSink;

    struct Fixed(Vec<IpAddr>);
    impl DnsSink for Fixed {
        fn lookup_ip<'a>(
            &self,
            _host: &'a str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Vec<IpAddr>, RouteError>> + Send + 'a>,
        > {
            let ips = self.0.clone();
            Box::pin(async move { Ok(ips) })
        }
    }

    let echo = spawn_udp_echo().await;
    let engine = Arc::new(
        Engine::build(RuleSet {
            rules: Vec::new(),
            default: route_default("direct"),
            resolve_strategy: ResolveStrategy::IfNonMatch,
            probes: Vec::new(),
        })
        .expect("engine builds")
        .with_resolver(Arc::new(Fixed(vec![IpAddr::V4(
            std::net::Ipv4Addr::LOCALHOST,
        )]))),
    );
    let config = Socks5InboundConfig::new(
        "127.0.0.1:0".parse().expect("listen addr"),
        engine,
        vec![Outbound {
            tag: "direct".into(),
            kind: OutboundKind::Direct,
        }],
    );
    super::DNS_LOOKUPS.store(0, Ordering::Relaxed);
    let (addr, handle) = spawn_inbound(config).await;
    let (stream, reply) = udp_associate(addr).await;
    let sock = UdpSocket::bind("127.0.0.1:0").await.expect("client udp");
    let target = TargetAddr::new(Host::Domain("route-cache.invalid".into()), echo.port());

    for attempt in 0..2 {
        sock.send_to(&udp_datagram(&target, 0, b"pin"), reply)
            .await
            .expect("send datagram");
        let mut buf = vec![0u8; 2048];
        let (n, _from) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
            .await
            .unwrap_or_else(|_| panic!("datagram {attempt} got no reply"))
            .expect("recv reply");
        let payload = socks5::parse_udp_request(&buf[..n])
            .expect("reply header")
            .2;
        assert_eq!(payload, b"pin");
    }

    assert_eq!(
        super::DNS_LOOKUPS.load(Ordering::Relaxed),
        0,
        "the engine's answer is reused, so no second DNS lookup happens"
    );
    drop(stream);
    handle.abort();
}

/// A sniffing rule set has no route-cache entry to clear, so the engine's
/// cached answer must be forgotten and the dead edge retired: the next
/// datagram is delivered through the live answer beside it, without waiting
/// out the cache TTL (issue 016 residual).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sniffing_flow_recovers_from_a_dead_engine_answer() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use leas_route::RouteError;
    use leas_route::resolve::DnsSink;

    struct Fixed {
        ips: Vec<IpAddr>,
        calls: Arc<AtomicUsize>,
    }
    impl DnsSink for Fixed {
        fn lookup_ip<'a>(
            &self,
            _host: &'a str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Vec<IpAddr>, RouteError>> + Send + 'a>,
        > {
            self.calls.fetch_add(1, Ordering::Relaxed);
            let ips = self.ips.clone();
            Box::pin(async move { Ok(ips) })
        }
    }

    let echo = spawn_udp_echo().await;
    let calls = Arc::new(AtomicUsize::new(0));
    // The engine's resolver repeats the same order: a dead first answer (an
    // un-SO_BROADCAST send to the broadcast address fails synchronously) and
    // the live echo behind it.
    let engine = Arc::new(
        Engine::build(RuleSet {
            rules: vec![block_domain("never-matches.example")],
            default: route_default("direct"),
            resolve_strategy: ResolveStrategy::IfNonMatch,
            probes: Vec::new(),
        })
        .expect("engine builds")
        .with_resolver(Arc::new(Fixed {
            ips: vec![
                IpAddr::V4(std::net::Ipv4Addr::BROADCAST),
                IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            ],
            calls: Arc::clone(&calls),
        })),
    );
    assert!(
        engine.needs_sniff(),
        "the domain rule makes the flow sniffing"
    );
    let config = Socks5InboundConfig::new(
        "127.0.0.1:0".parse().expect("listen addr"),
        engine,
        vec![Outbound {
            tag: "direct".into(),
            kind: OutboundKind::Direct,
        }],
    );
    let (addr, handle) = spawn_inbound(config).await;
    let (stream, reply) = udp_associate(addr).await;
    let sock = UdpSocket::bind("127.0.0.1:0").await.expect("client udp");
    let target = TargetAddr::new(Host::Domain("sniff-pin.invalid".into()), echo.port());

    // Datagram 1 pins the dead first answer and fails on it.
    sock.send_to(&udp_datagram(&target, 0, b"one"), reply)
        .await
        .expect("send first datagram");
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Datagram 2 must use the live second answer.
    sock.send_to(&udp_datagram(&target, 0, b"two"), reply)
        .await
        .expect("send second datagram");
    let mut buf = vec![0u8; 2048];
    let (n, _from) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
        .await
        .expect("the live answer must carry the second datagram")
        .expect("recv reply");
    assert_eq!(
        socks5::parse_udp_request(&buf[..n])
            .expect("reply header")
            .2,
        b"two"
    );
    assert!(
        calls.load(Ordering::Relaxed) >= 2,
        "the engine's cached answer was forgotten, so the name re-resolved"
    );

    drop(stream);
    handle.abort();
}
