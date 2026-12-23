//! Runs the real host half against the real guest half, joined by a stand-in for
//! the vhost-user vsock device: a Unix socket that speaks its `CONNECT`/`OK`
//! handshake and closes connections the way it does. No vsock, VM or root is
//! needed.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use structopt::StructOpt;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UdpSocket, UnixListener, UnixStream};
use tokio::time::{sleep, timeout, Duration};
use tokio_vsock::VsockAddr;

use crate::{guest, host, Config};

const LONG: Duration = Duration::from_secs(5);

/// Both halves, running. Dropping it leaves the tasks to the test's runtime,
/// which ends with the test.
struct Vpn {
    dir: PathBuf,
    /// Connections the guest half is serving now.
    open: Arc<AtomicUsize>,
}

impl Drop for Vpn {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Vpn {
    async fn start(host_args: &[&str]) -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "vpnguin-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("events"), "").unwrap();
        let open = Arc::new(AtomicUsize::new(0));

        let listener = UnixListener::bind(dir.join("vsock")).unwrap();
        let open2 = open.clone();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                tokio::spawn(device_connection(stream, open2.clone()));
            }
        });

        let (events, vsock) = (dir.join("events"), dir.join("vsock"));
        let mut args = vec!["vpn", "host", "-e", events.to_str().unwrap(), "-u", vsock.to_str().unwrap()];
        args.extend(host_args);
        let crate::Command::Host(command) = Config::from_iter(args).command else {
            unreachable!()
        };
        tokio::spawn(async move { host::execute(&command).await });
        Self { dir, open }
    }

    /// Announce a service, and return the address clients reach it at.
    async fn map(&self, proto: &str, internal: SocketAddr) -> SocketAddr {
        let external = if proto == "udp" {
            std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap()
        } else {
            std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap()
        };
        let mut f = std::fs::OpenOptions::new().append(true).open(self.dir.join("events")).unwrap();
        std::io::Write::write_all(&mut f, format!("{proto},{internal},{external},0.0.0.0:0,\n").as_bytes()).unwrap();
        // The host half polls the file; the external port is taken once it is up.
        for _ in 0..200 {
            let free = if proto == "udp" {
                std::net::UdpSocket::bind(external).is_ok()
            } else {
                std::net::TcpListener::bind(external).is_ok()
            };
            if !free {
                return external;
            }
            sleep(Duration::from_millis(10)).await;
        }
        panic!("the host half never bound {external}");
    }

    /// Wait until the guest half serves `n` connections.
    async fn wait_open(&self, n: usize) -> bool {
        timeout(LONG, async {
            while self.open.load(Ordering::SeqCst) != n {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .is_ok()
    }
}

/// One connection through the stand-in device.
///
/// Like the real device, it cannot pass on a one-sided shutdown: the end of the
/// Unix socket closes the guest's end completely, and a shutdown by the guest is
/// ignored until the guest closes its end.
async fn device_connection(stream: UnixStream, open: Arc<AtomicUsize>) {
    let mut stream = BufReader::new(stream);
    let mut line = String::new();
    stream.read_line(&mut line).await.unwrap();
    let port = line.trim().strip_prefix("CONNECT ").unwrap().to_string();
    stream.write_all(format!("OK {port}\n").as_bytes()).await.unwrap();

    let (guest_end, device_end) = tokio::io::duplex(64 * 1024);
    open.fetch_add(1, Ordering::SeqCst);
    let guest = tokio::spawn(async move {
        let _ = guest::process_client(guest_end, VsockAddr::new(2, 1), Arc::new(HashMap::new())).await;
        open.fetch_sub(1, Ordering::SeqCst);
    });
    let (mut from_host, mut to_host) = tokio::io::split(stream);
    let (mut from_guest, mut to_guest) = tokio::io::split(device_end);
    let host_to_guest = async {
        let mut buf = vec![0u8; 4096];
        while let Ok(n @ 1..) = from_host.read(&mut buf).await {
            if to_guest.write_all(&buf[..n]).await.is_err() {
                std::future::pending::<()>().await; // the guest has closed: see below
            }
        }
    };
    let guest_to_host = async {
        let _ = tokio::io::copy(&mut from_guest, &mut to_host).await;
        let _ = guest.await;
    };
    tokio::select! {
        _ = host_to_guest => {}
        _ = guest_to_host => {}
    }
}

async fn udp() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0").await.unwrap()
}

async fn recv(socket: &UdpSocket, limit: Duration) -> Option<(Vec<u8>, SocketAddr)> {
    let mut buf = vec![0u8; 65535];
    let (n, from) = timeout(limit, socket.recv_from(&mut buf)).await.ok()?.unwrap();
    buf.truncate(n);
    Some((buf, from))
}

/// A service that answers none of the first datagrams, like syslog, still gets
/// the later ones from the same client, and can answer those.
#[tokio::test]
async fn udp_unanswered_datagrams_do_not_block_the_client() {
    let (vpn, service, client) = (Vpn::start(&[]).await, udp().await, udp().await);
    let external = vpn.map("udp", service.local_addr().unwrap()).await;
    for want in [&b"log1"[..], b"log2", b"log3"] {
        client.send_to(want, external).await.unwrap();
        assert_eq!(recv(&service, LONG).await.expect("datagram never arrived").0, want);
    }
    client.send_to(b"ping", external).await.unwrap();
    let (_, from) = recv(&service, LONG).await.unwrap();
    service.send_to(b"pong", from).await.unwrap();
    assert_eq!(recv(&client, LONG).await.expect("no answer").0, b"pong");
}

/// All the datagrams of an answer arrive, not only the first.
#[tokio::test]
async fn udp_answer_of_several_datagrams_arrives_whole() {
    let (vpn, service, client) = (Vpn::start(&[]).await, udp().await, udp().await);
    let external = vpn.map("udp", service.local_addr().unwrap()).await;
    client.send_to(b"q", external).await.unwrap();
    let (_, from) = recv(&service, LONG).await.unwrap();
    for part in [b"part0", b"part1", b"part2"] {
        service.send_to(part, from).await.unwrap();
    }
    for part in [b"part0", b"part1", b"part2"] {
        assert_eq!(recv(&client, LONG).await.expect("part missing").0, part);
    }
}

/// A client that started before the service works once the service is up.
#[tokio::test]
async fn udp_client_survives_a_service_that_starts_late() {
    let (vpn, client) = (Vpn::start(&[]).await, udp().await);
    let internal = udp().await.local_addr().unwrap(); // closed again at once
    let external = vpn.map("udp", internal).await;
    for _ in 0..3 {
        client.send_to(b"early", external).await.unwrap();
        sleep(Duration::from_millis(50)).await;
    }
    let service = UdpSocket::bind(internal).await.unwrap();
    client.send_to(b"late", external).await.unwrap();
    assert_eq!(recv(&service, LONG).await.expect("client is dead").0, b"late");
}

/// When a client's connection to the guest breaks, the host half must not keep
/// the dead entry: the client's next datagram opens a new connection.
#[tokio::test]
async fn udp_client_recovers_from_a_lost_connection() {
    let dir = Vpn::start(&[]).await; // only for its directory and clean-up
    let path = dir.dir.join("vsock2");
    let listener = UnixListener::bind(&path).unwrap();
    std::fs::write(dir.dir.join("events2"), "").unwrap();
    let crate::Command::Host(command) = Config::from_iter([
        "vpn", "host", "-e", dir.dir.join("events2").to_str().unwrap(), "-u", path.to_str().unwrap(),
    ])
    .command
    else {
        unreachable!()
    };
    tokio::spawn(async move { host::execute(&command).await });
    let external = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    std::fs::write(dir.dir.join("events2"), format!("udp,127.0.0.1:9,{external},0.0.0.0:0,\n")).unwrap();

    let client = udp().await;
    for _ in 0..2 {
        // Keep sending until the host half connects, then drop the connection.
        let connection = timeout(LONG, async {
            loop {
                let _ = client.send_to(b"x", external).await;
                if let Ok(c) = timeout(Duration::from_millis(50), listener.accept()).await {
                    return c.unwrap().0;
                }
            }
        })
        .await
        .expect("the client's entry is dead: no new connection");
        drop(connection);
    }
}

/// Long datagrams arrive whole, both ways, up to the longest there is.
#[tokio::test]
async fn udp_long_datagrams_arrive_whole() {
    let (vpn, service, client) = (Vpn::start(&[]).await, udp().await, udp().await);
    let external = vpn.map("udp", service.local_addr().unwrap()).await;
    for size in [8192, 8193, 20000, 65507] {
        let data: Vec<u8> = (0..size).map(|i| i as u8).collect();
        client.send_to(&data, external).await.unwrap();
        let (got, from) = recv(&service, LONG).await.unwrap();
        assert!(got == data, "request of {size} arrived as {}", got.len());
        service.send_to(&data, from).await.unwrap();
        let (got, _) = recv(&client, LONG).await.unwrap();
        assert!(got == data, "reply of {size} arrived as {}", got.len());
    }
}

/// A length on the wire that is longer than any datagram must not panic either
/// half, whatever sends it, and must not end the client.
#[tokio::test]
async fn udp_impossible_length_is_only_a_lost_datagram() {
    use crate::{write_event, HostRequest, Transport};
    let service = udp().await;
    let (mut host_end, guest_end) = tokio::io::duplex(1 << 20);
    let guest = tokio::spawn(guest::process_client(guest_end, VsockAddr::new(2, 1), Arc::new(HashMap::new())));
    let request = HostRequest::Forward {
        internal_address: service.local_addr().unwrap(),
        transport: Transport::Udp,
        source_address: "0.0.0.0:0".parse().unwrap(),
        iface: None,
    };
    write_event(&mut host_end, &request).await.unwrap();
    host_end.write_u16(65535).await.unwrap();
    host_end.write_all(&vec![0u8; 65535]).await.unwrap();
    host_end.write_u16(4).await.unwrap();
    host_end.write_all(b"next").await.unwrap();
    assert_eq!(recv(&service, LONG).await.expect("the client ended").0, b"next");
    drop(host_end);
    guest.await.expect("the guest half panicked").unwrap();
}

/// A client that has gone quiet gives its connection back, and is served again
/// when it returns.
#[tokio::test]
async fn udp_idle_client_is_closed_and_can_return() {
    let vpn = Vpn::start(&["--udp-idle-timeout", "1"]).await;
    let (service, client) = (udp().await, udp().await);
    let external = vpn.map("udp", service.local_addr().unwrap()).await;
    for _ in 0..2 {
        client.send_to(b"q", external).await.unwrap();
        assert_eq!(recv(&service, LONG).await.expect("not served").0, b"q");
        assert!(vpn.wait_open(1).await);
        assert!(vpn.wait_open(0).await, "the idle client was never closed");
    }
}

async fn tcp() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    (listener, address)
}

/// A client and a service, connected through both halves.
async fn tcp_pair(vpn: &Vpn) -> (TcpStream, TcpStream) {
    let (listener, internal) = tcp().await;
    let external = vpn.map("tcp", internal).await;
    let client = TcpStream::connect(external).await.unwrap();
    // The host half connects to the guest for each client, `map`'s probes too.
    loop {
        let (service, _) = timeout(LONG, listener.accept()).await.expect("not forwarded").unwrap();
        let mut byte = [0u8];
        let probe = timeout(Duration::from_millis(100), service.peek(&mut byte)).await;
        if probe.is_err() {
            return (client, service);
        }
    }
}

async fn read_to_end(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> Vec<u8> {
    let mut all = Vec::new();
    timeout(LONG, stream.read_to_end(&mut all)).await.expect("no end of file").unwrap();
    all
}

/// The client shuts down its sending side after the request, like `nc -N`.
#[tokio::test]
async fn tcp_answer_arrives_after_the_client_stops_sending() {
    let vpn = Vpn::start(&[]).await;
    let (mut client, mut service) = tcp_pair(&vpn).await;
    client.write_all(b"request").await.unwrap();
    client.shutdown().await.unwrap();
    assert_eq!(read_to_end(&mut service).await, b"request");
    sleep(Duration::from_millis(200)).await;
    service.write_all(b"answer").await.unwrap();
    drop(service);
    assert_eq!(read_to_end(&mut client).await, b"answer");
    drop(client);
    assert!(vpn.wait_open(0).await, "the connection was not closed");
}

/// The service stops sending first, and still reads.
#[tokio::test]
async fn tcp_service_can_stop_sending_first() {
    let vpn = Vpn::start(&[]).await;
    let (mut client, mut service) = tcp_pair(&vpn).await;
    service.write_all(b"banner").await.unwrap();
    service.shutdown().await.unwrap();
    assert_eq!(read_to_end(&mut client).await, b"banner");
    client.write_all(b"upload").await.unwrap();
    client.shutdown().await.unwrap();
    assert_eq!(read_to_end(&mut service).await, b"upload");
    assert!(vpn.wait_open(0).await, "the connection was not closed");
}

/// A service that is gone is noticed by a client that only sends.
#[tokio::test]
async fn tcp_client_that_only_sends_notices_a_closed_service() {
    let vpn = Vpn::start(&[]).await;
    let (mut client, service) = tcp_pair(&vpn).await;
    drop(service);
    let sending = async { while client.write_all(b"more").await.is_ok() {
        sleep(Duration::from_millis(5)).await;
    } };
    timeout(LONG, sending).await.expect("the client could send for ever");
    assert!(vpn.wait_open(0).await, "the connection was not closed");
}

/// A client that resets its connection takes the guest's side with it.
#[tokio::test]
async fn tcp_reset_client_ends_the_connection() {
    let vpn = Vpn::start(&[]).await;
    let (client, mut service) = tcp_pair(&vpn).await;
    assert!(vpn.wait_open(1).await);
    #[allow(deprecated)]
    client.set_linger(Some(Duration::ZERO)).unwrap();
    drop(client);
    assert_eq!(read_to_end(&mut service).await, b"");
    assert!(vpn.wait_open(0).await, "the connection was not closed");
}

/// Much data both ways at once arrives whole, and so does its end.
#[tokio::test]
async fn tcp_large_transfers_both_ways_at_once() {
    fn data(seed: usize) -> Vec<u8> {
        (0..3_000_000usize).map(|i| (i.wrapping_mul(31) >> 3) as u8 ^ seed as u8).collect()
    }
    async fn exchange(stream: TcpStream, send: Vec<u8>) -> Vec<u8> {
        let (mut read, mut write) = stream.into_split();
        let sending = async {
            write.write_all(&send).await.unwrap();
            write.shutdown().await.unwrap();
        };
        let mut got = Vec::new();
        let (_, r) = tokio::join!(sending, read.read_to_end(&mut got));
        r.unwrap();
        got
    }
    let vpn = Vpn::start(&[]).await;
    let (client, service) = tcp_pair(&vpn).await;
    let both = async { tokio::join!(exchange(client, data(1)), exchange(service, data(2))) };
    let (at_client, at_service) = timeout(Duration::from_secs(30), both).await.expect("stuck");
    assert!(at_client == data(2) && at_service == data(1));
}

/// A guest half from before framed requests refuses them. The host half then
/// uses the plain request, and plain bytes.
#[tokio::test]
async fn host_works_with_an_older_guest() {
    use crate::{read_event, HostRequest};
    let vpn = Vpn::start(&[]).await;
    std::fs::remove_file(vpn.dir.join("vsock")).unwrap();
    let device = UnixListener::bind(vpn.dir.join("vsock")).unwrap();
    let old_guest = tokio::spawn(async move {
        loop {
            let mut stream = BufReader::new(device.accept().await.unwrap().0);
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            stream.write_all(b"OK 1234\n").await.unwrap();
            let request: Option<HostRequest> = read_event(&mut stream).await.unwrap();
            if !matches!(request, Some(HostRequest::Forward { .. })) {
                continue; // what an older guest does with an unknown request
            }
            let mut buf = [0u8; 100];
            let n = stream.read(&mut buf).await.unwrap();
            if n == 0 {
                continue; // `map`'s probe
            }
            stream.write_all(b"got ").await.unwrap();
            stream.write_all(&buf[..n]).await.unwrap();
            return;
        }
    });
    let external = vpn.map("tcp", "127.0.0.1:9".parse().unwrap()).await;
    let mut client = TcpStream::connect(external).await.unwrap();
    client.write_all(b"plain").await.unwrap();
    assert_eq!(read_to_end(&mut client).await, b"got plain");
    old_guest.await.unwrap();
}

/// A host half from before framed requests gets plain bytes, and the connection
/// ends with the service.
#[tokio::test]
async fn guest_works_with_an_older_host() {
    use crate::{write_event, HostRequest, Transport};
    let (listener, internal_address) = tcp().await;
    let (mut host_end, guest_end) = tokio::io::duplex(1024);
    let guest = tokio::spawn(guest::process_client(guest_end, VsockAddr::new(2, 1), Arc::new(HashMap::new())));
    let request = HostRequest::Forward {
        internal_address,
        transport: Transport::Tcp,
        source_address: "0.0.0.0:0".parse().unwrap(),
        iface: None,
    };
    write_event(&mut host_end, &request).await.unwrap();
    host_end.write_all(b"plain").await.unwrap();
    let (mut service, _) = listener.accept().await.unwrap();
    let mut buf = [0u8; 5];
    service.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"plain");
    service.write_all(b"answer").await.unwrap();
    drop(service);
    assert_eq!(read_to_end(&mut host_end).await, b"answer");
    guest.await.unwrap().unwrap();
}
