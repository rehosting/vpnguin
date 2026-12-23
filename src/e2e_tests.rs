//! Runs the real host half against the real guest half, joined by a stand-in for
//! the vhost-user vsock device: a Unix socket that speaks its `CONNECT`/`OK`
//! handshake. No vsock, VM or root is needed.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use structopt::StructOpt;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UdpSocket, UnixListener, UnixStream};
use tokio::time::{sleep, timeout, Duration};
use tokio_vsock::VsockAddr;

use crate::{guest, host, Config};

const LONG: Duration = Duration::from_secs(5);
const SHORT: Duration = Duration::from_millis(300);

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
async fn device_connection(stream: UnixStream, open: Arc<AtomicUsize>) {
    let mut stream = BufReader::new(stream);
    let mut line = String::new();
    stream.read_line(&mut line).await.unwrap();
    let port = line.trim().strip_prefix("CONNECT ").unwrap().to_string();
    stream.write_all(format!("OK {port}\n").as_bytes()).await.unwrap();

    let (guest_end, mut device_end) = tokio::io::duplex(64 * 1024);
    open.fetch_add(1, Ordering::SeqCst);
    tokio::spawn(async move {
        let _ = guest::process_client(guest_end, VsockAddr::new(2, 1), Arc::new(HashMap::new())).await;
        open.fetch_sub(1, Ordering::SeqCst);
    });
    let _ = tokio::io::copy_bidirectional(&mut stream, &mut device_end).await;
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
