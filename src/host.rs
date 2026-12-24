//! Host implementation.
use crate::{write_event, Host, HostRequest, Transport, FRAMED_ACK, MAX_DATAGRAM, PacketDirection::{GuestToHost, HostToGuest}};
use crate::limits::{AcceptErrors, Idle};
use crate::relay::{relay, Observer, Role, Settings, Stream, To, HALF_CLOSED_IDLE};
use anyhow::{anyhow, Context, Result};
use serde::Deserialize;
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{atomic::{AtomicUsize, Ordering}, Arc},
    path::PathBuf,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, AsyncRead, AsyncWrite},
    net::{TcpListener, TcpStream, UdpSocket, UnixStream},
    sync::mpsc::{channel, error::TrySendError, Receiver, Sender},
    sync::Mutex,
    task::JoinSet,
    time::{sleep, Duration},
};
use tokio_vsock::{VsockAddr, VsockStream};
use tokio::fs::{File, OpenOptions};

mod pcap_logger;
use pcap_logger::PcapLogger;

/// Datagrams held for one UDP client while the guest is slow to take them. More
/// than that are lost, like on any full link.
const UDP_QUEUE: usize = 256;
/// Pause after a failed UDP receive, so that an error that stays cannot spin.
const UDP_ERROR_PAUSE: Duration = Duration::from_millis(100);

pub(crate) trait IntoSplit {
    fn socksplit(self: Box<Self>) -> (Box<dyn AsyncRead + Unpin + Send>, Box<dyn AsyncWrite + Unpin + Send>);
}

impl IntoSplit for UnixStream {
    fn socksplit(self: Box<Self>) -> (Box<dyn AsyncRead + Unpin + Send>, Box<dyn AsyncWrite + Unpin + Send>) {
        let (a, b) = self.into_split();
        (
            Box::new(a) as Box<dyn AsyncRead + Unpin + Send>,
            Box::new(b) as Box<dyn AsyncWrite + Unpin + Send>,
        )
    }
}

impl IntoSplit for VsockStream {
    fn socksplit(self: Box<Self>) -> (Box<dyn AsyncRead + Unpin + Send>, Box<dyn AsyncWrite + Unpin + Send>) {
        let (a, b) = self.into_split();
        (
            Box::new(a) as Box<dyn AsyncRead + Unpin + Send>,
            Box::new(b) as Box<dyn AsyncWrite + Unpin + Send>,
        )
    }
}

pub(crate) trait AsyncReadWrite: AsyncRead + AsyncWrite + Send + IntoSplit { }
impl<T: AsyncRead + AsyncWrite + Send + IntoSplit> AsyncReadWrite for T {}

#[derive(Debug, Deserialize)]
struct Entry {
    transport:  Transport,
    internal_address: SocketAddr,
    external_address: SocketAddr,
    source_address: SocketAddr,
    /// Owned interface to route through (the interface matrix). Empty string =
    /// the default loopback ("LAN") path. Always present in the event line so the
    /// CSV column count is stable.
    iface: String,
}

/// Execute the host endpoint.
pub async fn execute(command: &Host) -> Result<()> {
    // Set up the event source
    info!(
        "initializing event source at {}",
        command.event_path.display()
    );
    let input = tokio::fs::File::open(&command.event_path)
        .await
        .context("unable to open event source")?;
    let mut input = tokio::io::BufReader::new(input);

    // pcap_logger logging will be a noop if pcap_path is None
    let pcap_logger  = PcapLogger::new(&command.pcap_path);

    // Process events
    info!("processing events");
    loop {
        let mut line = String::new();
        input
            .read_line(&mut line)
            .await
            .context("unable to read new line")?;

        /*
            // XXX: Dropped support for unspecified external addr
            let mut x = internal_address.clone();
            x.set_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            x
        */
        if line.is_empty() {
            continue
        }

        let Ok(record) = csv_line::from_str::<Entry>(&line) else {
            error!("Unable to parse line {line}");
            continue;
        };

        // Empty iface column = the default loopback path.
        let iface = if record.iface.is_empty() {
            None
        } else {
            Some(record.iface.clone())
        };

        // Create a proxy and vsock bridge
        info!(
            transport = record.transport.to_string(),
            internal = record.internal_address.to_string(),
            external = record.external_address.to_string(),
            source = record.source_address.to_string(),
            iface = iface.as_deref().unwrap_or("<loopback>"),
            "creating proxy"
        );

        match record.transport {
            Transport::Tcp => {
                let listener = match TcpListener::bind(&record.external_address).await {
                    Ok(x) => x,
                    Err(e) => {
                        let external_address = record.external_address;
                        error!("unable to bind external address {external_address}/tcp: {e}");
                        continue;
                    }
                };

                let command = command.clone();
                let pcap_logger = pcap_logger.clone();
                tokio::spawn(async move {
                    if let Err(e) = execute_tcp_proxy(command, record.internal_address, record.source_address, iface, listener, pcap_logger).await
                    {
                        error!("unable to execute tcp proxy: {e}");
                    }
                });
            }

            Transport::Udp => {
                let socket = match UdpSocket::bind(&record.external_address).await {
                    Ok(x) => x,
                    Err(e) => {
                        let external_address = record.external_address;
                        error!("unable to bind external address {external_address}/udp: {e}");
                        continue;
                    }
                };

                let command = command.clone();
                let pcap_logger = pcap_logger.clone();
                tokio::spawn(async move {
                    if let Err(e) = execute_udp_proxy(command, record.internal_address, record.source_address, iface, socket, pcap_logger).await {
                        error!("unable to execute udp proxy: {e}");
                    }
                });
            }
        }
    }
}

/// Execute a TCP proxy.
async fn execute_tcp_proxy(
    command: Host,
    internal_address: SocketAddr,
    source_address: SocketAddr,
    iface: Option<String>,
    listener: TcpListener,
    pcap_logger: PcapLogger,
) -> Result<()> {
    //let mut data_stats: HashMap<SocketAddr> = HashMap::new();
    let mut errors = AcceptErrors::default();
    loop {
        let (stream, peer_address) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                errors.wait("external client", e).await;
                continue;
            }
        };
        errors.reset();

        let command = command.clone();
        let pcap_logger = pcap_logger.clone();
        let internal_address = internal_address.clone();
        let source_address = source_address.clone();
        let iface = iface.clone();
        tokio::spawn(async move {
            if let Err(e) =
                process_tcp_client(command, internal_address, stream, peer_address, source_address, iface, pcap_logger).await
            {
                error!("unable to process external client: {e}");
            }
        });
    }
}

pub(crate) async fn connect_to_socket(
    vhost_user_path: Option<PathBuf>,
    command_port: u32,
    context_id: u32,
) -> Result<Box<dyn AsyncReadWrite + Unpin>> {
    match vhost_user_path {
        Some(path) =>  {
            let mut vsock = UnixStream::connect(path)
                .await
                .context("unable to connect to vhost-user-vsock")?;

            debug!("sending connect string to vhost-user-vsock");
            let connect = format!("CONNECT {}\n", command_port);
            let ok = format!("OK {}\n", command_port);
            let mut msg = vec![0u8; ok.len()];
            vsock
                .write_all(connect.as_bytes())
                .await
                .context("unable to write connect string")?;
            vsock
                .read_exact(&mut msg)
                .await
                .context("unable to receive connect acknowledgment")?;
            if msg != ok.as_bytes() {
                return Err(anyhow!("invalid connect acknowledgment received"));
            };
            Ok(Box::new(vsock) as Box<dyn AsyncReadWrite + Unpin>)
        },
        _ => {
            let vsock = VsockStream::connect(VsockAddr::new(context_id, command_port))
                            .await
                            .context("unable to connect vsock bridge")?;
            Ok(Box::new(vsock) as Box<dyn AsyncReadWrite + Unpin>)
        }
    }
}

/// Open a connection to the guest and ask it to forward TCP.
async fn request_tcp(
    command: &Host,
    internal_address: SocketAddr,
    source_address: SocketAddr,
    iface: &Option<String>,
) -> Result<(Box<dyn AsyncReadWrite + Unpin>, Stream)> {
    debug!(
        internal = internal_address.to_string(),
        source = source_address.to_string(),
        "issuing forwarding request"
    );
    let connect = || {
        connect_to_socket(command.vhost_user_path.clone(), command.command_port, command.context_id)
    };

    let mut vsock = connect().await?;
    let request = HostRequest::ForwardFramed {
        internal_address,
        source_address,
        iface: iface.clone(),
    };
    write_event(&mut vsock, &request).await?;
    match vsock.read_u8().await {
        Ok(FRAMED_ACK) => return Ok((vsock, Stream::Framed)),
        Ok(other) => return Err(anyhow!("unexpected answer {other} to a framed request")),
        Err(e) => debug!("the guest does not know framed requests ({e}), using a plain one"),
    }

    let mut vsock = connect().await?;
    let request = HostRequest::Forward {
        internal_address,
        transport: Transport::Tcp,
        source_address,
        iface: iface.clone(),
    };
    write_event(&mut vsock, &request).await?;
    Ok((vsock, Stream::Raw))
}

/// The logs of one TCP connection.
struct ConnectionLog {
    /// Both directions write here, one piece at a time.
    files: Mutex<LogFiles>,
    bytes_to_guest: AtomicUsize,
    bytes_from_guest: AtomicUsize,
    pcap: PcapLogger,
    client: SocketAddr,
    internal: SocketAddr,
}

struct LogFiles {
    bidirectional: Option<File>,
    response: Option<File>,
}

impl Observer for ConnectionLog {
    async fn arrived(&self, to: To, data: &[u8]) -> Result<()> {
        let mut files = self.files.lock().await;
        if let Some(file) = &mut files.bidirectional {
            let mark = if to == To::Tcp { b"<<<" } else { b">>>" };
            file.write_all(mark).await?;
            file.write_all(data).await?;
        }
        if let (To::Tcp, Some(file)) = (to, &mut files.response) {
            file.write_all(data).await?;
        }
        Ok(())
    }

    async fn passed_on(&self, to: To, data: &[u8]) {
        let (count, from, to_address, direction) = match to {
            To::Tcp => (&self.bytes_from_guest, self.internal, self.client, GuestToHost),
            To::Vsock => (&self.bytes_to_guest, self.client, self.internal, HostToGuest),
        };
        count.fetch_add(data.len(), Ordering::Relaxed);
        self.pcap.log_packet(data, Transport::Tcp, from, to_address, None, direction).await;
    }
}

/// Process a TCP client.
async fn process_tcp_client(
    command: Host,
    internal_address: SocketAddr,
    stream: TcpStream,
    peer_address: SocketAddr,
    source_address: SocketAddr,
    iface: Option<String>,
    pcap_logger: PcapLogger,
) -> Result<()> {
    info!(
        peer = peer_address.to_string(),
        internal = internal_address.to_string(),
        "processing client"
    );

    // Create vsock bridge
    debug!(
        peer = peer_address.to_string(),
        internal = internal_address.to_string(),
        source = source_address.to_string(),
        context = command.context_id,
        port = command.command_port,
        "creating vsock bridge"
    );

    let (mut vsock, stream_kind) = request_tcp(&command, internal_address, source_address, &iface).await?;

    // On the interface-routed path the guest sends a `wan_status` byte before any
    // payload. Consume it; only a CONNECTED verdict has a stream to bridge.
    if let Some(name) = &iface {
        let status = vsock
            .read_u8()
            .await
            .context("unable to read interface status byte")?;
        if status != crate::wan_status::CONNECTED {
            let verdict = match status {
                crate::wan_status::FILTERED => "filtered",
                crate::wan_status::REFUSED => "refused",
                _ => "error",
            };
            info!(
                internal = internal_address.to_string(),
                iface = name.as_str(),
                "interface-routed connection {verdict}; closing external client"
            );
            return Ok(());
        }
    }

    // Create file for logging raw data
    let bidirectional = if let Some(outdir) = &command.outdir {
        let log_path = outdir.join(format!("vpn_data_{}", internal_address.to_string().replace(":", "_")));
        Some(
            OpenOptions::new()
                .append(true)
                .create(true)
                .open(log_path)
                .await
                .context("unable to open log file")?,
        )
    } else {
        None
    };

    let response = if let Some(outdir) = &command.outdir {
        let log_path = outdir.join(format!("vpn_response_{}", internal_address.to_string().replace(":", "_")));
        Some(
            OpenOptions::new()
                .append(true)
                .create(true)
                .open(log_path)
                .await
                .context("unable to open log file")?,
        )
    } else {
        None
    };

    // Create a chimera address for logging in case we are spoofing IP
    let log_client_addr = SocketAddr::new( source_address.ip(), peer_address.port());
    pcap_logger.init_tcp_stream(log_client_addr, internal_address).await;

    // Forward data with logging
    let log = ConnectionLog {
        files: Mutex::new(LogFiles { bidirectional, response }),
        bytes_to_guest: AtomicUsize::new(0),
        bytes_from_guest: AtomicUsize::new(0),
        pcap: pcap_logger.clone(),
        client: log_client_addr,
        internal: internal_address,
    };
    let settings = Settings {
        stream: stream_kind,
        role: Role::Host,
        half_closed_idle: HALF_CLOSED_IDLE,
        chunk: 4096,
    };
    let result = relay(stream.into_split(), vsock.socksplit(), &settings, &log).await;

    pcap_logger.close_tcp_stream(log_client_addr, internal_address).await;

    // Connection statistics logging
    if let Some(outdir) = &command.outdir {
        let outfile_path = outdir.join(format!("vpn_{}", internal_address.to_string().replace(":", "_")));
        let mut outfile = OpenOptions::new()
            .append(true)
            .create(true)
            .open(outfile_path)
            .await
            .context("unable to open output file")?;
        outfile.write_all(format!(
            "{},{}\n",
            log.bytes_to_guest.load(Ordering::Relaxed),
            log.bytes_from_guest.load(Ordering::Relaxed)
        ).as_bytes()).await?;
    }
    result
}

/// Execute a UDP proxy.
async fn execute_udp_proxy(
    command: Host,
    internal_address: SocketAddr,
    source_address: SocketAddr,
    iface: Option<String>,
    socket: UdpSocket,
    pcap_logger: PcapLogger,
) -> Result<()> {
    if iface.is_some() {
        warn!(
            internal = internal_address.to_string(),
            "interface-routed UDP not yet supported; using the loopback path"
        );
    }
    let external_address = socket.local_addr()?;
    info!(
        external = external_address.to_string(),
        internal = internal_address.to_string(),
        source = source_address.to_string(),
        "executing udp proxy"
    );

    let socket = Arc::new(socket);
    let mut buffer = vec![0u8; MAX_DATAGRAM];
    let mut clients: HashMap<SocketAddr, Sender<Vec<u8>>> = HashMap::new();
    let mut tasks: JoinSet<SocketAddr> = JoinSet::new();
    loop {
        let (n, client_address) = tokio::select! {
            // Wait for a datagram
            datagram = socket.recv_from(&mut buffer) => match datagram {
                Ok(x) => x,
                Err(e) => {
                    error!("unable to receive client datagram: {e}");
                    sleep(UDP_ERROR_PAUSE).await;
                    continue;
                }
            },
            // Forget a client whose task has ended. Its address may already belong
            // to a newer task, whose queue is open.
            Some(ended) = tasks.join_next() => {
                if let Ok(client_address) = ended {
                    if clients.get(&client_address).is_some_and(|q| q.is_closed()) {
                        clients.remove(&client_address);
                    }
                }
                continue;
            }
        };

        // Forward to the dedicated client task, starting one if there is none.
        // Never wait for it: one stuck client must not hold up the others.
        let mut data = buffer[..n].to_vec();
        if let Some(q) = clients.get(&client_address) {
            data = match q.try_send(data) {
                Ok(()) => continue,
                Err(TrySendError::Full(_)) => {
                    debug!(client = client_address.to_string(), "client datagram lost: queue full");
                    continue;
                }
                Err(TrySendError::Closed(data)) => data,
            };
        }
        let (q_tx, q_rx) = channel(UDP_QUEUE);
        let _ = q_tx.try_send(data); // new and empty, so there is room
        clients.insert(client_address, q_tx);
        let command = command.clone();
        let socket = socket.clone();
        let pcap_logger = Arc::new(pcap_logger.clone());
        tasks.spawn(async move {
            if let Err(e) =
                forward_udp_client(command, socket, client_address, internal_address, source_address, q_rx, pcap_logger)
                    .await
            {
                error!(
                    client = client_address.to_string(),
                    "unable to forward udp client: {e:#}"
                );
            }
            client_address
        });
    }
}

/// Forward a UDP client.
async fn forward_udp_client(
    command: Host,
    socket: Arc<UdpSocket>,
    client_address: SocketAddr,
    internal_address: SocketAddr,
    source_address: SocketAddr,
    mut queue: Receiver<Vec<u8>>,
    pcap_logger: Arc<PcapLogger>,
) -> Result<()> {
    let external_address = socket.local_addr()?;
    let idle_timeout = Duration::from_secs(command.udp_idle_timeout);

    // Create vsock bridge and split it
    let vsock = connect_to_socket(command.vhost_user_path, command.command_port,
                                      command.context_id).await?;
    let (vsock_rx, mut vsock_tx) = vsock.socksplit();

    // Forward data to the guest
    debug!(
        external = external_address.to_string(),
        internal = internal_address.to_string(),
        source = source_address.to_string(),
        "issuing open connection request"
    );
    let e = HostRequest::Forward {
        internal_address,
        transport: Transport::Udp,
        source_address: source_address,
        // Interface-routed UDP is not yet supported; always loopback.
        iface: None,
    };
    write_event(&mut vsock_tx, &e).await?;

    debug!(
        client = client_address.to_string(),
        external = external_address.to_string(),
        internal = internal_address.to_string(),
        source = source_address.to_string(),
        "forwarding udp datagrams"
    );

    // Forward data both ways until either end goes away, or neither has sent
    // anything for a while: UDP has no other end. The connection to the guest is
    // closed with this function's return, which ends the guest's side.
    let idle = Idle::new();
    let to_client = forward_udp_to_client(
        socket,
        vsock_rx,
        client_address,
        pcap_logger.clone(),
        internal_address,
        source_address,
        &idle,
    );
    let to_guest = async {
        while let Some(data) = queue.recv().await {
            idle.touch();
            vsock_tx
                .write_u16(data.len() as _)
                .await
                .context("unable to write datagram size")?;
            vsock_tx
                .write_all(&data)
                .await
                .context("unable to write datagram")?;
            pcap_logger.log_packet(&data, Transport::Udp, source_address, internal_address, None, HostToGuest).await;
        }
        Ok(())
    };
    tokio::select! {
        r = to_client => r,
        r = to_guest => r,
        _ = idle.expired(idle_timeout) => {
            debug!(client = client_address.to_string(), "closing idle udp client");
            Ok(())
        }
    }
}

/// Forward UDP to client.
async fn forward_udp_to_client(
    socket: Arc<UdpSocket>,
    mut vsock_rx: Box<dyn AsyncRead + Unpin + Send>,
    client_address: SocketAddr,
    pcap_logger: Arc<PcapLogger>,
    internal_address: SocketAddr,
    peer_address: SocketAddr,
    idle: &Idle,
) -> Result<()> {
    let mut buffer = vec![0u8; MAX_DATAGRAM];
    loop {
        let n = vsock_rx
            .read_u16()
            .await
            .context("the guest closed the connection")? as _;
        vsock_rx
            .read_exact(&mut buffer[..n])
            .await
            .context("unable to read datagram")?;
        idle.touch();
        if let Err(e) = socket.send_to(&buffer[..n], &client_address).await {
            debug!(client = client_address.to_string(), size = n, "server datagram lost: {e}");
            continue;
        }
        pcap_logger.log_packet(&buffer[..n], Transport::Udp, internal_address, peer_address, None, GuestToHost).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A guest reply arriving over vsock as `[u16 len][payload]` must reach the
    /// external UDP client as exactly `payload`, not as the whole receive buffer.
    #[tokio::test]
    async fn udp_reply_to_client_is_payload_length() {
        let proxy = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_address = client.local_addr().unwrap();
        let internal_address: SocketAddr = "127.0.0.1:8000".parse().unwrap();

        let (mut guest_end, host_end) = tokio::io::duplex(64);
        let payload = b"pong";
        guest_end.write_u16(payload.len() as u16).await.unwrap();
        guest_end.write_all(payload).await.unwrap();

        tokio::spawn(async move {
            forward_udp_to_client(
                proxy,
                Box::new(host_end),
                client_address,
                Arc::new(PcapLogger::new(&None)),
                internal_address,
                client_address,
                &Idle::new(),
            )
            .await
        });

        let mut buf = [0u8; 65535];
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), client.recv(&mut buf))
            .await
            .expect("no reply forwarded to the client")
            .unwrap();
        assert_eq!(n, payload.len(), "reply padded to the receive buffer size");
        assert_eq!(&buf[..n], payload);
    }
}
