//! Joining a TCP connection to a vsock stream, in either half.
//!
//! TCP can close its two directions one at a time: a client may send its request,
//! shut down its sending side, and then read the answer. The vsock stream cannot
//! carry that by itself. The vhost-user device on the host side turns the end of
//! its Unix socket into a full close towards the guest, and ignores a one-sided
//! shutdown from the guest. So the end of a direction is a message *in* the
//! stream, and closing the stream always ends both directions.
//!
//! Framed stream, each direction: `u16 big-endian length || payload`, over and
//! over; length 0 is the end of that direction. The end of the stream without it
//! means that the connection broke.

use std::future::Future;
use std::io::{self, ErrorKind};
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::Result;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::Notify;
use tokio::time::Duration;

use crate::limits::Idle;

/// How long a connection with one direction closed may stay without any data in
/// the other.
///
/// A limit is needed because a client that closes its socket completely looks
/// the same as one that only shut down its sending side. A service that neither
/// sends nor closes after that would otherwise keep descriptors in both halves
/// for ever. An answer that takes longer than this to start is lost, as every
/// answer after a one-sided shutdown was before.
pub const HALF_CLOSED_IDLE: Duration = Duration::from_secs(300);

/// Sees the data that passes, for logs. The error ends the connection.
pub trait Observer: Sync {
    /// `data` arrived and is about to be passed on.
    fn arrived(&self, _to: To, _data: &[u8]) -> impl Future<Output = Result<()>> + Send {
        async { Ok(()) }
    }
    /// `data` was passed on.
    fn passed_on(&self, _to: To, _data: &[u8]) -> impl Future<Output = ()> + Send {
        async {}
    }
}

/// Observes nothing.
impl Observer for () {}

/// A direction, seen from the half that runs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum To {
    Vsock,
    Tcp,
}

/// How the two halves talk over the vsock.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Stream {
    /// Bytes as they are. The end of either direction ends both. For a peer that
    /// does not know framing.
    Raw,
    Framed,
}

/// Which half closes the vsock once both directions have ended.
///
/// The host does, and the guest waits for it. The device may still hold the last
/// bytes for a slow client, and drops them when the guest closes first.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    Host,
    Guest,
}

pub struct Settings {
    pub stream: Stream,
    pub role: Role,
    pub half_closed_idle: Duration,
    /// Most bytes to pass on in one piece.
    pub chunk: usize,
}

/// Why a direction stops the whole connection.
enum Stop {
    Over,
    Failed(anyhow::Error),
}

/// One read from the vsock.
enum Received {
    Data(usize),
    /// The peer has no more data, but still takes ours.
    End,
    /// The stream is closed, or broken.
    Closed,
}

struct VsockReader<R> {
    inner: BufReader<R>,
    stream: Stream,
    /// Bytes of the current frame still to come.
    left: usize,
}

impl<R: AsyncRead + Unpin> VsockReader<R> {
    async fn next(&mut self, buf: &mut [u8]) -> Received {
        match self.read(buf).await {
            Ok(r) => r,
            Err(e) => {
                if e.kind() != ErrorKind::UnexpectedEof {
                    debug!("error reading from vsock: {e}");
                }
                Received::Closed
            }
        }
    }

    async fn read(&mut self, buf: &mut [u8]) -> io::Result<Received> {
        let mut most = buf.len();
        if self.stream == Stream::Framed {
            if self.left == 0 {
                self.left = self.inner.read_u16().await? as usize;
                if self.left == 0 {
                    return Ok(Received::End);
                }
            }
            most = most.min(self.left);
        }
        let n = self.inner.read(&mut buf[..most]).await?;
        if n == 0 {
            return Ok(Received::Closed);
        }
        self.left = self.left.saturating_sub(n);
        Ok(Received::Data(n))
    }
}

/// Pass data both ways between `tcp` and `vsock` until the connection is over.
/// Both are closed when this returns and they are dropped.
pub async fn relay<TR, TW, VR, VW>(
    (mut tcp_read, mut tcp_write): (TR, TW),
    (vsock_read, mut vsock_write): (VR, VW),
    settings: &Settings,
    observer: &impl Observer,
) -> Result<()>
where
    TR: AsyncRead + Unpin,
    TW: AsyncWrite + Unpin,
    VR: AsyncRead + Unpin,
    VW: AsyncWrite + Unpin,
{
    debug_assert!(settings.chunk <= u16::MAX as usize);
    let framed = settings.stream == Stream::Framed;
    let idle = Idle::new();
    // Set when one direction has ended, which starts the time limit.
    let half_closed = Notify::new();
    let (to_vsock_ended, to_vsock_ended_wake) = (AtomicBool::new(false), Notify::new());
    let ended = || {
        idle.touch();
        half_closed.notify_one();
    };

    // When the other side takes no more data, a direction just ends: what the
    // other side has sent before that must still arrive.
    let to_vsock = async {
        const HEADER: usize = 2;
        let mut buf = vec![0u8; HEADER + settings.chunk];
        loop {
            let n = match tcp_read.read(&mut buf[HEADER..]).await {
                Ok(n) => n,
                Err(e) => {
                    debug!("error reading from TCP stream: {e}");
                    return Err(Stop::Over);
                }
            };
            if n == 0 && !framed {
                return Err(Stop::Over);
            }
            idle.touch();
            let data = HEADER..HEADER + n;
            if n > 0 {
                observer.arrived(To::Vsock, &buf[data.clone()]).await.map_err(Stop::Failed)?;
            }
            buf[..HEADER].copy_from_slice(&(n as u16).to_be_bytes());
            let start = if framed { 0 } else { HEADER };
            let written = vsock_write.write_all(&buf[start..data.end]).await;
            if n == 0 || written.is_err() {
                break;
            }
            observer.passed_on(To::Vsock, &buf[data]).await;
            idle.touch();
        }
        to_vsock_ended.store(true, Ordering::SeqCst);
        to_vsock_ended_wake.notify_one();
        ended();
        Ok(())
    };

    let to_tcp = async {
        let mut vsock = VsockReader {
            inner: BufReader::with_capacity(16 * 1024, vsock_read),
            stream: settings.stream,
            left: 0,
        };
        let mut buf = vec![0u8; settings.chunk];
        loop {
            match vsock.next(&mut buf).await {
                Received::Data(n) => {
                    idle.touch();
                    observer.arrived(To::Tcp, &buf[..n]).await.map_err(Stop::Failed)?;
                    if tcp_write.write_all(&buf[..n]).await.is_err() {
                        ended();
                        return Ok(());
                    }
                    observer.passed_on(To::Tcp, &buf[..n]).await;
                    idle.touch();
                }
                Received::End => break,
                Received::Closed => return Err(Stop::Over),
            }
        }
        let _ = tcp_write.shutdown().await;
        ended();

        // Nothing more is due, but keep reading: this is how the other half says
        // that the connection is over.
        let closed = async { while !matches!(vsock.next(&mut buf).await, Received::Closed) {} };
        let done = async {
            while settings.role == Role::Guest || !to_vsock_ended.load(Ordering::SeqCst) {
                to_vsock_ended_wake.notified().await;
            }
        };
        tokio::select! {
            _ = closed => {}
            _ = done => {}
        }
        Err(Stop::Over)
    };

    let too_long = async {
        half_closed.notified().await;
        idle.expired(settings.half_closed_idle).await;
        debug!("closing a half-closed connection without traffic");
    };

    let end = tokio::select! {
        r = async { tokio::try_join!(to_vsock, to_tcp) } => r.map(|_| ()),
        _ = too_long => Ok(()),
    };
    match end {
        Err(Stop::Failed(e)) => Err(e),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{duplex, split, DuplexStream};
    use tokio::task::JoinHandle;
    use tokio::time::{sleep, timeout, Instant};

    const LIMIT: Duration = Duration::from_millis(300);

    /// One half, with its TCP and vsock peers in the test's hands.
    fn half(role: Role) -> (DuplexStream, DuplexStream, JoinHandle<Result<()>>) {
        let ((tcp, tcp_peer), (vsock, vsock_peer)) = (duplex(1000), duplex(1000));
        let settings =
            Settings { stream: Stream::Framed, role, half_closed_idle: LIMIT, chunk: 100 };
        let task = tokio::spawn(async move { relay(split(tcp), split(vsock), &settings, &()).await });
        (tcp_peer, vsock_peer, task)
    }

    async fn ends_after(task: JoinHandle<Result<()>>, start: Instant) -> Duration {
        timeout(Duration::from_secs(5), task).await.expect("never ended").unwrap().unwrap();
        start.elapsed()
    }

    /// A client that closed, and a service that does not care, must not hold the
    /// connection for ever, whichever end of it stopped first.
    #[tokio::test]
    async fn half_closed_connection_without_traffic_ends() {
        for role in [Role::Host, Role::Guest] {
            let start = Instant::now();
            let (mut tcp, _vsock, task) = half(role);
            tcp.shutdown().await.unwrap();
            assert!(ends_after(task, start).await >= LIMIT);

            let start = Instant::now();
            let (_tcp, mut vsock, task) = half(role);
            vsock.write_u16(0).await.unwrap();
            assert!(ends_after(task, start).await >= LIMIT);
        }
    }

    /// The limit is on silence only.
    #[tokio::test]
    async fn half_closed_connection_with_traffic_goes_on() {
        let (mut tcp, mut vsock, task) = half(Role::Host);
        tcp.shutdown().await.unwrap();
        for _ in 0..10 {
            sleep(LIMIT / 3).await;
            vsock.write_all(b"\0\x01x").await.unwrap();
            assert_eq!(tcp.read_u8().await.unwrap(), b'x');
        }
        assert!(!task.is_finished());
    }

    /// An open connection may be silent for as long as it likes.
    #[tokio::test]
    async fn open_connection_has_no_limit() {
        let (_tcp, _vsock, task) = half(Role::Host);
        sleep(LIMIT * 3).await;
        assert!(!task.is_finished());
    }

    /// The guest leaves the closing to the host, which may still have to deliver.
    #[tokio::test]
    async fn guest_waits_for_the_host_to_close() {
        let (mut tcp, mut vsock, task) = half(Role::Guest);
        tcp.write_all(b"last").await.unwrap();
        tcp.shutdown().await.unwrap();
        vsock.write_u16(0).await.unwrap();
        let mut got = [0u8; 8];
        vsock.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"\0\x04last\0\0");
        sleep(LIMIT / 3).await;
        assert!(!task.is_finished(), "closed before the host did");
        let start = Instant::now();
        drop(vsock);
        assert!(ends_after(task, start).await < LIMIT);
    }

    /// The host closes as soon as both directions have ended.
    #[tokio::test]
    async fn host_closes_when_both_directions_have_ended() {
        let start = Instant::now();
        let (mut tcp, mut vsock, task) = half(Role::Host);
        vsock.write_u16(0).await.unwrap();
        sleep(LIMIT / 10).await;
        tcp.shutdown().await.unwrap();
        assert!(ends_after(task, start).await < LIMIT);
    }
}
