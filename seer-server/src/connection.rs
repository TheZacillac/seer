//! What one client may do to the listener, apart from its requests: how
//! long it may leave a response unread, and how many connections it may
//! hold open.
//!
//! hyper times out a request that never finishes arriving, but not a
//! response the client never reads. [`WriteTimeout`] closes that gap, and
//! [`PeerSlots`] keeps one address from taking every connection.

use std::future::Future;
use std::io::{self, IoSlice};
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::Duration;

use ipnet::IpNet;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{sleep, Sleep};

use crate::limit::bucket;
use crate::state::{ClientSlot, PerClient};

/// A stream whose writes fail once the peer has accepted no bytes for a
/// while.
///
/// The timer runs only while a write is waiting for the peer and restarts
/// whenever some of it goes out, so neither a slow lookup nor a long-lived
/// keep-alive connection is ever cut off by it.
pub struct WriteTimeout<S> {
    stream: S,
    limit: Duration,
    waiting: Option<Pin<Box<Sleep>>>,
}

impl<S> WriteTimeout<S> {
    /// Wraps `stream`; a write may wait `limit` for the peer.
    pub fn new(stream: S, limit: Duration) -> Self {
        Self {
            stream,
            limit,
            waiting: None,
        }
    }

    /// Passes a write's outcome on, or fails it if it has waited too long.
    fn bound<T>(
        &mut self,
        cx: &mut Context<'_>,
        outcome: Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        if outcome.is_ready() {
            self.waiting = None;
            return outcome;
        }
        let limit = self.limit;
        let waiting = self.waiting.get_or_insert_with(|| Box::pin(sleep(limit)));
        ready!(waiting.as_mut().poll(cx));
        Poll::Ready(Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "the client stopped reading",
        )))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for WriteTimeout<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for WriteTimeout<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let outcome = Pin::new(&mut self.stream).poll_write(cx, buf);
        self.bound(cx, outcome)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let outcome = Pin::new(&mut self.stream).poll_write_vectored(cx, bufs);
        self.bound(cx, outcome)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    // A socket has no buffer of its own to flush, so these two never wait.
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Counts open connections by socket peer.
///
/// The peer is counted, never `X-Forwarded-For`: no request has been read
/// yet. Proxies carry everyone's connections, so the exempt addresses (the
/// trusted proxies and this machine) are not counted.
pub struct PeerSlots {
    open: Arc<PerClient>,
    exempt: Vec<IpNet>,
}

impl PeerSlots {
    /// At most `limit` connections per peer, `exempt` ones aside.
    pub fn new(limit: u32, exempt: Vec<IpNet>) -> Self {
        Self {
            open: Arc::new(PerClient::new(limit)),
            exempt,
        }
    }

    /// Admits a connection from `peer`, or `None` if it already has the
    /// most allowed. The result holds its place until dropped.
    pub fn admit(&self, peer: IpAddr) -> Option<PeerSlot> {
        let peer = peer.to_canonical();
        if self.exempt.iter().any(|net| net.contains(&peer)) {
            return Some(PeerSlot { _held: None });
        }
        let held = self.open.enter_owned(bucket(peer))?;
        Some(PeerSlot { _held: Some(held) })
    }
}

/// One connection's place in its peer's count.
pub struct PeerSlot {
    _held: Option<ClientSlot<Arc<PerClient>>>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

    const LIMIT: Duration = Duration::from_secs(5);

    #[tokio::test(start_paused = true)]
    async fn a_write_nobody_reads_times_out() {
        let (near, _far) = duplex(4);
        let mut stream = WriteTimeout::new(near, LIMIT);
        let started = tokio::time::Instant::now();
        let error = stream.write_all(b"more than four").await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(started.elapsed(), LIMIT);
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_reader_that_keeps_reading_is_served() {
        let (near, mut far) = duplex(4);
        let mut stream = WriteTimeout::new(near, LIMIT);
        let reader = tokio::spawn(async move {
            let mut got = Vec::new();
            let mut byte = [0; 4];
            while got.len() < 40 {
                sleep(LIMIT / 2).await;
                let n = far.read(&mut byte).await.unwrap();
                got.extend_from_slice(&byte[..n]);
            }
            got
        });
        // Takes many times the limit in all, but never waits that long.
        stream.write_all(&[7; 40]).await.unwrap();
        assert_eq!(reader.await.unwrap(), [7; 40]);
    }

    #[tokio::test(start_paused = true)]
    async fn time_spent_not_writing_does_not_count() {
        let (near, mut far) = duplex(4);
        let mut stream = WriteTimeout::new(near, LIMIT);
        stream.write_all(b"one").await.unwrap();
        far.read_exact(&mut [0; 3]).await.unwrap();
        sleep(LIMIT * 10).await;
        stream.write_all(b"two").await.unwrap();
    }

    #[test]
    fn a_peer_is_refused_past_its_limit_and_readmitted_after() {
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        let slots = PeerSlots::new(2, vec!["10.0.0.0/8".parse().unwrap()]);
        let first = slots.admit(ip("2001:db8::1")).unwrap();
        // The same /64, so the same peer.
        let _second = slots.admit(ip("2001:db8::2")).unwrap();
        assert!(slots.admit(ip("2001:db8::3")).is_none());
        assert!(slots.admit(ip("203.0.113.1")).is_some(), "another peer");
        drop(first);
        assert!(slots.admit(ip("2001:db8::3")).is_some());
        // A proxy, as a dual-stack listener reports it.
        let held: Vec<_> = (0..5).map(|_| slots.admit(ip("::ffff:10.0.0.1"))).collect();
        assert!(held.iter().all(Option::is_some));
    }
}
