//! The connection type of the server examples. It needs only tokio, with the
//! `net`, `sync` and `time` features: copy it next to your server's `main.rs`.

use std::future::Future as _;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::OwnedSemaphorePermit;
use tokio::time::{sleep, Instant, Sleep};

/// A stream that holds a connection permit until it is dropped, and fails with
/// `TimedOut` once no byte has moved in either direction for `idle_timeout`.
///
/// Wrap the TCP stream before the TLS handshake, so that no phase of the
/// connection is left out. HTTP/2 keep-alive alone isn't enough: hyper starts it
/// after the client's connection preface, so a client that goes silent right
/// after the handshake would stay connected.
///
/// Read and write it from one task, as hyper does.
pub(crate) struct LimitedStream<S> {
    stream: S,
    idle_timeout: Duration,
    deadline: Pin<Box<Sleep>>,
    _permit: OwnedSemaphorePermit,
}

impl<S> LimitedStream<S> {
    pub(crate) fn new(stream: S, permit: OwnedSemaphorePermit, idle_timeout: Duration) -> Self {
        Self {
            stream,
            idle_timeout,
            deadline: Box::pin(sleep(idle_timeout)),
            _permit: permit,
        }
    }

    /// Restarts the idle time.
    fn progress(&mut self) {
        let deadline = Instant::now() + self.idle_timeout;
        self.deadline.as_mut().reset(deadline);
    }

    /// Fails a pending operation once the idle time has run out.
    fn pending<T>(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<T>> {
        let deadline = self.deadline.as_mut().poll(cx);
        deadline.map(|()| Err(io::ErrorKind::TimedOut.into()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for LimitedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let filled = buf.filled().len();
        let result = Pin::new(&mut this.stream).poll_read(cx, buf);
        if result.is_pending() {
            return this.pending(cx);
        }
        // Not at the end of the input, nor on an error.
        if buf.filled().len() > filled {
            this.progress();
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for LimitedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.stream).poll_write(cx, buf);
        if result.is_pending() {
            return this.pending(cx);
        }
        if matches!(result, Poll::Ready(Ok(1..))) {
            this.progress();
        }
        result
    }

    // A flush or shutdown that completes moves no bytes of its own, so neither
    // restarts the idle time.
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.stream).poll_flush(cx);
        if result.is_pending() {
            return this.pending(cx);
        }
        result
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.stream).poll_shutdown(cx);
        if result.is_pending() {
            return this.pending(cx);
        }
        result
    }
}
