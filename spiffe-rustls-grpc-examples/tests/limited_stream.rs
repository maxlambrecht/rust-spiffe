//! The stream wrapper that gives the server examples their connection limit and
//! idle timeout.
#![allow(unused_crate_dependencies, reason = "shared with the example binaries")]

#[path = "../src/bin/limited_stream/mod.rs"]
mod limited_stream;

#[cfg(test)]
mod tests {
    use crate::limited_stream::LimitedStream;
    use std::future::Future;
    use std::io::ErrorKind;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{duplex, AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};
    use tokio::sync::Semaphore;
    use tokio::time::{sleep, timeout, Instant};

    const IDLE: Duration = Duration::from_secs(60);

    /// The server side, the client side, and a limit of one connection.
    fn pair() -> (LimitedStream<DuplexStream>, DuplexStream, Arc<Semaphore>) {
        let connections = Arc::new(Semaphore::new(1));
        let permit = Arc::clone(&connections).try_acquire_owned().unwrap();
        let (server, client) = duplex(16);
        (
            LimitedStream::new(server, permit, IDLE),
            client,
            connections,
        )
    }

    /// Fails the test instead of hanging it when the idle time never runs out.
    async fn within<T>(operation: impl Future<Output = T>) -> T {
        timeout(IDLE * 10, operation).await.unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_client_fails_the_read() {
        let (mut server, _client, _connections) = pair();
        let start = Instant::now();
        let error = within(server.read_u8()).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::TimedOut);
        assert_eq!(start.elapsed(), IDLE);
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_stops_reading_fails_the_write() {
        let (mut server, _client, _connections) = pair();
        let start = Instant::now();
        // More than the buffer holds.
        let error = within(server.write_all(&[0; 32])).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::TimedOut);
        assert_eq!(start.elapsed(), IDLE);
    }

    #[tokio::test(start_paused = true)]
    async fn a_read_restarts_the_idle_time() {
        let (mut server, mut client, _connections) = pair();
        let start = Instant::now();
        for _ in 0..3 {
            sleep(IDLE / 2).await;
            client.write_u8(1).await.unwrap();
            let _byte = server.read_u8().await.unwrap();
        }
        let _error = within(server.read_u8()).await.unwrap_err();
        assert_eq!(start.elapsed(), IDLE * 5 / 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_write_restarts_the_idle_time() {
        let (mut server, _client, _connections) = pair();
        let start = Instant::now();
        for _ in 0..3 {
            sleep(IDLE / 2).await;
            server.write_u8(1).await.unwrap();
        }
        let _error = within(server.read_u8()).await.unwrap_err();
        assert_eq!(start.elapsed(), IDLE * 5 / 2);
    }

    #[tokio::test(start_paused = true)]
    async fn flushing_does_not_restart_the_idle_time() {
        let (mut server, _client, _connections) = pair();
        let start = Instant::now();
        sleep(IDLE / 2).await;
        server.flush().await.unwrap();
        let _error = within(server.read_u8()).await.unwrap_err();
        assert_eq!(start.elapsed(), IDLE);
    }

    #[tokio::test(start_paused = true)]
    async fn an_empty_write_does_not_restart_the_idle_time() {
        let (mut server, _client, _connections) = pair();
        let start = Instant::now();
        sleep(IDLE / 2).await;
        assert_eq!(server.write(&[]).await.unwrap(), 0);
        let _error = within(server.read_u8()).await.unwrap_err();
        assert_eq!(start.elapsed(), IDLE);
    }

    #[tokio::test(start_paused = true)]
    async fn the_end_of_the_input_does_not_restart_the_idle_time() {
        let (mut server, mut client, _connections) = pair();
        let start = Instant::now();
        // Fills the buffer, so that the last write has to wait.
        server.write_all(&[0; 16]).await.unwrap();
        client.shutdown().await.unwrap();
        sleep(IDLE / 2).await;
        assert_eq!(server.read(&mut [0; 1]).await.unwrap(), 0);
        let _error = within(server.write_u8(1)).await.unwrap_err();
        assert_eq!(start.elapsed(), IDLE);
    }

    #[tokio::test]
    async fn dropping_the_stream_releases_the_permit() {
        let (server, _client, connections) = pair();
        assert_eq!(connections.available_permits(), 0);
        drop(server);
        assert_eq!(connections.available_permits(), 1);
    }
}
