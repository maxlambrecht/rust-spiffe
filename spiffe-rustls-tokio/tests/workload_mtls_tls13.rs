#![expect(missing_docs, reason = "integration test")]
#![allow(
    unused_crate_dependencies,
    reason = "other test and example targets use them"
)]

#[cfg(test)]
mod support;
#[cfg(test)]
mod workload;

#[cfg(test)]
mod tests {

    use crate::workload::{exercise, Authorization};
    use rustls::version::TLS13;

    #[tokio::test]
    async fn returns_authorized_peer_identities() {
        exercise(&TLS13, Authorization::AcceptBoth).await;
    }

    #[tokio::test]
    async fn accept_fails_when_authorizer_rejects_client() {
        exercise(&TLS13, Authorization::RejectClient).await;
    }

    #[tokio::test]
    async fn connect_fails_when_authorizer_rejects_server() {
        exercise(&TLS13, Authorization::RejectServer).await;
    }
}
