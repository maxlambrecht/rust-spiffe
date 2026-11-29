// FetchX509SVID fields from spiffe-rustls/tests/support/workload_wire.rs.
// Omitted fields are unused by this test service.

#[expect(
    clippy::empty_structs_with_brackets,
    reason = "prost Message derive requires braces for empty messages"
)]
#[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
pub(super) struct X509svidRequest {}

#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct X509svidResponse {
    #[prost(message, repeated, tag = "1")]
    pub svids: Vec<X509svid>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct X509svid {
    #[prost(string, tag = "1")]
    pub spiffe_id: String,
    #[prost(bytes = "bytes", tag = "2")]
    pub x509_svid: prost::bytes::Bytes,
    #[prost(bytes = "bytes", tag = "3")]
    pub x509_svid_key: prost::bytes::Bytes,
    #[prost(bytes = "bytes", tag = "4")]
    pub bundle: prost::bytes::Bytes,
}
