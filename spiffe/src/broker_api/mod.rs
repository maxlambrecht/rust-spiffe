//! Experimental bindings for the [SPIFFE Broker API].
//!
//! A broker, such as a node proxy, uses the Broker API to get SVIDs and bundles for the
//! workloads it serves. Every request names one workload with a [`WorkloadReference`].
//! Build one from a [`WorkloadPidReference`] or a [`KubernetesObjectReference`] with
//! [`From`], which also sets the type URL that providers match.
//!
//! Each reference is valid only in a limited scope ([Broker API §3.1.2]): a PID reference on
//! the node where the process runs, and a Kubernetes object reference in the control plane
//! that owns the object. The `From` conversions only pack the reference and cannot enforce
//! that scope, so send each reference only to a provider in its scope.
//!
//! The [SPIFFE Broker Endpoint] requires mutual TLS with X509-SVIDs, so the generated client
//! has no plaintext `connect` and the caller builds the [`tonic::transport::Channel`]. The
//! channel must check the provider's SPIFFE ID. Every request must also carry the security
//! header. Use [`SecurityHeader`] as the interceptor of the generated client:
//!
//! ```no_run
//! # fn example(channel: tonic::transport::Channel) {
//! use spiffe::broker_api::SecurityHeader;
//! use spiffe::broker_api::pb::spiffe::broker::{
//!     api_client::ApiClient, KubernetesObjectKey, KubernetesObjectReference,
//!     KubernetesObjectType, WorkloadReference,
//! };
//!
//! let _client = ApiClient::with_interceptor(channel, SecurityHeader::new());
//! let _pod = WorkloadReference::from(KubernetesObjectReference {
//!     r#type: Some(KubernetesObjectType {
//!         plural: "pods".into(),
//!         group: "core".into(),
//!     }),
//!     key: Some(KubernetesObjectKey {
//!         namespace: "default".into(),
//!         name: "web-0".into(),
//!     }),
//!     uid: "a1b2c3d4-0000-0000-0000-000000000000".into(),
//! });
//! # }
//! ```
//!
//! To add other metadata to each request, use [`SecurityHeader::with_interceptor`].
//!
//! The `broker-api-server` feature adds the generated server: the `pb::spiffe::broker::api_server`
//! module, with the `Api` trait and the `ApiServer` service. A provider implements `Api`, and so
//! does a fake provider in a broker's tests. Each method of `Api` that the provider does not
//! implement answers `Unimplemented`, so an RPC added to the Broker API does not break a provider.
//! The generated server does not check the security header or the caller's SPIFFE ID. The
//! provider must check both.
//!
//! `broker-api` and `broker-api-server` are experimental: they do not break in compatible
//! releases, but they may change in any scheduled breaking release without a deprecation period.
//! Changes to the generated types, including new upstream fields and enum values, ship only in
//! breaking releases. The generated types also expose `prost` and `tonic`, so a major upgrade of
//! either can break users of this module. See the [stability and versioning policy].
//!
//! [stability and versioning policy]: https://github.com/maxlambrecht/rust-spiffe/blob/spiffe-0.20.1/STABILITY.md#experimental-features
//!
//! [`WorkloadReference`]: pb::spiffe::broker::WorkloadReference
//! [`WorkloadPidReference`]: pb::spiffe::broker::WorkloadPidReference
//! [`KubernetesObjectReference`]: pb::spiffe::broker::KubernetesObjectReference
//! [SPIFFE Broker API]: https://github.com/spiffe/spiffe/blob/14c9d4ff5094a8a6bd1613136bba3d4e46a799f7/standards/SPIFFE_Broker_API.md
//! [Broker API §3.1.2]: https://github.com/spiffe/spiffe/blob/14c9d4ff5094a8a6bd1613136bba3d4e46a799f7/standards/SPIFFE_Broker_API.md#312-reference-scope
//! [SPIFFE Broker Endpoint]: https://github.com/spiffe/spiffe/blob/14c9d4ff5094a8a6bd1613136bba3d4e46a799f7/standards/SPIFFE_Broker_Endpoint.md

use crate::broker_api::pb::spiffe::broker::{
    Jwtsvid, KubernetesObjectReference, WorkloadPidReference, WorkloadReference, X509svid,
};
use prost::Name;
use std::sync::Arc;
use tonic::metadata::{Ascii, MetadataKey, MetadataValue};

/// Generated protobuf bindings for the SPIFFE Broker API.
///
/// Generated from `standards/brokerapi.proto` at spiffe/spiffe commit `69464c3`. Don't edit
/// these files; regenerate them with `cargo run -p xtask -- gen spiffe` from the repository
/// root.
#[expect(
    clippy::allow_attributes_without_reason,
    clippy::derive_partial_eq_without_eq,
    clippy::doc_markdown,
    clippy::missing_errors_doc,
    clippy::too_long_first_doc_paragraph,
    missing_docs,
    unused_qualifications,
    unused_results
)]
pub mod pb {
    pub mod spiffe {
        pub mod broker {
            include!("pb/broker.rs");
        }
    }
}

const BROKER_HEADER_KEY: &str = "broker.spiffe.io";
const BROKER_HEADER_VALUE: &str = "true";

// These are fixed ASCII string literals, so parsing always succeeds.
static PARSED_HEADER_KEY: std::sync::LazyLock<MetadataKey<Ascii>> =
    std::sync::LazyLock::new(|| MetadataKey::from_static(BROKER_HEADER_KEY));

static PARSED_HEADER_VALUE: std::sync::LazyLock<MetadataValue<Ascii>> =
    std::sync::LazyLock::new(|| MetadataValue::from_static(BROKER_HEADER_VALUE));

/// Function that adds custom metadata to each request, for [`SecurityHeader::with_interceptor`].
pub type InterceptorFn =
    Arc<dyn Fn(&mut tonic::Request<()>) -> Result<(), tonic::Status> + Send + Sync>;

/// Interceptor that adds the Broker Endpoint security header, `broker.spiffe.io: true`, to
/// every request.
///
/// A provider rejects a request without this header with `InvalidArgument`.
#[derive(Clone, Default)]
pub struct SecurityHeader {
    extra: Option<InterceptorFn>,
}

impl SecurityHeader {
    /// Adds only the security header.
    pub fn new() -> Self {
        Self::default()
    }

    /// Runs `extra` on every request, then adds the security header.
    ///
    /// `extra` runs first, so it cannot remove or overwrite the security header.
    pub fn with_interceptor(extra: InterceptorFn) -> Self {
        Self { extra: Some(extra) }
    }
}

impl std::fmt::Debug for SecurityHeader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecurityHeader")
            .field("extra", &self.extra.is_some())
            .finish()
    }
}

impl tonic::service::Interceptor for SecurityHeader {
    fn call(
        &mut self,
        mut request: tonic::Request<()>,
    ) -> Result<tonic::Request<()>, tonic::Status> {
        if let Some(extra) = &self.extra {
            extra(&mut request)?;
        }
        request
            .metadata_mut()
            .insert(PARSED_HEADER_KEY.clone(), PARSED_HEADER_VALUE.clone());
        Ok(request)
    }
}

/// A PID reference is valid only on the node where the process runs.
///
/// Send the result only to a provider on that node (Broker API §3.1.2). This conversion
/// only packs the reference and cannot enforce that scope.
impl From<WorkloadPidReference> for WorkloadReference {
    fn from(reference: WorkloadPidReference) -> Self {
        pack(&reference)
    }
}

/// A Kubernetes object reference is valid only in the control plane that owns the object.
///
/// Send the result only to a provider for that control plane (Broker API §3.1.2). This
/// conversion only packs the reference and cannot enforce that scope.
impl From<KubernetesObjectReference> for WorkloadReference {
    fn from(reference: KubernetesObjectReference) -> Self {
        pack(&reference)
    }
}

// The SVID messages skip the generated `Debug`, so their private key or token never
// reaches a log. Like `PrivateKey` and the JWT `Token`, they show only the length of the key
// or token.
impl std::fmt::Debug for X509svid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("X509svid")
            .field("spiffe_id", &self.spiffe_id)
            .field("x509_svid", &self.x509_svid)
            .field(
                "x509_svid_key",
                &Redacted("PrivateKey", self.x509_svid_key.len()),
            )
            .field("bundle", &self.bundle)
            .field("hint", &self.hint)
            .finish()
    }
}

impl std::fmt::Debug for Jwtsvid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Jwtsvid")
            .field("spiffe_id", &self.spiffe_id)
            .field("svid", &Redacted("Token", self.svid.len()))
            .field("hint", &self.hint)
            .finish()
    }
}

struct Redacted(&'static str, usize);

impl std::fmt::Debug for Redacted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct(self.0).field("len", &self.1).finish()
    }
}

fn pack<M: Name>(reference: &M) -> WorkloadReference {
    WorkloadReference {
        reference: Some(prost_types::Any {
            type_url: M::type_url(),
            value: reference.encode_to_vec(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker_api::pb::spiffe::broker::{
        FetchJwtsvidResponse, KubernetesObjectKey, KubernetesObjectType,
        SubscribeToX509svidResponse,
    };
    use tonic::service::Interceptor as _;

    fn pod() -> KubernetesObjectReference {
        KubernetesObjectReference {
            r#type: Some(KubernetesObjectType {
                plural: "pods".into(),
                group: "core".into(),
            }),
            key: Some(KubernetesObjectKey {
                namespace: "default".into(),
                name: "web-0".into(),
            }),
            uid: "a1b2c3d4".into(),
        }
    }

    // SPIRE matches these exact strings; a missing domain is rejected as unsupported.
    #[test]
    fn references_carry_full_type_urls() {
        let pid = WorkloadReference::from(WorkloadPidReference { pid: 42 });
        assert_eq!(
            pid.reference.unwrap().type_url,
            "type.googleapis.com/spiffe.broker.WorkloadPIDReference"
        );
        let object = WorkloadReference::from(pod());
        assert_eq!(
            object.reference.unwrap().type_url,
            "type.googleapis.com/spiffe.broker.KubernetesObjectReference"
        );
    }

    #[test]
    fn kubernetes_reference_round_trips() {
        let any = WorkloadReference::from(pod()).reference.unwrap();
        assert_eq!(any.to_msg::<KubernetesObjectReference>().unwrap(), pod());
    }

    #[test]
    fn debug_hides_svid_secrets() {
        let x509 = X509svid {
            spiffe_id: "spiffe://td/w".into(),
            x509_svid: "chain".into(),
            x509_svid_key: "SECRET-KEY".into(),
            bundle: "roots".into(),
            hint: "internal".into(),
        };
        assert_eq!(
            format!("{x509:?}"),
            r#"X509svid { spiffe_id: "spiffe://td/w", x509_svid: b"chain", x509_svid_key: PrivateKey { len: 10 }, bundle: b"roots", hint: "internal" }"#
        );
        let jwt = Jwtsvid {
            spiffe_id: "spiffe://td/w".into(),
            svid: "SECRET-TOKEN".into(),
            hint: "internal".into(),
        };
        assert_eq!(
            format!("{jwt:?}"),
            r#"Jwtsvid { spiffe_id: "spiffe://td/w", svid: Token { len: 12 }, hint: "internal" }"#
        );
    }

    /// Formats the message built around each of two secrets, in both `Debug` styles. The
    /// output must not change with the secret, which rules out printing it whole, in part
    /// or encoded. `placeholder` and `visible` prove that the message was formatted.
    fn assert_debug_ignores_secret<S: Copy + AsRef<[u8]>, T: std::fmt::Debug>(
        build: impl Fn(S) -> T,
        secrets: [S; 2],
        placeholder: &str,
        visible: &str,
    ) {
        let [left, right] = secrets.map(|secret| secret.as_ref().to_vec());
        assert!(
            left.len() == right.len() && left.iter().zip(&right).all(|(a, b)| a != b),
            "fixtures must have one length and differ at every byte"
        );
        let [first, second] = secrets.map(build);
        for [output, other] in [
            [format!("{first:?}"), format!("{second:?}")],
            [format!("{first:#?}"), format!("{second:#?}")],
        ] {
            // Don't print the outputs: they differ only if one discloses its secret.
            assert!(output == other, "Debug output depends on the secret");
            let compact: String = output.chars().filter(|c| !c.is_whitespace()).collect();
            assert!(
                compact.contains(&format!("{placeholder}{{len:{}", left.len())),
                "{output}"
            );
            assert!(output.contains(visible), "{output}");
        }
    }

    // `xtask/src/proto_inventory.rs` lists every message that holds a secret; cover each
    // Broker API message on that list here.
    #[test]
    fn debug_hides_secrets_in_every_credential_message() {
        // The second pair is not UTF-8.
        let key_pairs: [[&'static [u8]; 2]; 2] = [
            [b"ABCDEFGHIJKL", b"012345678901"],
            [
                b"\x80\x81\x82\x83\x84\x85\x86\x87\x88\x89\x8a\x8b",
                b"\xf8\xf9\xfa\xfb\xfc\xfd\xfe\xff\xc0\xc1\xf5\xf6",
            ],
        ];
        let x509 = |key: &'static [u8]| X509svid {
            x509_svid_key: key.to_vec().into(),
            hint: "public-hint".into(),
            ..X509svid::default()
        };
        for keys in key_pairs {
            assert_debug_ignores_secret(x509, keys, "PrivateKey", "public-hint");
            assert_debug_ignores_secret(
                |key| SubscribeToX509svidResponse {
                    svids: vec![x509(key)],
                    crl: vec!["public-crl".into()],
                    ..SubscribeToX509svidResponse::default()
                },
                keys,
                "PrivateKey",
                "public-crl",
            );
        }
        // Shaped like compact JWTs.
        let tokens = ["eyJhbGci.eyJzdWIi.c2lnbmF0", "0123.456789012.34567890123"];
        let jwt = |token: &'static str| Jwtsvid {
            svid: token.into(),
            hint: "public-hint".into(),
            ..Jwtsvid::default()
        };
        assert_debug_ignores_secret(jwt, tokens, "Token", "public-hint");
        assert_debug_ignores_secret(
            |token| FetchJwtsvidResponse {
                svids: vec![jwt(token)],
            },
            tokens,
            "Token",
            "public-hint",
        );
    }

    // The header tests spell out `broker.spiffe.io: true`, the header that the Broker Endpoint
    // requires, so that a change to the constants above fails them.
    #[test]
    fn security_header_always_inserted() {
        let request = SecurityHeader::new()
            .call(tonic::Request::new(()))
            .expect("interceptor should succeed");
        assert_eq!(
            request.metadata().get("broker.spiffe.io").expect("present"),
            "true",
        );
    }

    #[test]
    fn custom_interceptor_metadata_added() {
        let interceptor: InterceptorFn = Arc::new(|req| {
            req.metadata_mut().insert(
                MetadataKey::from_static("authorization"),
                MetadataValue::from_static("Bearer test-token"),
            );
            Ok(())
        });
        let request = SecurityHeader::with_interceptor(interceptor)
            .call(tonic::Request::new(()))
            .expect("interceptor should succeed");
        assert_eq!(
            request.metadata().get("broker.spiffe.io").expect("present"),
            "true",
        );
        assert_eq!(
            request.metadata().get("authorization").expect("present"),
            "Bearer test-token",
        );
    }

    #[test]
    fn security_header_preserved_when_custom_interceptor_overwrites_it() {
        let interceptor: InterceptorFn = Arc::new(|req| {
            req.metadata_mut().remove("broker.spiffe.io");
            req.metadata_mut().insert(
                MetadataKey::from_static("broker.spiffe.io"),
                MetadataValue::from_static("false"),
            );
            Ok(())
        });
        let request = SecurityHeader::with_interceptor(interceptor)
            .call(tonic::Request::new(()))
            .expect("interceptor should succeed");
        assert_eq!(
            request.metadata().get("broker.spiffe.io").expect("present"),
            "true",
        );
    }

    #[test]
    fn custom_interceptor_error_propagates() {
        let interceptor: InterceptorFn =
            Arc::new(|_| Err(tonic::Status::internal("token expired")));
        let err = SecurityHeader::with_interceptor(interceptor)
            .call(tonic::Request::new(()))
            .expect_err("interceptor should fail");
        assert_eq!(err.code(), tonic::Code::Internal);
        assert_eq!(err.message(), "token expired");
    }

    // A broker can test against a fake provider that implements only the RPCs it needs. The
    // generated client calls the generated server in-process, through the security header.
    // An RPC that the provider does not implement answers `Unimplemented`. A request without
    // the security header reaches the provider, which must reject it.
    #[cfg(feature = "broker-api-server")]
    #[tokio::test]
    async fn generated_server_serves_the_generated_client() {
        use crate::broker_api::pb::spiffe::broker::api_client::ApiClient;
        use crate::broker_api::pb::spiffe::broker::api_server::{Api, ApiServer};
        use crate::broker_api::pb::spiffe::broker::{
            FetchJwtsvidRequest, SubscribeToX509svidRequest,
        };
        use tonic::codegen::{tokio_stream, BoxStream};
        use tonic::{Request, Response, Status};

        struct Provider;

        #[tonic::async_trait]
        impl Api for Provider {
            async fn subscribe_to_x509svid(
                &self,
                request: Request<SubscribeToX509svidRequest>,
            ) -> Result<Response<BoxStream<SubscribeToX509svidResponse>>, Status> {
                // The Broker Endpoint requires `InvalidArgument` for a missing header (section 6).
                let header = request.metadata().get("broker.spiffe.io");
                if header.is_none_or(|value| value != "true") {
                    return Err(Status::invalid_argument("no security header"));
                }
                if request.into_inner().reference != Some(WorkloadReference::from(pod())) {
                    return Err(Status::invalid_argument("unexpected reference"));
                }
                let svid = X509svid {
                    spiffe_id: "spiffe://example.org/web".into(),
                    ..Default::default()
                };
                let response = SubscribeToX509svidResponse {
                    svids: vec![svid],
                    ..Default::default()
                };
                Ok(Response::new(Box::pin(tokio_stream::iter([Ok(response)]))))
            }
        }

        let mut client =
            ApiClient::with_interceptor(ApiServer::new(Provider), SecurityHeader::new());
        let request = SubscribeToX509svidRequest {
            reference: Some(WorkloadReference::from(pod())),
        };
        let mut stream = client
            .subscribe_to_x509svid(request)
            .await
            .expect("subscribe")
            .into_inner();
        let message = stream
            .message()
            .await
            .expect("message")
            .expect("one message");
        let ids: Vec<&str> = message
            .svids
            .iter()
            .map(|svid| svid.spiffe_id.as_str())
            .collect();
        assert_eq!(ids, ["spiffe://example.org/web"]);
        assert!(stream.message().await.expect("end of stream").is_none());

        let status = client
            .fetch_jwtsvid(FetchJwtsvidRequest::default())
            .await
            .expect_err("not implemented by the provider");
        assert_eq!(status.code(), tonic::Code::Unimplemented);

        // The reference is correct, so only the header check can reject the request.
        let status = ApiClient::new(ApiServer::new(Provider))
            .subscribe_to_x509svid(SubscribeToX509svidRequest {
                reference: Some(WorkloadReference::from(pod())),
            })
            .await
            .expect_err("no security header");
        assert_eq!(status.code(), tonic::Code::InvalidArgument);
        assert_eq!(status.message(), "no security header");
    }
}
