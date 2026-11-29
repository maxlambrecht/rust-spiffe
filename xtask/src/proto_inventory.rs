//! Inventory of the generated messages that can print a secret through `Debug`.
//!
//! Secret material is a private key, a JWT-SVID token or an X.509-SVID key. A `string` or
//! `bytes` field, or a `google.protobuf.StringValue` or `BytesValue` field, can declare it,
//! so every such field reachable from a generation target must be listed as secret or
//! public. `cargo run -p xtask -- verify secrets` fails until a new field is classified.
//!
//! The inventory and the redaction cover declared credential fields only. A credential that
//! a peer or caller puts inside another `google.protobuf` type is not redacted: for
//! example, the `Any` payload of a vendor-specific Broker workload reference, or a custom
//! claim in the `Struct` of a `ValidateJWTSVIDResponse`. `Debug` prints those.

use anyhow::ensure;
use prost_types::field_descriptor_proto::Type;
use prost_types::{DescriptorProto, FieldDescriptorProto, FileDescriptorSet};
use std::collections::BTreeSet;

/// Fields that hold secret material. Generation skips the derived `Debug` of each
/// message that declares one.
pub(crate) const SECRET_FIELDS: &[&str] = &[
    // Workload API
    "ValidateJWTSVIDRequest.svid",
    "JWTSVID.svid",
    "X509SVID.x509_svid_key",
    // Broker API
    "spiffe.broker.JWTSVID.svid",
    "spiffe.broker.X509SVID.x509_svid_key",
    // SPIRE delegated identity
    "spire.api.agent.delegatedidentity.v1.X509SVIDWithKey.x509_svid_key",
    "spire.api.types.JWTSVID.token",
];

/// Every message that holds a secret field, directly or nested. Each one needs a test that
/// formats it with a sentinel secret:
///
/// - Workload API: `spiffe/src/workload_api/secret_debug_tests.rs`
/// - Broker API: the `debug_hides_*` tests in `spiffe/src/broker_api/mod.rs`
/// - SPIRE: `spire-api/tests/protobuf_debug_redaction.rs`
const SECRET_MESSAGES: &[&str] = &[
    // Workload API
    "JWTSVID",
    "JWTSVIDResponse",
    "ValidateJWTSVIDRequest",
    "X509SVID",
    "X509SVIDResponse",
    // Broker API
    "spiffe.broker.FetchJWTSVIDResponse",
    "spiffe.broker.JWTSVID",
    "spiffe.broker.SubscribeToX509SVIDResponse",
    "spiffe.broker.X509SVID",
    // SPIRE delegated identity
    "spire.api.agent.delegatedidentity.v1.FetchJWTSVIDsResponse",
    "spire.api.agent.delegatedidentity.v1.SubscribeToX509SVIDsResponse",
    "spire.api.agent.delegatedidentity.v1.X509SVIDWithKey",
    "spire.api.types.JWTSVID",
];

/// Fields that hold no secret material: certificates, bundles, CRLs and request or identity
/// metadata. `Entry` messages are the key and value of a map field.
const PUBLIC_FIELDS: &[&str] = &[
    // Workload API
    "JWTBundlesResponse.BundlesEntry.key",
    "JWTBundlesResponse.BundlesEntry.value",
    "JWTSVID.hint",
    "JWTSVID.spiffe_id",
    "JWTSVIDRequest.audience",
    "JWTSVIDRequest.spiffe_id",
    "ValidateJWTSVIDRequest.audience",
    "ValidateJWTSVIDResponse.spiffe_id",
    "X509BundlesResponse.BundlesEntry.key",
    "X509BundlesResponse.BundlesEntry.value",
    "X509BundlesResponse.crl",
    "X509SVID.bundle",
    "X509SVID.hint",
    "X509SVID.spiffe_id",
    "X509SVID.x509_svid",
    "X509SVIDResponse.FederatedBundlesEntry.key",
    "X509SVIDResponse.FederatedBundlesEntry.value",
    "X509SVIDResponse.crl",
    // Broker API
    "spiffe.broker.FetchJWTSVIDRequest.audience",
    "spiffe.broker.FetchJWTSVIDRequest.spiffe_id",
    "spiffe.broker.JWTSVID.hint",
    "spiffe.broker.JWTSVID.spiffe_id",
    "spiffe.broker.KubernetesObjectKey.name",
    "spiffe.broker.KubernetesObjectKey.namespace",
    "spiffe.broker.KubernetesObjectReference.uid",
    "spiffe.broker.KubernetesObjectType.group",
    "spiffe.broker.KubernetesObjectType.plural",
    "spiffe.broker.SubscribeToJWTBundlesResponse.BundlesEntry.key",
    "spiffe.broker.SubscribeToJWTBundlesResponse.BundlesEntry.value",
    "spiffe.broker.SubscribeToX509BundlesResponse.BundlesEntry.key",
    "spiffe.broker.SubscribeToX509BundlesResponse.BundlesEntry.value",
    "spiffe.broker.SubscribeToX509BundlesResponse.crl",
    "spiffe.broker.SubscribeToX509SVIDResponse.FederatedBundlesEntry.key",
    "spiffe.broker.SubscribeToX509SVIDResponse.FederatedBundlesEntry.value",
    "spiffe.broker.SubscribeToX509SVIDResponse.crl",
    "spiffe.broker.X509SVID.bundle",
    "spiffe.broker.X509SVID.hint",
    "spiffe.broker.X509SVID.spiffe_id",
    "spiffe.broker.X509SVID.x509_svid",
    // SPIRE delegated identity
    "spire.api.agent.delegatedidentity.v1.FetchJWTSVIDsRequest.audience",
    "spire.api.agent.delegatedidentity.v1.SubscribeToJWTBundlesResponse.BundlesEntry.key",
    "spire.api.agent.delegatedidentity.v1.SubscribeToJWTBundlesResponse.BundlesEntry.value",
    "spire.api.agent.delegatedidentity.v1.SubscribeToX509BundlesResponse.CaCertificatesEntry.key",
    "spire.api.agent.delegatedidentity.v1.SubscribeToX509BundlesResponse.CaCertificatesEntry.value",
    "spire.api.agent.delegatedidentity.v1.SubscribeToX509SVIDsResponse.federates_with",
    "spire.api.types.JWTSVID.hint",
    "spire.api.types.SPIFFEID.path",
    "spire.api.types.SPIFFEID.trust_domain",
    "spire.api.types.Selector.type",
    "spire.api.types.Selector.value",
    "spire.api.types.X509SVID.cert_chain",
    "spire.api.types.X509SVID.hint",
];

pub(crate) struct DataField {
    name: String,
    /// A member of a declared `oneof`, not the synthetic one of a proto3 `optional`.
    in_oneof: bool,
}

pub(crate) struct Message {
    name: String,
    map_entry: bool,
    /// Fields that can declare a secret.
    data_fields: Vec<DataField>,
    /// Fully qualified types of the other message fields.
    nested_types: Vec<String>,
}

/// All messages of a proto and its imports, except `google.protobuf`.
pub(crate) fn messages(set: &FileDescriptorSet) -> Vec<Message> {
    let mut messages = Vec::new();
    for file in &set.file {
        if file.package() == "google.protobuf" {
            continue;
        }
        let mut pending: Vec<(String, &DescriptorProto)> = file
            .message_type
            .iter()
            .map(|message| (file.package().to_owned(), message))
            .collect();
        while let Some((scope, descriptor)) = pending.pop() {
            let name = format!("{scope}.{}", descriptor.name());
            let name = name.trim_start_matches('.').to_owned();
            pending.extend(
                descriptor
                    .nested_type
                    .iter()
                    .map(|nested| (name.clone(), nested)),
            );
            messages.push(message(name, descriptor));
        }
    }
    messages
}

fn message(name: String, descriptor: &DescriptorProto) -> Message {
    let mut data_fields = Vec::new();
    let mut nested_types = Vec::new();
    for field in &descriptor.field {
        if holds_data(field) {
            data_fields.push(DataField {
                name: format!("{name}.{}", field.name()),
                in_oneof: field.oneof_index.is_some() && !field.proto3_optional(),
            });
            continue;
        }
        if matches!(field.r#type(), Type::Message | Type::Group) {
            nested_types.push(field.type_name().trim_start_matches('.').to_owned());
        }
    }
    Message {
        map_entry: descriptor
            .options
            .as_ref()
            .is_some_and(prost_types::MessageOptions::map_entry),
        name,
        data_fields,
        nested_types,
    }
}

fn holds_data(field: &FieldDescriptorProto) -> bool {
    match field.r#type() {
        Type::String | Type::Bytes => true,
        Type::Message => matches!(
            field.type_name(),
            ".google.protobuf.StringValue" | ".google.protobuf.BytesValue"
        ),
        _ => false,
    }
}

/// The messages that declare a secret field, as `skip_debug` paths. Fails where skipping
/// the message's derived `Debug` would not redact the field.
pub(crate) fn secret_owners(
    messages: &[Message],
    secret_fields: &[&str],
) -> anyhow::Result<Vec<String>> {
    let mut owners = Vec::new();
    for message in messages {
        let mut holds_secret = false;
        for field in &message.data_fields {
            if !secret_fields.contains(&field.name.as_str()) {
                continue;
            }
            ensure!(
                !field.in_oneof,
                "secret field {} is in a oneof: prost derives Debug for the oneof, and \
                 xtask cannot redact it yet",
                field.name
            );
            ensure!(
                !message.map_entry,
                "secret field {} is in a map: a map has no generated message to redact, \
                 and xtask cannot redact it yet",
                field.name
            );
            holds_secret = true;
        }
        if holds_secret {
            owners.push(format!(".{}", message.name));
        }
    }
    Ok(owners)
}

/// Every message that holds a secret field, directly or nested.
fn secret_holders<'a>(messages: &'a [Message], secret_fields: &[&str]) -> BTreeSet<&'a str> {
    let mut holders: BTreeSet<&str> = messages
        .iter()
        .filter(|message| {
            message
                .data_fields
                .iter()
                .any(|field| secret_fields.contains(&field.name.as_str()))
        })
        .map(|message| message.name.as_str())
        .collect();

    // Add containing messages until none is left.
    loop {
        let containing: Vec<&str> = messages
            .iter()
            .filter(|message| {
                !holders.contains(message.name.as_str())
                    && message
                        .nested_types
                        .iter()
                        .any(|nested| holders.contains(nested.as_str()))
            })
            .map(|message| message.name.as_str())
            .collect();
        if containing.is_empty() {
            return holders;
        }
        holders.extend(containing);
    }
}

/// Fails unless the lists in this module describe exactly these messages.
pub(crate) fn check_classification(messages: &[Message]) -> anyhow::Result<()> {
    let actual: BTreeSet<&str> = messages
        .iter()
        .flat_map(|message| message.data_fields.iter().map(|field| field.name.as_str()))
        .collect();
    let classified: BTreeSet<&str> = SECRET_FIELDS.iter().chain(PUBLIC_FIELDS).copied().collect();

    let unclassified: Vec<_> = actual.difference(&classified).collect();
    let stale: Vec<_> = classified.difference(&actual).collect();
    ensure!(
        unclassified.is_empty() && stale.is_empty(),
        "unclassified fields: {unclassified:#?}\nstale entries: {stale:#?}\n\
         List a field that holds a key or token in SECRET_FIELDS, regenerate, then redact \
         and test it. List any other field in PUBLIC_FIELDS."
    );
    ensure!(
        classified.len() == SECRET_FIELDS.len() + PUBLIC_FIELDS.len(),
        "a field is listed twice"
    );

    let holders = secret_holders(messages, SECRET_FIELDS);
    let listed: BTreeSet<&str> = SECRET_MESSAGES.iter().copied().collect();
    ensure!(
        holders == listed,
        "update SECRET_MESSAGES and cover each added message with a redaction test. \
         Holders: {holders:#?}"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A field of the message `Probe`, in a proto that imports the wrapper types.
    fn probe(declaration: &str) -> Vec<Message> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "rust-spiffe-inventory-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let proto = dir.join("probe.proto");
        std::fs::write(
            &proto,
            format!(
                "syntax = \"proto3\";\nimport \"google/protobuf/wrappers.proto\";\n\
                 message Probe {{ {declaration} }}\n"
            ),
        )
        .unwrap();
        let set = protox::compile([&proto], [&dir]).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        messages(&set)
    }

    fn owners(declaration: &str, field: &str) -> anyhow::Result<Vec<String>> {
        secret_owners(&probe(declaration), &[field])
    }

    #[test]
    fn string_bytes_and_wrapper_fields_need_classification() {
        for kind in [
            "string",
            "bytes",
            "google.protobuf.StringValue",
            "google.protobuf.BytesValue",
        ] {
            assert_eq!(
                owners(&format!("{kind} token = 1;"), "Probe.token").unwrap(),
                [".Probe"],
                "{kind}"
            );
        }
    }

    #[test]
    fn proto3_optional_secret_is_redacted_by_its_message() {
        assert_eq!(
            owners("optional string token = 1;", "Probe.token").unwrap(),
            [".Probe"]
        );
    }

    #[test]
    fn secrets_that_a_message_cannot_redact_are_rejected() {
        for (declaration, field, reason) in [
            ("oneof result { string token = 1; }", "Probe.token", "oneof"),
            (
                "map<string, bytes> keys = 1;",
                "Probe.KeysEntry.value",
                "map",
            ),
        ] {
            let error = owners(declaration, field).unwrap_err().to_string();
            assert!(error.contains(reason), "{error}");
        }
    }
}
