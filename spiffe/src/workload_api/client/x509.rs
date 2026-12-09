use super::normalize_bundle_keys;
use crate::workload_api::pb::workload::{
    X509BundlesRequest, X509BundlesResponse, X509svid, X509svidRequest, X509svidResponse,
};
use crate::workload_api::x509_context::X509Context;
use crate::{WorkloadApiClient, WorkloadApiError, X509Bundle, X509BundleSet, X509Svid};
use futures::{Stream, StreamExt as _};
#[cfg(feature = "x509-source")]
use std::collections::BTreeSet;
use std::sync::Arc;

impl WorkloadApiClient {
    /// Fetches the default X.509 SVID for the calling workload from the SPIFFE Workload API.
    ///
    /// Certificate revocation lists (CRLs) in the response are ignored.
    ///
    /// # Errors
    ///
    /// Returns a [`WorkloadApiError`] if the gRPC request fails, the response stream
    /// ends unexpectedly, or the received data is invalid.
    pub async fn fetch_x509_svid(&self) -> Result<X509Svid, WorkloadApiError> {
        let request = X509svidRequest::default();

        let mut client = self.client.clone();
        let grpc_stream_response: tonic::Response<tonic::Streaming<X509svidResponse>> = client
            .fetch_x509svid(request)
            .await
            .map_err(WorkloadApiError::from_status)?;

        let resp = Self::first_message(grpc_stream_response.into_inner()).await?;

        Self::parse_x509_svid_from_grpc_response(&resp)
    }

    /// Fetches all X.509 SVIDs available to the calling workload from the SPIFFE Workload API.
    ///
    /// Certificate revocation lists (CRLs) in the response are ignored.
    ///
    /// # Errors
    ///
    /// Returns a [`WorkloadApiError`] if the gRPC request fails, the response stream
    /// ends unexpectedly, or the received data is invalid.
    pub async fn fetch_all_x509_svids(&self) -> Result<Vec<X509Svid>, WorkloadApiError> {
        let request = X509svidRequest::default();

        let mut client = self.client.clone();

        let grpc_stream_response: tonic::Response<tonic::Streaming<X509svidResponse>> = client
            .fetch_x509svid(request)
            .await
            .map_err(WorkloadApiError::from_status)?;

        let response = Self::first_message(grpc_stream_response.into_inner()).await?;
        Self::parse_x509_svids_from_grpc_response(&response)
    }

    /// Fetches the current X.509 bundle set from the SPIFFE Workload API.
    ///
    /// Certificate revocation lists (CRLs) in the response are ignored.
    ///
    /// # Errors
    ///
    /// Returns a [`WorkloadApiError`] if the gRPC request fails, the response stream
    /// ends unexpectedly, or the received data is invalid.
    pub async fn fetch_x509_bundles(&self) -> Result<X509BundleSet, WorkloadApiError> {
        let request = X509BundlesRequest::default();

        let mut client = self.client.clone();

        let grpc_stream_response: tonic::Response<tonic::Streaming<X509BundlesResponse>> = client
            .fetch_x509_bundles(request)
            .await
            .map_err(WorkloadApiError::from_status)?;

        let response = Self::first_message(grpc_stream_response.into_inner()).await?;

        Self::parse_x509_bundle_set_from_grpc_response(response)
    }

    /// Fetches the current X.509 context (SVIDs and bundles).
    ///
    /// Certificate revocation lists (CRLs) in the response are ignored.
    ///
    /// # Errors
    ///
    /// Returns a [`WorkloadApiError`] if the Workload API request fails, the response
    /// stream terminates unexpectedly, or the received data cannot be parsed.
    #[cfg(feature = "x509")]
    pub async fn fetch_x509_context(&self) -> Result<X509Context, WorkloadApiError> {
        let request = X509svidRequest::default();

        let mut client = self.client.clone();

        let grpc_stream_response: tonic::Response<tonic::Streaming<X509svidResponse>> = client
            .fetch_x509svid(request)
            .await
            .map_err(WorkloadApiError::from_status)?;

        let response = Self::first_message(grpc_stream_response.into_inner()).await?;
        Self::parse_x509_context_from_grpc_response(response)
    }

    #[cfg_attr(
        not(feature = "x509-source"),
        doc = crate::doc_links::docs_rs_link!("`crate::X509Source`", "struct.X509Source.html")
    )]
    /// Streams X.509 context updates from the Workload API.
    ///
    /// Certificate revocation lists (CRLs) in the response are ignored.
    ///
    /// The stream ends when the server closes the connection. This stream does not
    /// automatically reconnect; if you need resilience and automatic reconnection,
    /// use [`crate::X509Source`].
    ///
    /// # Errors
    ///
    /// Returns a [`WorkloadApiError`] if the Workload API stream cannot be
    /// established or the initial request fails.
    ///
    pub async fn stream_x509_contexts(
        &self,
    ) -> Result<
        impl Stream<Item = Result<X509Context, WorkloadApiError>> + Send + Unpin + 'static + use<>,
        WorkloadApiError,
    > {
        let request = X509svidRequest::default();

        let mut client = self.client.clone();

        let response = client
            .fetch_x509svid(request)
            .await
            .map_err(WorkloadApiError::from_status)?;
        let stream = response.into_inner().map(|message| {
            message
                .map_err(WorkloadApiError::from_status)
                .and_then(Self::parse_x509_context_from_grpc_response)
        });
        Ok(Box::pin(stream))
    }

    #[cfg_attr(
        not(feature = "x509-source"),
        doc = crate::doc_links::docs_rs_link!("`crate::X509Source`", "struct.X509Source.html")
    )]
    /// Streams default X.509 SVID updates from the Workload API.
    ///
    /// Certificate revocation lists (CRLs) in the response are ignored.
    ///
    /// The stream ends when the server closes the connection. This stream does not
    /// automatically reconnect; if you need resilience and automatic reconnection,
    /// use [`crate::X509Source`].
    ///
    /// # Errors
    ///
    /// Returns a [`WorkloadApiError`] if the stream cannot be established or if a
    /// stream item fails to be received or parsed.
    pub async fn stream_x509_svids(
        &self,
    ) -> Result<
        impl Stream<Item = Result<X509Svid, WorkloadApiError>> + Send + Unpin + 'static + use<>,
        WorkloadApiError,
    > {
        let request = X509svidRequest::default();

        let mut client = self.client.clone();

        let response = client
            .fetch_x509svid(request)
            .await
            .map_err(WorkloadApiError::from_status)?;
        let stream = response.into_inner().map(|message| {
            let resp = message.map_err(WorkloadApiError::from_status)?;
            Self::parse_x509_svid_from_grpc_response(&resp)
        });
        Ok(Box::pin(stream))
    }

    #[cfg_attr(
        not(feature = "x509-source"),
        doc = crate::doc_links::docs_rs_link!("`crate::X509Source`", "struct.X509Source.html")
    )]
    /// Streams X.509 bundle set updates from the Workload API.
    ///
    /// Certificate revocation lists (CRLs) in the response are ignored.
    ///
    /// The stream ends when the server closes the connection. This stream does not
    /// automatically reconnect; if you need resilience and automatic reconnection,
    /// use [`crate::X509Source`].
    ///
    /// # Errors
    ///
    /// Returns a [`WorkloadApiError`] if the Workload API stream cannot be
    /// established or the initial request fails.
    pub async fn stream_x509_bundles(
        &self,
    ) -> Result<
        impl Stream<Item = Result<X509BundleSet, WorkloadApiError>> + Send + Unpin + 'static + use<>,
        WorkloadApiError,
    > {
        let request = X509BundlesRequest::default();

        let mut client = self.client.clone();

        let response = client
            .fetch_x509_bundles(request)
            .await
            .map_err(WorkloadApiError::from_status)?;
        let stream = response.into_inner().map(|message| {
            message
                .map_err(WorkloadApiError::from_status)
                .and_then(Self::parse_x509_bundle_set_from_grpc_response)
        });
        Ok(Box::pin(stream))
    }
}

/// Required bundle of each `X509SVID` in an `X509SVIDResponse`.
pub(crate) const X509_SVID_BUNDLE_FIELD: &str = "X509SVID.bundle";
/// Required certificate chain of each `X509SVID` in an `X509SVIDResponse`.
pub(crate) const X509_SVID_CERTIFICATE_FIELD: &str = "X509SVID.x509_svid";
/// Required private key of each `X509SVID` in an `X509SVIDResponse`.
pub(crate) const X509_SVID_KEY_FIELD: &str = "X509SVID.x509_svid_key";

/// Why an `X509SVIDResponse` was not turned into an [`X509Context`], for `X509Source`.
///
/// Direct callers see the [`WorkloadApiError`] this converts into. The source also needs
/// to know which held SVIDs and bundles an empty `X509SVID.bundle`, `X509SVID.x509_svid` or
/// `X509SVID.x509_svid_key` replaces, because the Workload API forbids keeping them (§4.4).
#[cfg(feature = "x509-source")]
#[derive(Debug)]
pub(crate) enum X509ContextUpdateError {
    /// At least one SVID had an empty `bundle`, `x509_svid` or `x509_svid_key`.
    EmptyValue(EmptyValueTargets),
    /// Any other failure, as direct callers see it.
    Other(WorkloadApiError),
}

/// What the empty required values of an `X509SVIDResponse` replace.
#[cfg(feature = "x509-source")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EmptyValueTargets {
    /// The missing field direct callers see.
    field: &'static str,
    /// The held bundles replaced by entries with an empty `bundle`, if there are any.
    bundles: Option<EmptySvidBundleTargets>,
    /// The held SVIDs replaced by entries with an empty `x509_svid` or `x509_svid_key`, if
    /// there are any.
    svids: Option<EmptySvidTargets>,
}

#[cfg(feature = "x509-source")]
impl EmptyValueTargets {
    pub(crate) const fn new(
        field: &'static str,
        bundles: Option<EmptySvidBundleTargets>,
        svids: Option<EmptySvidTargets>,
    ) -> Self {
        Self {
            field,
            bundles,
            svids,
        }
    }

    /// Targets for an empty value whose response is unknown, as a client error reports it:
    /// every held SVID, or every held SVID's bundle.
    fn from_missing_field(field: &'static str) -> Option<Self> {
        match field {
            X509_SVID_BUNDLE_FIELD => Some(Self::new(
                field,
                Some(EmptySvidBundleTargets::held_svids_only()),
                None,
            )),
            X509_SVID_CERTIFICATE_FIELD | X509_SVID_KEY_FIELD => Some(Self::new(
                field,
                None,
                Some(EmptySvidTargets::held_svids_only()),
            )),
            _ => None,
        }
    }

    /// The missing field direct callers see: the first one the client checks.
    pub(crate) const fn field(&self) -> &'static str {
        self.field
    }

    /// The held bundles the empty `bundle` values replace, if any arrived.
    pub(crate) const fn bundles(&self) -> Option<&EmptySvidBundleTargets> {
        self.bundles.as_ref()
    }

    /// The held SVIDs the empty `x509_svid` and `x509_svid_key` values replace, if any
    /// arrived.
    pub(crate) const fn svids(&self) -> Option<&EmptySvidTargets> {
        self.svids.as_ref()
    }
}

/// The trust domains whose held bundles the empty `bundle` of one or more `X509SVID` entries
/// replaces.
///
/// An accepted entry's bundle is keyed by its leaf certificate's trust domain, and a
/// conforming agent names the same SPIFFE ID in `spiffe_id`. Nothing compares the two on an
/// entry that is rejected, so both are targets.
#[cfg(feature = "x509-source")]
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct EmptySvidBundleTargets {
    /// Trust domains of the entries' leaf certificates and of their `spiffe_id` fields, where
    /// those can be read.
    trust_domains: BTreeSet<crate::TrustDomain>,
    /// Whether the trust domains of all held SVIDs are targets too, because the chain or leaf
    /// certificate of an entry is one the accepted path rejects.
    held_svids: bool,
}

#[cfg(feature = "x509-source")]
impl EmptySvidBundleTargets {
    pub(crate) const fn new(trust_domains: BTreeSet<crate::TrustDomain>, held_svids: bool) -> Self {
        Self {
            trust_domains,
            held_svids,
        }
    }

    /// Targets for an empty bundle whose entry is unknown: the held SVIDs' trust domains.
    pub(crate) const fn held_svids_only() -> Self {
        Self::new(BTreeSet::new(), true)
    }

    /// Trust domains of the entries' leaf certificates and of their `spiffe_id` fields.
    pub(crate) const fn trust_domains(&self) -> &BTreeSet<crate::TrustDomain> {
        &self.trust_domains
    }

    /// Whether the trust domains of all held SVIDs are targets too.
    pub(crate) const fn includes_held_svids(&self) -> bool {
        self.held_svids
    }

    fn add(&mut self, trust_domain: &crate::TrustDomain) {
        if !self.trust_domains.contains(trust_domain) {
            self.trust_domains.insert(trust_domain.clone());
        }
    }

    /// Adds the trust domains `entry` may have been for.
    fn add_entry(&mut self, entry: &X509svid) {
        if let Ok(named) = crate::SpiffeId::new(entry.spiffe_id.as_str()) {
            self.add(named.trust_domain());
        }
        // The leaf is read as the accepted path reads it. A leaf that path rejects can't say
        // which trust domain the bundle was for.
        match crate::svid::x509::leaf_spiffe_id(entry.x509_svid.as_ref()) {
            Ok(spiffe_id) => self.add(spiffe_id.trust_domain()),
            Err(_) => self.held_svids = true,
        }
    }
}

/// The SPIFFE IDs whose held SVIDs the empty `x509_svid` or `x509_svid_key` of one or more
/// `X509SVID` entries replaces.
///
/// An accepted entry's SVID has its leaf certificate's SPIFFE ID, and a conforming agent
/// names the same one in `spiffe_id`. Nothing compares the two on an entry that is
/// rejected, so both are targets.
#[cfg(feature = "x509-source")]
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct EmptySvidTargets {
    /// SPIFFE IDs of the entries' leaf certificates and `spiffe_id` fields, where those can
    /// be read.
    spiffe_ids: BTreeSet<crate::SpiffeId>,
    /// Whether every held SVID is a target, because an entry names no SPIFFE ID that can be
    /// read.
    held_svids: bool,
}

#[cfg(feature = "x509-source")]
impl EmptySvidTargets {
    pub(crate) const fn new(spiffe_ids: BTreeSet<crate::SpiffeId>, held_svids: bool) -> Self {
        Self {
            spiffe_ids,
            held_svids,
        }
    }

    /// Targets for an empty value whose entry is unknown: every held SVID.
    pub(crate) const fn held_svids_only() -> Self {
        Self::new(BTreeSet::new(), true)
    }

    /// SPIFFE IDs of the entries' leaf certificates and of their `spiffe_id` fields.
    // Read only by the `fuzzing` module, which also needs `workload-api-jwt`.
    #[cfg(all(fuzzing, feature = "workload-api-jwt"))]
    pub(crate) const fn spiffe_ids(&self) -> &BTreeSet<crate::SpiffeId> {
        &self.spiffe_ids
    }

    /// Whether every held SVID is a target.
    // Read only by the `fuzzing` module, which also needs `workload-api-jwt`.
    #[cfg(all(fuzzing, feature = "workload-api-jwt"))]
    pub(crate) const fn includes_held_svids(&self) -> bool {
        self.held_svids
    }

    /// Whether a held SVID with `spiffe_id` is a target.
    pub(crate) fn contains(&self, spiffe_id: &crate::SpiffeId) -> bool {
        self.held_svids || self.spiffe_ids.contains(spiffe_id)
    }

    /// Adds the SPIFFE IDs `entry` may have been for: its `spiffe_id` field, and its leaf
    /// read as the accepted path reads it. If neither can be read, every held SVID.
    fn add_entry(&mut self, entry: &X509svid) {
        let named = crate::SpiffeId::new(entry.spiffe_id.as_str()).ok();
        let leaf = crate::svid::x509::leaf_spiffe_id(entry.x509_svid.as_ref()).ok();
        if named.is_none() && leaf.is_none() {
            self.held_svids = true;
        }
        self.spiffe_ids.extend([named, leaf].into_iter().flatten());
    }
}

#[cfg(feature = "x509-source")]
impl From<WorkloadApiError> for X509ContextUpdateError {
    fn from(error: WorkloadApiError) -> Self {
        match error {
            // Without the response, the entry is unknown.
            WorkloadApiError::MissingRequiredField { field } => {
                EmptyValueTargets::from_missing_field(field).map_or(
                    Self::Other(WorkloadApiError::MissingRequiredField { field }),
                    Self::EmptyValue,
                )
            }
            other => Self::Other(other),
        }
    }
}

#[cfg(feature = "x509-source")]
impl From<X509ContextUpdateError> for WorkloadApiError {
    fn from(error: X509ContextUpdateError) -> Self {
        match error {
            X509ContextUpdateError::EmptyValue(targets) => Self::MissingRequiredField {
                field: targets.field(),
            },
            X509ContextUpdateError::Other(error) => error,
        }
    }
}

#[cfg(feature = "x509-source")]
impl WorkloadApiClient {
    /// Streams X.509 contexts for `X509Source`, naming what empty required values replace.
    pub(crate) async fn stream_x509_context_updates(
        &self,
    ) -> Result<
        impl Stream<Item = Result<X509Context, X509ContextUpdateError>> + Send + 'static + use<>,
        WorkloadApiError,
    > {
        let mut client = self.client.clone();
        let response = client
            .fetch_x509svid(X509svidRequest::default())
            .await
            .map_err(WorkloadApiError::from_status)?;
        let stream = response.into_inner().map(|message| {
            message
                .map_err(|status| WorkloadApiError::from_status(status).into())
                .and_then(Self::parse_x509_context_update)
        });
        Ok(Box::pin(stream))
    }

    /// Parses a response like [`Self::parse_x509_context_from_grpc_response`], but reports
    /// empty `X509SVID.bundle`, `X509SVID.x509_svid` and `X509SVID.x509_svid_key` values with
    /// the held SVIDs and bundles they may replace, across all entries.
    pub(crate) fn parse_x509_context_update(
        response: X509svidResponse,
    ) -> Result<X509Context, X509ContextUpdateError> {
        let mut bundles = None::<EmptySvidBundleTargets>;
        let mut svids = None::<EmptySvidTargets>;
        for entry in &response.svids {
            if entry.bundle.is_empty() {
                bundles.get_or_insert_default().add_entry(entry);
            }
            if entry.x509_svid.is_empty() || entry.x509_svid_key.is_empty() {
                svids.get_or_insert_default().add_entry(entry);
            }
        }
        if bundles.is_some() || svids.is_some() {
            // Report the field direct callers see, which may be another entry's empty
            // `spiffe_id`. The check fails: an entry has an empty required field.
            if let Err(WorkloadApiError::MissingRequiredField { field }) =
                Self::validate_required_x509_svid_fields(&response)
            {
                return Err(X509ContextUpdateError::EmptyValue(EmptyValueTargets::new(
                    field, bundles, svids,
                )));
            }
        }
        Self::parse_x509_context_from_grpc_response(response).map_err(X509ContextUpdateError::Other)
    }
}

impl WorkloadApiClient {
    pub(crate) fn parse_x509_svid_from_grpc_response(
        response: &X509svidResponse,
    ) -> Result<X509Svid, WorkloadApiError> {
        Self::validate_required_x509_svid_fields(response)?;
        let mut selected = None;
        for (index, entry) in response.svids.iter().enumerate() {
            let (svid, _) = Self::parse_x509_svid_entry(entry)?;
            if index == 0 {
                selected = Some(svid);
            }
        }
        selected.ok_or(WorkloadApiError::EmptyResponse)
    }

    pub(crate) fn parse_x509_svids_from_grpc_response(
        response: &X509svidResponse,
    ) -> Result<Vec<X509Svid>, WorkloadApiError> {
        Self::validate_required_x509_svid_fields(response)?;

        response
            .svids
            .iter()
            .map(|svid| Self::parse_x509_svid_entry(svid).map(|(svid, _)| svid))
            .collect()
    }

    pub(crate) fn parse_x509_bundle_set_from_grpc_response(
        response: X509BundlesResponse,
    ) -> Result<X509BundleSet, WorkloadApiError> {
        let field = "X509BundlesResponse.bundles";
        if response.bundles.is_empty() {
            return Err(WorkloadApiError::MissingRequiredField { field });
        }

        let bundles = normalize_bundle_keys(response.bundles, field)?;
        let mut bundle_set = X509BundleSet::new();
        for (trust_domain, bundle_data) in bundles {
            let bundle = X509Bundle::parse_from_der(trust_domain, &bundle_data)?;
            bundle_set.add_bundle(bundle);
        }

        Ok(bundle_set)
    }

    pub(crate) fn parse_x509_context_from_grpc_response(
        response: X509svidResponse,
    ) -> Result<X509Context, WorkloadApiError> {
        Self::validate_required_x509_svid_fields(&response)?;

        let mut svids: Vec<Arc<X509Svid>> = Vec::new();
        let mut bundle_set = X509BundleSet::new();

        for svid in response.svids {
            let (x509_svid, bundle) = Self::parse_x509_svid_entry(&svid)?;
            if bundle_set
                .get_ref(bundle.trust_domain())
                .is_some_and(|existing| !existing.has_same_authorities(&bundle))
            {
                return Err(WorkloadApiError::InvalidResponseField {
                    field: "X509SVID.bundle",
                });
            }
            svids.push(Arc::new(x509_svid));
            bundle_set.add_bundle(bundle);
        }

        let field = "X509SVIDResponse.federated_bundles";
        let federated_bundles = normalize_bundle_keys(response.federated_bundles, field)?;
        if federated_bundles
            .keys()
            .any(|trust_domain| bundle_set.get_ref(trust_domain).is_some())
        {
            return Err(WorkloadApiError::InvalidResponseField { field });
        }
        for (trust_domain, bundle) in federated_bundles {
            let x509_bundle = X509Bundle::parse_from_der(trust_domain, bundle.as_ref())?;
            bundle_set.add_bundle(x509_bundle);
        }

        Ok(X509Context::new(svids, Arc::new(bundle_set)))
    }

    fn validate_required_x509_svid_fields(
        response: &X509svidResponse,
    ) -> Result<(), WorkloadApiError> {
        if response.svids.is_empty() {
            return Err(WorkloadApiError::MissingRequiredField {
                field: "X509SVIDResponse.svids",
            });
        }
        // Retain the existing required-bundle check before other entry checks.
        if response.svids.iter().any(|svid| svid.bundle.is_empty()) {
            return Err(WorkloadApiError::MissingRequiredField {
                field: X509_SVID_BUNDLE_FIELD,
            });
        }

        for svid in &response.svids {
            for (empty, field) in [
                (svid.spiffe_id.is_empty(), "X509SVID.spiffe_id"),
                (svid.x509_svid.is_empty(), X509_SVID_CERTIFICATE_FIELD),
                (svid.x509_svid_key.is_empty(), X509_SVID_KEY_FIELD),
            ] {
                if empty {
                    return Err(WorkloadApiError::MissingRequiredField { field });
                }
            }
        }

        Ok(())
    }

    fn parse_x509_svid_entry(svid: &X509svid) -> Result<(X509Svid, X509Bundle), WorkloadApiError> {
        let hint = (!svid.hint.is_empty()).then(|| Arc::<str>::from(svid.hint.as_str()));
        let parsed = X509Svid::parse_from_der_with_hint(
            svid.x509_svid.as_ref(),
            svid.x509_svid_key.as_ref(),
            hint,
        )?;
        let bundle = X509Bundle::parse_from_der(
            parsed.spiffe_id().trust_domain().clone(),
            svid.bundle.as_ref(),
        )?;
        Ok((parsed, bundle))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{TrustDomain, X509SvidError};
    use std::collections::HashMap;

    fn x509_svid(bundle: &[u8]) -> X509svid {
        let cert = include_bytes!("../../../tests/testdata/svid/x509/1-svid-chain.der");
        let key = include_bytes!("../../../tests/testdata/svid/x509/1-key.der");
        X509svid {
            spiffe_id: "spiffe://example.org/workload".into(),
            x509_svid: cert.to_vec().into(),
            x509_svid_key: key.to_vec().into(),
            bundle: bundle.to_vec().into(),
            hint: String::new(),
        }
    }

    fn assert_missing_required_local_bundle<T>(result: &Result<T, WorkloadApiError>) {
        assert!(matches!(
            result,
            Err(WorkloadApiError::MissingRequiredField {
                field: "X509SVID.bundle"
            })
        ));
    }

    #[test]
    fn x509_context_rejects_empty_required_local_bundle() {
        let response = X509svidResponse {
            svids: vec![x509_svid(&[])],
            ..X509svidResponse::default()
        };

        let result = WorkloadApiClient::parse_x509_context_from_grpc_response(response);

        assert_missing_required_local_bundle(&result);
    }

    #[test]
    fn default_x509_svid_parser_rejects_empty_required_bundle_in_complete_response() {
        let bundle = include_bytes!("../../../tests/testdata/bundle/x509/cert1.der");
        let response = X509svidResponse {
            // Even though the selected default entry is valid, a malformed later entry
            // makes the complete Workload API response invalid and must discard it.
            svids: vec![x509_svid(bundle), x509_svid(&[])],
            ..X509svidResponse::default()
        };

        let result = WorkloadApiClient::parse_x509_svid_from_grpc_response(&response);

        assert_missing_required_local_bundle(&result);
    }

    #[test]
    fn all_x509_svids_parser_rejects_empty_required_local_bundle() {
        let response = X509svidResponse {
            svids: vec![x509_svid(&[])],
            ..X509svidResponse::default()
        };

        let result = WorkloadApiClient::parse_x509_svids_from_grpc_response(&response);

        assert_missing_required_local_bundle(&result);
    }

    #[cfg(feature = "x509-source")]
    #[test]
    fn x509_context_update_names_the_trust_domains_of_empty_svid_bundles() {
        let local_bundle = include_bytes!("../../../tests/testdata/bundle/x509/cert1.der");
        let other_leaf = include_bytes!("../../../tests/testdata/x509_verify/leaf-other.der");
        let example = TrustDomain::new("example.org").unwrap();
        let other = TrustDomain::new("other.org").unwrap();
        let update = |svids: Vec<X509svid>| {
            let response = X509svidResponse {
                svids,
                ..X509svidResponse::default()
            };
            // Direct callers keep seeing the field error.
            assert_missing_required_local_bundle(
                &WorkloadApiClient::parse_x509_context_from_grpc_response(response.clone()),
            );
            match WorkloadApiClient::parse_x509_context_update(response) {
                Err(X509ContextUpdateError::EmptyValue(targets)) => {
                    assert_eq!(targets.field(), X509_SVID_BUNDLE_FIELD);
                    assert_eq!(targets.svids(), None);
                    targets.bundles().cloned().unwrap()
                }
                other => panic!("unexpected result: {other:?}"),
            }
        };
        let targets = |trust_domains: &[&TrustDomain], held_svids| {
            EmptySvidBundleTargets::new(
                trust_domains.iter().map(|&td| td.clone()).collect(),
                held_svids,
            )
        };

        // A federated SVID whose bundle arrived empty.
        let mut federated = x509_svid(&[]);
        federated.spiffe_id = "spiffe://other.org/workload".into();
        federated.x509_svid = other_leaf.to_vec().into();
        assert_eq!(
            update(vec![x509_svid(local_bundle), federated.clone()]),
            targets(&[&other], false)
        );

        // The bundle is keyed by the leaf, which `spiffe_id` may not match: both are named.
        let mut mismatched = x509_svid(&[]);
        mismatched.spiffe_id = "spiffe://other.org/workload".into();
        assert_eq!(
            update(vec![mismatched.clone()]),
            targets(&[&other, &example], false)
        );

        // An unreadable `spiffe_id` names nothing; the leaf still does.
        for spiffe_id in ["", "not a spiffe id"] {
            let mut unnamed = federated.clone();
            unnamed.spiffe_id = spiffe_id.into();
            assert_eq!(update(vec![unnamed]), targets(&[&other], false));
        }

        // An unreadable leaf could be for any held SVID.
        let mut unreadable = mismatched;
        unreadable.x509_svid = b"not a certificate".to_vec().into();
        assert_eq!(update(vec![unreadable.clone()]), targets(&[&other], true));

        // Every entry with an empty bundle adds its trust domains.
        let mut local = x509_svid(&[]);
        local.spiffe_id = "not a spiffe id".into();
        assert_eq!(
            update(vec![local, federated, unreadable]),
            targets(&[&example, &other], true)
        );
    }

    #[cfg(feature = "x509-source")]
    #[test]
    fn x509_context_update_names_the_identities_of_empty_certificates_and_keys() {
        let bundle = include_bytes!("../../../tests/testdata/bundle/x509/cert1.der");
        let other_leaf = include_bytes!("../../../tests/testdata/x509_verify/leaf-other.der");
        // The SPIFFE ID of `1-svid-chain.der`.
        let workload = crate::SpiffeId::new("spiffe://example.org/service").unwrap();
        let other = crate::SpiffeId::new("spiffe://other.org/workload").unwrap();
        let update = |svids: Vec<X509svid>| {
            let response = X509svidResponse {
                svids,
                ..X509svidResponse::default()
            };
            let direct = WorkloadApiClient::parse_x509_context_from_grpc_response(response.clone())
                .unwrap_err();
            match WorkloadApiClient::parse_x509_context_update(response) {
                Err(X509ContextUpdateError::EmptyValue(targets)) => {
                    // Direct callers keep seeing the same field error.
                    let WorkloadApiError::MissingRequiredField { field } = direct else {
                        panic!("unexpected error: {direct:?}");
                    };
                    assert_eq!(targets.field(), field);
                    targets
                }
                other => panic!("unexpected result: {other:?}"),
            }
        };
        let svids = |spiffe_ids: &[&crate::SpiffeId], held_svids| {
            Some(EmptySvidTargets::new(
                spiffe_ids.iter().map(|&id| id.clone()).collect(),
                held_svids,
            ))
        };
        let entry = |spiffe_id: &str, leaf: &[u8], key: &[u8]| X509svid {
            spiffe_id: spiffe_id.into(),
            x509_svid: leaf.to_vec().into(),
            x509_svid_key: key.to_vec().into(),
            ..x509_svid(bundle)
        };
        let leaf = include_bytes!("../../../tests/testdata/svid/x509/1-svid-chain.der");

        // An empty key: the leaf and `spiffe_id` agree.
        let targets = update(vec![entry(&workload.to_string(), leaf, &[])]);
        assert_eq!(targets.field(), X509_SVID_KEY_FIELD);
        assert_eq!(targets.svids().cloned(), svids(&[&workload], false));
        assert_eq!(targets.bundles(), None);

        // An empty certificate: only `spiffe_id` names the identity.
        let targets = update(vec![
            x509_svid(bundle),
            entry(&other.to_string(), &[], b"key"),
        ]);
        assert_eq!(targets.field(), X509_SVID_CERTIFICATE_FIELD);
        assert_eq!(targets.svids().cloned(), svids(&[&other], false));

        // Nothing compares `spiffe_id` with the leaf on a rejected entry: both are named.
        let targets = update(vec![entry(&workload.to_string(), other_leaf, &[])]);
        assert_eq!(targets.svids().cloned(), svids(&[&workload, &other], false));

        // A leaf the accepted path rejects names nothing; `spiffe_id` still does.
        let ca = include_bytes!("../../../tests/testdata/x509_verify/leaf-ca.der");
        let targets = update(vec![entry(&other.to_string(), ca, &[])]);
        assert_eq!(targets.svids().cloned(), svids(&[&other], false));

        // Neither can be read: every held SVID.
        for spiffe_id in ["", "not a spiffe id"] {
            for leaf in [&[][..], b"not a certificate", ca] {
                let targets = update(vec![entry(spiffe_id, leaf, &[])]);
                assert_eq!(targets.svids().cloned(), svids(&[], true), "{spiffe_id:?}");
            }
        }

        // An empty bundle and key on one entry name both; the bundle is the field reported.
        let mut both = entry(&workload.to_string(), leaf, &[]);
        both.bundle = Vec::new().into();
        let targets = update(vec![both]);
        assert_eq!(targets.field(), X509_SVID_BUNDLE_FIELD);
        assert_eq!(targets.svids().cloned(), svids(&[&workload], false));
        assert_eq!(
            targets.bundles().cloned(),
            Some(EmptySvidBundleTargets::new(
                BTreeSet::from([workload.trust_domain().clone()]),
                false
            ))
        );

        // An identity named by several entries, as `spiffe_id` and as the leaf, is one
        // target, and so is its trust domain.
        let named_only = entry(&workload.to_string(), &[], b"key");
        let mut leaf_only = entry("", leaf, &[]);
        leaf_only.bundle = Vec::new().into();
        let mut repeated = entry(&workload.to_string(), leaf, &[]);
        repeated.bundle = Vec::new().into();
        let targets = update(vec![
            repeated.clone(),
            named_only.clone(),
            repeated.clone(),
            leaf_only.clone(),
            named_only,
            leaf_only,
            repeated,
        ]);
        assert_eq!(targets.svids().cloned(), svids(&[&workload], false));
        assert_eq!(
            targets.bundles().cloned(),
            Some(EmptySvidBundleTargets::new(
                BTreeSet::from([workload.trust_domain().clone()]),
                false
            ))
        );

        // An earlier entry's empty `spiffe_id` is the field reported, and the later entry's
        // empty key still names its identity.
        let mut unnamed = x509_svid(bundle);
        unnamed.spiffe_id.clear();
        let targets = update(vec![unnamed, entry(&other.to_string(), other_leaf, &[])]);
        assert_eq!(targets.field(), "X509SVID.spiffe_id");
        assert_eq!(targets.svids().cloned(), svids(&[&other], false));
    }

    #[test]
    fn every_x509_parser_rejects_an_svid_whose_key_does_not_match_its_leaf() {
        let bundle = include_bytes!("../../../tests/testdata/bundle/x509/cert1.der");
        let mut mismatched = x509_svid(bundle);
        mismatched.x509_svid_key =
            include_bytes!("../../../tests/testdata/svid/x509/svid-with-dns-key.der")
                .to_vec()
                .into();
        // A mismatched later entry discards the complete response, not only that entry.
        let response = X509svidResponse {
            svids: vec![x509_svid(bundle), mismatched],
            ..X509svidResponse::default()
        };
        let is_mismatch = |error: &WorkloadApiError| {
            matches!(
                error,
                WorkloadApiError::X509Svid(X509SvidError::PrivateKeyMismatch)
            )
        };

        let error = WorkloadApiClient::parse_x509_svid_from_grpc_response(&response).unwrap_err();
        assert!(is_mismatch(&error), "{error:?}");
        let error = WorkloadApiClient::parse_x509_svids_from_grpc_response(&response).unwrap_err();
        assert!(is_mismatch(&error), "{error:?}");
        let error = WorkloadApiClient::parse_x509_context_from_grpc_response(response).unwrap_err();
        assert!(is_mismatch(&error), "{error:?}");
    }

    #[test]
    fn x509_context_accepts_empty_optional_federated_bundle() {
        let local_bundle = include_bytes!("../../../tests/testdata/bundle/x509/cert1.der");
        let federated_trust_domain = TrustDomain::new("federated.example.org").unwrap();
        let response = X509svidResponse {
            svids: vec![x509_svid(local_bundle)],
            federated_bundles: HashMap::from([(
                federated_trust_domain.to_string(),
                Vec::new().into(),
            )]),
            ..X509svidResponse::default()
        };

        let context = WorkloadApiClient::parse_x509_context_from_grpc_response(response).unwrap();
        let bundle = context
            .bundle_set()
            .get(&federated_trust_domain)
            .expect("empty federated bundle should remain present in the complete update");

        assert_eq!(bundle.authorities(), []);
    }
    #[test]
    fn x509_context_rejects_missing_required_identity_metadata_and_svids() {
        let mut entry = x509_svid(include_bytes!(
            "../../../tests/testdata/bundle/x509/cert1.der"
        ));
        entry.spiffe_id.clear();
        for (svids, field) in [
            (vec![], "X509SVIDResponse.svids"),
            (vec![entry], "X509SVID.spiffe_id"),
        ] {
            let response = X509svidResponse {
                svids,
                ..Default::default()
            };
            assert!(
                matches!(WorkloadApiClient::parse_x509_context_from_grpc_response(response),
                Err(WorkloadApiError::MissingRequiredField { field: actual }) if actual == field)
            );
        }
    }
}
