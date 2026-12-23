use super::normalize_bundle_keys;
use crate::svid::jwt::MAX_JWT_AUDIENCE_COUNT;
use crate::workload_api::pb::workload::{
    JwtBundlesRequest, JwtBundlesResponse, Jwtsvid, JwtsvidRequest, JwtsvidResponse,
    ValidateJwtsvidRequest, ValidateJwtsvidResponse,
};
use crate::{
    JwtBundle, JwtBundleSet, JwtSvid, JwtSvidError, SpiffeId, WorkloadApiClient, WorkloadApiError,
};
use futures::{Stream, StreamExt as _};
use std::str::FromStr as _;
use std::sync::Arc;
use std::time::SystemTime;
use time::OffsetDateTime;

impl WorkloadApiClient {
    /// Fetches the current set of JWT bundles from the SPIFFE Workload API.
    ///
    /// This method establishes a streaming gRPC request to the Workload API
    /// and returns the latest JWT bundle set received from the server.
    ///
    /// # Errors
    ///
    /// Returns a [`WorkloadApiError`] if the gRPC request fails, the stream
    /// terminates unexpectedly, or an invalid response is received.
    pub async fn fetch_jwt_bundles(&self) -> Result<JwtBundleSet, WorkloadApiError> {
        let request = JwtBundlesRequest::default();

        let mut client = self.client.clone();

        let grpc_stream_response: tonic::Response<tonic::Streaming<JwtBundlesResponse>> = client
            .fetch_jwt_bundles(request)
            .await
            .map_err(WorkloadApiError::from_status)?;

        let response = Self::first_message(grpc_stream_response.into_inner()).await?;
        Self::parse_jwt_bundle_set_from_grpc_response(response)
    }

    /// Fetches a [`JwtSvid`] for the given audience, for the workload's default identity.
    ///
    /// The request asks for all identities the workload is entitled to, and this
    /// method returns the first in response order. To ask for one identity, use
    /// [`Self::fetch_jwt_svid_for`]. `JwtSource::fetch_jwt_svid` takes the same
    /// arguments.
    ///
    /// Every entry in the response is parsed, and every value in every token's
    /// `aud` must be one of the requested audiences. The tokens are parsed without
    /// local signature verification.
    ///
    /// # Errors
    ///
    /// Returns a [`WorkloadApiError`] if the JWT-SVID request fails or the Workload API
    /// returns an invalid or empty response. An audience mismatch returns
    /// [`WorkloadApiError::InvalidResponseField`].
    ///
    /// An empty `audience`, or one with an empty value, returns
    /// [`WorkloadApiError::EmptyAudience`], and one with more than
    /// [`MAX_JWT_AUDIENCE_COUNT`] values returns
    /// [`WorkloadApiError::TooManyAudiences`], without sending a request.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use std::time::Duration;
    /// use tokio::time::timeout;
    ///
    /// # async fn example(client: spiffe::WorkloadApiClient) -> Result<(), Box<dyn std::error::Error>> {
    /// let fetch = client.fetch_jwt_svid(["service-a"]);
    /// let svid = timeout(Duration::from_secs(10), fetch).await??;
    /// let bearer = svid.token();
    /// # let _ = bearer;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn fetch_jwt_svid<I>(&self, audience: I) -> Result<JwtSvid, WorkloadApiError>
    where
        I: IntoIterator,
        I::Item: AsRef<str>,
    {
        self.fetch_first_jwt_svid(requested_audience(audience)?, None)
            .await
    }

    /// Fetches a [`JwtSvid`] for the given audience, for the identity `spiffe_id`.
    ///
    /// The request asks for `spiffe_id` only. Every token's subject must match it,
    /// and every value in every token's `aud` must be one of the requested
    /// audiences. This method returns the first token in response order.
    /// `JwtSource::fetch_jwt_svid_for` takes the same arguments. The tokens are
    /// parsed without local signature verification.
    ///
    /// # Errors
    ///
    /// Returns a [`WorkloadApiError`] if the JWT-SVID request fails or the Workload API
    /// returns an invalid or empty response. A subject or audience mismatch returns
    /// [`WorkloadApiError::InvalidResponseField`].
    ///
    /// An empty `audience`, or one with an empty value, returns
    /// [`WorkloadApiError::EmptyAudience`], and one with more than
    /// [`MAX_JWT_AUDIENCE_COUNT`] values returns
    /// [`WorkloadApiError::TooManyAudiences`], without sending a request.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use std::time::Duration;
    /// use tokio::time::timeout;
    ///
    /// # async fn example(client: spiffe::WorkloadApiClient) -> Result<(), Box<dyn std::error::Error>> {
    /// let spiffe_id = "spiffe://example.org/myservice".parse()?;
    /// let fetch = client.fetch_jwt_svid_for(["service-a"], &spiffe_id);
    /// let svid = timeout(Duration::from_secs(10), fetch).await??;
    /// assert_eq!(svid.spiffe_id(), &spiffe_id);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn fetch_jwt_svid_for<I>(
        &self,
        audience: I,
        spiffe_id: &SpiffeId,
    ) -> Result<JwtSvid, WorkloadApiError>
    where
        I: IntoIterator,
        I::Item: AsRef<str>,
    {
        self.fetch_first_jwt_svid(requested_audience(audience)?, Some(spiffe_id))
            .await
    }

    /// Fetches all JWT-SVIDs for the given audience, one for each identity the
    /// workload is entitled to.
    ///
    /// Each returned [`JwtSvid`] may include an optional **hint** (via [`JwtSvid::hint`])
    /// that can be used to disambiguate which SVID to use.
    ///
    /// This method returns the full parsed list in response order. Every value in
    /// every token's `aud` must be one of the requested audiences. To ask for one
    /// identity, use [`Self::fetch_all_jwt_svids_for`]. The tokens are parsed
    /// without local signature verification.
    ///
    /// # Errors
    ///
    /// Returns a [`WorkloadApiError`] if the JWT-SVID request fails or the Workload API
    /// returns an invalid or empty response. An audience mismatch returns
    /// [`WorkloadApiError::InvalidResponseField`].
    ///
    /// An empty `audience`, or one with an empty value, returns
    /// [`WorkloadApiError::EmptyAudience`], and one with more than
    /// [`MAX_JWT_AUDIENCE_COUNT`] values returns
    /// [`WorkloadApiError::TooManyAudiences`], without sending a request.
    pub async fn fetch_all_jwt_svids<I>(
        &self,
        audience: I,
    ) -> Result<Vec<JwtSvid>, WorkloadApiError>
    where
        I: IntoIterator,
        I::Item: AsRef<str>,
    {
        self.fetch_jwt_svid_list(&requested_audience(audience)?, None)
            .await
    }

    /// Fetches all JWT-SVIDs for the given audience whose identity is `spiffe_id`.
    ///
    /// The request asks for `spiffe_id` only. This method returns the full parsed
    /// list in response order. Every token's subject must match `spiffe_id`, and
    /// every value in every token's `aud` must be one of the requested audiences.
    /// The tokens are parsed without local signature verification.
    ///
    /// # Errors
    ///
    /// Returns a [`WorkloadApiError`] if the JWT-SVID request fails or the Workload API
    /// returns an invalid or empty response. A subject or audience mismatch returns
    /// [`WorkloadApiError::InvalidResponseField`].
    ///
    /// An empty `audience`, or one with an empty value, returns
    /// [`WorkloadApiError::EmptyAudience`], and one with more than
    /// [`MAX_JWT_AUDIENCE_COUNT`] values returns
    /// [`WorkloadApiError::TooManyAudiences`], without sending a request.
    pub async fn fetch_all_jwt_svids_for<I>(
        &self,
        audience: I,
        spiffe_id: &SpiffeId,
    ) -> Result<Vec<JwtSvid>, WorkloadApiError>
    where
        I: IntoIterator,
        I::Item: AsRef<str>,
    {
        self.fetch_jwt_svid_list(&requested_audience(audience)?, Some(spiffe_id))
            .await
    }

    /// Fetches the JWT-SVID whose Workload API hint matches `hint`.
    ///
    /// Wrapper around [`WorkloadApiClient::fetch_all_jwt_svids`] that selects
    /// the first parsed [`JwtSvid`] in response order with the requested hint.
    ///
    /// The hint is **not** part of the JWT token; it is transport metadata provided by the SPIFFE
    /// Workload API to help identify a specific SVID when multiple are available.
    ///
    /// The result can be for any of the workload's identities: in SPIRE a hint is
    /// a label an operator sets on a registration entry, and moving it to another
    /// entry changes the identity this method returns, without an error. To pin
    /// the identity, use [`Self::fetch_all_jwt_svids_for`] and select by
    /// [`JwtSvid::hint`], or compare [`JwtSvid::spiffe_id`] with the one you expect.
    ///
    /// Every value in every token's `aud` must be one of the requested audiences,
    /// before hint selection.
    ///
    /// # Errors
    ///
    /// Returns a [`WorkloadApiError`] if the JWT-SVID request fails, the Workload API response is
    /// invalid (including an audience mismatch), or no JWT-SVID with the requested
    /// hint is found ([`WorkloadApiError::HintNotFound`]).
    ///
    /// An empty `audience`, or one with an empty value, returns
    /// [`WorkloadApiError::EmptyAudience`], and one with more than
    /// [`MAX_JWT_AUDIENCE_COUNT`] values returns
    /// [`WorkloadApiError::TooManyAudiences`], without sending a request.
    pub async fn fetch_jwt_svid_by_hint<I>(
        &self,
        audience: I,
        hint: impl AsRef<str>,
    ) -> Result<JwtSvid, WorkloadApiError>
    where
        I: IntoIterator,
        I::Item: AsRef<str>,
    {
        let hint = hint.as_ref();
        let all = self.fetch_all_jwt_svids(audience).await?;
        all.into_iter()
            .find(|s| s.hint() == Some(hint))
            .ok_or_else(|| WorkloadApiError::HintNotFound(hint.to_owned()))
    }

    /// The first parsed JWT-SVID in response order. `audience` comes from
    /// [`requested_audience`]; `JwtSource` passes the same list to its retry.
    pub(crate) async fn fetch_first_jwt_svid(
        &self,
        audience: Vec<String>,
        spiffe_id: Option<&SpiffeId>,
    ) -> Result<JwtSvid, WorkloadApiError> {
        #[cfg(test)]
        if let Some(fetch) = &self.jwt_fetch_hook {
            return fetch(audience, spiffe_id.cloned()).await;
        }

        let response = self.fetch_jwt(&audience, spiffe_id).await?;
        let mut selected = None;
        for (index, entry) in response.svids.iter().enumerate() {
            let svid = Self::parse_jwt_svid_entry(entry, &audience, spiffe_id)?;
            if index == 0 {
                selected = Some(svid);
            }
        }
        selected.ok_or(WorkloadApiError::EmptyResponse)
    }

    async fn fetch_jwt_svid_list(
        &self,
        audience: &[String],
        spiffe_id: Option<&SpiffeId>,
    ) -> Result<Vec<JwtSvid>, WorkloadApiError> {
        let response = self.fetch_jwt(audience, spiffe_id).await?;
        response
            .svids
            .iter()
            .map(|entry| Self::parse_jwt_svid_entry(entry, audience, spiffe_id))
            .collect()
    }

    /// Validates a JWT-SVID token for the given audience and returns the parsed [`JwtSvid`].
    ///
    /// A token over the encoded [input-size limits](crate::svid::jwt#input-size-limits)
    /// is rejected without calling the Workload API. Any other token is sent,
    /// even if it is malformed.
    ///
    /// The Workload API endpoint verifies the token's signature against the
    /// workload's JWT bundles. Its answer is then checked, not trusted: after a
    /// successful RPC, the response must carry the required fields, and the
    /// token, parsed with [`JwtSvid::parse_insecure`], must:
    ///
    /// - have `audience` among the values of its `aud` claim (exact match,
    ///   including case; other values are allowed),
    /// - be valid now: its `exp` must be after the current time and a present
    ///   `nbf` at or before it, read from one clock observation with no
    ///   clock-skew leeway, as in offline verification. A present `nbf` must be
    ///   a `NumericDate` offline verification accepts,
    /// - have the subject that the response's `spiffe_id` names.
    ///
    /// The signature is left to the agent. Whether the token's SPIFFE ID may call
    /// you is left to the caller: compare [`JwtSvid::spiffe_id`] with the IDs you
    /// allow.
    ///
    /// SPIRE accepts a token up to one minute after its `exp` or before its
    /// `nbf`. This method rejects such a token.
    ///
    /// # Errors
    ///
    /// Returns a [`WorkloadApiError`] if:
    /// - the token is over a size limit ([`JwtSvidError::InvalidJwtFormat`], or
    ///   [`JwtSvidError::InvalidBase64`] for the header or claims segment),
    /// - the Workload API rejects the token or the RPC fails,
    /// - the response omits its `spiffe_id` or required claims, or a required
    ///   claim is malformed ([`WorkloadApiError::MissingRequiredField`],
    ///   [`WorkloadApiError::InvalidResponseField`]),
    /// - the token cannot be parsed ([`WorkloadApiError::JwtSvid`]),
    /// - the response's `spiffe_id` is not the token's subject
    ///   ([`WorkloadApiError::InvalidResponseField`] for
    ///   `ValidateJWTSVIDResponse.spiffe_id`),
    /// - the token's `aud` does not contain `audience`
    ///   ([`JwtSvidError::InvalidAudience`]),
    /// - the token has expired ([`JwtSvidError::Expired`]), is not yet valid
    ///   ([`JwtSvidError::NotYetValid`]), or has a malformed `nbf`
    ///   ([`JwtSvidError::InvalidNotBefore`]), or the clock is before the Unix
    ///   epoch or out of range ([`JwtSvidError::InvalidVerificationTime`]).
    ///
    /// Token errors are wrapped in [`WorkloadApiError::JwtSvid`]. No error
    /// includes the token.
    ///
    /// [`JwtSvidError::InvalidJwtFormat`]: crate::JwtSvidError::InvalidJwtFormat
    /// [`JwtSvidError::InvalidBase64`]: crate::JwtSvidError::InvalidBase64
    /// [`JwtSvidError::InvalidAudience`]: crate::JwtSvidError::InvalidAudience
    /// [`JwtSvidError::Expired`]: crate::JwtSvidError::Expired
    /// [`JwtSvidError::NotYetValid`]: crate::JwtSvidError::NotYetValid
    /// [`JwtSvidError::InvalidNotBefore`]: crate::JwtSvidError::InvalidNotBefore
    /// [`JwtSvidError::InvalidVerificationTime`]: crate::JwtSvidError::InvalidVerificationTime
    pub async fn validate_jwt_token(
        &self,
        audience: &str,
        jwt_token: &str,
    ) -> Result<JwtSvid, WorkloadApiError> {
        // Size only: a malformed token within the limits is still for the agent to reject.
        JwtSvid::check_encoded_size(jwt_token)?;
        let response = self.validate_jwt(audience, jwt_token).await?;
        Self::validate_jwt_response(&response)?;
        let (jwt_svid, not_before) = JwtSvid::parse_insecure_with_not_before(jwt_token)?;
        Self::check_validated_token(
            &jwt_svid,
            not_before,
            &response,
            audience,
            SystemTime::now(),
        )?;
        Ok(jwt_svid)
    }

    #[cfg_attr(
        not(feature = "jwt-source"),
        doc = crate::doc_links::docs_rs_link!("`crate::JwtSource`", "struct.JwtSource.html")
    )]
    /// Streams JWT bundle set updates from the Workload API.
    ///
    /// The stream ends when the server closes the connection. This stream does not
    /// automatically reconnect; if you need resilience and automatic reconnection,
    /// use [`crate::JwtSource`] or handle reconnection manually.
    ///
    /// # Errors
    ///
    /// Returns a [`WorkloadApiError`] if the Workload API stream cannot be
    /// established or the initial request fails.
    pub async fn stream_jwt_bundles(
        &self,
    ) -> Result<
        impl Stream<Item = Result<JwtBundleSet, WorkloadApiError>> + Send + Unpin + 'static + use<>,
        WorkloadApiError,
    > {
        let request = JwtBundlesRequest::default();

        let mut client = self.client.clone();

        let response = client
            .fetch_jwt_bundles(request)
            .await
            .map_err(WorkloadApiError::from_status)?;
        let stream = response.into_inner().map(|message| {
            message
                .map_err(WorkloadApiError::from_status)
                .and_then(Self::parse_jwt_bundle_set_from_grpc_response)
        });
        Ok(Box::pin(stream))
    }
}

/// Required map of JWT bundles in a `JWTBundlesResponse`.
pub(crate) const JWT_BUNDLES_FIELD: &str = "JWTBundlesResponse.bundles";

/// Why a `JWTBundlesResponse` was not turned into a [`JwtBundleSet`], for `JwtSource`.
///
/// The source needs to know which trust domains an empty value was for, because the
/// Workload API forbids keeping their previous bundles (§4.4).
#[cfg(feature = "jwt-source")]
#[derive(Debug)]
pub(crate) enum JwtBundlesUpdateError {
    /// The `bundles` map was empty, or it held zero-length values. Holds the trust domains of
    /// those values' keys, read as the accepted path reads them. `None` replaces every trust
    /// domain's bundle: for an empty map, and for a zero-length value whose key can't be read,
    /// since that value could be for any trust domain.
    EmptyBundles(Option<std::collections::BTreeSet<crate::TrustDomain>>),
    /// Any other failure, as direct callers see it.
    Other(WorkloadApiError),
}

#[cfg(feature = "jwt-source")]
impl From<WorkloadApiError> for JwtBundlesUpdateError {
    fn from(error: WorkloadApiError) -> Self {
        match error {
            WorkloadApiError::MissingRequiredField {
                field: JWT_BUNDLES_FIELD,
            } => Self::EmptyBundles(None),
            other => Self::Other(other),
        }
    }
}

#[cfg(feature = "jwt-source")]
impl From<JwtBundlesUpdateError> for WorkloadApiError {
    fn from(error: JwtBundlesUpdateError) -> Self {
        match error {
            JwtBundlesUpdateError::EmptyBundles(_) => Self::MissingRequiredField {
                field: JWT_BUNDLES_FIELD,
            },
            JwtBundlesUpdateError::Other(error) => error,
        }
    }
}

#[cfg(feature = "jwt-source")]
impl WorkloadApiClient {
    /// Streams JWT bundle sets for `JwtSource`, naming the trust domains of empty values.
    pub(crate) async fn stream_jwt_bundle_updates(
        &self,
    ) -> Result<
        impl Stream<Item = Result<JwtBundleSet, JwtBundlesUpdateError>> + Send + 'static + use<>,
        WorkloadApiError,
    > {
        let mut client = self.client.clone();
        let response = client
            .fetch_jwt_bundles(JwtBundlesRequest::default())
            .await
            .map_err(WorkloadApiError::from_status)?;
        let stream = response.into_inner().map(|message| {
            message
                .map_err(|status| WorkloadApiError::from_status(status).into())
                .and_then(Self::parse_jwt_bundles_update)
        });
        Ok(Box::pin(stream))
    }

    /// Parses a response like [`Self::parse_jwt_bundle_set_from_grpc_response`], but reports
    /// zero-length values in `bundles` with the trust domains they were for, ahead of any
    /// other problem with the response. Direct callers see such a value as a JWT bundle
    /// parse error.
    pub(crate) fn parse_jwt_bundles_update(
        response: JwtBundlesResponse,
    ) -> Result<JwtBundleSet, JwtBundlesUpdateError> {
        if response.bundles.values().any(prost::bytes::Bytes::is_empty) {
            let trust_domains: Result<std::collections::BTreeSet<_>, _> = response
                .bundles
                .iter()
                .filter(|(_, bundle)| bundle.is_empty())
                .map(|(key, _)| super::normalize_bundle_key(key, JWT_BUNDLES_FIELD))
                .collect();
            // A key that can't be read could be for any trust domain, as with an empty map.
            return Err(JwtBundlesUpdateError::EmptyBundles(trust_domains.ok()));
        }
        Self::parse_jwt_bundle_set_from_grpc_response(response).map_err(Into::into)
    }
}

impl WorkloadApiClient {
    pub(crate) fn parse_jwt_svid_entry(
        entry: &Jwtsvid,
        requested_audience: &[String],
        requested_id: Option<&SpiffeId>,
    ) -> Result<JwtSvid, WorkloadApiError> {
        let mut svid = JwtSvid::parse_insecure(&entry.svid)?;
        if requested_id.is_some_and(|id| svid.spiffe_id() != id) {
            return Err(WorkloadApiError::InvalidResponseField {
                field: "JWTSVID.svid.sub",
            });
        }
        // Every audience must have been requested, so the token cannot also be
        // replayed to a receiver the caller did not name. Stricter than go-spiffe,
        // which accepts any overlap.
        if !svid
            .audience()
            .iter()
            .all(|aud| requested_audience.contains(aud))
        {
            return Err(WorkloadApiError::InvalidResponseField {
                field: "JWTSVID.svid.aud",
            });
        }
        if !entry.hint.is_empty() {
            svid = svid.with_hint(Arc::<str>::from(entry.hint.as_str()));
        }
        Ok(svid)
    }

    async fn fetch_jwt(
        &self,
        audience: &[String],
        spiffe_id: Option<&SpiffeId>,
    ) -> Result<JwtsvidResponse, WorkloadApiError> {
        let request = JwtsvidRequest {
            spiffe_id: spiffe_id.map(ToString::to_string).unwrap_or_default(),
            audience: audience.to_vec(),
        };

        let mut client = self.client.clone();

        let response = client
            .fetch_jwtsvid(request)
            .await
            .map_err(WorkloadApiError::from_status)?
            .into_inner();
        Self::validate_required_jwt_svid_fields(&response)?;
        Ok(response)
    }

    pub(crate) fn validate_required_jwt_svid_fields(
        response: &JwtsvidResponse,
    ) -> Result<(), WorkloadApiError> {
        if response.svids.is_empty() {
            return Err(WorkloadApiError::MissingRequiredField {
                field: "JWTSVIDResponse.svids",
            });
        }
        for svid in &response.svids {
            for (empty, field) in [
                (svid.spiffe_id.is_empty(), "JWTSVID.spiffe_id"),
                (svid.svid.is_empty(), "JWTSVID.svid"),
            ] {
                if empty {
                    return Err(WorkloadApiError::MissingRequiredField { field });
                }
            }
        }
        Ok(())
    }

    async fn validate_jwt(
        &self,
        audience: &str,
        jwt_svid: &str,
    ) -> Result<ValidateJwtsvidResponse, WorkloadApiError> {
        let request = ValidateJwtsvidRequest {
            audience: audience.to_string(),
            svid: jwt_svid.into(),
        };
        let mut client = self.client.clone();
        Ok(client
            .validate_jwtsvid(request)
            .await
            .map_err(WorkloadApiError::from_status)?
            .into_inner())
    }

    pub(crate) fn parse_jwt_bundle_set_from_grpc_response(
        response: JwtBundlesResponse,
    ) -> Result<JwtBundleSet, WorkloadApiError> {
        let field = JWT_BUNDLES_FIELD;
        if response.bundles.is_empty() {
            return Err(WorkloadApiError::MissingRequiredField { field });
        }

        let bundles = normalize_bundle_keys(response.bundles, field)?;
        let mut bundle_set = JwtBundleSet::new();

        for (trust_domain, bundle_data) in bundles {
            let bundle = JwtBundle::from_jwt_authorities(trust_domain, &bundle_data)
                .map_err(WorkloadApiError::from)?;

            bundle_set.add_bundle(bundle);
        }

        Ok(bundle_set)
    }

    // The agent verified the signature. Its answer is checked like every other
    // Workload API answer: go-spiffe re-parses the token with the audience and the
    // clock after the RPC (`aud`, `exp` and `nbf`), and this does the same without
    // go-spiffe's one-minute leeway, as offline verification does. go-spiffe ignores the response; here its
    // required `spiffe_id` must also name the token's subject.
    pub(crate) fn check_validated_token(
        svid: &JwtSvid,
        not_before: Option<OffsetDateTime>,
        response: &ValidateJwtsvidResponse,
        audience: &str,
        now: SystemTime,
    ) -> Result<(), WorkloadApiError> {
        if SpiffeId::from_str(&response.spiffe_id).ok().as_ref() != Some(svid.spiffe_id()) {
            return Err(WorkloadApiError::InvalidResponseField {
                field: "ValidateJWTSVIDResponse.spiffe_id",
            });
        }
        if !svid.audience().iter().any(|aud| aud == audience) {
            return Err(JwtSvidError::InvalidAudience {
                expected: vec![audience.to_owned()],
                actual: svid.audience().to_vec(),
            }
            .into());
        }
        svid.ensure_valid_at(not_before, now)?;
        Ok(())
    }

    pub(crate) fn validate_jwt_response(
        response: &ValidateJwtsvidResponse,
    ) -> Result<(), WorkloadApiError> {
        use prost_types::value::Kind;

        if response.spiffe_id.is_empty() {
            return Err(WorkloadApiError::MissingRequiredField {
                field: "ValidateJWTSVIDResponse.spiffe_id",
            });
        }
        let claims = response
            .claims
            .as_ref()
            .ok_or(WorkloadApiError::MissingRequiredField {
                field: "ValidateJWTSVIDResponse.claims",
            })?;
        // The pinned Workload API contract requires the SPIFFE claims even though
        // the vendored protobuf comment calls this message field optional.
        for (name, field) in [
            ("sub", "ValidateJWTSVIDResponse.claims.sub"),
            ("aud", "ValidateJWTSVIDResponse.claims.aud"),
            ("exp", "ValidateJWTSVIDResponse.claims.exp"),
        ] {
            let kind = claims
                .fields
                .get(name)
                .and_then(|value| value.kind.as_ref())
                .ok_or(WorkloadApiError::MissingRequiredField { field })?;
            let valid = match (name, kind) {
                ("sub", Kind::StringValue(subject)) => SpiffeId::from_str(subject).is_ok(),
                ("aud", Kind::StringValue(_)) => true,
                ("aud", Kind::ListValue(audiences)) => {
                    !audiences.values.is_empty()
                        && audiences
                            .values
                            .iter()
                            .all(|value| matches!(value.kind, Some(Kind::StringValue(_))))
                }
                ("exp", Kind::NumberValue(expiration)) => expiration.is_finite(),
                _ => false,
            };
            if !valid {
                return Err(WorkloadApiError::InvalidResponseField { field });
            }
        }
        Ok(())
    }
}

// Rejects, before the request is sent, an audience no fetch can succeed with: no
// value or an empty one (SPIRE drops empty values and fails on an empty list), or
// more values than the parser accepts in a token's `aud`. Each is the caller's error.
pub(crate) fn requested_audience<I>(audience: I) -> Result<Vec<String>, WorkloadApiError>
where
    I: IntoIterator,
    I::Item: AsRef<str>,
{
    let audience: Vec<String> = audience
        .into_iter()
        .map(|a| a.as_ref().to_owned())
        .collect();
    if audience.is_empty() || audience.iter().any(String::is_empty) {
        return Err(WorkloadApiError::EmptyAudience);
    }
    if audience.len() > MAX_JWT_AUDIENCE_COUNT {
        return Err(WorkloadApiError::TooManyAudiences {
            count: audience.len(),
        });
    }
    Ok(audience)
}

#[cfg(test)]
mod update_tests {
    #[cfg(feature = "jwt-source")]
    #[test]
    fn jwt_bundles_update_names_the_trust_domains_of_empty_values() {
        use super::*;
        use crate::TrustDomain;
        use std::collections::BTreeSet;

        let response = |bundles: &[(&str, &[u8])]| JwtBundlesResponse {
            bundles: bundles
                .iter()
                .map(|&(key, bundle)| (key.to_owned(), bundle.to_vec().into()))
                .collect(),
        };
        let empty_bundles = |response| match WorkloadApiClient::parse_jwt_bundles_update(response) {
            Err(JwtBundlesUpdateError::EmptyBundles(trust_domains)) => trust_domains,
            other => panic!("unexpected result: {other:?}"),
        };
        let jwks = br#"{"keys":[]}"#.as_slice();
        let example = TrustDomain::new("example.org").unwrap();
        let other = TrustDomain::new("other.org").unwrap();

        // An empty map replaces every trust domain's bundle.
        assert_eq!(empty_bundles(response(&[])), None);
        // Zero-length values, in either key form, ahead of problems elsewhere in the response.
        assert_eq!(
            empty_bundles(response(&[
                ("example.org", b""),
                ("spiffe://other.org", b""),
                ("third.org", b"not json"),
                ("Not A Trust Domain", jwks),
            ])),
            Some(BTreeSet::from([example.clone(), other]))
        );
        // A zero-length value under a key the accepted path rejects could be for any trust
        // domain.
        for key in ["Not A Trust Domain", "spiffe://example.org/path"] {
            assert_eq!(
                empty_bundles(response(&[("example.org", b""), (key, b"")])),
                None,
                "{key}"
            );
        }
        // Direct callers keep seeing a JWT bundle parse error.
        let direct = response(&[("example.org", b""), ("other.org", jwks)]);
        assert!(matches!(
            WorkloadApiClient::parse_jwt_bundle_set_from_grpc_response(direct.clone()),
            Err(WorkloadApiError::JwtBundle(_))
        ));
        assert_eq!(empty_bundles(direct), Some(BTreeSet::from([example])));
        // A response without empty values parses as for direct callers.
        let parsed =
            WorkloadApiClient::parse_jwt_bundles_update(response(&[("example.org", jwks)]))
                .unwrap();
        assert_eq!(parsed.len(), 1);
    }
}
