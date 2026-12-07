use super::normalize_bundle_keys;
use crate::constants::DEFAULT_SVID;
use crate::svid::jwt::MAX_JWT_AUDIENCE_COUNT;
use crate::workload_api::pb::workload::{
    JwtBundlesRequest, JwtBundlesResponse, Jwtsvid, JwtsvidRequest, JwtsvidResponse,
    ValidateJwtsvidRequest, ValidateJwtsvidResponse,
};
use crate::{JwtBundle, JwtBundleSet, JwtSvid, SpiffeId, WorkloadApiClient, WorkloadApiError};
use futures::{Stream, StreamExt as _};
use std::str::FromStr as _;
use std::sync::Arc;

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
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let client = spiffe::WorkloadApiClient::connect_env().await?;
    /// let svid = client.fetch_jwt_svid(["service-a"]).await?;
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
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let client = spiffe::WorkloadApiClient::connect_env().await?;
    /// let spiffe_id = "spiffe://example.org/myservice".parse()?;
    /// let svid = client.fetch_jwt_svid_for(["service-a"], &spiffe_id).await?;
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
            if index == DEFAULT_SVID {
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
    /// The trusted Workload API endpoint performs validation. After a successful
    /// RPC and response structure checks, [`JwtSvid::parse_insecure`] parses the
    /// submitted token for structured access. Agent acceptance can still be
    /// followed by a local parse error.
    ///
    /// # Errors
    ///
    /// Returns a [`WorkloadApiError`] if validation fails, the successful response
    /// omits mandatory identity/claims or has malformed required claims, or the
    /// token cannot be parsed. Response structure checks do not perform local
    /// signature, audience-match, or temporal verification.
    pub async fn validate_jwt_token(
        &self,
        audience: &str,
        jwt_token: &str,
    ) -> Result<JwtSvid, WorkloadApiError> {
        // Validate via the SPIRE agent (security property comes from agent validation)
        let response = self.validate_jwt(audience, jwt_token).await?;
        Self::validate_jwt_response(&response)?;
        // Parse locally for structured access (safe because agent already validated)
        let jwt_svid = JwtSvid::parse_insecure(jwt_token)?;
        Ok(jwt_svid)
    }

    /// Streams JWT bundle set updates from the Workload API.
    ///
    /// The stream ends when the server closes the connection. This stream does not
    /// automatically reconnect; if you need resilience and automatic reconnection,
    /// use [`crate::X509Source`] for X.509 material or handle reconnection manually.
    ///
    /// # Errors
    ///
    /// Returns a [`WorkloadApiError`] if the Workload API stream cannot be
    /// established or the initial request fails.
    pub async fn stream_jwt_bundles(
        &self,
    ) -> Result<
        impl Stream<Item = Result<JwtBundleSet, WorkloadApiError>> + Send + 'static + use<>,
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

impl WorkloadApiClient {
    fn parse_jwt_svid_entry(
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
        Ok(response)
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

    fn parse_jwt_bundle_set_from_grpc_response(
        response: JwtBundlesResponse,
    ) -> Result<JwtBundleSet, WorkloadApiError> {
        let field = "JWTBundlesResponse.bundles";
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

    fn validate_jwt_response(response: &ValidateJwtsvidResponse) -> Result<(), WorkloadApiError> {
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
