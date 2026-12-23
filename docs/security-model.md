# Security model

> This page describes the `main` branch. For a released version, open it at that release's [tag](https://github.com/maxlambrecht/rust-spiffe/tags), for example `spiffe-0.20.0`.

This document describes the security boundaries and invariants implemented by
`rust-spiffe`. It is a guide for maintainers and users, not a formal proof,
certification, or claim that the project has been independently audited.

## Assets and trust boundaries

The protected assets are workload identities, private SVID key material, JWT
tokens, trust bundles, authorization decisions, and the freshness and
trust-domain association of cached identity material.

The main trust boundaries are:

- application code calling these crates;
- the local SPIFFE Workload API endpoint and the protobuf messages it returns;
- certificates, JWTs, and bundle data received from peers or APIs;
- the operating system transport used to reach the Workload API;
- the external parsing and cryptographic implementations used by the crates;
- the SPIFFE/SPIRE operator configuration that decides which identities and
  bundles a workload is entitled to receive.

Network peer input and decoded Workload API messages are treated as potentially
malformed. The library trusts an authenticated local Workload API for issuance
and validation decisions only after the applicable response checks succeed.
Typed results require structural checks on the data they consume.
A compromised workload agent, process, operating system, or configured trust
anchor is outside the protection this library can provide.

## Security invariants

### SPIFFE IDs and trust domains

- A `SpiffeId` has the `spiffe` scheme, a non-empty trust domain, and only the
  trust-domain and path characters permitted by the
  [SPIFFE ID specification](https://github.com/spiffe/spiffe/blob/14c9d4ff5094a8a6bd1613136bba3d4e46a799f7/standards/SPIFFE-ID.md#2-spiffe-identity).
- Empty, dot, and trailing-slash path segments are rejected. URI query and
  fragment components are not accepted as identity path data.
- Trust domains are compared and stored in lowercase canonical form; path case
  is preserved and remains significant.
- Trust domains are limited to 255 bytes. `SpiffeId::from_segments` does not
  generate IDs over 2048 bytes; parsing continues to accept longer otherwise
  valid IDs, as the specification requires support for at least 2048 bytes but
  does not define a mandatory parsing maximum.

### X.509-SVIDs and bundles

- An X.509-SVID leaf must contain exactly one URI SAN entry, and that URI must be
  a valid SPIFFE ID with a non-root path. These constraints implement the
  [X.509-SVID certificate profile](https://github.com/spiffe/spiffe/blob/14c9d4ff5094a8a6bd1613136bba3d4e46a799f7/standards/X509-SVID.md#52-leaf-validation).
- Leaf certificates that are CA/signing-capable, lack `digitalSignature`, or
  have malformed required extensions are rejected. When an SVID is admitted
  locally (`X509Svid::parse_from_der`), its intermediates must be CA
  certificates with `keyCertSign`. Peer verification (the `spiffe-rustls`
  verifiers and `svid::x509::verify_chain`) follows RFC 5280 instead: an
  intermediate without `KeyUsage` may sign, and one whose `KeyUsage` lacks
  `keyCertSign`, is malformed or is duplicated may not.
- In peer verification, a bundle authority anchors a path only if it may issue
  certificates at the verification time: its validity period covers that time
  (both ends inclusive), its `BasicConstraints` has `cA=true` (only a version 1
  certificate, which cannot carry extensions, may omit it; Go also accepts
  version 2, which webpki cannot use as an anchor), and its `KeyUsage`, if
  present, includes `keyCertSign` under the intermediate rule above. An
  authority with a `pathLenConstraint` of `n` anchors only paths with at most `n`
  intermediates below it, counting every intermediate, self-issued ones
  included, as Go does. Another path may still verify; if none does, webpki
  reports its most specific failure, which is the path length error unless
  another candidate path fails with an expired or not-yet-valid certificate, a bad signature, a signature algorithm mismatch, a key purpose (EKU) failure or a name constraint violation. An authority whose path length
  cannot be read, such as one over `u32::MAX` (which Go reads), is skipped.
  Other authorities, and those that cannot be parsed, are skipped; the
  remaining ones still anchor paths. The threat is a bundle that keeps an authority past its retirement,
  such as a static bundle file or a source holding its last snapshot through a
  long agent outage, whose key is later obtained by an attacker, or a bundle that
  holds a certificate that was never meant to sign. Neither may authenticate a
  peer. RFC 5280 leaves trust anchor checks to the relying party. The X509-SVID
  specification calls the bundle's certificates signing certificates (section
  5.1) and requires those to set `cA=true` and `keyCertSign` (sections 3.2, 4.1
  and 4.3), so the `BasicConstraints` and `KeyUsage` checks follow the
  specification. The validity check, and accepting an authority without
  `KeyUsage`, follow go-spiffe (Go `crypto/x509`). go-spiffe also accepts a
  `KeyUsage` with no bits set, which the specification does not allow, and a
  non-minimal encoding; both are rejected here, as they are for intermediates.
  RFC 5280 does not require applying an anchor's path length; it is applied
  for go-spiffe parity. The anchor's extended key usage is not checked; go-spiffe
  verifies with any extended key usage.
- A parsed SVID chain is non-empty and bounded in certificate count. Every DER
  object and PKCS#8 private key must parse completely; trailing bytes are not
  silently accepted as part of a single certificate. Only `tbsCertificate` is
  signed, so the rest is checked exactly: the outer SEQUENCE holds
  `tbsCertificate`, `signatureAlgorithm` and `signatureValue` and nothing
  after them, each with a minimal DER length, and `signatureAlgorithm` equals
  the TBS `signature` field, as Go's `crypto/x509` and webpki require. Go
  accepts bytes after `signatureValue`; they are rejected here.
- `X509Svid::parse_from_der` checks the SPIFFE certificate profile and that the
  private key matches the leaf's public key, as go-spiffe does: the RSA modulus
  and exponent, or the EC curve and point. It reads the key's public part from
  the key's own encoding instead of deriving it, so it needs no crypto backend,
  and a key whose encoded public part doesn't belong to its private part is not
  detected here. A key whose match can't be checked this way (any key that is
  neither RSA nor EC, such as Ed25519, or an EC key without its encoded public
  key) is rejected, not accepted unchecked. Neither error shows key material. Parsing does not by
  itself establish chain trust, verify certificate signatures, or reject a
  certificate solely because its validity window is not current. Callers must
  use a validating consumer, such as the rustls integration or
  `svid::x509::verify_chain`, when authenticating a peer.
- X.509 bundles remain associated with an explicit `TrustDomain`. Bundle parsing
  validates certificate encoding; cryptographic path validation is performed by
  the `spiffe-rustls` verifiers or `svid::x509::verify_chain`, against the bundle
  selected for the presented SPIFFE ID's trust domain.
- `svid::x509::verify_chain` (`x509-verify` feature) rejects chains longer than
  16 certificates before parsing, applies the X509-SVID leaf profile above to the
  first certificate, and fetches only the bundle of the leaf's trust domain; a
  bundle source error, a missing bundle, or a bundle whose own trust domain is
  not the one requested fails closed. `rustls-webpki` validates
  the path to that bundle with the caller's signature algorithms at one time
  observation, which must not precede the Unix epoch. The intermediate `KeyUsage`
  rule of the TLS verifiers below and the bundle authority rule above apply, and
  an intermediate this crate cannot parse is not used either. URI name
  constraints are unsupported and reject. The
  extended key usage is not checked unless the caller requests a TLS role, as in
  go-spiffe. The function authenticates only: it neither authorizes the SPIFFE ID
  nor restricts trust domains beyond the bundle source, and it does not check
  revocation or DNS names. A parity test requires it and the TLS verifiers to
  accept the same chains, and to report the same kind of path validation
  failure, when it is given the peer's role.

### JWT-SVIDs and JWT bundles

- JWT-SVID parsing requires a SPIFFE ID in `sub` and at least one audience
  in `aud`. The [verification modes table](https://docs.rs/spiffe/latest/spiffe/svid/jwt/index.html#verification-modes)
  in the `svid::jwt` module documentation describes the shared parser constraints and
  which APIs authenticate tokens.
- `JwtSvid::parse_and_validate` selects the JWT bundle from the subject SPIFFE
  ID's trust domain, selects the authority by `kid`, restricts the algorithm,
  verifies the signature, requires an expected audience, and rejects expired
  tokens. A missing trust-domain bundle, a bundle whose own trust domain is not
  the one requested, or a missing signing key fails closed.
- Offline verification permits only `alg`, required `kid`, and optional `typ`
  in the JOSE header. Present `typ` must be the string `JWT` or `JOSE`. Null,
  duplicate fields, and every additional header parameter (including `crit`,
  `b64`, and key references) reject. Parse-only APIs retain their permissive
  optional-header handling.
- Offline temporal validation uses one `SystemTime` observation at nanosecond
  precision with zero clock skew: `now < exp` and, when present, `now >= nbf`.
  Equality with expiration rejects; equality with activation accepts, as defined
  by [RFC 7519 sections 4.1.4–4.1.5](https://www.rfc-editor.org/rfc/rfc7519.html#section-4.1.4).
  `exp` is required, in integer seconds. A present `nbf` must be an exact
  `NumericDate`, or the token is rejected; the documentation of
  `JwtSvid::parse_and_validate_with_verifier` lists the accepted forms. A
  pre-epoch or out-of-range verification clock fails closed. The signature check
  is the only step delegated to a backend (the verifier of the resolved
  `jsonwebtoken` crypto provider on the built-in path, which must report
  the token's algorithm, or a caller-supplied `JwtSignatureVerifier`);
  it verifies the signature and nothing else, so every claim decision stays in
  this crate and there is only one clock.
- Offline verification does not panic when another crate in the build enables a
  second jsonwebtoken crypto backend and no process default is installed. Before
  any input is read, it returns `JwtSvidError::AmbiguousCryptoProvider`, for
  every token.
- Offline validation authenticates the SPIFFE subject in `sub`. It leaves
  `iat` and `iss` unchecked, including issuer format and ownership of the
  verification key: the `iss` value is never validated (any single JSON value
  is accepted), but a duplicate `iss` key rejects the token during claims
  parsing, like a duplicate `sub` or `exp`. Applications relying on `iss` must
  establish that binding.
  Additional private claims remain permitted. Typed Workload API fetches add
  no local temporal policy; `validate_jwt_token` checks `exp` (below). [RFC 8725 §3.8](https://www.rfc-editor.org/rfc/rfc8725.html#section-3.8)
- Workload API JWKS input is a purpose-specific JWT bundle. JWKs must have a
  `kid`; what the shared policy can check without a crypto library (encodings,
  curve widths, modulus size, exponent range) it checks itself, and the
  backend or caller-supplied verifier validates the key when it is used.
- After exact domain/`kid` selection, offline verification enforces explicit JWK
  `alg`, `use`, and `key_ops` restrictions. `alg` must match the token; `use`
  must be `sig` or `jwt-svid`; operations must be distinct strings and include
  `verify`. Known encryption/derivation operations cannot accompany an explicit
  signature purpose. Other operations, including extensions, remain supported
  alongside `verify`. EC curve labels and coordinate widths must agree with
  ES256/P-256 or ES384/P-384; backend point/signature checks remain authoritative.
- RSA verification authorities require canonical unpadded Base64urlUInt `n/e`
  without leading zero octets, an odd modulus of at least 2048 bits, and an
  odd exponent in `[3, 2^33 - 1]`. The modulus and exponent policy is shared:
  it rejects before any verifier runs, so an exponent of 1 (under which every signature
  is trivially forgeable) cannot reach a caller-supplied verifier built on raw
  primitives. Both backends verify RSA signatures up to the token signature
  limit of 8192 bits.
- The split of responsibility is fixed: this crate parses the header and
  claims, selects the authority, enforces the JWK policy above, decodes the
  signature segment (rejecting invalid base64url), checks the decoded length
  against the algorithm and key (64 bytes for ES256, 96 for ES384, the modulus
  size for RSA), validates the audience, and applies the temporal policy. The
  verifier (built-in backend or caller-supplied) performs the signature
  mathematics only: it must validate EC points, bind the hash to the algorithm,
  reject algorithms it does not support, and never panic; the
  `JwtSignatureVerifier` documentation states the full contract. A wrong-length
  signature is rejected in shared code with `InvalidToken(Other)`, not
  `InvalidSignature`.
- Optional JWK `alg/use/key_ops` omissions remain supported. RSA keys without
  `alg` are not bound to one algorithm under RFC 8725; explicit trusted `alg`
  metadata is necessary to obtain that restriction. General JWK storage is not
  a verification guarantee and remains permissive. Duplicate JSON fields still
  normalize to their last value; duplicate `kid` insertion still replaces the
  previous authority. No failed authority is rescued by another key or domain.

### Workload API responses and rotation

- Typed results parse certificate, key, SPIFFE ID, JWT, and bundle data they
  consume through the same types used by direct callers. Missing required local
  X.509 bundle bytes reject the complete response; `X509Source` then also drops
  the held bundle of that SVID's trust domain (below).
- Typed JWT-SVID fetches reject the complete response unless every value of
  every token's `aud` is one of the requested audiences (exact match) and, for
  the `_for` fetches, every token's `sub` equals the requested SPIFFE ID. A
  token for a subset of the request is accepted. This deliberately differs from
  go-spiffe, whose `ParseInsecure` accepts a token that shares any one audience
  with the request: a token that also names an unrequested audience could be
  replayed to that receiver. SPIRE returns the requested list, so the stricter
  rule rejects nothing it sends. They add no expiry check. There is no
  unchecked raw-token fetch; the bearer token is `JwtSvid::token` on a checked
  result. spire-api's delegated `fetch_jwt_svids` applies the same audience
  rule (it takes no SPIFFE ID).
- `validate_jwt_token` rejects a token over the parser's encoded size limits
  without sending it, and checks the agent's `ValidateJWTSVID` answer instead of
  trusting it. After the agent accepts the token, the token's `aud` must
  contain the requested audience (any other values are allowed, as for a
  receiver in go-spiffe and SPIRE), it must be within its validity window under
  the offline temporal policy above (`now < exp` and, when present,
  `now >= nbf`, from one clock reading; a present `nbf` that offline
  verification would reject fails closed, although `parse_insecure` accepts
  it), and the response's required `spiffe_id` must be the token's `sub`,
  compared as parsed SPIFFE IDs. The signature is left to the agent. go-spiffe's
  `ValidateJWTSVID` re-parses the token with the audience and the clock in the
  same way, with go-jose's one-minute leeway, and ignores the response. SPIRE
  applies that leeway too, so a token in the minute after `exp` or before `nbf`
  is accepted by the agent and rejected here.
- Streaming responses represent complete current state. Parsing and resource
  limits are validated before atomic publication; malformed or over-limit
  responses do not partially replace SVIDs or bundles. An empty required value
  is rejected, as Workload API §4.5 directs. These empty values also drop the
  held material they replace, as
  [Workload API §4.4](https://github.com/spiffe/spiffe/blob/14c9d4ff5094a8a6bd1613136bba3d4e46a799f7/standards/SPIFFE_Workload_API.md#44-default-values-and-redacted-information)
  requires for empty values:
  - a `JwtSource` response with an empty `bundles` map drops the held JWT
    bundles, and a zero-length value in that map drops the held JWT bundle of
    its trust domain (every held JWT bundle if its key can't be read as an
    accepted response's key is);
  - an `X509Source` response whose SVID has an empty `bundle` replaces with an
    empty one, local or federated, the held bundle of the trust domain of that
    SVID's leaf certificate (the key an accepted bundle gets) and that of the
    trust domain its `spiffe_id` names, which nothing compares with the
    certificate (and all held SVIDs' trust domains if the leaf is not one
    X.509-SVID parsing accepts, the private key aside);
  - an `X509Source` response whose SVID has an empty `x509_svid` or
    `x509_svid_key` removes the held SVIDs with the SPIFFE ID of that SVID's
    leaf certificate (read as for an empty `bundle`) and with the one its
    `spiffe_id` names, or every held SVID if neither can be read. A configured
    picker then selects among the SVIDs left; without one, `svid()` fails if
    the selected SVID was removed, rather than promote an identity the agent
    did not make the default.

  An SVID with several empty values drops each one's material in one revision.
  The rest of the rejected response is not applied: other held SVIDs and every
  other JWT or X.509 bundle stay, and an omitted or empty `federated_bundles`
  map in it leaves every other bundle at its last accepted value. Validation,
  and for X.509 TLS peer verification, fails closed for the emptied trust
  domains, and `spiffe-rustls` stops presenting a removed SVID, until a valid
  complete response. This crate records `MissingRequiredField`; go-spiffe
  instead installs an empty-bundle response as a successful update, for JWT an
  empty set and for X.509 the response's whole bundle set. Other empty required
  values, an X.509 `svids` list or an SVID's `spiffe_id`, are rejected and keep
  all material when no other required value is empty; for `svids` that is as in
  go-spiffe. An empty `spiffe_id` with a later SVID's empty key or certificate
  still drops that identity's SVIDs, and `last_rejection` reports
  `X509SVID.spiffe_id`, the field direct callers see. spire-api's delegated
  X.509 stream is a deliberate exception: SPIRE delivers withdrawal of a
  delegated workload's identities as a response with no SVID on an open
  stream, so `stream_x509_svids` yields it as an empty `DelegatedX509Svids`
  snapshot that replaces the previous one, not as an error. The delegated
  client's endpoint constructors accept only a Unix socket, since the Agent
  Admin API returns other workloads' private keys;
  `DelegatedIdentityClient::new(Channel)` is the only constructor that does not
  require one. Sources report each
  rejection in their state until the next accepted response. Valid complete X.509
  responses replace trust even when selection fails or the selected SVID is
  expired. Selection and bundles share one authoritative revision; a configured
  picker never falls back to an old or default identity. The source calls the
  picker only after it has published what a response removes, so removed SVIDs
  and bundle authorities are not used while the picker runs; until it returns,
  the selected SVID stays selected only if the source still holds it. A withdrawn
  source doesn't call the picker, so a response that reauthorizes it keeps only
  the SVID selected before the withdrawal. A picker is a selection preference
  among the SVIDs the Workload API authorized for the workload, not an
  authorization control: the source can present an SVID before the picker has
  been consulted about the current response.
- `PermissionDenied` and `NoIdentityIssued` on a monitored material RPC withdraw
  only that RPC's material, including at stream establishment and reconnect.
  Only a valid complete response reauthorizes it; byte-identical recovery advances
  the revision and notifies consumers. EOF, `Unavailable`, malformed updates,
  and transport recovery alone do not change permission. Independent JWT issuance
  success or failure cannot alter the bundle stream's permission.
- During initial sync, `InvalidArgument` from the client factory or the material
  stream RPC fails construction without retry. `Unimplemented` from the material
  stream RPC also fails construction, while a factory `Unimplemented` is retried
  with backoff. After readiness, both statuses trigger reconnection with backoff
  and leave the snapshot and its permission unchanged. Existing withdrawals and
  normal usability checks, including expiry where applicable, still apply.
  Retrying `InvalidArgument` after readiness is a deliberate availability
  exception. [SPIFFE Workload Endpoint §6](https://github.com/spiffe/spiffe/blob/14c9d4ff5094a8a6bd1613136bba3d4e46a799f7/standards/SPIFFE_Workload_Endpoint.md#6-error-codes)
- Source health and coalescing update notifications distinguish initial readiness,
  unchanged re-delivery, rotation, withdrawal/recovery, and terminal closure.
  Immutable source observations expose revision, permission, usability, and final
  material independently of terminal status. Closure is ordered against
  publication: an update is published before the source closes or discarded, so
  the final material, permission and diagnostics never change afterwards. This
  includes a withdrawal that arrives after the closure. Previously acquired
  credentials are caller-owned; reacquire a source observation for current
  authorization.
- Source freshness is operational as well as cryptographic: callers should use
  source health/update APIs and must not assume a cached value remains current
  after shutdown or a prolonged endpoint failure.
- Status messages, details and metadata from the Workload API or the SPIRE Agent
  Admin API are untrusted text. Error `Display`, `Debug`, source chains and the
  library's logs show a status by its code, plus any local cause such as an I/O
  error. Callers read the message explicitly with `GrpcStatusError::message()` or
  the `WorkloadApiError::PermissionDenied` field.
- A JWT-SVID's header and claims are untrusted until the signature verifies.
  `JwtSvidError::AuthorityNotFound` keeps the `kid` out of `Display` and `Debug`;
  callers read it explicitly from the variant's field. `InvalidJson` and
  `InvalidJoseHeader` carry a `JwtSvidJsonError` that holds only the error kind,
  line and column: no field name or value from the token reaches `Display`,
  `Debug` or the source chain. JSON errors in JWT bundles and authority JWKs
  (`JwtBundleError::Deserialize`, `JwtSvidError::InvalidAuthorityJwk`) come from
  the agent or the operator, not the token, and keep the JSON parser's message
  in `JsonError` for diagnosis.
- `JwtSvidError::BundleNotFound` shows the trust domain parsed from the token's
  `sub` before the signature is checked. It is the one sender-chosen string in a
  pre-signature error. A trust domain holds only lowercase ASCII letters, digits,
  `.`, `-` and `_`, at most 255 bytes, so it cannot carry a newline or terminal
  escape, and it is what an operator needs to see which bundle is missing.

### TLS peer verification and authorization

- The peer SPIFFE ID is extracted from the leaf URI SAN and its trust domain is
  used only to select the corresponding bundle.
- rustls performs certificate path, signature, and validity-time verification
  using that trust-domain bundle. DNS/IP hostname validation is intentionally
  not used for SPIFFE authentication.
- Both TLS verification directions rely on trust-bundle changes and certificate
  expiry for revocation-related effects. They do not enforce Workload API CRLs
  or stapled OCSP. The Workload API client discards delivered CRL bytes.
- A non-anchor intermediate whose `KeyUsage` extension is present must include
  `keyCertSign` in a unique, minimal DER encoding. Malformed or duplicate
  `KeyUsage` makes that intermediate ineligible. Missing `KeyUsage` remains
  accepted, and the extension need not be critical. A path that still verifies
  without the ineligible intermediates is accepted; otherwise verification fails
  before authorization.
- Bundle authorities follow the trust anchor rule in the X.509 section. The
  `BasicConstraints` and `KeyUsage` checks run when the TLS material is built: a
  bundle left with no eligible authority is treated as having none. The validity
  check runs at each handshake time, so an authority that expires while the
  material is current stops anchoring paths without a new snapshot.
- SPIFFE leaf constraints are checked in addition to the cryptographic chain.
  Authorization runs only after chain validation succeeds, and an authorizer
  rejection fails the handshake. The authorizer receives the SPIFFE ID from the
  validated leaf, the leaf and the TLS role. It runs before the peer proves
  possession of the leaf's private key, which the handshake checks afterwards,
  so a handshake can still fail after the authorizer accepts the peer.
  Connection-level side effects such as audit records belong after the
  handshake completes. The peer's other certificates are peer-controlled and not
  necessarily on the validated path, so they are not exposed. The authorizer's
  rejection reason is reported in the handshake error, so it must not
  contain secrets.
- The peer-authenticating builders (`mtls_client`, `mtls_server`, `tls_client`)
  require an explicit authorizer; none is applied implicitly. `authorizer::any()`
  remains available for callers that choose to accept every authenticated peer.
- `server_cert_verifier` and `client_cert_verifier` build the same verifier types
  through the same material path, for configurations the caller builds, and also
  require an authorizer. The caller's configuration owns everything else. It must
  disable session resumption, with `disable_client_resumption` or
  `disable_server_resumption`; the server helper also removes the ticketer, which
  would otherwise issue TLS 1.2 tickets. A verifier whose crypto provider differs
  from the configuration's may advertise signature schemes the handshake cannot
  use. The client verifier always requires a client certificate.
- `server_cert_resolver` and `client_cert_resolver` build the resolvers the
  configuration builders install, through the same material path. They present the
  SVID of the newest converted source revision and present nothing while no usable
  material is available, including after closure under `FailClosed`. They load the
  SVID key with their own crypto provider. A caller's verifier that wraps ours owns
  the result: it must call ours first and return its error, as the documented
  example does.
- No bundle from another trust domain is used as a fallback. Missing material,
  malformed identities, lock/cache failures that prevent safe validation, and
  unsupported algorithms fail closed.

- The resolvers and verifiers load the converted TLS material, then the source's
  current revision, and refuse an older revision. Once the source publishes revision
  N, no new handshake uses material converted from N-1. An acquisition that finds N
  not yet converted converts N itself and publishes it only over an older revision,
  so a stalled watcher neither lets N-1 through nor fails the handshake. Like the
  watcher, it converts until the watcher terminates, also a final revision first
  seen after the source closed; the terminal policy then decides whether that
  material is used. After the watcher terminates, nothing converts. If converting new material fails, handshakes fail
  until a later revision converts, and cached verifiers can't skip that check.
- Terminal source or TLS watcher closure has an explicit `TerminalSourcePolicy`.
  `FailClosed` (the default) denies new acquisitions when refresh ends, so new
  handshakes fail after the source is shut down or fails permanently.
  `RetainFinal` is an opt-in that permits only the final permitted, successfully
  converted, usable revision; that material no longer follows rotations or
  bundle removals, nor a withdrawal that arrives after the source closed. Neither
  policy restores withdrawal, pending revisions, or conversion failures.
  Temporary transport outages are not terminal closure.
- Existing connections and material acquisitions preceding publication are not
  retroactively reauthorized or revoked. Session resumption remains disabled by
  default. Callers that change a returned configuration to re-enable resumption
  or replace security callbacks can bypass new certificate verification and own
  those resulting guarantees.
  With rustls, a resumed session does not age out while the peer keeps
  reconnecting: each resumed TLS 1.3 handshake issues new tickets, a TLS 1.2 server
  with a ticketer issues a new ticket on each resumption (`Ticketer::new()` tickets
  last 12 hours), and TLS 1.2 sessions in the default `ServerSessionMemoryCache`
  have no lifetime.

## Assumptions and non-goals

- The Workload API transport and endpoint permissions are configured so an
  unauthorized local process cannot impersonate the workload agent.
- A Workload API endpoint should be a Unix domain socket. The built-in TCP
  transport has no TLS: X.509-SVID private keys and JWT-SVIDs travel in
  cleartext, and the workload accepts SVIDs and bundles from whatever answers
  at that address. The library parses any IP address and doesn't check how the
  network is configured. Choosing TCP is the operator's decision, and it's
  their responsibility to use it only where both hold:
  - the network lets the endpoint strongly authenticate the workload
    (loopback in a network namespace no other workload shares, link-local, or
    equivalent network policy), as the
    [Workload Endpoint specification](https://github.com/spiffe/spiffe/blob/14c9d4ff5094a8a6bd1613136bba3d4e46a799f7/standards/SPIFFE_Workload_Endpoint.md#3-transport)
    requires. Workloads that share a network namespace all connect from
    the same loopback address, so on a shared host the endpoint needs another
    way to attest the caller;
  - no one other than the workload and the endpoint can observe the traffic,
    for example loopback. Authenticating the workload doesn't make the
    traffic confidential.

  That specification forbids requiring TLS, so the plaintext transport is
  conformant.
- Operators provision correct trust bundles and protect SVID private keys after
  delivery. The library cannot recover from a compromised trust anchor, agent,
  workload process, or host.
- Availability against unlimited input at every low-level parsing API is not
  guaranteed. Source builders provide resource limits for long-lived streaming
  use; callers of low-level bundle APIs must also bound input at their boundary.
- Application authorization policy, SPIRE registration correctness, revocation
  policy outside delivered bundle rotation, and secure storage outside the
  library's owned values are application/operator responsibilities.
- The project does not implement cryptographic primitives. It consumes rustls,
  its configured crypto provider, `jsonwebtoken`, and Rust parsing/encoding
  libraries. Their correctness and platform support are dependencies of this
  security model.

The normative references are the SPIFFE
[ID](https://github.com/spiffe/spiffe/blob/14c9d4ff5094a8a6bd1613136bba3d4e46a799f7/standards/SPIFFE-ID.md),
[X.509-SVID](https://github.com/spiffe/spiffe/blob/14c9d4ff5094a8a6bd1613136bba3d4e46a799f7/standards/X509-SVID.md),
[JWT-SVID](https://github.com/spiffe/spiffe/blob/14c9d4ff5094a8a6bd1613136bba3d4e46a799f7/standards/JWT-SVID.md),
[Trust Domain and Bundle](https://github.com/spiffe/spiffe/blob/14c9d4ff5094a8a6bd1613136bba3d4e46a799f7/standards/SPIFFE_Trust_Domain_and_Bundle.md),
and [Workload API](https://github.com/spiffe/spiffe/blob/14c9d4ff5094a8a6bd1613136bba3d4e46a799f7/standards/SPIFFE_Workload_API.md)
specifications. Where this implementation deliberately applies a stricter rule,
such as requiring JWT `kid`, the public API documentation calls it out.
