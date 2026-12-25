# Security model

> This page describes the `main` branch. For a released version, open it at that release's [tag](https://github.com/maxlambrecht/rust-spiffe/tags), for example `spiffe-0.20.1`.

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

#### Parsing an SVID or a bundle

- An X.509-SVID leaf must contain exactly one URI SAN entry, and that URI must be
  a valid SPIFFE ID with a non-root path. These constraints implement the
  [X.509-SVID certificate profile](https://github.com/spiffe/spiffe/blob/14c9d4ff5094a8a6bd1613136bba3d4e46a799f7/standards/X509-SVID.md#52-leaf-validation).
- Leaf certificates that are CA/signing-capable, lack `digitalSignature`, or
  have malformed required extensions are rejected.
- When an SVID is admitted locally (`X509Svid::parse_from_der`), its intermediates
  must be CA certificates with `keyCertSign`. Peer verification applies different rules
  to them; see [below](#verifying-a-peers-chain).
- A parsed SVID chain is non-empty and bounded in certificate count.
- Every DER object and PKCS#8 private key must parse completely; trailing bytes
  are not silently accepted as part of a single certificate.
- Only `tbsCertificate` is signed, so the rest of a certificate is checked exactly:
  - the outer SEQUENCE holds `tbsCertificate`, `signatureAlgorithm` and
    `signatureValue` and nothing after them, each with a minimal DER length. Go
    accepts bytes after `signatureValue`; they are rejected here;
  - `signatureAlgorithm` equals the TBS `signature` field, as webpki requires.
- `X509Svid::parse_from_der` checks that the private key matches the leaf's public
  key, as go-spiffe does: the RSA modulus and exponent, or the EC curve and point.
  - It reads the key's public part from the key's own encoding instead of deriving
    it, so it needs no crypto backend. A key whose encoded public part doesn't belong
    to its private part is not detected here.
  - A key whose match can't be checked this way is rejected, not accepted unchecked:
    any key that is neither RSA nor EC, such as Ed25519, and an EC key without its
    encoded public key.
  - Neither error shows key material.
- X.509 bundles remain associated with an explicit `TrustDomain`. Bundle parsing
  validates certificate encoding only.

Parsing does not by itself establish chain trust, verify certificate signatures, or
reject a certificate solely because its validity window is not current. To authenticate
a peer, use a validating consumer: the `spiffe-rustls` verifiers or
`svid::x509::verify_chain`.

#### Verifying a peer's chain

The `spiffe-rustls` verifiers and `svid::x509::verify_chain` validate the path with
`rustls-webpki`, against the bundle of the trust domain in the presented SPIFFE ID and no
other. They apply the leaf rules above, and these rules to the rest of the path:

- **Intermediates** follow RFC 5280: one without `KeyUsage` may sign, and the extension
  need not be critical. One whose `KeyUsage` lacks `keyCertSign`, is malformed, is
  not minimally encoded or is duplicated may not.
- **A bundle authority** anchors a path only if it may issue certificates at the
  verification time:
  - its validity period covers that time, both ends inclusive;
  - its `BasicConstraints` has `cA=true`. Only a version 1 certificate, which cannot
    carry extensions, may omit it. Go also accepts version 2;
  - its `KeyUsage`, if present, includes `keyCertSign` under the intermediate rule.
    go-spiffe also accepts a `KeyUsage` with no bits set, which the specification does
    not allow, or with a non-minimal encoding;
  - its path length can be read. One over `u32::MAX`, which Go reads, cannot.
- **An authority with a `pathLenConstraint` of `n`** anchors only paths with at most `n`
  intermediates below it. Every intermediate counts, self-issued ones included, as in Go.
  Another path may still verify.
- Intermediates and authorities that fail these rules, or that cannot be parsed, are
  skipped. A path that verifies without them is accepted.
- If no path verifies, the error is webpki's most specific one. The documentation of
  `X509VerificationErrorKind::PathTooLong` lists the failures of another candidate path
  that are reported instead of a path length failure.
- An authority's extended key usage is not checked. go-spiffe verifies with any
  extended key usage.
- These crates set no minimum RSA key size. The crypto provider, or the algorithms passed to
  `verify_chain`, decide which issuer keys are accepted: in a test with OpenSSL 3.6.1,
  `rustls-openssl` 0.4.2 accepted 1024-bit keys, which aws-lc-rs refuses. In TLS the provider
  also decides for the leaf's key; `verify_chain` doesn't check that key's size.

The threat behind the authority rules is a bundle that keeps an authority past its
retirement, such as a static bundle file or a source holding its last snapshot through a
long agent outage, whose key is later obtained by an attacker, or a bundle that holds a
certificate that was never meant to sign. Neither may authenticate a peer.

RFC 5280 leaves trust anchor checks to the relying party. These come from:

| Check | Follows |
| --- | --- |
| `BasicConstraints` and `KeyUsage` of an authority | The X509-SVID specification, which calls the bundle's certificates signing certificates (section 5.1) and requires those to set `cA=true` and `keyCertSign` (sections 3.2, 4.1 and 4.3) |
| Validity, and accepting an authority without `KeyUsage` | go-spiffe (Go `crypto/x509`) |
| An authority's path length, which RFC 5280 does not require applying | go-spiffe |

`svid::x509::verify_chain` (`x509-verify` feature) does this outside the TLS configurations.
Its [documentation](https://docs.rs/spiffe/latest/spiffe/svid/x509/fn.verify_chain.html)
describes each step and limit. When you assess it, note that:

- it authenticates only: it neither authorizes the SPIFFE ID nor restricts trust domains
  beyond the bundle source, it does not check revocation or DNS names, and it does not prove
  that the peer holds the leaf's private key;
- a bundle source error, a missing bundle, or a bundle whose own trust domain is not the one
  requested fails closed;
- it rejects a chain of more than 16 certificates;
- the extended key usage is not checked unless the caller requests a TLS role, as in
  go-spiffe;
- URI name constraints are unsupported and reject.

A parity test requires it and the TLS verifiers to accept the same chains, and to
report the same kind of path validation failure, when it is given the peer's role.

### JWT-SVIDs and JWT bundles

JWT-SVID parsing requires a SPIFFE ID in `sub` and at least one audience in `aud`. It
doesn't authenticate the token. The
[verification modes table](https://docs.rs/spiffe/latest/spiffe/svid/jwt/index.html#verification-modes)
shows the shared parser constraints and which APIs authenticate tokens.

#### Offline verification

`JwtSvid::parse_and_validate` and `parse_and_validate_with_verifier` apply the same policy.
The [documentation of the latter](https://docs.rs/spiffe/latest/spiffe/struct.JwtSvid.html#method.parse_and_validate_with_verifier)
describes the policy in detail, including the accepted forms of `nbf` and of a JWK. In short:

- **Key selection.** The bundle is the one of the trust domain in `sub`, and the authority
  is selected in it by `kid`. A missing bundle, a bundle whose own trust domain is not the
  one requested, or a missing key fails closed. No failed authority is rescued by another
  key or domain.
- **Header.** Only `alg`, `kid` (required) and `typ` (optional, the string `JWT` or `JOSE`)
  are allowed. Null, duplicate fields, and every additional header parameter (including
  `crit`, `b64`, and key references) reject. Parse-only APIs retain their permissive
  optional-header handling.
- **Algorithm.** Only those that the verification modes table shows as verified.
- **Audience.** The token must hold an expected audience, matched exactly.
- **Times.** `now < exp` and, when present, `now >= nbf`, from one clock reading with zero clock
  skew. Equality with expiration rejects and equality with activation accepts, as defined by
  [RFC 7519 sections 4.1.4–4.1.5](https://www.rfc-editor.org/rfc/rfc7519.html#section-4.1.4).
  `exp` is required. A malformed `nbf`, and a pre-epoch or out-of-range clock, fail closed.
- **Authority.** The selected JWK must fit the token's algorithm and a signing purpose:
  explicit `alg`, `use` and `key_ops` restrictions are enforced, an EC curve and its
  coordinate widths must match the algorithm, and an RSA key needs an odd modulus of at least
  2048 bits and an odd exponent in `[3, 2^33 - 1]`. This runs before any verifier, so an
  exponent of 1, under which every signature is trivially forgeable, can't reach a
  caller-supplied verifier built on raw primitives.
- **Signature.** The signature segment is decoded, and its length checked against the
  algorithm and key (64 bytes for ES256, 96 for ES384, the modulus size for RSA), before
  the verifier runs. A wrong length is `InvalidToken(Other)`, not `InvalidSignature`. Both
  backends verify RSA signatures up to the token signature limit of 8192 bits.

The verifier checks only the signature. This crate makes every claim decision, and compares
times with its own reading of the system clock. The verifier comes from the resolved
`jsonwebtoken` crypto provider, which must report the token's algorithm, or is a
caller-supplied `JwtSignatureVerifier`. A verifier must validate EC points, bind the hash
to the algorithm, reject algorithms it does not support, and never panic; the
`JwtSignatureVerifier` documentation states the full contract.

`parse_and_validate` does not panic when another crate in the build enables a second
`jsonwebtoken` crypto backend and no process default is installed. Before any input is read,
it returns `JwtSvidError::AmbiguousCryptoProvider`, for every token.

What offline verification doesn't do:

- **`iss` and `iat` are unchecked**, including issuer format and ownership of the
  verification key. Any single JSON value of `iss` is accepted, but a duplicate `iss` key
  rejects the token during claims parsing, like a duplicate `sub` or `exp`. Applications
  relying on `iss` must establish that binding; see
  [RFC 8725 §3.8](https://www.rfc-editor.org/rfc/rfc8725.html#section-3.8). Additional
  private claims are permitted.
- **An RSA key without `alg` is not bound to one algorithm** under RFC 8725. Explicit
  trusted `alg` metadata is necessary to obtain that restriction. A JWK may also omit
  `use` and `key_ops`.

#### JWT bundles

Workload API JWKS input is a purpose-specific JWT bundle. JWKs must have a `kid`. Storing a
JWK is not a verification guarantee and remains permissive: the authority rules above, and
the verifier's own key checks, apply when the key is used. Duplicate JSON fields normalize to
their last value, and inserting a duplicate `kid` replaces the previous authority.

### Workload API responses and rotation

#### Fetching and validating JWT-SVIDs

- Typed JWT-SVID fetches reject the complete response unless every value of
  every token's `aud` is one of the requested audiences (exact match) and, for
  the `_for` fetches, every token's `sub` equals the requested SPIFFE ID.
  - A token for a subset of the request is accepted.
  - go-spiffe accepts a token that shares any one audience with the request. This crate is
    deliberately stricter, because a token that also names an unrequested audience could be
    replayed to that receiver. SPIRE returns the requested list, so the rule rejects nothing
    it sends.
  - The fetches add no expiry check or other local temporal policy.
  - There is no unchecked raw-token fetch; the bearer token is `JwtSvid::token` on a
    checked result.
  - spire-api's delegated `fetch_jwt_svids` applies the same audience rule (it takes no
    SPIFFE ID).
- `validate_jwt_token` leaves the signature to the agent, and checks the rest of the agent's
  `ValidateJWTSVID` answer instead of trusting it. A token over the parser's encoded size
  limits is rejected without being sent. After the agent accepts the token:
  - its `aud` must contain the requested audience. Any other values are allowed, as for a
    receiver in go-spiffe and SPIRE;
  - it must be within its validity window under the offline temporal policy above, with no
    leeway. A present `nbf` that offline verification would reject fails closed, although
    `parse_insecure` accepts it. SPIRE and go-spiffe allow one minute, so a token in the
    minute after `exp` or before `nbf` is accepted by the agent and rejected here;
  - the response's required `spiffe_id` must be the token's `sub`, compared as parsed
    SPIFFE IDs. go-spiffe ignores the response.

#### Accepted and rejected updates

- Typed results parse certificate, key, SPIFFE ID, JWT, and bundle data they
  consume through the same types used by direct callers.
- Streaming responses represent complete current state. Parsing and resource
  limits are validated before atomic publication; malformed or over-limit
  responses do not partially replace SVIDs or bundles.
- Valid complete X.509 responses replace trust even when selection fails or the
  selected SVID is expired. Selection and bundles share one authoritative revision.
- Sources report each rejection in their state until the next accepted response.

#### Empty required values

A response with an empty required value is rejected as a whole, as Workload API §4.5
directs. The values below also drop the held material they replace, as
[Workload API §4.4](https://github.com/spiffe/spiffe/blob/14c9d4ff5094a8a6bd1613136bba3d4e46a799f7/standards/SPIFFE_Workload_API.md#44-default-values-and-redacted-information)
requires for empty values:

| Empty value | Dropped | Also dropped |
| --- | --- | --- |
| An SVID's `bundle` | The bundles, local or federated, of the trust domains of that SVID's leaf certificate and of its `spiffe_id`. Empty ones replace them | The bundles of all held SVIDs' trust domains, if the leaf can't be read |
| An SVID's `x509_svid` or `x509_svid_key` | The SVIDs with the SPIFFE ID of that SVID's leaf certificate or of its `spiffe_id` | Every held SVID, if neither can be read |
| A zero-length value in the JWT `bundles` map | The JWT bundle of its trust domain, even if other entries are malformed | Every held JWT bundle, if the value's key can't be read |
| The whole JWT `bundles` map | Every held JWT bundle | |

The leaf and `spiffe_id` both count because nothing compares them, in any response: the
identity of an accepted SVID is the one in its certificate.

A leaf can be read if X.509-SVID parsing accepts it, the private key aside, and a map key if it
is a trust domain name or a SPIFFE ID without a path. So one response with an ambiguous target
can remove every SVID or JWT bundle that a source holds, or the bundles of all its SVIDs' trust
domains.

- An SVID with several empty values drops each one's material in one revision.
- The rest of the rejected response is not applied: other held SVIDs and every other JWT or
  X.509 bundle stay, and an omitted or empty `federated_bundles` map in it leaves every other
  bundle at its last accepted value.
- Until a valid complete response, validation, and for X.509 TLS peer verification, fails
  closed for the emptied trust domains, and `spiffe-rustls` stops presenting a removed SVID.
- After an SVID is removed, a configured picker selects among the SVIDs left. Without one,
  `svid()` fails if the selected SVID was removed, rather than promote an identity the agent
  did not make the default.
- Other empty required values, an X.509 `svids` list or an SVID's `spiffe_id`, keep all
  material when no other required value is empty.
- `last_rejection` names one field, the one direct callers see: `X509SVID.bundle` if any SVID's
  bundle is empty, otherwise the first empty field, in the order of the SVIDs and, within one,
  `spiffe_id`, `x509_svid`, `x509_svid_key`. So it can name an earlier SVID's `spiffe_id` when a
  later SVID's empty key drops that identity's SVIDs.
- This crate records `MissingRequiredField`. go-spiffe instead installs an empty-bundle
  response as a successful update: for JWT an empty set, and for X.509 the response's whole
  bundle set.

#### Withdrawal, errors and closure

- `PermissionDenied` and `NoIdentityIssued` on a monitored material RPC withdraw
  only that RPC's material, including at stream establishment and reconnect.
  Only a valid complete response reauthorizes it; byte-identical recovery advances
  the revision and notifies consumers.
- EOF, `Unavailable`, malformed updates, and transport recovery alone do not change
  permission. Independent JWT issuance success or failure cannot alter the bundle stream's
  permission.
- After readiness, `InvalidArgument` and `Unimplemented` trigger reconnection with backoff
  and leave the snapshot and its permission unchanged. Existing withdrawals and normal
  usability checks, including expiry where applicable, still apply. Retrying
  `InvalidArgument` is a deliberate availability exception to
  [SPIFFE Workload Endpoint §6](https://github.com/spiffe/spiffe/blob/14c9d4ff5094a8a6bd1613136bba3d4e46a799f7/standards/SPIFFE_Workload_Endpoint.md#6-error-codes).
  During initial sync, some of these failures end construction; see
  [Workload API startup](workload-api-startup.md).
- Source health and coalescing update notifications distinguish initial readiness,
  unchanged re-delivery, rotation, withdrawal/recovery, and terminal closure.
  Immutable source observations expose revision, permission, usability, and final
  material independently of terminal status.
- Closure is ordered against publication: an update is either published before the source
  closes or discarded, so the final material, permission and diagnostics never change
  afterwards. This includes a withdrawal that arrives after the closure.
- Previously acquired credentials are caller-owned; reacquire a source observation for
  current authorization. Callers should use source health/update APIs and must not assume a
  cached value remains current after shutdown or a prolonged endpoint failure.

#### SVID pickers

A picker is a selection preference among the SVIDs the Workload API authorized for the
workload, not an authorization control: the source can present an SVID before the picker has
been consulted about the current response.

- If a configured picker selects nothing, the source doesn't fall back to an old or default
  identity.
- The source calls the picker only after it has published what a response removes, so removed
  SVIDs and bundle authorities are not used while the picker runs. Until it returns, the
  selected SVID stays selected only if the source still holds it.
- A withdrawn source doesn't call the picker. A response that reauthorizes it restores, until
  the picker returns, at most the SVID selected before the withdrawal.

#### Delegated identities (`spire-api`)

- SPIRE delivers withdrawal of a delegated workload's identities as a response with no SVID
  on an open stream. As a deliberate exception to the rejection of an empty `svids` list,
  `stream_x509_svids` yields it as an empty `DelegatedX509Svids` snapshot that replaces the
  previous one, not as an error.
- The delegated client's endpoint constructors accept only a Unix socket, since the Agent
  Admin API returns other workloads' private keys. `DelegatedIdentityClient::new(Channel)` is
  the only constructor that does not require one.

#### Untrusted text in errors and logs

- Status messages, details and metadata from the Workload API or the SPIRE Agent
  Admin API are untrusted text. Error `Display`, `Debug`, source chains and the
  library's logs show a status by its code, plus any local cause such as an I/O
  error. Callers read the message explicitly with `GrpcStatusError::message()` or
  the `WorkloadApiError::PermissionDenied` field.
- A JWT-SVID's header and claims are untrusted until the signature verifies.
  - `JwtSvidError::AuthorityNotFound` keeps the `kid` out of `Display` and `Debug`;
    callers read it explicitly from the variant's field.
  - `InvalidJson` and `InvalidJoseHeader` carry a `JwtSvidJsonError` that holds only the
    error kind, line and column: no field name or value from the token reaches `Display`,
    `Debug` or the source chain.
  - `JwtSvidError::BundleNotFound` shows the trust domain parsed from the token's `sub`
    before the signature is checked. It is the one sender-chosen string in a pre-signature
    error, and it is what an operator needs to see which bundle is missing. A trust domain
    holds only lowercase ASCII letters, digits, `.`, `-` and `_`, at most 255 bytes, so it
    cannot carry a newline or terminal escape.
- JSON errors in JWT bundles and authority JWKs (`JwtBundleError::Deserialize`,
  `JwtSvidError::InvalidAuthorityJwk`) come from the agent or the operator, not the token,
  and keep the JSON parser's message in `JsonError` for diagnosis.

### TLS peer verification and authorization

#### Authentication

- The peer SPIFFE ID is extracted from the leaf URI SAN and its trust domain is
  used only to select the corresponding bundle. No bundle from another trust domain is
  used as a fallback.
- The verifiers check the path, signatures and validity times against that bundle by the
  rules of [Verifying a peer's chain](#verifying-a-peers-chain), and the SPIFFE leaf
  constraints in addition. DNS/IP hostname validation is intentionally not used for SPIFFE
  authentication.
- The `BasicConstraints` and `KeyUsage` checks of bundle authorities run when the TLS material
  is built: a bundle left with no eligible authority is treated as having none. The validity
  check runs at each handshake time, so an authority that expires while the material is
  current stops anchoring paths without a new snapshot.
- Both verification directions rely on trust-bundle changes and certificate expiry for
  revocation-related effects. They do not enforce Workload API CRLs or stapled OCSP. The
  Workload API client discards delivered CRL bytes.
- Missing material, malformed identities, lock/cache failures that prevent safe validation,
  and unsupported algorithms fail closed.

#### Authorization

- The peer-authenticating builders (`mtls_client`, `mtls_server`, `tls_client`)
  require an explicit authorizer; none is applied implicitly. `authorizer::any()`
  remains available for callers that choose to accept every authenticated peer.
- Authorization runs only after chain validation succeeds, and an authorizer rejection fails
  the handshake.
- The authorizer receives the SPIFFE ID from the validated leaf, the leaf and the TLS role.
  The peer's other certificates are peer-controlled and not necessarily on the validated
  path, so they are not exposed.
- It runs before the peer proves possession of the leaf's private key, which the handshake
  checks afterwards, so a handshake can still fail after the authorizer accepts the peer.
  Connection-level side effects such as audit records belong after the handshake completes.
- Its rejection reason is reported in the handshake error, so it must not contain secrets.

#### Configurations you build yourself

- `server_cert_verifier` and `client_cert_verifier` build the same verifier types
  through the same material path, and also require an authorizer. The client verifier always
  requires a client certificate.
- `server_cert_resolver` and `client_cert_resolver` build the resolvers the
  configuration builders install, through the same material path. They present the
  SVID of the newest converted source revision and present nothing while no usable
  material is available, including after closure under `FailClosed`. They load the
  SVID key with their own crypto provider.
- Your configuration owns everything else. It must disable session resumption, with
  `disable_client_resumption` or `disable_server_resumption`; the server helper also removes
  the ticketer, which would otherwise issue TLS 1.2 tickets. A verifier whose crypto provider
  differs from the configuration's may advertise signature schemes the handshake cannot use.
- A verifier of yours that wraps ours owns the result: it must call ours first and return its
  error, as the documented example does.

#### Rotation, closure and open connections

- The resolvers and verifiers load the converted TLS material, then the source's
  current revision, and refuse an older revision. Once the source publishes revision
  N, no new handshake uses material converted from N-1.
- An acquisition that finds N not yet converted converts N itself and publishes it only over
  an older revision, so a stalled watcher neither lets N-1 through nor fails the handshake.
- If converting new material fails, handshakes fail until a later revision converts, and
  cached verifiers can't skip that check.
- Like the watcher, acquisitions convert until the watcher terminates, also a final revision
  first seen after the source closed. After that, nothing converts.
- Once the source closes or the watcher stops, whichever comes first, the
  `TerminalSourcePolicy` decides whether converted material is used:
  - `FailClosed` (the default) denies new acquisitions when refresh ends, so new handshakes
    fail after the source is shut down or fails permanently.
  - `RetainFinal` is an opt-in that permits only the final permitted, successfully converted,
    usable revision; that material no longer follows rotations or bundle removals, nor a
    withdrawal that arrives after the source closed.
  - Neither policy restores withdrawal, pending revisions, or conversion failures. Temporary
    transport outages are not terminal closure.
- Existing connections and material acquisitions preceding publication are not
  retroactively reauthorized or revoked.
- Session resumption is disabled by default. Callers that change a returned configuration to
  re-enable resumption or replace security callbacks can bypass new certificate verification
  and own those resulting guarantees. With rustls, a resumed session does not age out while
  the peer keeps resuming: each resumed TLS 1.3 handshake issues new tickets, a TLS 1.2 server
  with a ticketer issues a new ticket on each resumption (`Ticketer::new()` tickets last 12
  hours), and TLS 1.2 sessions in the default `ServerSessionMemoryCache` have no lifetime.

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
