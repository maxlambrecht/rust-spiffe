# Peer identity extraction fixtures

These self-signed certificates exercise URI SAN parsing after the handshake.
Tests inspect the DER only, so signatures and validity dates are immaterial.
Generate each with OpenSSL and discard the private key.

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc \
  -keyout /dev/null -subj '/CN=peer-identity-test' -days 1 -outform DER \
  -out spiffe-uri.der -addext 'subjectAltName=URI:spiffe://example.org/workload'
```

For `no-san.der`, omit `-addext`. For `non-spiffe-uri.der`, use
`URI:https://example.org/workload`. For `multiple-uri.der`, use
`URI:spiffe://example.org/workload,URI:spiffe://example.org/other`.

## Loopback TLS fixtures

Run `spiffe-rustls-tokio/tests/fixtures/generate.sh` from the repository root
with OpenSSL to regenerate the DER certificates and unencrypted PKCS#8 test
keys in `tls/`. The script follows the withdrawal fixture generator in
`spiffe-rustls/tests/fixtures/`.

The test CA signs separate client and server SPIFFE identities, plus three
variants of the server leaf for SAN tests. Those variants share the server key
and support both TLS roles. The unrelated CA is a trust anchor for rejection
tests. The CA private keys are discarded. The committed keys are public test
fixtures for loopback use only. The certificates have 20-year validity windows.
