# spiffe-rustls gRPC and HTTP Examples

This crate contains **tonic (gRPC)** and **axum (HTTPS)** examples for
[`spiffe-rustls`](../spiffe-rustls).

It is **not published** and exists only as a reference and testing aid.
The core library intentionally avoids gRPC, HTTP and protobuf build dependencies.

| Binary | What it shows |
| --- | --- |
| `grpc_server_mtls`, `grpc_client_mtls` | tonic with the third-party [`tonic-rustls`](https://crates.io/crates/tonic-rustls) crate |
| `grpc_server_mtls_incoming` | tonic with no TLS crate for tonic: `spiffe-rustls-tokio` accepts, `Server::serve_with_incoming` serves, and the client's SPIFFE ID is a request extension |
| `grpc_client_mtls_connector` | tonic with no TLS crate for tonic: `spiffe-rustls-tokio` connects inside `Endpoint::connect_with_connector` |
| `axum_server_mtls` | axum and hyper over `spiffe-rustls-tokio`, with the client's SPIFFE ID as a request extension |

To copy one into your own crate, use the dependencies in its
[integration recipe](../docs/spiffe-rustls-integrations.md), not this crate's. That page
also has a reqwest client.

---

## Prerequisites

The examples require:

- `protoc`, to build them
- A running SPIRE agent
- `SPIFFE_ENDPOINT_SOCKET` set to its Workload API socket

They connect to `127.0.0.1`; no DNS name or `/etc/hosts` entry is needed, because the
`spiffe-rustls` verifier identifies the server by the SPIFFE ID in its X.509-SVID, not by
the TLS server name.

The clients accept only the servers `spiffe://example.org/myservice` and
`spiffe://example.org/myservice2`, and the servers accept any client in the
`example.org` trust domain. Register the workloads to match, or change the authorizers.

---

## Running the examples

From the repository root, start one server:

```bash
cargo run -p spiffe-rustls-grpc-examples --bin grpc_server_mtls
```

```bash
cargo run -p spiffe-rustls-grpc-examples --bin grpc_server_mtls_incoming
```

and run either gRPC client against it; both servers listen on `127.0.0.1:50051`:

```bash
cargo run -p spiffe-rustls-grpc-examples --bin grpc_client_mtls
```

```bash
cargo run -p spiffe-rustls-grpc-examples --bin grpc_client_mtls_connector
```

The HTTPS server listens on `127.0.0.1:8443` and serves HTTP/1.1 and HTTP/2:

```bash
cargo run -p spiffe-rustls-grpc-examples --bin axum_server_mtls
```

---

## Notes

* The servers limit open connections and drop clients that go silent. The values are
  examples; for what each limit covers, see
  [Server limits](../docs/spiffe-rustls-integrations.md#server-limits).
* `tonic-rustls` 0.3 always enables rustls's `ring` backend, so its two examples pass the
  ring provider with `crypto_provider(...)`. The others use the `spiffe-rustls` default,
  aws-lc-rs.
