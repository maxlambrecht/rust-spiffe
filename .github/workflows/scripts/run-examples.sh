#!/usr/bin/env bash
# Runs a TCP and a gRPC pair of example programs, already built, against the SPIRE
# agent at SPIFFE_ENDPOINT_SOCKET, with the entries that run-spire.sh creates. Each
# client has to print the server's reply, as a whole line. Needs ports 8443 and 50051
# on 127.0.0.1.
set -euo pipefail

programs="${CARGO_TARGET_DIR:-target}/debug"
server_log="$(mktemp)"
server_pid=""
trap 'kill ${server_pid} 2>/dev/null || true; rm -f -- "${server_log}"' EXIT

# exchange <server> <client> <extended regular expression for the reply>
exchange() {
  local output status=0
  echo "==> $1 and $2"
  "${programs}/$1" >"${server_log}" 2>&1 &
  server_pid=$!
  # The server exits on its own if it has no SVID after 30 seconds.
  until grep -q "listening on" "${server_log}" || ! kill -0 "${server_pid}" 2>/dev/null; do
    sleep 0.2
  done
  if kill -0 "${server_pid}" 2>/dev/null; then
    output="$(timeout 60 "${programs}/$2" 2>&1)" || status=$?
    kill "${server_pid}" 2>/dev/null || true
  else
    output="not run: $1 didn't start" status=1
  fi
  wait "${server_pid}" 2>/dev/null || true
  server_pid=""
  echo "${output}"
  if [ "${status}" -ne 0 ] || ! grep -Exq -- "$3" <<<"${output}"; then
    echo "error: expected a line that matches: $3" >&2
    echo "--- $1 output ---" >&2
    cat "${server_log}" >&2
    return 1
  fi
}

failed=0
exchange examples/mtls_tcp_server examples/mtls_tcp_client \
  'client received: hello from server \(got: ping\)' || failed=1
# run-spire.sh gives this user two identities, and the agent decides which one is first.
exchange grpc_server_mtls_incoming grpc_client_mtls_connector \
  'hello, spiffe, caller spiffe://example\.org/myservice2?' || failed=1
exit "${failed}"
