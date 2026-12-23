#!/usr/bin/env bash

platform="$(uname -sm)"
if [ "${platform}" != "Linux x86_64" ]; then
  echo "cleanup-spire.sh supports only Linux x86_64, not ${platform}. Nothing was changed." >&2
  exit 1
fi

if [ "${1:-}" != "--yes" ]; then
  cat >&2 <<'EOF'
cleanup-spire.sh is written for CI. Nothing was changed. On this machine, it would:
- kill every spire-server and spire-agent process with SIGKILL, not only its own
- delete the API sockets in /tmp/spire-server, /tmp/spire-server-federated and
  /tmp/spire-agent
To accept this, run it again with --yes.
EOF
  exit 1
fi

killall -9 spire-agent || true
killall -9 spire-server || true
rm -f /tmp/spire-server/private/api.sock
rm -f /tmp/spire-server-federated/private/api.sock
rm -f /tmp/spire-agent/public/api.sock