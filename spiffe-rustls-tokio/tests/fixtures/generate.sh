#!/bin/sh
# Regenerate public loopback TLS credentials. Run from the repository root.
set -eu
out=spiffe-rustls-tokio/tests/fixtures/tls
task_tmp=$(mktemp -d)
trap 'rm -rf "$task_tmp"' EXIT HUP INT TERM

for name in ca untrusted-ca; do
    openssl ecparam -name prime256v1 -genkey -noout -out "$task_tmp/$name.key"
    openssl req -new -x509 -key "$task_tmp/$name.key" -subj "/CN=Tokio TLS test $name" \
        -days 7300 -out "$task_tmp/$name.pem" \
        -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign'
    openssl x509 -in "$task_tmp/$name.pem" -outform DER -out "$out/$name.der"
done

for name in client server; do
    openssl ecparam -name prime256v1 -genkey -noout -out "$task_tmp/$name.key"
    openssl pkcs8 -topk8 -nocrypt -in "$task_tmp/$name.key" -outform DER -out "$out/$name.pkcs8"
    openssl req -new -key "$task_tmp/$name.key" -subj / -out "$task_tmp/$name.csr"
done

for name in client server non-spiffe-uri multiple-uri no-san; do
    key=server
    case "$name" in
        client) key=client; san='URI:spiffe://example.org/client' ;;
        server) san='URI:spiffe://example.org/server' ;;
        non-spiffe-uri) san='URI:https://example.org/workload' ;;
        multiple-uri) san='URI:spiffe://example.org/server,URI:spiffe://example.org/other' ;;
        no-san) san='' ;;
    esac
    cat > "$task_tmp/leaf.ext" <<'EXT'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth,serverAuth
EXT
    csr="$task_tmp/$key.csr"
    if [ -n "$san" ]; then
        printf 'subjectAltName=critical,%s\n' "$san" >> "$task_tmp/leaf.ext"
    else
        csr="$task_tmp/no-san.csr"
        openssl req -new -key "$task_tmp/$key.key" -subj "/CN=No SAN" -out "$csr"
    fi
    openssl x509 -req -in "$csr" -CA "$task_tmp/ca.pem" \
        -CAkey "$task_tmp/ca.key" -set_serial "0x$(openssl rand -hex 16)" \
        -days 7300 -extfile "$task_tmp/leaf.ext" -outform DER -out "$out/$name.der"
done
