#!/bin/sh
# Regenerate public test credentials only. Run from the repository root.
set -eu
out=spiffe/tests/testdata/svid/x509/key-match
task_tmp=$(mktemp -d)
trap 'rm -rf "$task_tmp"' EXIT HUP INT TERM

topk8() {
    openssl pkcs8 -topk8 -nocrypt -in "$1" -outform DER -out "$2"
}

hex() {
    od -An -v -tx1 | tr -d ' \n'
}

# Keeps the existing P-256 key and point but gives ECPrivateKey a conflicting
# P-384 curve while the PKCS#8 AlgorithmIdentifier still names P-256.
p256_conflicting_curves() {
    openssl ec -inform DER -in "$out/p256-key.der" -outform DER \
        -out "$task_tmp/p256-sec1.der" 2>/dev/null
    scalar=$(openssl asn1parse -inform DER -in "$task_tmp/p256-sec1.der" |
        awk -F: '/OCTET STRING/ { print $NF; exit }')
    public_point=$(openssl ec -inform DER -in "$out/p256-key.der" -pubout \
        -outform DER 2>/dev/null | tail -c 65 | hex)
    cat > "$task_tmp/curves.cnf" <<CNF
asn1=SEQUENCE:key
[key]
version=INTEGER:0
algorithm=SEQUENCE:algorithm
private_key=OCTWRAP,SEQUENCE:ec
[algorithm]
oid=OID:id-ecPublicKey
curve=OID:prime256v1
[ec]
version=INTEGER:1
private_key=FORMAT:HEX,OCTETSTRING:$scalar
parameters=EXPLICIT:0,OID:secp384r1
public_key=EXPLICIT:1,FORMAT:HEX,BITSTRING:$public_point
CNF
    openssl asn1parse -genconf "$task_tmp/curves.cnf" -noout \
        -out "$out/p256-conflicting-curves-key.der"
}

if [ "${1:-}" = "--curve-conflicts-only" ]; then
    p256_conflicting_curves
    exit
fi

# The first byte of the compressed public point: 02 for an even y, 03 for odd.
compressed_prefix() {
    openssl ec -in "$1" -pubout -conv_form compressed -outform DER 2>/dev/null |
        tail -c 33 | head -c 1 | hex
}

# Generates a P-256 key whose public point has the y-coordinate parity of $2.
p256_key_with_prefix() {
    while :; do
        openssl ecparam -name prime256v1 -genkey -noout -out "$1"
        [ "$(compressed_prefix "$1")" = "$2" ] && return
    done
}

# Writes a PKCS#8 v2 (OneAsymmetricKey, RFC 5958) P-256 key: $1 is the
# ECPrivateKey DER as hex, $2 the uncompressed public point as hex.
p256_pkcs8_v2() {
    cat > "$task_tmp/v2.cnf" <<CNF
asn1=SEQUENCE:key
[key]
version=INTEGER:1
algorithm=SEQUENCE:algorithm
private_key=FORMAT:HEX,OCTETSTRING:$1
public_key=IMPLICIT:1,FORMAT:HEX,BITSTRING:$2
[algorithm]
oid=OID:id-ecPublicKey
curve=OID:prime256v1
CNF
    openssl asn1parse -genconf "$task_tmp/v2.cnf" -noout -out "$3"
}

openssl ecparam -name prime256v1 -genkey -noout -out "$task_tmp/ca.key"
openssl req -new -x509 -key "$task_tmp/ca.key" -subj "/CN=Key match test CA" \
    -days 7300 -out "$task_tmp/ca.pem" \
    -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign'
cat > "$task_tmp/leaf.ext" <<EXT
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth,serverAuth
subjectAltName=critical,URI:spiffe://example.org/workload
EXT

p256_key_with_prefix "$task_tmp/p256.key" 02
p256_key_with_prefix "$task_tmp/p256-odd.key" 03
openssl ecparam -name prime256v1 -genkey -noout -out "$task_tmp/p256-other.key"
openssl ecparam -name secp384r1 -genkey -noout -out "$task_tmp/p384.key"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$task_tmp/rsa.key"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$task_tmp/rsa-other.key"
openssl genpkey -algorithm ED25519 -out "$task_tmp/ed25519.key"

for name in p256 p256-odd p384 rsa ed25519; do
    openssl req -new -key "$task_tmp/$name.key" -subj / -out "$task_tmp/$name.csr"
    openssl x509 -req -in "$task_tmp/$name.csr" -CA "$task_tmp/ca.pem" \
        -CAkey "$task_tmp/ca.key" -set_serial "0x$(openssl rand -hex 16)" \
        -days 7300 -extfile "$task_tmp/leaf.ext" -outform DER -out "$out/$name-leaf.der"
done
for name in p256 p384 rsa ed25519 p256-other rsa-other; do
    topk8 "$task_tmp/$name.key" "$out/$name-key.der"
done

# The p256 key (even y) and the p256-odd key, embedding their public key in
# compressed form; the p256 key without its public key.
openssl ec -in "$task_tmp/p256.key" -conv_form compressed -out "$task_tmp/p256-compressed.key"
topk8 "$task_tmp/p256-compressed.key" "$out/p256-compressed-key.der"
openssl ec -in "$task_tmp/p256-odd.key" -conv_form compressed -out "$task_tmp/p256-odd-compressed.key"
topk8 "$task_tmp/p256-odd-compressed.key" "$out/p256-odd-compressed-key.der"
openssl ec -in "$task_tmp/p256.key" -no_public -out "$task_tmp/p256-no-public.key"
topk8 "$task_tmp/p256-no-public.key" "$out/p256-no-public-key.der"

# The p256 key as PKCS#8 v2, with its public point in the PKCS#8 publicKey field:
# alone; alongside its compressed ECPrivateKey point; and alongside the
# ECPrivateKey point of the p256-other key.
point() {
    openssl ec -in "$1" -pubout -outform DER 2>/dev/null | tail -c 65 | hex
}
# The ECPrivateKey DER of key $1, as hex, with options $2... for its public key.
ec_der() {
    key=$1
    shift
    openssl ec -in "$key" "$@" -outform DER 2>/dev/null | hex
}
p256_point=$(point "$task_tmp/p256.key")
p256_pkcs8_v2 "$(ec_der "$task_tmp/p256.key" -no_public)" "$p256_point" "$out/p256-v2-key.der"
p256_pkcs8_v2 "$(ec_der "$task_tmp/p256.key" -conv_form compressed)" "$p256_point" "$out/p256-v2-both-key.der"
p256_pkcs8_v2 "$(ec_der "$task_tmp/p256-other.key")" "$p256_point" "$out/p256-v2-conflicting-key.der"

# The rsa key with its modulus and private fields, but public exponent 65539.
openssl rsa -in "$task_tmp/rsa.key" -traditional -outform DER -out "$task_tmp/rsa.der" 2>/dev/null
openssl asn1parse -inform DER -in "$task_tmp/rsa.der" |
    awk -F: '/INTEGER/ { print "f" NR "=INTEGER:0x" $NF }' > "$task_tmp/rsa-fields"
fields=$(sed -n '3p' "$task_tmp/rsa-fields" | cut -d= -f1)
{
    echo "asn1=SEQUENCE:key"
    echo "[key]"
    echo "version=INTEGER:0"
    echo "algorithm=SEQUENCE:algorithm"
    echo "private_key=OCTWRAP,SEQUENCE:rsa"
    echo "[algorithm]"
    echo "oid=OID:rsaEncryption"
    echo "parameters=NULL"
    echo "[rsa]"
    sed "s/^$fields=.*/$fields=INTEGER:0x010003/" "$task_tmp/rsa-fields"
} > "$task_tmp/rsa-exponent.cnf"
openssl asn1parse -genconf "$task_tmp/rsa-exponent.cnf" -noout -out "$out/rsa-other-exponent-key.der"
p256_conflicting_curves
