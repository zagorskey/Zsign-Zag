#!/usr/bin/env bash
# Writes the synthetic PKCS#12 fixture matrix (expected.tsv lists every case)
# into an empty directory. Keys are generated here and thrown away with the
# directory; they are trusted by nothing and identify no one.
#   usage: generate-fixtures.sh <empty dir>
#   OPENSSL_PREFIX  OpenSSL 3.4 or later with the legacy provider (PBMAC1, RC2, RC4)
#                   (default: brew --prefix openssl@3)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
O="$(cd "$1" && pwd)"
SSL="${OPENSSL_PREFIX:-$(brew --prefix openssl@3 2>/dev/null || true)}"
X="$SSL/bin/openssl"
[ -x "$X" ] || { echo "SKIP: OpenSSL 3.4+ is required (set OPENSSL_PREFIX)" >&2; exit 3; }
"$X" pkcs12 -help 2>&1 | grep -q pbmac1_pbkdf2 || { echo "SKIP: $X has no PBMAC1 (OpenSSL 3.4+ required)" >&2; exit 3; }
[ -z "$(ls -A "$O")" ] || { echo "generate-fixtures: $O is not empty" >&2; exit 2; }
cd "$O"; umask 077
PW=test-only
NFC=$(printf 'P\xc3\xa4ss-\xd1\x82\xd0\xb5\xd1\x81\xd1\x82-\xe5\xaf\x86\xe7\xa2\xbc')
NFD=$(printf 'Pa\xcc\x88ss-\xd1\x82\xd0\xb5\xd1\x81\xd1\x82-\xe5\xaf\x86\xe7\xa2\xbc')
# NFC's UTF-8 bytes each read as one character: how OpenSSL 1.0 and some
# other tools turned a non-ASCII password into BMPString.
MOJIBAKE=$(python3 -I -c 'import sys; sys.stdout.write(sys.argv[1].encode("utf-8").decode("latin-1"))' "$NFC")
SPECIAL=' lead&trail "q" \back$`!%; '
EMOJI=$(printf 'key-\xf0\x9f\x94\x91')
LONG=$(printf 'x%.0s' $(seq 1 300))

cat > ext.cnf <<'EOF'
[leaf]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=critical,codeSigning
EOF
q() { "$@" >/dev/null 2>&1; }
q "$X" req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 30 \
	-subj '/CN=Synthetic Test CA/O=Synthetic/C=US' -addext basicConstraints=critical,CA:TRUE
leaf() { # name key team
	q "$X" req -new -key "$2" -out "$1.csr" -subj "/UID=$3/CN=iPhone Distribution: Synthetic Fixture ($3)/OU=$3/O=Synthetic/C=US"
	q "$X" x509 -req -in "$1.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -out "$1.pem" -days 10 -extfile ext.cnf -extensions leaf
	"$X" x509 -in "$1.pem" -outform DER -out "$1.der"
}
q "$X" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out key1.pem
q "$X" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out key2.pem
leaf leaf1 key1.pem SYNTH00001
leaf leaf1b key1.pem SYNTH00001
leaf leaf2 key2.pem SYNTH00002
q "$X" ecparam -name prime256v1 -genkey -noout -out eckey.pem
q "$X" req -x509 -key eckey.pem -out ecleaf.pem -days 10 -subj '/CN=Synthetic EC/OU=SYNTHEC001'
"$X" x509 -in ecleaf.pem -outform DER -out ecleaf.der

E() { # name [openssl pkcs12 options…]; the password is the last -passout
	local name="$1"; shift
	"$X" pkcs12 -export -inkey key1.pem -in leaf1.pem -name Synthetic "$@" -out "$name.p12" 2>"$name.err" \
		|| { echo "generate-fixtures: $name: $(head -1 "$name.err")" >&2; exit 1; }
	rm -f "$name.err"
}
LEG=(-provider default -provider legacy)
# Encryption and MAC algorithms
E modern-aes256-sha256mac -passout pass:$PW
E legacy-rc2-3des-sha1mac -legacy -passout pass:$PW
E all-3des-sha1mac -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES -macalg sha1 -passout pass:$PW
E aes256-sha1mac -macalg sha1 -passout pass:$PW
E aes128-sha256mac -keypbe AES-128-CBC -certpbe AES-128-CBC -passout pass:$PW
E aes256-sha512mac -macalg sha512 -passout pass:$PW
E aes256-sha384mac -macalg sha384 -passout pass:$PW
E 3des-sha256mac -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES -macalg sha256 -passout pass:$PW
E aeskey-rc2certs "${LEG[@]}" -certpbe PBE-SHA1-RC2-40 -keypbe AES-256-CBC -passout pass:$PW
E rc4-128 "${LEG[@]}" -keypbe PBE-SHA1-RC4-128 -certpbe PBE-SHA1-RC4-128 -macalg sha1 -passout pass:$PW
E rc2-128 "${LEG[@]}" -keypbe PBE-SHA1-RC2-128 -certpbe PBE-SHA1-RC2-128 -macalg sha1 -passout pass:$PW
E des-cbc-pbes2 "${LEG[@]}" -keypbe DES-CBC -certpbe DES-CBC -macalg sha1 -passout pass:$PW
E pbmac1 -pbmac1_pbkdf2 -passout pass:$PW
E pbmac1-sha512 -pbmac1_pbkdf2 -pbmac1_pbkdf2_md sha512 -passout pass:$PW
E pbmac1-unicode -pbmac1_pbkdf2 -passout "pass:$NFC"
E pbmac1-empty -pbmac1_pbkdf2 -passout pass:
E certs-unencrypted -certpbe NONE -passout pass:$PW
E all-unencrypted-with-mac -certpbe NONE -keypbe NONE -passout pass:$PW
E no-mac -nomac -passout pass:$PW
E no-mac-legacy -legacy -nomac -passout pass:$PW
E iter1 -iter 1 -maciter -passout pass:$PW
E noiter -noiter -nomaciter -passout pass:$PW
E iter-600k -iter 600000 -passout pass:$PW
E iter-2m -iter 2000000 -passout pass:$PW
E iter-65536 -iter 65536 -passout pass:$PW
# The MAC iteration count is the archive's last INTEGER (02 03 01 00 00 for
# 65,536). 8,388,607 is refused before any key is derived, so the MAC that no
# longer matches is never computed.
python3 -I - iter-65536.p12 iter-mac-8m.p12 <<'EOF'
import sys
data = bytearray(open(sys.argv[1], "rb").read())
assert data[-5:] == b"\x02\x03\x01\x00\x00", "unexpected MacData encoding"
data[-3:] = b"\x7f\xff\xff"
open(sys.argv[2], "wb").write(data)
EOF
# Chains, identities and key types
E with-chain -certfile ca.pem -passout pass:$PW
E with-chain-legacy -legacy -certfile ca.pem -passout pass:$PW
q "$X" pkcs12 -export -inkey eckey.pem -in ecleaf.pem -out ec-p256.p12 -passout pass:$PW
q "$X" pkcs12 -export -nokeys -in leaf1.pem -out cert-only.p12 -passout pass:$PW
q "$X" pkcs12 -export -nocerts -inkey key1.pem -out key-only.p12 -passout pass:$PW
# Passwords
E empty-password -passout pass:
E empty-password-legacy -legacy -passout pass:
E unicode-nfc -passout "pass:$NFC"
E unicode-nfd -passout "pass:$NFD"
E unicode-legacy -legacy -passout "pass:$NFC"
E unicode-bytewise -legacy -passout "pass:$MOJIBAKE"
E special-chars -passout "pass:$SPECIAL"
E long-password -passout "pass:$LONG"
E emoji-password -passout "pass:$EMOJI"
# Container damage and padding
cp modern-aes256-sha256mac.p12 trailing-newline.p12; printf '\n' >> trailing-newline.p12
cp modern-aes256-sha256mac.p12 trailing-crlf.p12; printf '\r\n' >> trailing-crlf.p12
cp modern-aes256-sha256mac.p12 trailing-zeros.p12; head -c 64 /dev/zero >> trailing-zeros.p12
cp legacy-rc2-3des-sha1mac.p12 legacy-trailing-newline.p12; printf '\n' >> legacy-trailing-newline.p12
cp modern-aes256-sha256mac.p12 trailing-padding-limit.p12; head -c 512 /dev/zero >> trailing-padding-limit.p12
cp modern-aes256-sha256mac.p12 trailing-padding-excess.p12; head -c 513 /dev/zero >> trailing-padding-excess.p12
cp modern-aes256-sha256mac.p12 trailing-payload.p12; printf 'PK\003\004appended payload' >> trailing-payload.p12
cp modern-aes256-sha256mac.p12 trailing-payload-after-newline.p12; printf '\n#!/bin/sh\n' >> trailing-payload-after-newline.p12
head -c 300 modern-aes256-sha256mac.p12 > truncated.p12
base64 < modern-aes256-sha256mac.p12 > base64-text.p12
q "$X" pkcs12 -legacy -in legacy-rc2-3des-sha1mac.p12 -passin pass:$PW -nodes -out pem-bundle.p12
head -c 1048577 /dev/zero > oversize.p12
# Shapes the command cannot write
cc -std=c11 -w -I"$SSL/include" "$HERE/fixture-shapes.c" -L"$SSL/lib" -lcrypto -o shapes
cc -std=c11 -w -I"$SSL/include" "$HERE/fixture-pbes2.c" -L"$SSL/lib" -lcrypto -o pbes2
DYLD_LIBRARY_PATH="$SSL/lib" LD_LIBRARY_PATH="$SSL/lib" ./shapes "$O"
DYLD_LIBRARY_PATH="$SSL/lib" LD_LIBRARY_PATH="$SSL/lib" ./pbes2 "$O"
rm -f shapes pbes2 *.csr *.srl ext.cnf ca.key iter-65536.p12
# Every case in the manifest must exist.
missing=0
while IFS=$'\t' read -r name _ _; do
	case "$name" in ''|\#*) continue ;; esac
	[ -f "$name" ] || { echo "generate-fixtures: missing $name" >&2; missing=1; }
done < "$HERE/expected.tsv"
exit $missing
