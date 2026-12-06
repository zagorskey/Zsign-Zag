#!/bin/bash
# Certificate status verification against Apple's real responder (opt-in,
# contacts ocsp.apple.com): Apple's live answer for a real Apple Development
# certificate must verify under Apple Root CA alone and be good, the same
# answer must be stale two days later, a good answer for it from a
# non-Apple responder must be unknown, and every corrupted copy must be
# unknown or keep the signed status. Only the certificate (public) is used,
# never a key or password.
#   ocsp-real-apple.sh CERTIFICATE.pem   issued by Apple WWDR G3
#   OPENSSL_PREFIX  Homebrew openssl@3 (default: brew --prefix openssl@3)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="$(cd "$HERE/../../src" && pwd)"
SSL="${OPENSSL_PREFIX:-$(brew --prefix openssl@3 2>/dev/null || true)}"
[ -f "$SSL/lib/libcrypto.a" ] || { echo "SKIP: Homebrew openssl@3 (static libcrypto) is required" >&2; exit 3; }
[ $# -eq 1 ] && [ -f "$1" ] || { echo "usage: $0 CERTIFICATE.pem" >&2; exit 2; }
OPENSSL="$SSL/bin/openssl"
WORK=$(mktemp -d "${TMPDIR:-/tmp/}zag-ocsp-apple.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
TARGET="$(uname -m)-apple-macos$(sw_vers -productVersion | cut -d. -f1)"

"$OPENSSL" x509 -in "$1" -out "$WORK/leaf.pem"
python3 -I - "$SRC/openssl.cpp" "$WORK/g3.pem" <<'PY'
import re, sys
body = open(sys.argv[1]).read().split('ZSignAsset::s_szAppleDevCACertG3 = ""', 1)[1].split(";", 1)[0]
open(sys.argv[2], "w").write("".join(re.findall(r'"([^"]*)"', body)).replace("\\n", "\n"))
PY
[ "$("$OPENSSL" x509 -in "$WORK/leaf.pem" -noout -issuer_hash)" = 9b16b75c ] || { echo "FAIL: the certificate is not issued by Apple WWDR G3" >&2; exit 1; }
URL=$("$OPENSSL" x509 -in "$WORK/leaf.pem" -noout -ocsp_uri)
case "$URL" in http://ocsp.apple.com/*) ;; *) echo "FAIL: unexpected OCSP URL" >&2; exit 1 ;; esac
"$OPENSSL" ocsp -issuer "$WORK/g3.pem" -cert "$WORK/leaf.pem" -url "$URL" -no_nonce -noverify -respout "$WORK/live.der" >/dev/null 2>&1 \
	|| { echo "FAIL: Apple's responder did not answer" >&2; exit 1; }

# A good answer for the same certificate from a responder Apple never issued.
"$OPENSSL" req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=Zag Test Forged Responder (not Apple)" \
	-addext "extendedKeyUsage=OCSPSigning" -keyout "$WORK/forger.key" -out "$WORK/forger.pem" 2>/dev/null
printf 'unique_subject = no\n' > "$WORK/index.txt.attr"
printf 'V\t%s\t\t%s\tunknown\t/CN=forged\n' "$("$OPENSSL" x509 -in "$WORK/leaf.pem" -noout -enddate -dateopt iso_8601 | cut -d= -f2 | tr -d ': -' | cut -c3-14)Z" \
	"$("$OPENSSL" x509 -in "$WORK/leaf.pem" -noout -serial | cut -d= -f2)" > "$WORK/index.txt"
"$OPENSSL" ocsp -issuer "$WORK/g3.pem" -cert "$WORK/leaf.pem" -no_nonce -reqout "$WORK/req.der" 2>/dev/null
"$OPENSSL" ocsp -index "$WORK/index.txt" -CA "$WORK/g3.pem" -rsigner "$WORK/forger.pem" -rkey "$WORK/forger.key" \
	-reqin "$WORK/req.der" -respout "$WORK/forged.der" -ndays 1 2>/dev/null
"$OPENSSL" ocsp -respin "$WORK/forged.der" -noverify -issuer "$WORK/g3.pem" -cert "$WORK/leaf.pem" 2>/dev/null | grep -q ": good" \
	|| { echo "FAIL: the forged answer was not made" >&2; exit 1; }

FLAGS=(-target "$TARGET" -std=c++17 -w -O1 -I"$SRC" -I"$SRC/common" -I"$SSL/include")
clang++ "${FLAGS[@]}" "$HERE/ocsp-verify-check.cpp" "$SRC/zag_ocsp.cpp" "$SRC/zag_pkcs12.cpp" "$SRC/openssl.cpp" "$SRC/common/log.cpp" "$SRC/common/fs.cpp" \
	"$SRC/common/util.cpp" "$SRC/common/base64.cpp" "$SRC/common/sha.cpp" "$SRC/common/json.cpp" "$SRC/common/timer.cpp" \
	"$SSL/lib/libcrypto.a" -o "$WORK/verify" 2>&1 | grep -v warning || true
[ -x "$WORK/verify" ] || { echo "FAIL: verification tests did not build" >&2; exit 1; }
"$WORK/verify" --real "$WORK/leaf.pem" "$WORK/g3.pem" "$WORK/live.der" "$WORK/forged.der"
