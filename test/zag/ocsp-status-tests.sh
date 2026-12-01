#!/bin/bash
# Certificate status (checkCert) regression tests, run on macOS against this
# tree's sources: valid, expired, revoked and unknown certificates; foreign,
# malformed, truncated and corrupted answers; unavailable and interrupted
# responders; repeated and concurrent checks. Synthetic and offline: the
# identities are issued by a throwaway authority that only borrows Apple
# WWDR G3's name (which checkCert requires), the answers are made here by
# openssl ocsp for the real G3 issuer, and an in-process URL loader serves
# them. Nothing contacts Apple.
#   OPENSSL_PREFIX  Homebrew openssl@3 (default: brew --prefix openssl@3)
#   ZAG_SANITIZE    optional: clang sanitizers for the library and the
#                   tests, for example address,undefined
#   ZAG_SANITIZE_EXCLUDE  optional: checks to leave out (-fno-sanitize=)
#   ZAG_SANITIZE_RECOVER  1: report every finding instead of stopping
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="$(cd "$HERE/../../src" && pwd)"
SOURCES="$(cd "$HERE/../../Sources" && pwd)"
SSL="${OPENSSL_PREFIX:-$(brew --prefix openssl@3 2>/dev/null || true)}"
[ -f "$SSL/lib/libcrypto.a" ] || { echo "SKIP: Homebrew openssl@3 (static libcrypto) is required" >&2; exit 3; }
OPENSSL="$SSL/bin/openssl"
WORK=$(mktemp -d "${TMPDIR:-/tmp/}zag-zsign-ocsp.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

TARGET="$(uname -m)-apple-macos$(sw_vers -productVersion | cut -d. -f1)"
SAN=() SWIFTSAN=()
if [ -n "${ZAG_SANITIZE:-}" ]; then
	SAN=(-fsanitize="$ZAG_SANITIZE" -fno-omit-frame-pointer -g)
	[ -n "${ZAG_SANITIZE_EXCLUDE:-}" ] && SAN+=(-fno-sanitize="$ZAG_SANITIZE_EXCLUDE")
	SWIFTSAN=(-sanitize="$ZAG_SANITIZE" -g)
	if [ "${ZAG_SANITIZE_RECOVER:-}" = 1 ]; then
		SAN+=(-fsanitize-recover=all)
		export ASAN_OPTIONS="${ASAN_OPTIONS:-halt_on_error=0}" UBSAN_OPTIONS="${UBSAN_OPTIONS:-halt_on_error=0:print_stacktrace=1}"
	else
		SAN+=(-fno-sanitize-recover=all)
		export ASAN_OPTIONS="${ASAN_OPTIONS:-abort_on_error=1:halt_on_error=1}" UBSAN_OPTIONS="${UBSAN_OPTIONS:-halt_on_error=1:print_stacktrace=1}"
	fi
	echo "Sanitizers: $ZAG_SANITIZE${ZAG_SANITIZE_EXCLUDE:+ except $ZAG_SANITIZE_EXCLUDE}${ZAG_SANITIZE_RECOVER:+ (report all)}"
fi
FLAGS=(-target "$TARGET" -std=c++17 -w -O1 -I"$SRC" -I"$SRC/common" -I"$SSL/include" ${SAN[@]+"${SAN[@]}"})
mkdir -p "$WORK/obj" "$WORK/include"
pids=()
for f in archo.cpp bundle.cpp macho.cpp openssl.cpp signing.cpp zag_components.cpp \
	common/base64.cpp common/fs.cpp common/json.cpp common/log.cpp common/sha.cpp common/timer.cpp common/util.cpp; do
	clang++ "${FLAGS[@]}" -c "$SRC/$f" -o "$WORK/obj/${f//\//_}.o" & pids+=($!)
done
for f in openssl_tools.mm zsign.mm; do
	clang++ "${FLAGS[@]}" -fobjc-arc -c "$SRC/$f" -o "$WORK/obj/$f.o" & pids+=($!)
done
for pid in "${pids[@]}"; do wait "$pid" || { echo "FAIL: the library did not build" >&2; exit 1; }; done
libtool -static -o "$WORK/libzsign.a" "$WORK"/obj/*.o "$SSL/lib/libcrypto.a" 2>/dev/null
printf 'module Zsign {\n\theader "%s/include/Zsign.h"\n\texport *\n}\n' "$SRC" > "$WORK/include/module.modulemap"

# The real Apple WWDR G3 certificate, exactly as checkCert embeds it.
A="$WORK/pki"; mkdir -p "$A"
python3 -I - "$SRC/openssl.cpp" "$A/g3.pem" <<'PY'
import re, sys
body = open(sys.argv[1]).read().split('ZSignAsset::s_szAppleDevCACertG3 = ""', 1)[1].split(";", 1)[0]
open(sys.argv[2], "w").write("".join(re.findall(r'"([^"]*)"', body)).replace("\\n", "\n"))
PY
G3_HASH=$("$OPENSSL" x509 -in "$A/g3.pem" -noout -subject_hash)
[ "$G3_HASH" = 9b16b75c ] || { echo "FAIL: embedded G3 subject hash is $G3_HASH" >&2; exit 1; }

# A throwaway authority with G3's name (trusted by nothing), its identities,
# and an OCSP responder key.
"$OPENSSL" req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=Apple Worldwide Developer Relations Certification Authority/OU=G3/O=Apple Inc./C=US" \
	-addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -keyout "$A/ca.key" -out "$A/ca.pem" 2>/dev/null
"$OPENSSL" req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=Zag Test OCSP Responder (not Apple)" -keyout "$A/responder.key" -out "$A/responder.pem" 2>/dev/null
"$OPENSSL" req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=Zag Test Profile Signer (not Apple)" -keyout "$A/profile.key" -out "$A/profile.pem" 2>/dev/null
printf 'unique_subject = no\n' > "$A/index.txt.attr"
: > "$A/index.txt"
identity() { # name ocsp-path start end index-state
	"$OPENSSL" genrsa -traditional -out "$A/$1.key" 2048 2>/dev/null
	"$OPENSSL" req -new -key "$A/$1.key" -subj "/CN=Apple Development: Zag Test (TESTTEAM01)/OU=TESTTEAM01/O=Zag Test/C=US" -out "$A/$1.csr" 2>/dev/null
	printf 'keyUsage=critical,digitalSignature\nextendedKeyUsage=critical,codeSigning\nauthorityInfoAccess=OCSP;URI:http://ocsp.zag.test/%s\n' "$2" > "$A/$1.ext"
	"$OPENSSL" x509 -req -in "$A/$1.csr" -CA "$A/ca.pem" -CAkey "$A/ca.key" -set_serial "0x$("$OPENSSL" rand -hex 8)" \
		-not_before "$3" -not_after "$4" -extfile "$A/$1.ext" -out "$A/$1.pem" 2>/dev/null
	[ "$("$OPENSSL" x509 -in "$A/$1.pem" -noout -issuer_hash)" = 9b16b75c ] || { echo "FAIL: $1 is not issued under G3's name" >&2; exit 1; }
	"$OPENSSL" pkcs12 -export -inkey "$A/$1.key" -in "$A/$1.pem" -passout pass:zagtest -out "$A/$1.p12"
	local der; der=$(base64 < <("$OPENSSL" x509 -in "$A/$1.pem" -outform DER) | tr -d '\n')
	printf '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict><key>TeamIdentifier</key><array><string>TESTTEAM01</string></array><key>Entitlements</key><dict><key>application-identifier</key><string>TESTTEAM01.com.example.app</string></dict><key>DeveloperCertificates</key><array><data>%s</data></array></dict></plist>\n' "$der" > "$A/$1.plist"
	"$OPENSSL" cms -sign -nodetach -binary -outform DER -signer "$A/profile.pem" -inkey "$A/profile.key" -in "$A/$1.plist" -out "$A/$1.mobileprovision"
	local serial; serial=$("$OPENSSL" x509 -in "$A/$1.pem" -noout -serial | cut -d= -f2)
	case "$5" in
		V) printf 'V\t%s\t\t%s\tunknown\t/CN=%s\n' "${4:2}" "$serial" "$1" >> "$A/index.txt" ;;
		R) printf 'R\t%s\t%s,keyCompromise\t%s\tunknown\t/CN=%s\n' "${4:2}" "${3:2}" "$serial" "$1" >> "$A/index.txt" ;;
	esac
	"$OPENSSL" ocsp -issuer "$A/g3.pem" -cert "$A/$1.pem" -no_nonce -reqout "$A/req-$1.der" 2>/dev/null
}
FUTURE="$(date -u -v+1y +%Y%m%d000000Z)" NOW="$(date -u -v-1d +%Y%m%d000000Z)"
identity valid valid "$NOW" "$FUTURE" V
identity expired expired 20200101000000Z 20200201000000Z V
identity revoked revoked "$NOW" "$FUTURE" R
identity unknown unknown "$NOW" "$FUTURE" -
identity probe probe "$NOW" "$FUTURE" V
for name in valid expired revoked unknown; do
	"$OPENSSL" ocsp -index "$A/index.txt" -CA "$A/g3.pem" -rsigner "$A/responder.pem" -rkey "$A/responder.key" \
		-reqin "$A/req-$name.der" -respout "$A/resp-$name.der" -ndays 7 2>/dev/null
	"$OPENSSL" ocsp -respin "$A/resp-$name.der" -noverify -issuer "$A/g3.pem" -cert "$A/$name.pem" 2>/dev/null | grep -q "$name.pem: " \
		|| { echo "FAIL: no OCSP answer made for $name" >&2; exit 1; }
done

swiftc -parse-as-library -target "$TARGET" -I "$WORK/include" ${SWIFTSAN[@]+"${SWIFTSAN[@]}"} \
	"$SOURCES/zsign.swift" "$HERE/ZagOCSPStatusTests.swift" \
	-Xlinker "$WORK/libzsign.a" -lc++ -framework Security -o "$WORK/tests" 2>&1 | grep -v warning || true
[ -x "$WORK/tests" ] || { echo "FAIL: tests did not build" >&2; exit 1; }
cd "$WORK"
status=0
ZAG_PKI="$A" "$WORK/tests" > "$WORK/log" 2>&1 || status=$?
grep -aoE '(PASS|FAIL|SUCCESS): .*' "$WORK/log" || true
# Sanitizer reports, each once, with their first frame in this tree.
grep -aE 'runtime error:|ERROR: AddressSanitizer' "$WORK/log" | sed "s|$SRC/||" | sort | uniq -c || true
[ "$status" = 0 ] || { grep -av '^>>>' "$WORK/log" | grep -avE '^(PASS|FAIL|SUCCESS): ' | tail -40 || true; echo "FAIL: certificate status tests (exit $status)" >&2; exit 1; }
! grep -aqE 'runtime error:|ERROR: AddressSanitizer' "$WORK/log" || { echo "FAIL: sanitizer findings" >&2; exit 1; }
