#!/usr/bin/env bash
# PKCS#12 acceptance policy tests on macOS: the fixture matrix through
# zag::inspectPKCS12, a cold first use of OpenSSL, the website worker's
# zag-pkcs12-tool on the same matrix, and its re-export for zsign.
# Synthetic identities only, in a temporary directory removed afterwards.
#   OPENSSL_PREFIX  Homebrew openssl@3 (3.4 or later)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="$(cd "$HERE/../../../src" && pwd)"
TOOL_SRC="$(cd "$HERE/../../../tools" && pwd)"
SSL="${OPENSSL_PREFIX:-$(brew --prefix openssl@3 2>/dev/null || true)}"
[ -f "$SSL/lib/libcrypto.a" ] || { echo "SKIP: Homebrew openssl@3 is required" >&2; exit 3; }
WORK=$(mktemp -d "${TMPDIR:-/tmp/}zag-pkcs12-tests.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir "$WORK/fixtures"
"$HERE/generate-fixtures.sh" "$WORK/fixtures"
F="$WORK/fixtures"
CXX=(clang++ -std=c++17 -O1 -Wall -Wextra -Werror -Wno-deprecated-declarations -I"$SRC" -I"$SSL/include")
"${CXX[@]}" "$SRC/zag_pkcs12.cpp" "$HERE/pkcs12-matrix.cpp" "$SSL/lib/libcrypto.a" -o "$WORK/matrix"
"${CXX[@]}" "$SRC/zag_pkcs12.cpp" "$TOOL_SRC/zag-pkcs12-tool.cpp" "$SSL/lib/libcrypto.a" -o "$WORK/tool"
M="$WORK/matrix"; T="$WORK/tool"
status=0

echo "== inspector: $("$SSL/bin/openssl" version)"
"$M" "$F" "$HERE/expected.tsv" || status=1

echo "== first OpenSSL use in a fresh process"
for c in legacy-rc2-3des-sha1mac.p12 modern-aes256-sha256mac.p12 rc4-128.p12 pbmac1.p12; do
	"$M" "$F" --cold "$c" test-only || status=1
done

echo "== zag-pkcs12-tool (website worker) on the same matrix"
tool_failures=0
while IFS=$'\t' read -r fixture token expected; do
	case "$fixture" in ''|\#*) continue ;; esac
	set +e
	json=$("$M" --password "$token" | "$T" inspect "$F/$fixture" --password-fd 0)
	code=$?
	set -e
	if [ $code -eq 0 ]; then
		leaf=$(python3 -I -c 'import json,sys,base64; print(base64.b64decode(json.loads(sys.argv[1])["leaf_der"]).hex())' "$json")
		got=other
		[ "$leaf" = "$(xxd -p "$F/leaf1.der" | tr -d '\n')" ] && got=leaf1
		[ "$leaf" = "$(xxd -p "$F/ecleaf.der" | tr -d '\n')" ] && got=ec
		result="ok:$got"
	elif [ $code -eq 2 ]; then
		result=$(python3 -I -c 'import json,sys; print(json.loads(sys.argv[1])["failure"])' "$json")
	else
		result="exit-$code"
	fi
	if [ "$result" != "$expected" ]; then echo "FAIL tool $fixture $token: $result (expected $expected)"; tool_failures=$((tool_failures + 1)); fi
done < "$HERE/expected.tsv"
[ $tool_failures -eq 0 ] && echo "PASS tool agrees with the inspector on every case" || status=1

echo "== export for zsign"
for c in modern-aes256-sha256mac.p12:test-only legacy-rc2-3des-sha1mac.p12:test-only no-localkeyid.p12:test-only \
	pbmac1-unicode.p12:nfc null-password.p12:empty with-chain.p12:test-only trailing-newline.p12:test-only; do
	fixture=${c%%:*}; token=${c##*:}; out="$WORK/export-${fixture}"
	if ! "$M" --password "$token" | "$T" export "$F/$fixture" --password-fd 0 --out "$out" >/dev/null; then
		echo "FAIL export $fixture"; status=1; continue
	fi
	mode=$(stat -f %Lp "$out" 2>/dev/null || stat -c %a "$out")
	key=$("$SSL/bin/openssl" pkcs12 -in "$out" -passin pass: -nocerts -nodes 2>/dev/null | "$SSL/bin/openssl" pkey -pubout 2>/dev/null | shasum)
	cert=$("$SSL/bin/openssl" pkcs12 -in "$out" -passin pass: -clcerts -nokeys 2>/dev/null | "$SSL/bin/openssl" x509 -pubkey -noout | shasum)
	reexport=$(printf '' | "$T" inspect "$out" --password-fd 0 | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["accepted"])')
	if [ "$mode" = 600 ] && [ "$key" = "$cert" ] && [ "$reexport" = True ]; then echo "PASS export $fixture"; else echo "FAIL export $fixture (mode $mode)"; status=1; fi
done
set +e
"$M" --password test-only | "$T" export "$F/modern-aes256-sha256mac.p12" --password-fd 0 --out "$WORK/export-modern-aes256-sha256mac.p12" >/dev/null 2>&1
[ $? -eq 1 ] && echo "PASS export refuses to replace an existing file" || { echo "FAIL export replaced a file"; status=1; }
"$M" --password test-only | "$T" export "$F/two-identities.p12" --password-fd 0 --out "$WORK/never" >/dev/null
[ $? -eq 2 ] && [ ! -e "$WORK/never" ] && echo "PASS export writes nothing for a refused archive" || { echo "FAIL export of a refused archive"; status=1; }
set -e
exit $status
