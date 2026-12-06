#!/bin/bash
# Base64 (common/base64.cpp) regression tests on macOS: the current code
# must produce exactly the original implementation's output (taken from git,
# with only its decode buffer enlarged so its overruns cannot disturb the
# comparison), and must run clean under AddressSanitizer and
# UndefinedBehaviorSanitizer with no check excluded.
#   ZAG_BASE64_REFERENCE  optional: the original base64.cpp (default: the
#                         file at 3872344 in this repository)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="$(cd "$HERE/../../src" && pwd)"
WORK=$(mktemp -d "${TMPDIR:-/tmp/}zag-base64.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
TARGET="$(uname -m)-apple-macos$(sw_vers -productVersion | cut -d. -f1)"
if [ -n "${ZAG_BASE64_REFERENCE:-}" ]; then cp "$ZAG_BASE64_REFERENCE" "$WORK/reference.cpp"
else git -C "$HERE" show 3872344d872e81c43c7389e71356bccc9a8b422a:src/common/base64.cpp > "$WORK/reference.cpp"; fi
grep -q 'char\* dec = new char\[src_len\];' "$WORK/reference.cpp" || { echo "FAIL: unexpected reference implementation" >&2; exit 1; }
sed -i '' 's/char\* dec = new char\[src_len\];/char* dec = new char[src_len + 16];/; s/jbase64::/jbase64_reference::/g' "$WORK/reference.cpp"
printf '#define jbase64 jbase64_reference\n' | cat - "$WORK/reference.cpp" > "$WORK/reference-renamed.cpp"
FLAGS=(-target "$TARGET" -std=c++17 -O1 -I"$SRC/common")
clang++ "${FLAGS[@]}" -w -c "$WORK/reference-renamed.cpp" -o "$WORK/reference.o"
clang++ "${FLAGS[@]}" -DZAG_REFERENCE "$HERE/base64-check.cpp" "$SRC/common/base64.cpp" "$WORK/reference.o" -o "$WORK/differential"
"$WORK/differential"
SAN=(-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -g)
clang++ "${FLAGS[@]}" "${SAN[@]}" "$HERE/base64-check.cpp" "$SRC/common/base64.cpp" -o "$WORK/sanitized"
ASAN_OPTIONS=abort_on_error=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 "$WORK/sanitized" | sed 's/^PASS: /PASS: (ASan+UBSan, nothing excluded) /'
echo "SUCCESS: base64 tests passed"
