#!/usr/bin/env bash
# Universal (fat) binaries that need new signature space. Zsign must keep every
# slice, start each on a 16 KiB boundary with the least padding, and leave
# nothing after the last slice; otherwise codesign rejects the file ("main
# executable failed strict validation"). Each case is signed ad hoc and with a
# certificate (a throwaway test CA and an Apple Development-shaped leaf).
# Too little load-command room for LC_CODE_SIGNATURE must be refused without
# changing the file. Synthetic iOS libraries; macOS only (clang, lipo,
# codesign, Homebrew openssl@3). Temporary directory removed afterwards.
#   OPENSSL_PREFIX  Homebrew openssl@3
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="$(cd "$HERE/../../../src" && pwd)"
SSL="${OPENSSL_PREFIX:-$(brew --prefix openssl@3 2>/dev/null || true)}"
[ -f "$SSL/lib/libcrypto.a" ] || { echo "SKIP: Homebrew openssl@3 is required" >&2; exit 3; }
W=$(mktemp -d "${TMPDIR:-/tmp/}zag-fat-tests.XXXXXX"); trap 'rm -rf "$W"' EXIT
F=(-std=c++17 -w -O1 -I"$SRC" -I"$SRC/common" -I"$SSL/include")
objs=()
for f in archo.cpp bundle.cpp macho.cpp openssl.cpp signing.cpp zag_components.cpp zag_ocsp.cpp zag_pkcs12.cpp \
	common/base64.cpp common/fs.cpp common/json.cpp common/log.cpp common/sha.cpp common/timer.cpp common/util.cpp; do
	[ -f "$SRC/$f" ] || continue
	clang++ "${F[@]}" -c "$SRC/$f" -o "$W/${f//\//_}.o" & objs+=("$W/${f//\//_}.o")
done
for f in openssl_tools.mm zsign.mm; do clang++ "${F[@]}" -fobjc-arc -c "$SRC/$f" -o "$W/$f.o" & objs+=("$W/$f.o"); done
wait
clang++ "${F[@]}" "$HERE/sign-driver.cpp" "${objs[@]}" "$SSL/lib/libcrypto.a" -framework Foundation -framework Security -o "$W/sign"

# Test identity: CA, leaf for team ZAGTEST001, CMS-signed profile naming the leaf.
O="$SSL/bin/openssl"; T=ZAGTEST001
"$O" req -x509 -newkey rsa:2048 -nodes -keyout "$W/ca.key" -out "$W/ca.pem" -days 2 -subj "/CN=Zag Fat Test CA" \
	-addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" 2>/dev/null
"$O" req -newkey rsa:2048 -nodes -keyout "$W/leaf.key" -out "$W/leaf.csr" -subj "/UID=$T/CN=Apple Development: Zag Fat Test ($T)/OU=$T/O=Test/C=US" 2>/dev/null
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=critical,codeSigning\n' > "$W/leaf.ext"
"$O" x509 -req -in "$W/leaf.csr" -CA "$W/ca.pem" -CAkey "$W/ca.key" -CAcreateserial -days 1 -extfile "$W/leaf.ext" -out "$W/leaf.pem" 2>/dev/null
"$O" x509 -in "$W/leaf.pem" -outform DER -out "$W/leaf.der"; "$O" x509 -in "$W/ca.pem" -outform DER -out "$W/ca.der"
python3 -I - "$W" "$T" <<'PY'
import datetime as dt, plistlib, sys
w, team = sys.argv[1:]
now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0, tzinfo=None)
ent = {"application-identifier": f"{team}.app.zag.fat-test", "com.apple.developer.team-identifier": team, "get-task-allow": True}
open(f"{w}/ent.plist", "wb").write(plistlib.dumps(ent))
open(f"{w}/profile.plist", "wb").write(plistlib.dumps({"TeamIdentifier": [team], "Name": "Fat test", "Entitlements": ent,
    "DeveloperCertificates": [open(f"{w}/leaf.der", "rb").read()], "CreationDate": now, "ExpirationDate": now + dt.timedelta(days=1)}))
PY
"$O" cms -sign -nodetach -binary -outform DER -in "$W/profile.plist" -signer "$W/leaf.pem" -inkey "$W/leaf.key" -out "$W/profile"
CERT=("$W/leaf.der" "$W/leaf.key" "$W/profile" "$W/ent.plist" "$W/ca.der")

# Libraries: unsigned and linker-signed device slices, and an x86_64 simulator slice.
python3 -I -c 'print("#include <stdint.h>"); [print(f"uint64_t f{i}(uint64_t x) {{ return x * {i * 7919 + 1}u; }}") for i in range(1500)]' > "$W/lib.c"
cc() { xcrun -sdk "$1" clang -target "$2" -dynamiclib -O0 -install_name @rpath/libfat.dylib "$W/lib.c" "${@:4}" -o "$W/$3"; }
cc iphoneos arm64-apple-ios15.0 lib-arm64.dylib -Wl,-no_adhoc_codesign
cc iphoneos arm64e-apple-ios15.0 lib-arm64e.dylib -Wl,-no_adhoc_codesign
cc iphoneos arm64-apple-ios15.0 lnk-arm64.dylib -Wl,-adhoc_codesign
cc iphoneos arm64e-apple-ios15.0 lnk-arm64e.dylib -Wl,-adhoc_codesign
cc iphonesimulator x86_64-apple-ios15.0-simulator lib-x86_64.dylib -Wl,-no_adhoc_codesign
fat() { local out=$1; shift; local a=() g=(); for s in "$@"; do a+=("$W/$s"); g+=(-segalign "$(lipo -archs "$W/$s")" 4000); done
	lipo -create "${a[@]}" "${g[@]}" -output "$W/$out"; }
fat universal.dylib lib-arm64.dylib lib-arm64e.dylib
fat linker.dylib lnk-arm64.dylib lnk-arm64e.dylib
cp "$W/universal.dylib" "$W/presigned.dylib"; codesign -s - -f "$W/presigned.dylib" 2>/dev/null
fat three.dylib lib-arm64.dylib lib-arm64e.dylib lib-x86_64.dylib
# Boundary: unsigned slices padded so the reallocated slice is an exact multiple
# of 16 KiB (archo.cpp: code length + hash space rounded to 4 KiB + 16 KiB).
for a in arm64 arm64e; do
	cp "$W/lib-$a.dylib" "$W/bnd-$a.dylib"
	truncate -s "$(python3 -I -c '
import sys; n = int(sys.argv[1]); a = lambda v, b: (v + b - 1) // b * b
L = a(n, 16)
while (L + a((L // 4096 + 1) * 52, 4096) + 16384) % 16384: L += 16
print(L)' "$(stat -f %z "$W/bnd-$a.dylib")")" "$W/bnd-$a.dylib"
done
fat boundary.dylib bnd-arm64.dylib bnd-arm64e.dylib
# Load-command room: fill it with LC_RPATH until 8 (too little) or 16 (exactly enough) bytes remain.
room() { python3 -I - "$1" <<'PY'
import struct, sys
b = open(sys.argv[1], "rb").read(); ncmds, size = struct.unpack_from("<II", b, 16); p = 32; text = None
for _ in range(ncmds):
    cmd, cs = struct.unpack_from("<II", b, p)
    if cmd == 0x19 and b[p+8:p+24].rstrip(b"\0") == b"__TEXT":
        for j in range(struct.unpack_from("<I", b, p + 64)[0]):
            s = p + 72 + 80 * j
            if b[s:s+16].rstrip(b"\0") == b"__text": text = struct.unpack_from("<I", b, s + 48)[0]
    p += cs
print(text - 32 - size)
PY
}
for left in 8 16; do # one LC_RPATH filling all but $left bytes, appended to the load commands
	cp "$W/lib-arm64.dylib" "$W/lc$left.dylib"; rest=$(( $(room "$W/lc$left.dylib") - left ))
	python3 -I - "$W/lc$left.dylib" "$rest" <<'PY'
import struct, sys
path, n = sys.argv[1], int(sys.argv[2]); b = bytearray(open(path, "rb").read())
assert n % 8 == 0 and n >= 16
ncmds, size = struct.unpack_from("<II", b, 16)
cmd = struct.pack("<III", 0x8000001C, n, 12) + b"/" + b"a" * (n - 14) + b"\0"
assert not any(b[32 + size:32 + size + n])
b[32 + size:32 + size + n] = cmd; struct.pack_into("<II", b, 16, ncmds + 1, size + n)
open(path, "wb").write(b)
PY
	[ "$(room "$W/lc$left.dylib")" = "$left" ] || { echo "FAIL lc$left: room is $(room "$W/lc$left.dylib")"; exit 1; }
done

status=0
pass() { echo "PASS $1"; }
fail() { echo "FAIL $1"; status=1; }
layout() { # every slice 16 KiB aligned with the least padding, nothing after the last
	python3 -I - "$1" <<'PY'
import struct, sys
b = open(sys.argv[1], "rb").read(); n = struct.unpack_from(">I", b, 4)[0]
arches = [struct.unpack_from(">IIIII", b, 8 + 20 * i) for i in range(n)]
ok = all(o % 16384 == 0 and al == 14 for _, _, o, s, al in arches)
for (_, _, o1, s1, _), (_, _, o2, _, _) in zip(arches, arches[1:]):
    ok &= o2 == (o1 + s1 + 16383) // 16384 * 16384
first = (8 + 20 * n + 16383) // 16384 * 16384
ok &= arches[0][2] == first and arches[-1][2] + arches[-1][3] == len(b)
print("ok" if ok else "bad " + " ".join(f"{o}+{s}" for _, _, o, s, _ in arches) + f" file {len(b)}")
PY
}
for mode in adhoc cert; do
	for c in universal linker presigned three boundary lib-arm64 lc16; do
		f="$W/$c.$mode.dylib"; cp "$W/$c.dylib" "$f"; archs=$(lipo -archs "$W/$c.dylib")
		args=(); [ $mode = cert ] && args=("${CERT[@]}")
		"$W/sign" "$f" ${args[@]+"${args[@]}"} > "$W/log" 2>&1 || { fail "$mode $c: Zsign did not sign: $(tail -1 "$W/log")"; continue; }
		out=$(codesign --verify --strict --all-architectures "$f" 2>&1) && pass "$mode $c: strict verification" || fail "$mode $c: $out"
		[ "$(lipo -archs "$f")" = "$archs" ] || fail "$mode $c: slices changed"
		if [ "$(echo $archs | wc -w)" -gt 1 ]; then
			r=$(layout "$f"); [ "$r" = ok ] && pass "$mode $c: aligned slices, least padding, ends with the last slice" || fail "$mode $c: layout $r"
			if [ $c = boundary ]; then # the case is only meaningful if the first slice filled whole 16 KiB blocks
				[ $(( $(lipo -detailed_info "$f" | awk '/^ *size/{print $2; exit}') % 16384 )) = 0 ] && pass "$mode boundary: first slice is an exact multiple of 16 KiB" || fail "$mode boundary: not at the boundary"
			fi
		fi
		for a in $archs; do
			shown=$(codesign -d --verbose=2 --arch "$a" "$f" 2>&1)
			if [ $mode = cert ]; then
				case "$shown" in *"Authority=Apple Development: Zag Fat Test ($T)"*"TeamIdentifier=$T"*) ;; *) fail "$mode $c $a: not signed by the test identity";; esac
			else
				case "$shown" in *"Signature=adhoc"*) ;; *) fail "$mode $c $a: not ad hoc";; esac
			fi
		done
	done
	f="$W/lc8.$mode.dylib"; cp "$W/lc8.dylib" "$f"; args=(); [ $mode = cert ] && args=("${CERT[@]}")
	if "$W/sign" "$f" ${args[@]+"${args[@]}"} > /dev/null 2>&1; then fail "$mode lc8: signed with 8 bytes of load-command room"
	else cmp -s "$f" "$W/lc8.dylib" && pass "$mode lc8: refused, file unchanged" || fail "$mode lc8: refused but the file changed"; fi
done
exit $status
