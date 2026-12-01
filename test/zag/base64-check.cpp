// Base64 regression check (base64-tests.sh). With ZAG_REFERENCE it also links
// the original implementation (renamed jbase64_reference) and requires every
// output byte and length to be identical, for valid and malformed input.
#include "base64.h"
#include <cstdio>
#include <cstdlib>
#include <random>
#include <string>
#ifdef ZAG_REFERENCE
#undef BASE64_INCLUDED
#define jbase64 jbase64_reference
#include "base64.h"
#undef jbase64
#endif

static int failures = 0;
static void fail(const char* what, size_t i) { if (++failures <= 10) fprintf(stderr, "FAIL: %s (case %zu)\n", what, i); }

int main(int argc, char** argv) {
	std::mt19937_64 rng(argc > 1 ? strtoull(argv[1], nullptr, 10) : 20261201);
	const std::string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	size_t cases = 0;
	for (size_t i = 0; i < 60000; i++) {
		size_t length = i < 1200 ? i % 600 : rng() % 700;
		std::string data(length, '\0');
		for (auto& c : data) c = (char)(rng() & 0xFF);

		// Encoding, and decoding what was encoded.
		jbase64 b;
		std::string encoded = length ? b.encode(data.data(), (int)length) : "";
		int decodedLength = 0;
		const char* decoded = encoded.empty() ? "" : b.decode(encoded.data(), (int)encoded.size(), &decodedLength);
		if (length && std::string(decoded, decodedLength) != data) fail("round trip", i);
		std::string viaString;
		if (length) { jbase64 s; s.decode(encoded.c_str(), viaString); if (viaString != data) fail("decode(string&)", i); }

		// Malformed input: alphabet, padding, high bytes and NULs anywhere.
		size_t junkLength = 1 + rng() % 300;
		std::string junk(junkLength, '\0');
		for (auto& c : junk) {
			unsigned r = rng() % 100;
			c = r < 70 ? alphabet[rng() % 64] : r < 85 ? '=' : (char)(rng() & 0xFF);
		}
		int junkDecoded = 0;
		std::string junkOut(b.decode(junk.data(), (int)junk.size(), &junkDecoded), junkDecoded);
#ifdef ZAG_REFERENCE
		jbase64_reference r;
		if (length && std::string(r.encode(data.data(), (int)length)) != encoded) fail("encode differs from the original", i);
		if (length && std::string(r.encode(data)) != encoded) fail("encode(string) differs from the original", i);
		int refLength = 0;
		const char* refDecoded = encoded.empty() ? "" : r.decode(encoded.data(), (int)encoded.size(), &refLength);
		if (refLength != decodedLength || std::string(refDecoded, refLength) != std::string(decoded, decodedLength)) fail("decode differs from the original", i);
		int refJunk = 0;
		std::string refJunkOut(r.decode(junk.data(), (int)junk.size(), &refJunk), refJunk);
		if (refJunk != junkDecoded || refJunkOut != junkOut) fail("malformed decode differs from the original", i);
		std::string cstr = junk.substr(0, junk.find('\0'));
		if (!cstr.empty()) {
			int a = 0, c = 0;
			std::string x(b.decode(cstr.c_str(), 0, &a), a), y(r.decode(cstr.c_str(), 0, &c), c);
			if (a != c || x != y) fail("strlen-length decode differs from the original", i);
		}
#endif
		cases++;
	}
	if (failures) { printf("FAIL: %d base64 mismatches\n", failures); return 1; }
#ifdef ZAG_REFERENCE
	printf("PASS: base64 encode and decode are byte-identical to the original on %zu random, edge-length and malformed cases\n", cases);
#else
	printf("PASS: base64 round trips and malformed decoding on %zu cases\n", cases);
#endif
	return 0;
}
