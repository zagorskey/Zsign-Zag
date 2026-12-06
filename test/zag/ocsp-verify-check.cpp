// OCSP verification tests (ocsp-status-tests.sh): ZagOCSPEvaluate and
// ZagOCSPIssuerTrusted on a synthetic PKI made by the script, at chosen
// times. Every answer that is not verified, not about this certificate or
// not current must be unknown, never good.
//   ocsp-verify-check PKI_DIR
//   ocsp-verify-check --real LEAF.pem ISSUER.pem RESPONSE.der FORGED.der
//       (Apple's own anchors, a live Apple response and a forged one)
#include "zag_ocsp.h"
#include <openssl/ocsp.h>
#include <openssl/pem.h>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iterator>
#include <random>
#include <string>
#include <thread>
#include <vector>

static int failures = 0, checks = 0;
static void expect(bool ok, const std::string& label)
{
	checks++;
	if (ok) printf("PASS: %s\n", label.c_str());
	else { printf("FAIL: %s\n", label.c_str()); failures++; }
}

static std::string dir;
static X509* pem(const std::string& path)
{
	BIO* bio = BIO_new_file(path.c_str(), "r");
	X509* cert = bio ? PEM_read_bio_X509(bio, NULL, NULL, NULL) : NULL;
	BIO_free(bio);
	if (!cert) { fprintf(stderr, "cannot read %s\n", path.c_str()); exit(2); }
	return cert;
}
static X509* cert(const char* name) { return pem(dir + "/" + name + ".pem"); }
static std::vector<unsigned char> bytes(const std::string& path)
{
	std::ifstream in(path, std::ios::binary);
	return std::vector<unsigned char>(std::istreambuf_iterator<char>(in), {});
}
static std::vector<unsigned char> response(const char* name) { return bytes(dir + "/resp-" + name + ".der"); }
static X509_STORE* anchorsOf(X509* anchor)
{
	X509_STORE* store = X509_STORE_new();
	X509_STORE_add_cert(store, anchor);
	return store;
}
static int evaluate(X509* leaf, X509* issuer, X509_STORE* anchors, const std::vector<unsigned char>& der, time_t now, const char** why = NULL)
{
	return ZagOCSPEvaluate(leaf, issuer, anchors, der.empty() ? NULL : der.data(), (long)der.size(), now, why);
}
static const char* name(int status) { return status == 0 ? "good" : status == 1 ? "revoked" : "unknown"; }

// The signed part of a response (tbsResponseData), re-encoded; empty when
// the bytes do not decode.
static std::vector<unsigned char> signedPart(const std::vector<unsigned char>& der)
{
	const unsigned char* p = der.data();
	OCSP_RESPONSE* response = d2i_OCSP_RESPONSE(NULL, &p, (long)der.size());
	OCSP_BASICRESP* basic = response ? OCSP_response_get1_basic(response) : NULL;
	std::vector<unsigned char> out;
	unsigned char* encoded = NULL;
	int length = basic ? i2d_OCSP_RESPDATA((OCSP_RESPDATA*)OCSP_resp_get0_respdata(basic), &encoded) : -1;
	if (length > 0) out.assign(encoded, encoded + length);
	OPENSSL_free(encoded);
	OCSP_BASICRESP_free(basic);
	OCSP_RESPONSE_free(response);
	return out;
}

// Every single-byte change, then random multi-byte changes. Each must be
// unknown, unless it left the signed data byte for byte as it was: then it
// must give exactly the original status. Unsigned bytes include the outer
// signature algorithm's parameters (ignored by RSA) and, in Apple's
// answers, the embedded copy of the intermediate, which verification
// replaces with its own.
static void corruption(const char* label, X509* leaf, X509* issuer, X509_STORE* anchors, const std::vector<unsigned char>& original, time_t now)
{
	std::mt19937 rng(20261201);
	const int expected = evaluate(leaf, issuer, anchors, original, now);
	const std::vector<unsigned char> tbs = signedPart(original);
	size_t tried = 0, unknownCount = 0, unsignedChanges = 0, wrong = 0;
	auto attempt = [&](const std::vector<unsigned char>& changed) {
		tried++;
		int status = evaluate(leaf, issuer, anchors, changed, now);
		if (status == ZAG_OCSP_UNKNOWN) unknownCount++;
		else if (status == expected && signedPart(changed) == tbs) unsignedChanges++;
		else wrong++;
	};
	for (size_t i = 0; i < original.size(); i++) {
		std::vector<unsigned char> changed = original;
		changed[i] ^= (unsigned char)(1 + rng() % 255);
		attempt(changed);
	}
	for (int n = 0; n < 3000; n++) {
		std::vector<unsigned char> changed = original;
		int edits = 1 + rng() % 6;
		for (int e = 0; e < edits; e++) changed[rng() % changed.size()] ^= (unsigned char)(1 + rng() % 255);
		if (changed != original) attempt(changed);
	}
	expect(wrong == 0 && unknownCount + unsignedChanges == tried && unknownCount > 0,
		   std::string(label) + ": " + std::to_string(tried) + " corrupted copies: " + std::to_string(unknownCount) + " unknown, "
		   + std::to_string(unsignedChanges) + " outside the signed data with the signed status unchanged, " + std::to_string(wrong) + " otherwise");
}

static int real(int argc, char** argv)
{
	if (argc != 6) { fprintf(stderr, "usage: --real LEAF ISSUER RESPONSE FORGED\n"); return 2; }
	X509 *leaf = pem(argv[2]), *issuer = pem(argv[3]);
	X509_STORE* apple = ZagOCSPAppleAnchors();
	std::vector<unsigned char> live = bytes(argv[4]), forged = bytes(argv[5]);
	time_t now = time(NULL);
	const char* why = NULL;
	expect(ZagOCSPIssuerTrusted(leaf, issuer, apple, now, &why), "real certificate: signed by Apple WWDR G3, which chains to Apple Root CA");
	int status = evaluate(leaf, issuer, apple, live, now, &why);
	expect(status == ZAG_OCSP_GOOD, std::string("real certificate: Apple's live response verifies and is good (") + name(status) + (status == 2 ? std::string(", ") + why : "") + ")");
	expect(evaluate(leaf, issuer, apple, live, now + 2 * 24 * 3600) == ZAG_OCSP_UNKNOWN, "real certificate: the same response two days later is stale, unknown");
	expect(evaluate(leaf, issuer, apple, forged, now) == ZAG_OCSP_UNKNOWN, "real certificate: a good answer signed by a non-Apple responder is unknown");
	corruption("real certificate", leaf, issuer, apple, live, now);
	printf(failures ? "FAIL: %d of %d real-certificate checks failed\n" : "SUCCESS: %d real-certificate checks passed\n", failures ? failures : checks, checks);
	return failures ? 1 : 0;
}

int main(int argc, char** argv)
{
	if (argc > 1 && !strcmp(argv[1], "--real")) return real(argc, argv);
	if (argc != 2) { fprintf(stderr, "usage: PKI_DIR\n"); return 2; }
	dir = argv[1];
	X509 *root = cert("root"), *issuer = cert("issuer"), *impostor = cert("impostor"), *other = cert("other");
	X509 *valid = cert("valid"), *revoked = cert("revoked"), *unknownLeaf = cert("unknown"), *forgedLeaf = cert("forged");
	X509_STORE* anchors = anchorsOf(root);
	X509_STORE* otherAnchors = anchorsOf(other);
	time_t now = time(NULL);
	const char* why = NULL;

	// Issuer trust (checked before any request).
	expect(ZagOCSPIssuerTrusted(valid, issuer, anchors, now, &why), "a certificate signed by the intermediate, which chains to the anchor, is trusted");
	expect(!ZagOCSPIssuerTrusted(forgedLeaf, issuer, anchors, now, &why), "a certificate that only carries the intermediate's name is refused");
	expect(!ZagOCSPIssuerTrusted(forgedLeaf, impostor, anchors, now, &why), "an impostor intermediate with the same name does not chain to the anchor");
	expect(!ZagOCSPIssuerTrusted(valid, issuer, otherAnchors, now, &why), "the intermediate is refused under another anchor");
	expect(!ZagOCSPIssuerTrusted(valid, issuer, anchors, now + 60L * 24 * 3600, &why), "an intermediate past its validity is refused");

	// Responder authorisation and signatures.
	struct Case { const char* response; X509* leaf; int expected; const char* label; };
	std::vector<Case> cases = {
		{"valid", valid, ZAG_OCSP_GOOD, "good, signed by a delegated responder with OCSP Signing"},
		{"valid-direct", valid, ZAG_OCSP_GOOD, "good, signed by the intermediate itself"},
		{"revoked", revoked, ZAG_OCSP_REVOKED, "revoked"},
		{"unknown", unknownLeaf, ZAG_OCSP_UNKNOWN, "the responder does not know the certificate"},
		{"valid-noeku", valid, ZAG_OCSP_UNKNOWN, "responder without OCSP Signing"},
		{"valid-otherca", valid, ZAG_OCSP_UNKNOWN, "responder issued by another intermediate under the same anchor"},
		{"valid-selfsigned", valid, ZAG_OCSP_UNKNOWN, "self-signed responder"},
		{"valid-expiredresponder", valid, ZAG_OCSP_UNKNOWN, "responder certificate expired"},
		{"valid-nocerts", valid, ZAG_OCSP_UNKNOWN, "responder certificate not included"},
		{"valid-impostor", valid, ZAG_OCSP_UNKNOWN, "signed by an impostor intermediate with the same name"},
		{"valid-nonext", valid, ZAG_OCSP_UNKNOWN, "no nextUpdate"},
		{"duplicate", valid, ZAG_OCSP_UNKNOWN, "two answers for the same certificate"},
		{"revoked", valid, ZAG_OCSP_UNKNOWN, "an answer about another certificate (revoked)"},
		{"valid", revoked, ZAG_OCSP_UNKNOWN, "an answer about another certificate (good)"},
	};
	for (const Case& c : cases) {
		int status = evaluate(c.leaf, issuer, anchors, response(c.response), now, &why);
		expect(status == c.expected, std::string(c.label) + ": " + name(status) + (status == 2 && why ? std::string(" (") + why + ")" : ""));
	}
	expect(evaluate(valid, issuer, otherAnchors, response("valid"), now) == ZAG_OCSP_UNKNOWN, "a good answer under the wrong anchor is unknown");
	expect(evaluate(valid, impostor, anchors, response("valid"), now) == ZAG_OCSP_UNKNOWN, "a good answer checked against the impostor intermediate is unknown");

	// Freshness at chosen times (responses: thisUpdate = generation, nextUpdate = +1 day; long: +30 days).
	auto good = response("valid");
	expect(evaluate(valid, issuer, anchors, good, now + 24 * 3600 + 4 * 60) == ZAG_OCSP_GOOD, "just past nextUpdate, within the 5-minute allowance: good");
	expect(evaluate(valid, issuer, anchors, good, now + 24 * 3600 + 10 * 60) == ZAG_OCSP_UNKNOWN, "10 minutes past nextUpdate: stale, unknown");
	expect(evaluate(valid, issuer, anchors, good, now - 4 * 60) == ZAG_OCSP_GOOD, "4 minutes before thisUpdate (clock allowance): good");
	expect(evaluate(valid, issuer, anchors, good, now - 10 * 60) == ZAG_OCSP_UNKNOWN, "10 minutes before thisUpdate: from the future, unknown");
	auto lasting = response("valid-long");
	expect(evaluate(valid, issuer, anchors, lasting, now + 6L * 24 * 3600) == ZAG_OCSP_GOOD, "a 30-day answer at 6 days: good");
	expect(evaluate(valid, issuer, anchors, lasting, now + 8L * 24 * 3600) == ZAG_OCSP_UNKNOWN, "a 30-day answer at 8 days: older than the 7-day maximum, unknown");
	expect(evaluate(revoked, issuer, anchors, response("revoked"), now + 2L * 24 * 3600) == ZAG_OCSP_UNKNOWN, "a stale revoked answer is unknown too");

	// Malformed and truncated.
	std::vector<std::pair<std::vector<unsigned char>, const char*>> malformed = {
		{{}, "empty"}, {{0x30, 0x00}, "empty SEQUENCE"}, {{0x30, 0x03, 0x0A, 0x01, 0x00}, "successful without bytes"},
		{{0x30, 0x03, 0x0A, 0x01, 0x01}, "malformedRequest"}, {{0x30, 0x03, 0x0A, 0x01, 0x02}, "internalError"},
		{{0x30, 0x03, 0x0A, 0x01, 0x03}, "tryLater"}, {{0x30, 0x03, 0x0A, 0x01, 0x05}, "sigRequired"},
		{{0x30, 0x03, 0x0A, 0x01, 0x06}, "unauthorized"},
	};
	for (auto& m : malformed) expect(evaluate(valid, issuer, anchors, m.first, now) == ZAG_OCSP_UNKNOWN, std::string(m.second) + ": unknown");
	auto trailing = good; trailing.push_back(0);
	expect(evaluate(valid, issuer, anchors, trailing, now) == ZAG_OCSP_UNKNOWN, "a good answer with trailing bytes: unknown");
	size_t truncated = 0;
	for (size_t length = 1; length < good.size(); length++) {
		std::vector<unsigned char> part(good.begin(), good.begin() + length);
		if (evaluate(valid, issuer, anchors, part, now) == ZAG_OCSP_UNKNOWN) truncated++;
	}
	expect(truncated == good.size() - 1, "all " + std::to_string(good.size() - 1) + " truncations: unknown");

	// Corruption must never yield good or revoked.
	corruption("good answer", valid, issuer, anchors, good, now);
	corruption("revoked answer", revoked, issuer, anchors, response("revoked"), now);

	// Concurrent evaluation sharing one anchor store.
	std::atomic<int> wrong(0);
	std::vector<std::thread> threads;
	auto revokedResponse = response("revoked"), noeku = response("valid-noeku");
	for (int t = 0; t < 16; t++) threads.emplace_back([&, t] {
		for (int n = 0; n < 150; n++) {
			int pick = (t + n) % 3;
			int status = pick == 0 ? evaluate(valid, issuer, anchors, good, now)
				: pick == 1 ? evaluate(revoked, issuer, anchors, revokedResponse, now)
				: evaluate(valid, issuer, anchors, noeku, now);
			if (status != (pick == 0 ? ZAG_OCSP_GOOD : pick == 1 ? ZAG_OCSP_REVOKED : ZAG_OCSP_UNKNOWN)) wrong++;
		}
	});
	for (auto& thread : threads) thread.join();
	expect(wrong == 0, "2,400 concurrent evaluations on one anchor store: all correct");

	X509_STORE* apple = ZagOCSPAppleAnchors();
	expect(apple != NULL && evaluate(valid, issuer, apple, good, now) == ZAG_OCSP_UNKNOWN, "under Apple's anchors, the synthetic responder is not trusted");
	X509_STORE_free(apple);

	if (failures) { printf("FAIL: %d of %d verification checks failed\n", failures, checks); return 1; }
	printf("SUCCESS: %d verification checks passed\n", checks);
	return 0;
}
