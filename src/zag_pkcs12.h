//
//  zag_pkcs12.h
//  Zag Store
//
//  The single PKCS#12 acceptance policy shared by the app (import, handoff,
//  certificate information, links, bundled assets, stored-certificate checks)
//  and the website signing worker (through zag-pkcs12-tool). Everything is in
//  memory; nothing is logged.
//
//  Policy:
//  - The archive must carry integrity protection (an HMAC or PBMAC1 MAC) that
//    verifies with the password exactly as given: no trimming, no Unicode
//    normalisation. An empty password matches both encodings of "no password"
//    (an empty BMPString and an absent one).
//  - Exactly one private key, and exactly one certificate whose public key is
//    that key's (localKeyID breaks a tie between certificates for the same key;
//    it is not required). Further certificates are an optional chain.
//  - After the DER structure, only harmless padding is accepted: at most
//    kMaxTrailingPadding bytes of NUL, CR, LF, space or tab.
//  - Each key derivation may use at most kMaxIterations PBKDF iterations and the
//    whole archive at most kMaxTotalIterations; scrypt at most kMaxScryptMemory.
//

#pragma once
#include <openssl/evp.h>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace zag {

// 1 MiB is the website frame limit too; real identities are a few kilobytes.
constexpr size_t kMaxArchive = 1024 * 1024;
constexpr size_t kMaxTrailingPadding = 512;
constexpr size_t kMaxPassword = 4096;
// OpenSSL, Apple and Windows export with ~2,000 iterations, Java with 10,000;
// current OWASP guidance for PBKDF2-SHA256 is 600,000. 2,000,000 leaves room
// above that while bounding the worst case to a few seconds per derivation.
constexpr uint64_t kMaxIterations = 2000000;
constexpr uint64_t kMaxTotalIterations = 8000000;
constexpr uint64_t kMaxScryptMemory = 64ull * 1024 * 1024;
constexpr int kMaxBags = 64;
constexpr int kMaxNesting = 4;

// Loads OpenSSL's default and legacy providers into the default library
// context exactly once, thread-safely. Every PKCS#12 path calls this first,
// so the result never depends on which certificate operation ran first.
bool ensureOpenSSLProviders();

struct PKCS12Identity {
	// Empty when accepted. Otherwise one of: too-large, malformed,
	// trailing-data, no-integrity, password-encoding, unsupported-algorithm,
	// iteration-limit, integrity-failed, decode-failed, no-identity,
	// multiple-identities, key-mismatch, ambiguous-certificate, unavailable.
	std::string failure;
	// Privacy-safe algorithm summary for diagnostics, e.g.
	// "mac=HMAC-SHA256 safes=PBES2/AES-256-CBC/hmacWithSHA256 keys=… iter<=10k".
	std::string family;
	std::vector<unsigned char> leafDER;
	std::vector<std::vector<unsigned char>> chainDER;
	// Only when requested (the website worker re-exports it for zsign).
	std::shared_ptr<EVP_PKEY> key;
};

// password: UTF-8 bytes, passwordLength may be 0 (an explicitly empty password).
bool inspectPKCS12(const unsigned char *archive, size_t length,
                   const char *password, size_t passwordLength,
                   PKCS12Identity &out, bool keepKey = false);

}  // namespace zag
