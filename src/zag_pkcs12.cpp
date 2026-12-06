//
//  zag_pkcs12.cpp
//  Zag Store
//
//  See zag_pkcs12.h for the acceptance policy. The archive is walked by hand,
//  rather than with PKCS12_parse, so that the MAC is computed once, every key
//  derivation is bounded before it runs, each bag is decrypted once, and an
//  archive with more than one identity is refused instead of silently reduced
//  to its first key.
//

#include "zag_pkcs12.h"

#include <openssl/err.h>
#include <openssl/objects.h>
#include <openssl/pkcs12.h>
#include <openssl/pkcs7.h>
#include <openssl/provider.h>
#include <openssl/x509.h>

#include <algorithm>
#include <mutex>
#include <set>

namespace zag {

bool ensureOpenSSLProviders() {
	static std::once_flag once;
	static bool ready = false;
	std::call_once(once, [] {
		// Loading any provider explicitly turns off OpenSSL's implicit fallback
		// to "default", so both are loaded together and held for the life of
		// the process. Without "legacy" (RC2, RC4, DES) those archives are
		// reported as unsupported-algorithm rather than failing obscurely.
		ready = OSSL_PROVIDER_load(nullptr, "default") != nullptr;
		(void)OSSL_PROVIDER_load(nullptr, "legacy");
		ERR_clear_error();
	});
	return ready;
}

namespace {

struct Free {
	void operator()(PKCS12 *p) const { PKCS12_free(p); }
	void operator()(X509 *p) const { X509_free(p); }
	void operator()(EVP_PKEY *p) const { EVP_PKEY_free(p); }
	void operator()(PKCS8_PRIV_KEY_INFO *p) const { PKCS8_PRIV_KEY_INFO_free(p); }
	void operator()(STACK_OF(PKCS7) *p) const { sk_PKCS7_pop_free(p, PKCS7_free); }
	void operator()(STACK_OF(PKCS12_SAFEBAG) *p) const { sk_PKCS12_SAFEBAG_pop_free(p, PKCS12_SAFEBAG_free); }
	void operator()(PBEPARAM *p) const { PBEPARAM_free(p); }
	void operator()(PBE2PARAM *p) const { PBE2PARAM_free(p); }
	void operator()(PBKDF2PARAM *p) const { PBKDF2PARAM_free(p); }
	void operator()(PBMAC1PARAM *p) const { PBMAC1PARAM_free(p); }
#ifndef OPENSSL_NO_SCRYPT
	void operator()(SCRYPT_PARAMS *p) const { SCRYPT_PARAMS_free(p); }
#endif
};
template <class T> using Owned = std::unique_ptr<T, Free>;

using Bytes = std::vector<unsigned char>;

struct Key {
	Owned<EVP_PKEY> key;
	Bytes localKeyID;
};
struct Certificate {
	Owned<X509> cert;
	Bytes der;
	Bytes localKeyID;
};

struct Context {
	explicit Context(PKCS12Identity &identity) : out(identity) {}
	PKCS12Identity &out;
	uint64_t total = 0, highest = 0;
	int bags = 0;
	std::string mac = "none";
	std::set<std::string> safes, keys;
	std::vector<Key> privateKeys;
	std::vector<Certificate> certificates;

	bool fail(const char *reason) {
		if (out.failure.empty()) out.failure = reason;
		return false;
	}
	// Every key derivation is counted before it runs.
	bool spend(uint64_t iterations) {
		if (iterations > kMaxIterations) return fail("iteration-limit");
		total += iterations;
		highest = std::max(highest, iterations);
		return total <= kMaxTotalIterations || fail("iteration-limit");
	}
	std::string family() const {
		auto join = [](const std::set<std::string> &s) {
			std::string r;
			for (const auto &x : s) r += (r.empty() ? "" : ",") + x;
			return r.empty() ? std::string("-") : r;
		};
		const char *bucket = highest <= 2048 ? "<=2048" : highest <= 10000 ? "<=10k" : highest <= 100000 ? "<=100k"
			: highest <= 1000000 ? "<=1M" : highest <= kMaxIterations ? "<=2M" : ">2M";
		return "mac=" + mac + " safes=" + join(safes) + " keys=" + join(keys) + " iter" + bucket;
	}
};

std::string shortName(const ASN1_OBJECT *object) {
	const int nid = OBJ_obj2nid(object);
	if (nid != NID_undef) return OBJ_nid2sn(nid);
	char text[80];
	OBJ_obj2txt(text, sizeof text, object, 1);
	return text;
}

bool integer(const ASN1_INTEGER *value, uint64_t fallback, uint64_t &result) {
	if (!value) { result = fallback; return true; }
	return ASN1_INTEGER_get_uint64(&result, value) == 1;
}

// The error queue tells a missing algorithm apart from a wrong key or damage.
bool unsupportedError() {
	unsigned long code;
	while ((code = ERR_get_error()) != 0) {
		const int reason = ERR_GET_REASON(code);
		if (reason == ERR_R_UNSUPPORTED || (ERR_GET_LIB(code) == ERR_LIB_EVP &&
			(reason == EVP_R_UNSUPPORTED_CIPHER || reason == EVP_R_UNKNOWN_CIPHER ||
			 reason == EVP_R_UNSUPPORTED_ALGORITHM || reason == EVP_R_UNKNOWN_PBE_ALGORITHM ||
			 reason == EVP_R_UNSUPPORTED_PRF || reason == EVP_R_UNSUPPORTED_KEY_DERIVATION_FUNCTION)))
			return true;
	}
	return false;
}

bool pbkdf2Cost(Context &c, const ASN1_TYPE *parameter, std::string &prf) {
	Owned<PBKDF2PARAM> p((PBKDF2PARAM *)ASN1_TYPE_unpack_sequence(ASN1_ITEM_rptr(PBKDF2PARAM), parameter));
	uint64_t iterations;
	if (!p || !integer(p->iter, 1, iterations)) return c.fail("malformed");
	prf = p->prf ? shortName(p->prf->algorithm) : "hmacWithSHA1";
	return c.spend(iterations);
}

// Describes and bounds one password-based encryption algorithm.
bool encryptionCost(Context &c, const X509_ALGOR *algorithm, std::string &description) {
	if (!algorithm) return c.fail("malformed");
	const int nid = OBJ_obj2nid(algorithm->algorithm);
	if (nid == NID_pbes2) {
		Owned<PBE2PARAM> p((PBE2PARAM *)ASN1_TYPE_unpack_sequence(ASN1_ITEM_rptr(PBE2PARAM), algorithm->parameter));
		if (!p || !p->keyfunc || !p->encryption) return c.fail("malformed");
		const std::string cipher = shortName(p->encryption->algorithm);
		const int kdf = OBJ_obj2nid(p->keyfunc->algorithm);
		if (kdf == NID_id_pbkdf2) {
			std::string prf;
			if (!pbkdf2Cost(c, p->keyfunc->parameter, prf)) return false;
			description = "PBES2/" + cipher + "/" + prf;
			return true;
		}
#ifndef OPENSSL_NO_SCRYPT
		if (kdf == NID_id_scrypt) {
			Owned<SCRYPT_PARAMS> s((SCRYPT_PARAMS *)ASN1_TYPE_unpack_sequence(ASN1_ITEM_rptr(SCRYPT_PARAMS), p->keyfunc->parameter));
			uint64_t n, r, parallel;
			if (!s || !integer(s->costParameter, 0, n) || !integer(s->blockSize, 0, r) || !integer(s->parallelizationParameter, 0, parallel))
				return c.fail("malformed");
			if (!n || !r || !parallel || n > (1u << 20) || r > 64 || parallel > 16 || 128 * r * n > kMaxScryptMemory)
				return c.fail("iteration-limit");
			description = "PBES2/" + cipher + "/scrypt";
			return c.spend(n * parallel);
		}
#endif
		description = "PBES2/" + cipher + "/" + shortName(p->keyfunc->algorithm);
		return c.fail("unsupported-algorithm");
	}
	// PKCS#12 and PKCS#5 v1.5 schemes share PBEPARAM.
	description = shortName(algorithm->algorithm);
	Owned<PBEPARAM> p((PBEPARAM *)ASN1_TYPE_unpack_sequence(ASN1_ITEM_rptr(PBEPARAM), algorithm->parameter));
	uint64_t iterations;
	if (!p) return c.fail("unsupported-algorithm");
	if (!integer(p->iter, 1, iterations)) return c.fail("malformed");
	return c.spend(iterations);
}

Bytes localKeyID(const PKCS12_SAFEBAG *bag) {
	const ASN1_TYPE *t = PKCS12_SAFEBAG_get0_attr(bag, NID_localKeyID);
	if (!t || t->type != V_ASN1_OCTET_STRING || !t->value.octet_string) return {};
	const ASN1_OCTET_STRING *s = t->value.octet_string;
	return Bytes(s->data, s->data + s->length);
}

bool addKey(Context &c, EVP_PKEY *raw, const PKCS12_SAFEBAG *bag) {
	if (!raw) return c.fail("decode-failed");
	Owned<EVP_PKEY> key(raw);
	for (const auto &existing : c.privateKeys)
		if (EVP_PKEY_eq(existing.key.get(), key.get()) == 1) return true;  // the same key twice
	c.privateKeys.push_back({std::move(key), localKeyID(bag)});
	return true;
}

bool walk(Context &c, const STACK_OF(PKCS12_SAFEBAG) *bags, const char *pass, int passlen, int depth) {
	for (int i = 0; i < sk_PKCS12_SAFEBAG_num(bags); i++) {
		const PKCS12_SAFEBAG *bag = sk_PKCS12_SAFEBAG_value(bags, i);
		if (++c.bags > kMaxBags) return c.fail("malformed");
		switch (PKCS12_SAFEBAG_get_nid(bag)) {
		case NID_keyBag:
			c.keys.insert("none");
			if (!addKey(c, EVP_PKCS82PKEY(PKCS12_SAFEBAG_get0_p8inf(bag)), bag)) return false;
			break;
		case NID_pkcs8ShroudedKeyBag: {
			const X509_ALGOR *algorithm = nullptr;
			X509_SIG_get0(PKCS12_SAFEBAG_get0_pkcs8(bag), &algorithm, nullptr);
			std::string description;
			const bool bounded = encryptionCost(c, algorithm, description);
			c.keys.insert(description);
			if (!bounded) return false;
			ERR_clear_error();
			Owned<PKCS8_PRIV_KEY_INFO> info(PKCS12_decrypt_skey(bag, pass, passlen));
			if (!info) return c.fail(unsupportedError() ? "unsupported-algorithm" : "decode-failed");
			if (!addKey(c, EVP_PKCS82PKEY(info.get()), bag)) return false;
			break;
		}
		case NID_certBag:
			if (PKCS12_SAFEBAG_get_bag_nid(bag) == NID_x509Certificate) {
				Owned<X509> cert(PKCS12_SAFEBAG_get1_cert(bag));
				unsigned char *der = nullptr;
				const int size = cert ? i2d_X509(cert.get(), &der) : -1;
				if (size <= 0) return c.fail("decode-failed");
				Bytes bytes(der, der + size);
				OPENSSL_free(der);
				c.certificates.push_back({std::move(cert), std::move(bytes), localKeyID(bag)});
			}
			break;
		case NID_safeContentsBag:
			if (depth + 1 > kMaxNesting) return c.fail("malformed");
			if (!walk(c, PKCS12_SAFEBAG_get0_safes(bag), pass, passlen, depth + 1)) return false;
			break;
		default:  // CRLs and secrets are not part of a signing identity.
			break;
		}
	}
	return true;
}

// Strict UTF-8 (no overlong forms, surrogates or NUL), as browsers send it.
bool validPassword(const unsigned char *s, size_t n) {
	for (size_t i = 0; i < n;) {
		const unsigned char b = s[i];
		size_t extra;
		uint32_t cp;
		if (b == 0) return false;
		if (b < 0x80) { i++; continue; }
		if ((b & 0xE0) == 0xC0) { extra = 1; cp = b & 0x1F; }
		else if ((b & 0xF0) == 0xE0) { extra = 2; cp = b & 0x0F; }
		else if ((b & 0xF8) == 0xF0) { extra = 3; cp = b & 0x07; }
		else return false;
		if (i + extra >= n) return false;  // truncated sequence
		for (size_t k = 1; k <= extra; k++) {
			if ((s[i + k] & 0xC0) != 0x80) return false;
			cp = (cp << 6) | (s[i + k] & 0x3F);
		}
		if ((extra == 1 && cp < 0x80) || (extra == 2 && cp < 0x800) || (extra == 3 && cp < 0x10000) ||
			cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF))
			return false;
		i += extra + 1;
	}
	return true;
}

bool harmlessPadding(const unsigned char *p, size_t n) {
	if (n > kMaxTrailingPadding) return false;
	for (size_t i = 0; i < n; i++)
		if (p[i] != 0 && p[i] != '\n' && p[i] != '\r' && p[i] != ' ' && p[i] != '\t') return false;
	return true;
}

bool inspect(Context &c, const unsigned char *archive, size_t length, const char *password, size_t passwordLength, bool keepKey) {
	if (!ensureOpenSSLProviders()) return c.fail("unavailable");
	if (!archive || !length) return c.fail("malformed");
	if (length > kMaxArchive) return c.fail("too-large");
	if (passwordLength > kMaxPassword || (passwordLength && !password) ||
		!validPassword((const unsigned char *)password, passwordLength))
		return c.fail("password-encoding");

	const unsigned char *cursor = archive;
	Owned<PKCS12> p12(d2i_PKCS12(nullptr, &cursor, (long)length));
	if (!p12) return c.fail("malformed");
	if (!harmlessPadding(cursor, (size_t)(archive + length - cursor))) return c.fail("trailing-data");
	if (!PKCS12_mac_present(p12.get())) return c.fail("no-integrity");

	// The MAC algorithm and its cost, before anything is derived.
	const X509_ALGOR *macAlgorithm = nullptr;
	const ASN1_INTEGER *macIterations = nullptr;
	PKCS12_get0_mac(nullptr, &macAlgorithm, nullptr, &macIterations, p12.get());
	if (!macAlgorithm) return c.fail("malformed");
	uint64_t iterations;
	if (OBJ_obj2nid(macAlgorithm->algorithm) == NID_pbmac1) {
		Owned<PBMAC1PARAM> p((PBMAC1PARAM *)ASN1_TYPE_unpack_sequence(ASN1_ITEM_rptr(PBMAC1PARAM), macAlgorithm->parameter));
		if (!p || !p->keyDerivationFunc || OBJ_obj2nid(p->keyDerivationFunc->algorithm) != NID_id_pbkdf2)
			return c.fail("unsupported-algorithm");
		Owned<PBKDF2PARAM> kdf((PBKDF2PARAM *)ASN1_TYPE_unpack_sequence(ASN1_ITEM_rptr(PBKDF2PARAM), p->keyDerivationFunc->parameter));
		if (!kdf || !integer(kdf->iter, 1, iterations)) return c.fail("malformed");
		c.mac = "PBMAC1/" + (p->messageAuthScheme ? shortName(p->messageAuthScheme->algorithm) : std::string("-"));
	} else {
		if (!integer(macIterations, 1, iterations)) return c.fail("malformed");
		c.mac = "HMAC-" + shortName(macAlgorithm->algorithm);
	}

	// One MAC verification with the password exactly as given. An empty
	// password has two encodings (an empty BMPString, or none at all, as
	// Windows writes it); only then is a second verification made.
	static const char empty[] = "";
	const char *pass = passwordLength ? password : empty;
	int passlen = (int)passwordLength;
	ERR_clear_error();
	if (!c.spend(iterations)) return false;
	bool verified = PKCS12_verify_mac(p12.get(), pass, passlen) == 1;
	// A mismatch leaves no error; a queued error means the MAC could not be computed.
	if (!verified && ERR_peek_error()) return c.fail("unsupported-algorithm");
	if (!verified && !passwordLength) {
		if (!c.spend(iterations)) return false;
		pass = nullptr;
		verified = PKCS12_verify_mac(p12.get(), nullptr, 0) == 1;
	}
	if (!verified) return c.fail("integrity-failed");

	Owned<STACK_OF(PKCS7)> safes(PKCS12_unpack_authsafes(p12.get()));
	if (!safes) return c.fail("decode-failed");
	for (int i = 0; i < sk_PKCS7_num(safes.get()); i++) {
		PKCS7 *safe = sk_PKCS7_value(safes.get(), i);
		Owned<STACK_OF(PKCS12_SAFEBAG)> bags;
		switch (OBJ_obj2nid(safe->type)) {
		case NID_pkcs7_data:
			c.safes.insert("none");
			bags.reset(PKCS12_unpack_p7data(safe));
			break;
		case NID_pkcs7_encrypted: {
			std::string description;
			const X509_ALGOR *algorithm = safe->d.encrypted && safe->d.encrypted->enc_data
				? safe->d.encrypted->enc_data->algorithm : nullptr;
			const bool bounded = encryptionCost(c, algorithm, description);
			c.safes.insert(description);
			if (!bounded) return false;
			ERR_clear_error();
			bags.reset(PKCS12_unpack_p7encdata(safe, pass, passlen));
			if (!bags) return c.fail(unsupportedError() ? "unsupported-algorithm" : "decode-failed");
			break;
		}
		default:  // public-key privacy mode (enveloped data)
			c.safes.insert(shortName(safe->type));
			return c.fail("unsupported-algorithm");
		}
		if (!bags) return c.fail("decode-failed");
		if (!walk(c, bags.get(), pass, passlen, 0)) return false;
	}

	// Exactly one private key, and exactly one certificate for it.
	if (c.privateKeys.size() > 1) return c.fail("multiple-identities");
	if (c.privateKeys.empty() || c.certificates.empty()) return c.fail("no-identity");
	const Key &key = c.privateKeys.front();
	std::vector<const Certificate *> matching;
	for (const auto &cert : c.certificates) {
		EVP_PKEY *pub = X509_get0_pubkey(cert.cert.get());
		if (!pub || EVP_PKEY_eq(pub, key.key.get()) != 1) continue;
		if (std::none_of(matching.begin(), matching.end(), [&](const Certificate *m) { return m->der == cert.der; }))
			matching.push_back(&cert);
	}
	ERR_clear_error();
	if (matching.empty()) return c.fail("key-mismatch");
	if (matching.size() > 1 && !key.localKeyID.empty()) {
		std::vector<const Certificate *> tagged;
		for (const Certificate *m : matching)
			if (m->localKeyID == key.localKeyID) tagged.push_back(m);
		matching = tagged;
	}
	if (matching.size() != 1) return c.fail("ambiguous-certificate");

	const Certificate *leaf = matching.front();
	c.out.leafDER = leaf->der;
	for (const auto &cert : c.certificates)
		if (cert.der != leaf->der && std::find(c.out.chainDER.begin(), c.out.chainDER.end(), cert.der) == c.out.chainDER.end())
			c.out.chainDER.push_back(cert.der);
	if (keepKey) c.out.key = std::shared_ptr<EVP_PKEY>(c.privateKeys.front().key.release(), EVP_PKEY_free);
	return true;
}

}  // namespace

bool inspectPKCS12(const unsigned char *archive, size_t length, const char *password, size_t passwordLength,
                   PKCS12Identity &out, bool keepKey) {
	out = PKCS12Identity();
	Context c(out);
	const bool accepted = inspect(c, archive, length, password, passwordLength, keepKey);
	out.family = c.family();
	if (!accepted) {
		out.leafDER.clear();
		out.chainDER.clear();
		out.key.reset();
	}
	ERR_clear_error();
	return accepted;
}

}  // namespace zag
