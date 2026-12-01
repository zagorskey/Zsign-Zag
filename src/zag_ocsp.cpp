#include "zag_ocsp.h"
#include "openssl.h"
#include <openssl/ocsp.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <cstring>

X509_STORE* ZagOCSPAppleAnchors()
{
	X509_STORE* store = X509_STORE_new();
	BIO* bio = BIO_new_mem_buf(ZSignAsset::s_szAppleRootCACert, (int)strlen(ZSignAsset::s_szAppleRootCACert));
	X509* root = bio ? PEM_read_bio_X509(bio, NULL, NULL, NULL) : NULL;
	BIO_free(bio);
	if (!store || !root || X509_STORE_add_cert(store, root) != 1) {
		X509_free(root);
		X509_STORE_free(store);
		return NULL;
	}
	X509_free(root);
	return store;
}

static bool fail(const char** reason, const char* text)
{
	if (reason) *reason = text;
	return false;
}

bool ZagOCSPIssuerTrusted(X509* cert, X509* issuer, X509_STORE* anchors, time_t now, const char** reason)
{
	if (!cert || !issuer || !anchors) return fail(reason, "missing certificate, issuer or trust anchors");
	EVP_PKEY* key = X509_get0_pubkey(issuer);
	if (!key || X509_verify(cert, key) != 1) return fail(reason, "the certificate is not signed by the Apple intermediate");
	X509_STORE_CTX* ctx = X509_STORE_CTX_new();
	bool trusted = ctx && X509_STORE_CTX_init(ctx, anchors, issuer, NULL) == 1;
	if (trusted) {
		X509_STORE_CTX_set_time(ctx, 0, now);
		trusted = X509_verify_cert(ctx) == 1;
	}
	X509_STORE_CTX_free(ctx);
	return trusted || fail(reason, "the Apple intermediate does not chain to Apple Root CA");
}

// A private copy of the anchors with the verification time set, so callers
// can share one store across threads.
static X509_STORE* anchorsAt(X509_STORE* anchors, time_t now)
{
	X509_STORE* store = X509_STORE_new();
	STACK_OF(X509_OBJECT)* objects = store ? X509_STORE_get0_objects(anchors) : NULL;
	bool added = false;
	for (int i = 0; objects && i < sk_X509_OBJECT_num(objects); i++) {
		X509* anchor = X509_OBJECT_get0_X509(sk_X509_OBJECT_value(objects, i));
		if (anchor) {
			if (X509_STORE_add_cert(store, anchor) != 1) { X509_STORE_free(store); return NULL; }
			added = true;
		}
	}
	if (!added) { X509_STORE_free(store); return NULL; }
	X509_VERIFY_PARAM_set_time(X509_STORE_get0_param(store), now);
	return store;
}

static int unknown(const char** reason, const char* text)
{
	if (reason) *reason = text;
	return ZAG_OCSP_UNKNOWN;
}

// -1 when `t` is before `when`, 1 when after; 0 for an unreadable time.
static int compare(const ASN1_TIME* t, time_t when)
{
	return t ? X509_cmp_time(t, &when) : 0;
}

int ZagOCSPEvaluate(X509* cert, X509* issuer, X509_STORE* anchors,
					const unsigned char* der, long length, time_t now, const char** reason)
{
	if (!cert || !issuer || !anchors || !der || length <= 0) return unknown(reason, "no response");
	const unsigned char* bytes = der;
	OCSP_RESPONSE* response = d2i_OCSP_RESPONSE(NULL, &bytes, length);
	OCSP_BASICRESP* basic = NULL;
	OCSP_CERTID* id = NULL;
	STACK_OF(X509)* untrusted = NULL;
	X509_STORE* store = NULL;
	int result = ZAG_OCSP_UNKNOWN;
	const char* why = NULL;
	do {
		if (!response || bytes != der + length) { why = "the response could not be decoded"; break; }
		if (OCSP_response_status(response) != OCSP_RESPONSE_STATUS_SUCCESSFUL) { why = "the responder did not answer"; break; }
		basic = OCSP_response_get1_basic(response);
		if (!basic) { why = "the response has no basic response"; break; }

		// Signature, responder authorisation (the issuer itself, or a
		// responder it issued with OCSP Signing) and chain to the anchors.
		untrusted = sk_X509_new_null();
		if (!untrusted || !sk_X509_push(untrusted, issuer)) { why = "out of memory"; break; }
		X509_up_ref(issuer);
		store = anchorsAt(anchors, now);
		if (!store) { why = "no trust anchors"; break; }
		if (OCSP_basic_verify(basic, untrusted, store, 0) != 1) { why = "the response signature or responder is not trusted"; break; }

		// Exactly one answer about exactly this certificate.
		id = OCSP_cert_to_id(NULL, cert, issuer);
		if (!id) { why = "the certificate identifier could not be made"; break; }
		int index = OCSP_resp_find(basic, id, -1);
		if (index < 0) { why = "the response is not about this certificate"; break; }
		if (OCSP_resp_find(basic, id, index) >= 0) { why = "the response answers more than once for this certificate"; break; }
		int status = -1, revocationReason = -1;
		ASN1_GENERALIZEDTIME *revoked = NULL, *thisUpdate = NULL, *nextUpdate = NULL;
		status = OCSP_single_get0_status(OCSP_resp_get0(basic, index), &revocationReason, &revoked, &thisUpdate, &nextUpdate);

		// Current: issued no later than now (with the clock allowance), not
		// older than the maximum age, and its nextUpdate not yet passed.
		if (!thisUpdate || !nextUpdate) { why = "the response has no validity period"; break; }
		if (compare(thisUpdate, now + ZAG_OCSP_SKEW_SECONDS) != -1) { why = "the response is from the future"; break; }
		if (compare(thisUpdate, now - ZAG_OCSP_MAX_AGE_SECONDS) != 1) { why = "the response is too old"; break; }
		if (compare(nextUpdate, now - ZAG_OCSP_SKEW_SECONDS) != 1) { why = "the response has expired"; break; }
		if (ASN1_TIME_compare(thisUpdate, nextUpdate) >= 0) { why = "the response validity period is invalid"; break; }

		if (status == V_OCSP_CERTSTATUS_GOOD) result = ZAG_OCSP_GOOD;
		else if (status == V_OCSP_CERTSTATUS_REVOKED) result = ZAG_OCSP_REVOKED;
		else why = "the responder does not know the certificate";
	} while (false);
	OCSP_CERTID_free(id);
	X509_STORE_free(store);
	sk_X509_pop_free(untrusted, X509_free);
	OCSP_BASICRESP_free(basic);
	OCSP_RESPONSE_free(response);
	if (result == ZAG_OCSP_UNKNOWN && reason) *reason = why ? why : "unknown";
	return result;
}

#ifdef ZAG_OCSP_TESTING
#include <mutex>
static std::mutex s_testLock;
static X509* s_testIssuer = NULL;
static X509_STORE* s_testAnchors = NULL;

X509* ZagOCSPTestIssuer() { std::lock_guard<std::mutex> lock(s_testLock); return s_testIssuer; }
X509_STORE* ZagOCSPTestAnchors() { std::lock_guard<std::mutex> lock(s_testLock); return s_testAnchors; }

static X509* readPEM(const char* path)
{
	BIO* bio = BIO_new_file(path, "r");
	X509* cert = bio ? PEM_read_bio_X509(bio, NULL, NULL, NULL) : NULL;
	BIO_free(bio);
	return cert;
}

extern "C" void ZagOCSPTestReset(void)
{
	std::lock_guard<std::mutex> lock(s_testLock);
	X509_free(s_testIssuer);
	X509_STORE_free(s_testAnchors);
	s_testIssuer = NULL;
	s_testAnchors = NULL;
}

extern "C" int ZagOCSPTestUsePEM(const char* issuerPath, const char* anchorPath)
{
	ZagOCSPTestReset();
	X509* issuer = readPEM(issuerPath);
	X509* anchor = readPEM(anchorPath);
	X509_STORE* store = X509_STORE_new();
	if (!issuer || !anchor || !store || X509_STORE_add_cert(store, anchor) != 1) {
		X509_free(issuer);
		X509_free(anchor);
		X509_STORE_free(store);
		return -1;
	}
	X509_free(anchor);
	std::lock_guard<std::mutex> lock(s_testLock);
	s_testIssuer = issuer;
	s_testAnchors = store;
	return 0;
}
#endif
