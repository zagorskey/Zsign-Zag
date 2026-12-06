#pragma once
#include <openssl/x509.h>
#include <ctime>

// Certificate status from an OCSP response (checkCert). An answer is used
// only when it is signed by the certificate's issuer, or by a responder that
// issuer authorised for OCSP signing, with a chain to a trust anchor; when it
// is about exactly this certificate; and when it is current. Anything else is
// unknown, never good.

enum {
	ZAG_OCSP_GOOD = 0,
	ZAG_OCSP_REVOKED = 1,
	ZAG_OCSP_UNKNOWN = 2,
};

// Clock allowance and the oldest thisUpdate accepted. A response must also
// carry a nextUpdate that has not passed.
const long ZAG_OCSP_SKEW_SECONDS = 5 * 60;
const long ZAG_OCSP_MAX_AGE_SECONDS = 7 * 24 * 60 * 60;

// Apple Root CA only: the anchor for Apple's intermediates and responders.
// The caller frees the store.
X509_STORE* ZagOCSPAppleAnchors();

// Whether `cert` is signed by `issuer` and `issuer` chains to `anchors` at
// `now`. `reason` is set to a fixed description on failure.
bool ZagOCSPIssuerTrusted(X509* cert, X509* issuer, X509_STORE* anchors, time_t now, const char** reason);

// The status of `cert` from a DER OCSP response, evaluated at `now`. `anchors`
// is only read, so one store may serve concurrent calls. `reason` is set to a fixed description
// whenever the answer is unknown.
int ZagOCSPEvaluate(X509* cert, X509* issuer, X509_STORE* anchors,
					const unsigned char* der, long length, time_t now, const char** reason);

#ifdef ZAG_OCSP_TESTING
// Test builds only (never defined by the app or the package): checkCert then
// uses this intermediate and anchor instead of Apple's (test/zag). The
// extern "C" pair is also declared in test/zag/zag_ocsp_testing.h for Swift.
X509* ZagOCSPTestIssuer();
X509_STORE* ZagOCSPTestAnchors();
extern "C" int ZagOCSPTestUsePEM(const char* issuerPath, const char* anchorPath);
extern "C" void ZagOCSPTestReset(void);
#endif
