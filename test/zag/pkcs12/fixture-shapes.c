/* Synthetic PKCS#12 shapes the openssl command cannot write directly.
 * usage: fixture-shapes <dir>
 * Reads ca.pem leaf1.pem leaf1b.pem key1.pem leaf2.pem key2.pem from <dir>.
 * leaf1b is a second certificate for key1 (as after a renewal with the same key). */
#include <openssl/pkcs12.h>
#include <openssl/pem.h>
#include <openssl/err.h>
#include <stdio.h>

static char dir[1024];
static X509 *rc(const char *n) { char p[1200]; snprintf(p, sizeof p, "%s/%s", dir, n); FILE *f = fopen(p, "r"); X509 *x = PEM_read_X509(f, 0, 0, 0); fclose(f); return x; }
static EVP_PKEY *rk(const char *n) { char p[1200]; snprintf(p, sizeof p, "%s/%s", dir, n); FILE *f = fopen(p, "r"); EVP_PKEY *k = PEM_read_PrivateKey(f, 0, 0, 0); fclose(f); return k; }
static int out(const char *n, PKCS12 *p) {
	char path[1200]; snprintf(path, sizeof path, "%s/%s", dir, n);
	if (!p) { fprintf(stderr, "fixture-shapes: %s failed\n", n); ERR_print_errors_fp(stderr); return 1; }
	FILE *f = fopen(path, "wb"); i2d_PKCS12_fp(f, p); fclose(f); PKCS12_free(p);
	return 0;
}
/* An archive from cert and key bags; NULL ids mean no localKeyID attribute. */
static PKCS12 *build(X509 **certs, const char **cid, int nc, EVP_PKEY **keys, const char **kid, int nk, const char *pass) {
	STACK_OF(PKCS12_SAFEBAG) *cb = NULL, *kb = NULL; STACK_OF(PKCS7) *safes = NULL;
	for (int i = 0; i < nc; i++) { PKCS12_SAFEBAG *b = PKCS12_add_cert(&cb, certs[i]); if (cid[i]) PKCS12_add_localkeyid(b, (unsigned char *)cid[i], 4); }
	for (int i = 0; i < nk; i++) { PKCS12_SAFEBAG *b = PKCS12_add_key(&kb, keys[i], 0, 2048, NID_pbe_WithSHA1And3_Key_TripleDES_CBC, pass); if (kid[i]) PKCS12_add_localkeyid(b, (unsigned char *)kid[i], 4); }
	PKCS12_add_safe(&safes, cb, NID_pbe_WithSHA1And3_Key_TripleDES_CBC, 2048, pass);
	PKCS12_add_safe(&safes, kb, -1, 0, NULL);
	PKCS12 *p = PKCS12_add_safes(safes, 0);
	PKCS12_set_mac(p, pass, -1, NULL, 0, 2048, EVP_sha1());
	return p;
}
#define N(a) (int)(sizeof(a) / sizeof(*(a)))
int main(int argc, char **argv) {
	if (argc != 2) return 2;
	snprintf(dir, sizeof dir, "%s", argv[1]);
	X509 *ca = rc("ca.pem"), *l1 = rc("leaf1.pem"), *l1b = rc("leaf1b.pem"), *l2 = rc("leaf2.pem");
	EVP_PKEY *k1 = rk("key1.pem"), *k2 = rk("key2.pem");
	const char *pw = "test-only", *A = "AAAA", *B = "BBBB";
	int bad = 0;
	{ X509 *c[] = {l1, l2}; const char *ci[] = {A, B}; EVP_PKEY *k[] = {k1, k2}; const char *ki[] = {A, B};
	  bad |= out("two-identities.p12", build(c, ci, N(c), k, ki, N(k), pw)); }
	{ X509 *c[] = {l2, l1}; const char *ci[] = {B, A}; EVP_PKEY *k[] = {k2, k1}; const char *ki[] = {B, A};
	  bad |= out("two-identities-reversed.p12", build(c, ci, N(c), k, ki, N(k), pw)); }
	{ X509 *c[] = {ca, l1}; const char *ci[] = {NULL, A}; EVP_PKEY *k[] = {k1}; const char *ki[] = {A};
	  bad |= out("chain-leaf-last.p12", build(c, ci, N(c), k, ki, N(k), pw)); }
	{ X509 *c[] = {ca, l1}; const char *ci[] = {NULL, NULL}; EVP_PKEY *k[] = {k1}; const char *ki[] = {NULL};
	  bad |= out("no-localkeyid.p12", build(c, ci, N(c), k, ki, N(k), pw)); }
	{ X509 *c[] = {l1}; const char *ci[] = {A}; EVP_PKEY *k[] = {k2}; const char *ki[] = {A};
	  bad |= out("key-mismatch.p12", build(c, ci, N(c), k, ki, N(k), pw)); }
	{ X509 *c[] = {ca, l2}; const char *ci[] = {NULL, NULL}; EVP_PKEY *k[] = {k1}; const char *ki[] = {NULL};
	  bad |= out("key-only-with-foreign-certs.p12", build(c, ci, N(c), k, ki, N(k), pw)); }
	/* The same identity stored twice is one identity. */
	{ X509 *c[] = {l1, l1}; const char *ci[] = {A, A}; EVP_PKEY *k[] = {k1, k1}; const char *ki[] = {A, A};
	  bad |= out("duplicate-identity.p12", build(c, ci, N(c), k, ki, N(k), pw)); }
	/* Two certificates for one key: localKeyID decides, or nothing does. */
	{ X509 *c[] = {l1b, l1}; const char *ci[] = {NULL, A}; EVP_PKEY *k[] = {k1}; const char *ki[] = {A};
	  bad |= out("renewed-certificate-tagged.p12", build(c, ci, N(c), k, ki, N(k), pw)); }
	{ X509 *c[] = {l1b, l1}; const char *ci[] = {NULL, NULL}; EVP_PKEY *k[] = {k1}; const char *ki[] = {NULL};
	  bad |= out("renewed-certificate-untagged.p12", build(c, ci, N(c), k, ki, N(k), pw)); }
	/* Windows-style "no password": MAC and encryption over an absent password. */
	bad |= out("null-password.p12", PKCS12_create(NULL, "Synthetic", k1, l1, NULL,
		NID_pbe_WithSHA1And3_Key_TripleDES_CBC, NID_pbe_WithSHA1And3_Key_TripleDES_CBC, 2048, 2048, 0));
	return bad;
}
