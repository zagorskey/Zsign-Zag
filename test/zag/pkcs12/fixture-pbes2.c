/* PBES2 key-bag PRF / cipher variants. usage: prf <dir> */
#include <openssl/pkcs12.h>
#include <openssl/pem.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/err.h>
#include <stdio.h>

static char dir[1024];
static void *rd(const char *n, int key) { char p[1200]; snprintf(p, sizeof p, "%s/%s", dir, n); FILE *f = fopen(p, "r"); void *r = key ? (void *)PEM_read_PrivateKey(f, 0, 0, 0) : (void *)PEM_read_X509(f, 0, 0, 0); fclose(f); return r; }

static void make(const char *name, const EVP_CIPHER *cipher, int prf, const EVP_MD *mac) {
    const char *pw = "test-only";
    X509 *cert = rd("leaf1.pem", 0); EVP_PKEY *key = rd("key1.pem", 1);
    unsigned char salt[16]; RAND_bytes(salt, 16);
    X509_ALGOR *alg = PKCS5_pbe2_set_iv(cipher, 2048, salt, 16, NULL, prf);
    PKCS8_PRIV_KEY_INFO *p8 = EVP_PKEY2PKCS8(key);
    X509_SIG *enc = PKCS8_set0_pbe(pw, -1, p8, alg);
    PKCS12_SAFEBAG *kb = PKCS12_SAFEBAG_create0_pkcs8(enc);
    PKCS12_add_localkeyid(kb, (unsigned char *)"AAAA", 4);
    STACK_OF(PKCS12_SAFEBAG) *keys = sk_PKCS12_SAFEBAG_new_null(); sk_PKCS12_SAFEBAG_push(keys, kb);
    STACK_OF(PKCS12_SAFEBAG) *certs = NULL;
    PKCS12_add_localkeyid(PKCS12_add_cert(&certs, cert), (unsigned char *)"AAAA", 4);
    STACK_OF(PKCS7) *safes = NULL;
    PKCS12_add_safe(&safes, certs, NID_pbe_WithSHA1And3_Key_TripleDES_CBC, 2048, pw);
    PKCS12_add_safe(&safes, keys, -1, 0, NULL);
    PKCS12 *p12 = PKCS12_add_safes(safes, 0);
    if (!PKCS12_set_mac(p12, pw, -1, NULL, 0, 2048, mac)) { fprintf(stderr, "mac fail %s\n", name); ERR_print_errors_fp(stderr); return; }
    char path[1200]; snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "wb"); i2d_PKCS12_fp(f, p12); fclose(f);
}
int main(int argc, char **argv) {
    snprintf(dir, sizeof dir, "%s", argv[1]);
    make("pbes2-aes256-prf-sha1.p12", EVP_aes_256_cbc(), NID_hmacWithSHA1, EVP_sha1());
    make("pbes2-aes256-prf-sha512.p12", EVP_aes_256_cbc(), NID_hmacWithSHA512, EVP_sha256());
    make("pbes2-aes192-prf-sha256.p12", EVP_aes_192_cbc(), NID_hmacWithSHA256, EVP_sha256());
    make("pbes2-aes256-prf-sha256-mac-sha224.p12", EVP_aes_256_cbc(), NID_hmacWithSHA256, EVP_sha224());
    make("pbes2-aes128-prf-sha1.p12", EVP_aes_128_cbc(), NID_hmacWithSHA1, EVP_sha1());
    return 0;
}
