#pragma once
#include <openssl/pkcs12.h>
#include <openssl/provider.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <memory>
#include <vector>
#include <cstring>

namespace zag {
inline const char *inspectPKCS12(const unsigned char *bytes, size_t length,
                                const char *password, std::vector<unsigned char>& der) {
    der.clear();
    struct ClearErrors { ~ClearErrors() { ERR_clear_error(); } } clear;
    ERR_clear_error();
    if (!bytes || !length || length > 16 * 1024 * 1024 || !password)
        return "malformed";
    // Match the signer: modern algorithms plus legacy import where available.
    // Hold provider references for the process lifetime; initialization is thread-safe.
    static OSSL_PROVIDER *const modern = OSSL_PROVIDER_load(nullptr, "default");
    static OSSL_PROVIDER *const legacy = OSSL_PROVIDER_load(nullptr, "legacy");
    (void)legacy;
    if (!modern) return "unsupported";
    const unsigned char *cursor = bytes;
    std::unique_ptr<PKCS12, decltype(&PKCS12_free)> archive(
        d2i_PKCS12(nullptr, &cursor, static_cast<long>(length)), PKCS12_free);
    if (!archive || cursor != bytes + length) return "malformed";
    if (!PKCS12_mac_present(archive.get())) return "no-integrity";
    // Only treat a null passphrase as an alternative encoding of an explicitly
    // empty password. Never silently substitute an empty password for a nonempty one.
    if (!PKCS12_verify_mac(archive.get(), password, -1) &&
        (*password || !PKCS12_verify_mac(archive.get(), nullptr, 0)))
        return "integrity-failed";
    ERR_clear_error();
    EVP_PKEY *rawKey = nullptr;
    X509 *rawCert = nullptr;
    const int parsed = PKCS12_parse(archive.get(), password, &rawKey, &rawCert, nullptr);
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(rawKey, EVP_PKEY_free);
    std::unique_ptr<X509, decltype(&X509_free)> cert(rawCert, X509_free);
    if (!parsed) return "decode-failed";
    if (!key || !cert) return "no-identity";
    if (X509_check_private_key(cert.get(), key.get()) != 1) return "key-mismatch";
    const int size = i2d_X509(cert.get(), nullptr);
    if (size <= 0) return "decode-failed";
    der.resize(static_cast<size_t>(size));
    unsigned char *out = der.data();
    if (i2d_X509(cert.get(), &out) != size) { der.clear(); return "decode-failed"; }
    return nullptr;
}
}
