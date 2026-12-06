//
//  zag-pkcs12-tool.cpp
//  Zag Store
//
//  The website signing worker's front end to zag_pkcs12.cpp, so the website
//  and the app accept exactly the same archives.
//
//    zag-pkcs12-tool inspect <archive> --password-fd N
//    zag-pkcs12-tool export  <archive> --password-fd N --out <new file>
//
//  The password is every byte readable from fd N until end of file, exactly
//  as sent: nothing is trimmed, so an empty read is an empty password. export
//  writes the accepted identity (key, leaf and chain) as a new PKCS#12 with an
//  empty password, mode 0600, refusing to replace an existing file.
//
//  Prints one JSON object and exits 0 (accepted), 2 (rejected) or 1 (usage,
//  input or output error). The output never contains the password or key;
//  leaf_der is the public certificate.
//
//  Build: c++ -std=c++17 -O2 -Isrc src/zag_pkcs12.cpp tools/zag-pkcs12-tool.cpp -lcrypto
//

#include "zag_pkcs12.h"

#include <openssl/evp.h>
#include <openssl/pkcs12.h>
#include <openssl/x509.h>

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <unistd.h>
#include <vector>

namespace {

int usage() {
	std::fprintf(stderr, "usage: zag-pkcs12-tool inspect|export <archive> --password-fd N [--out FILE]\n");
	return 1;
}

bool readAll(int fd, size_t limit, std::vector<unsigned char> &out) {
	unsigned char buffer[4096];
	for (;;) {
		const ssize_t n = read(fd, buffer, sizeof buffer);
		if (n < 0 && errno == EINTR) continue;
		if (n < 0) return false;
		if (n == 0) return true;
		out.insert(out.end(), buffer, buffer + n);
		if (out.size() > limit) return false;
	}
}

std::string hex(const unsigned char *p, size_t n) {
	static const char digits[] = "0123456789abcdef";
	std::string s;
	for (size_t i = 0; i < n; i++) { s += digits[p[i] >> 4]; s += digits[p[i] & 15]; }
	return s;
}

std::string base64(const std::vector<unsigned char> &in) {
	std::string out(4 * ((in.size() + 2) / 3) + 1, '\0');
	const int n = EVP_EncodeBlock((unsigned char *)&out[0], in.data(), (int)in.size());
	out.resize(n > 0 ? (size_t)n : 0);
	return out;
}

// Only fixed tokens and algorithm names reach the output; quote defensively.
std::string json(const std::string &s) {
	std::string r = "\"";
	for (char ch : s) r += (ch == '"' || ch == '\\' || (unsigned char)ch < 0x20) ? '?' : ch;
	return r + "\"";
}

bool exportIdentity(const zag::PKCS12Identity &id, const char *path) {
	const unsigned char *p = id.leafDER.data();
	X509 *leaf = d2i_X509(nullptr, &p, (long)id.leafDER.size());
	STACK_OF(X509) *chain = sk_X509_new_null();
	bool ok = leaf && chain;
	for (const auto &der : id.chainDER) {
		const unsigned char *q = der.data();
		X509 *c = d2i_X509(nullptr, &q, (long)der.size());
		ok = ok && c && sk_X509_push(chain, c) > 0;
	}
	// OpenSSL 3 defaults: AES-256-CBC, PBKDF2-HMAC-SHA256, HMAC-SHA256 MAC.
	PKCS12 *p12 = ok ? PKCS12_create("", "Zag Store signing identity", id.key.get(), leaf, chain, 0, 0, 0, 0, 0) : nullptr;
	ok = p12 != nullptr;
	if (ok) {
		const int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
		FILE *f = fd >= 0 ? fdopen(fd, "wb") : nullptr;
		ok = f && i2d_PKCS12_fp(f, p12) == 1;
		if (f) {
			ok = ok && std::fflush(f) == 0 && fsync(fileno(f)) == 0;
			ok = std::fclose(f) == 0 && ok;
		} else if (fd >= 0) {
			close(fd);
		}
		if (!ok && fd >= 0) unlink(path);
	}
	PKCS12_free(p12);
	X509_free(leaf);
	sk_X509_pop_free(chain, X509_free);
	return ok;
}

}  // namespace

int main(int argc, char **argv) {
	if (argc < 3) return usage();
	const std::string mode = argv[1];
	if (mode != "inspect" && mode != "export") return usage();
	const char *archivePath = argv[2], *out = nullptr;
	int passwordFD = -1;
	for (int i = 3; i < argc; i++) {
		if (!std::strcmp(argv[i], "--password-fd") && i + 1 < argc) passwordFD = std::atoi(argv[++i]);
		else if (!std::strcmp(argv[i], "--out") && i + 1 < argc) out = argv[++i];
		else return usage();
	}
	if (passwordFD < 0 || (mode == "export") != (out != nullptr)) return usage();

	std::vector<unsigned char> archive, password;
	const int fd = open(archivePath, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	const bool readable = fd >= 0 && readAll(fd, zag::kMaxArchive + zag::kMaxTrailingPadding, archive);
	if (fd >= 0) close(fd);
	if (!readable) { std::printf("{\"accepted\":false,\"failure\":\"too-large\",\"family\":\"\"}\n"); return 2; }
	if (!readAll(passwordFD, zag::kMaxPassword, password)) {
		std::printf("{\"accepted\":false,\"failure\":\"password-encoding\",\"family\":\"\"}\n");
		return 2;
	}
	close(passwordFD);

	zag::PKCS12Identity id;
	const bool accepted = zag::inspectPKCS12(archive.data(), archive.size(),
		(const char *)password.data(), password.size(), id, mode == "export");
	OPENSSL_cleanse(password.data(), password.size());
	if (!accepted) {
		std::printf("{\"accepted\":false,\"failure\":%s,\"family\":%s}\n", json(id.failure).c_str(), json(id.family).c_str());
		return 2;
	}
	unsigned char digest[32];
	EVP_Digest(id.leafDER.data(), id.leafDER.size(), digest, nullptr, EVP_sha256(), nullptr);
	if (out && !exportIdentity(id, out)) {
		std::fprintf(stderr, "export failed\n");
		return 1;
	}
	std::printf("{\"accepted\":true,\"failure\":\"\",\"family\":%s,\"leaf_sha256\":\"%s\",\"leaf_der\":\"%s\",\"chain\":%zu}\n",
		json(id.family).c_str(), hex(digest, 32).c_str(), base64(id.leafDER).c_str(), id.chainDER.size());
	return 0;
}
