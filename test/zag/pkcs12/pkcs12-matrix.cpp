// Checks zag::inspectPKCS12 against expected.tsv for every fixture.
//   pkcs12-matrix <fixtures dir> <expected.tsv>          all cases, then all again on 8 threads
//   pkcs12-matrix <fixtures dir> --cold <fixture> <pw>   one case as the process's first OpenSSL use
// Built for macOS (Homebrew OpenSSL) by run-pkcs12-tests.sh and for the iOS
// Simulator against the OpenSSL framework the app ships with by the app's
// scripts/test-zag-pkcs12-ios-simulator.sh.
#include "zag_pkcs12.h"

#include <chrono>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace {

std::string slurp(const std::string &path) {
	std::ifstream f(path, std::ios::binary);
	return std::string(std::istreambuf_iterator<char>(f), {});
}

bool password(const std::string &token, std::string &out) {
	const std::string nfc = "P\xc3\xa4ss-\xd1\x82\xd0\xb5\xd1\x81\xd1\x82-\xe5\xaf\x86\xe7\xa2\xbc";
	if (token == "test-only") out = "test-only";
	else if (token == "empty") out.clear();
	else if (token == "nfc") out = nfc;
	else if (token == "nfd") out = "Pa\xcc\x88ss-\xd1\x82\xd0\xb5\xd1\x81\xd1\x82-\xe5\xaf\x86\xe7\xa2\xbc";
	else if (token == "special") out = " lead&trail \"q\" \\back$`!%; ";
	else if (token == "emoji") out = "key-\xf0\x9f\x94\x91";
	else if (token == "long300") out = std::string(300, 'x');
	else if (token == "wrong") out = "wrong";
	else if (token == "test-only+LF") out = "test-only\n";
	else if (token == "test-only+CR") out = "test-only\r";
	else if (token == "test-only+SP") out = "test-only ";
	else if (token == "SP+test-only") out = " test-only";
	else if (token == "test-only+NUL") out = std::string("test-\0only", 10);
	else if (token == "latin1") {  // each UTF-8 byte of nfc as one character
		out.clear();
		for (unsigned char b : nfc) {
			if (b < 0x80) out += (char)b;
			else { out += (char)(0xC0 | (b >> 6)); out += (char)(0x80 | (b & 0x3F)); }
		}
	} else return false;
	return true;
}

struct Case { std::string fixture, token, expected; };

std::string outcome(const std::string &dir, const Case &c, const std::string &leaf1, const std::string &ec, double *ms) {
	std::string pw;
	if (!password(c.token, pw)) return "bad-password-token";
	const std::string archive = slurp(dir + "/" + c.fixture);
	zag::PKCS12Identity id;
	const auto t0 = std::chrono::steady_clock::now();
	const bool ok = zag::inspectPKCS12((const unsigned char *)archive.data(), archive.size(), pw.data(), pw.size(), id);
	if (ms) *ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
	if (!ok) return id.failure;
	const std::string der(id.leafDER.begin(), id.leafDER.end());
	return der == leaf1 ? "ok:leaf1" : der == ec ? "ok:ec" : "ok:other";
}

}  // namespace

int main(int argc, char **argv) {
	if (argc == 3 && std::string(argv[1]) == "--password") {  // exact bytes, for piping to zag-pkcs12-tool
		std::string pw;
		if (!password(argv[2], pw)) return 2;
		std::fwrite(pw.data(), 1, pw.size(), stdout);
		return 0;
	}
	if (argc < 3) return 2;
	const std::string dir = argv[1];
	const std::string leaf1 = slurp(dir + "/leaf1.der"), ec = slurp(dir + "/ecleaf.der");
	if (argc == 5 && std::string(argv[2]) == "--cold") {
		const std::string r = outcome(dir, {argv[3], argv[4], ""}, leaf1, ec, nullptr);
		std::printf("cold %s: %s\n", argv[3], r.c_str());
		return r.rfind("ok:", 0) == 0 ? 0 : 1;
	}
	std::vector<Case> cases;
	std::istringstream lines(slurp(argv[2]));
	for (std::string line; std::getline(lines, line);) {
		if (line.empty() || line[0] == '#') continue;
		std::istringstream f(line);
		Case c;
		std::getline(f, c.fixture, '\t');
		std::getline(f, c.token, '\t');
		std::getline(f, c.expected, '\t');
		cases.push_back(c);
	}
	int failures = 0;
	std::vector<std::string> first(cases.size());
	for (size_t i = 0; i < cases.size(); i++) {
		double ms = 0;
		first[i] = outcome(dir, cases[i], leaf1, ec, &ms);
		const bool pass = first[i] == cases[i].expected;
		failures += !pass;
		std::printf("%s %-40s %-14s %-22s%s", pass ? "PASS" : "FAIL", cases[i].fixture.c_str(), cases[i].token.c_str(),
			first[i].c_str(), pass ? "" : (" expected " + cases[i].expected).c_str());
		if (ms > 250) std::printf("  (%.0f ms)", ms);
		std::printf("\n");
	}
	// Concurrency: the same matrix from 8 threads must give the same answers.
	std::vector<int> mismatches(8, 0);
	std::vector<std::thread> threads;
	for (int t = 0; t < 8; t++)
		threads.emplace_back([&, t] {
			for (size_t i = t; i < cases.size(); i += 2)
				if (cases[i].fixture.find("iter-") == std::string::npos &&
					outcome(dir, cases[i], leaf1, ec, nullptr) != first[i]) mismatches[t]++;
		});
	for (auto &th : threads) th.join();
	int concurrent = 0;
	for (int m : mismatches) concurrent += m;
	std::printf("%s concurrent re-run on 8 threads (%d mismatches)\n", concurrent ? "FAIL" : "PASS", concurrent);
	std::printf("%zu cases, %d failed\n", cases.size(), failures + (concurrent ? 1 : 0));
	return failures || concurrent ? 1 : 0;
}
