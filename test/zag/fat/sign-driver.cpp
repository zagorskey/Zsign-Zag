// Signs one Mach-O file in place with Zsign's own ZMachO, the code path Zsign
// uses for every nested library: ad hoc, or with a certificate through the
// strict identity (a test CA supplied as the extra intermediate).
//   sign-driver FILE [CERT.der KEY.pem PROFILE ENTITLEMENTS CA.der]
#include <cstdint>
#include <string>
#include <vector>
#include <set>
using namespace std;
#include "macho.h"
#include "openssl.h"
#include "common/fs.h"
#include <cstdio>
static string slurp(const char* path) { string s; ZFile::ReadFile(path, s); return s; }
int main(int argc, char** argv) {
	if (argc != 2 && argc != 7) { fprintf(stderr, "usage: sign-driver FILE [CERT KEY PROFILE ENTITLEMENTS CA]\n"); return 2; }
	ZSignAsset asset;
	if (argc == 2) {
		if (!asset.Init("", "", "", "", "", true, false, true)) { fprintf(stderr, "asset init failed\n"); return 1; }
	} else {
		string error;
		vector<string> intermediates = { slurp(argv[6]) };
		if (!asset.InitStrict(slurp(argv[2]), slurp(argv[3]), "", nullptr, slurp(argv[4]), slurp(argv[5]), intermediates, error)) {
			fprintf(stderr, "identity: %s\n", error.c_str()); return 1;
		}
	}
	ZMachO macho;
	if (!macho.Init(argv[1])) { fprintf(stderr, "not a Mach-O\n"); return 1; }
	return macho.Sign(&asset, true, "", "", "", "") ? 0 : 1;
}
