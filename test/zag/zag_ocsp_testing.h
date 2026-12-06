// Test builds only (ZAG_OCSP_TESTING): use these PEM files as checkCert's
// Apple intermediate and anchor. Returns 0 on success.
int ZagOCSPTestUsePEM(const char *issuerPath, const char *anchorPath);
void ZagOCSPTestReset(void);
