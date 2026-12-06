#include "common.h"
#include "base64.h"
#include "openssl.h"
#include "zag_pkcs12.h"
#include <openssl/pem.h>
#include <openssl/cms.h>
#include <openssl/err.h>
#include <openssl/provider.h>
#include <openssl/pkcs12.h>
#include <openssl/conf.h>
#include <openssl/rsa.h>
#include <openssl/x509v3.h>

const char* ZSignAsset::s_szAppleDevCACert = ""
"-----BEGIN CERTIFICATE-----\n"
"MIIEIjCCAwqgAwIBAgIIAd68xDltoBAwDQYJKoZIhvcNAQEFBQAwYjELMAkGA1UE\n"
"BhMCVVMxEzARBgNVBAoTCkFwcGxlIEluYy4xJjAkBgNVBAsTHUFwcGxlIENlcnRp\n"
"ZmljYXRpb24gQXV0aG9yaXR5MRYwFAYDVQQDEw1BcHBsZSBSb290IENBMB4XDTEz\n"
"MDIwNzIxNDg0N1oXDTIzMDIwNzIxNDg0N1owgZYxCzAJBgNVBAYTAlVTMRMwEQYD\n"
"VQQKDApBcHBsZSBJbmMuMSwwKgYDVQQLDCNBcHBsZSBXb3JsZHdpZGUgRGV2ZWxv\n"
"cGVyIFJlbGF0aW9uczFEMEIGA1UEAww7QXBwbGUgV29ybGR3aWRlIERldmVsb3Bl\n"
"ciBSZWxhdGlvbnMgQ2VydGlmaWNhdGlvbiBBdXRob3JpdHkwggEiMA0GCSqGSIb3\n"
"DQEBAQUAA4IBDwAwggEKAoIBAQDKOFSmy1aqyCQ5SOmM7uxfuH8mkbw0U3rOfGOA\n"
"YXdkXqUHI7Y5/lAtFVZYcC1+xG7BSoU+L/DehBqhV8mvexj/avoVEkkVCBmsqtsq\n"
"Mu2WY2hSFT2Miuy/axiV4AOsAX2XBWfODoWVN2rtCbauZ81RZJ/GXNG8V25nNYB2\n"
"NqSHgW44j9grFU57Jdhav06DwY3Sk9UacbVgnJ0zTlX5ElgMhrgWDcHld0WNUEi6\n"
"Ky3klIXh6MSdxmilsKP8Z35wugJZS3dCkTm59c3hTO/AO0iMpuUhXf1qarunFjVg\n"
"0uat80YpyejDi+l5wGphZxWy8P3laLxiX27Pmd3vG2P+kmWrAgMBAAGjgaYwgaMw\n"
"HQYDVR0OBBYEFIgnFwmpthhgi+zruvZHWcVSVKO3MA8GA1UdEwEB/wQFMAMBAf8w\n"
"HwYDVR0jBBgwFoAUK9BpR5R2Cf70a40uQKb3R01/CF4wLgYDVR0fBCcwJTAjoCGg\n"
"H4YdaHR0cDovL2NybC5hcHBsZS5jb20vcm9vdC5jcmwwDgYDVR0PAQH/BAQDAgGG\n"
"MBAGCiqGSIb3Y2QGAgEEAgUAMA0GCSqGSIb3DQEBBQUAA4IBAQBPz+9Zviz1smwv\n"
"j+4ThzLoBTWobot9yWkMudkXvHcs1Gfi/ZptOllc34MBvbKuKmFysa/Nw0Uwj6OD\n"
"Dc4dR7Txk4qjdJukw5hyhzs+r0ULklS5MruQGFNrCk4QttkdUGwhgAqJTleMa1s8\n"
"Pab93vcNIx0LSiaHP7qRkkykGRIZbVf1eliHe2iK5IaMSuviSRSqpd1VAKmuu0sw\n"
"ruGgsbwpgOYJd+W+NKIByn/c4grmO7i77LpilfMFY0GCzQ87HUyVpNur+cmV6U/k\n"
"TecmmYHpvPm0KdIBembhLoz2IYrF+Hjhga6/05Cdqa3zr/04GpZnMBxRpVzscYqC\n"
"tGwPDBUf\n"
"-----END CERTIFICATE-----\n";

const char* ZSignAsset::s_szAppleDevCACertG3 = ""
"-----BEGIN CERTIFICATE-----\n"
"MIIEUTCCAzmgAwIBAgIQfK9pCiW3Of57m0R6wXjF7jANBgkqhkiG9w0BAQsFADBi\n"
"MQswCQYDVQQGEwJVUzETMBEGA1UEChMKQXBwbGUgSW5jLjEmMCQGA1UECxMdQXBw\n"
"bGUgQ2VydGlmaWNhdGlvbiBBdXRob3JpdHkxFjAUBgNVBAMTDUFwcGxlIFJvb3Qg\n"
"Q0EwHhcNMjAwMjE5MTgxMzQ3WhcNMzAwMjIwMDAwMDAwWjB1MUQwQgYDVQQDDDtB\n"
"cHBsZSBXb3JsZHdpZGUgRGV2ZWxvcGVyIFJlbGF0aW9ucyBDZXJ0aWZpY2F0aW9u\n"
"IEF1dGhvcml0eTELMAkGA1UECwwCRzMxEzARBgNVBAoMCkFwcGxlIEluYy4xCzAJ\n"
"BgNVBAYTAlVTMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA2PWJ/KhZ\n"
"C4fHTJEuLVaQ03gdpDDppUjvC0O/LYT7JF1FG+XrWTYSXFRknmxiLbTGl8rMPPbW\n"
"BpH85QKmHGq0edVny6zpPwcR4YS8Rx1mjjmi6LRJ7TrS4RBgeo6TjMrA2gzAg9Dj\n"
"+ZHWp4zIwXPirkbRYp2SqJBgN31ols2N4Pyb+ni743uvLRfdW/6AWSN1F7gSwe0b\n"
"5TTO/iK1nkmw5VW/j4SiPKi6xYaVFuQAyZ8D0MyzOhZ71gVcnetHrg21LYwOaU1A\n"
"0EtMOwSejSGxrC5DVDDOwYqGlJhL32oNP/77HK6XF8J4CjDgXx9UO0m3JQAaN4LS\n"
"VpelUkl8YDib7wIDAQABo4HvMIHsMBIGA1UdEwEB/wQIMAYBAf8CAQAwHwYDVR0j\n"
"BBgwFoAUK9BpR5R2Cf70a40uQKb3R01/CF4wRAYIKwYBBQUHAQEEODA2MDQGCCsG\n"
"AQUFBzABhihodHRwOi8vb2NzcC5hcHBsZS5jb20vb2NzcDAzLWFwcGxlcm9vdGNh\n"
"MC4GA1UdHwQnMCUwI6AhoB+GHWh0dHA6Ly9jcmwuYXBwbGUuY29tL3Jvb3QuY3Js\n"
"MB0GA1UdDgQWBBQJ/sAVkPmvZAqSErkmKGMMl+ynsjAOBgNVHQ8BAf8EBAMCAQYw\n"
"EAYKKoZIhvdjZAYCAQQCBQAwDQYJKoZIhvcNAQELBQADggEBAK1lE+j24IF3RAJH\n"
"Qr5fpTkg6mKp/cWQyXMT1Z6b0KoPjY3L7QHPbChAW8dVJEH4/M/BtSPp3Ozxb8qA\n"
"HXfCxGFJJWevD8o5Ja3T43rMMygNDi6hV0Bz+uZcrgZRKe3jhQxPYdwyFot30ETK\n"
"XXIDMUacrptAGvr04NM++i+MZp+XxFRZ79JI9AeZSWBZGcfdlNHAwWx/eCHvDOs7\n"
"bJmCS1JgOLU5gm3sUjFTvg+RTElJdI+mUcuER04ddSduvfnSXPN/wmwLCTbiZOTC\n"
"NwMUGdXqapSqqdv+9poIZ4vvK7iqF0mDr8/LvOnP6pVxsLRFoszlh6oKw0E6eVza\n"
"UDSdlTs=\n"
"-----END CERTIFICATE-----\n";

const char* ZSignAsset::s_szAppleRootCACert = ""
"-----BEGIN CERTIFICATE-----\n"
"MIIEuzCCA6OgAwIBAgIBAjANBgkqhkiG9w0BAQUFADBiMQswCQYDVQQGEwJVUzET\n"
"MBEGA1UEChMKQXBwbGUgSW5jLjEmMCQGA1UECxMdQXBwbGUgQ2VydGlmaWNhdGlv\n"
"biBBdXRob3JpdHkxFjAUBgNVBAMTDUFwcGxlIFJvb3QgQ0EwHhcNMDYwNDI1MjE0\n"
"MDM2WhcNMzUwMjA5MjE0MDM2WjBiMQswCQYDVQQGEwJVUzETMBEGA1UEChMKQXBw\n"
"bGUgSW5jLjEmMCQGA1UECxMdQXBwbGUgQ2VydGlmaWNhdGlvbiBBdXRob3JpdHkx\n"
"FjAUBgNVBAMTDUFwcGxlIFJvb3QgQ0EwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAw\n"
"ggEKAoIBAQDkkakJH5HbHkdQ6wXtXnmELes2oldMVeyLGYne+Uts9QerIjAC6Bg+\n"
"+FAJ039BqJj50cpmnCRrEdCju+QbKsMflZ56DKRHi1vUFjczy8QPTc4UadHJGXL1\n"
"XQ7Vf1+b8iUDulWPTV0N8WQ1IxVLFVkds5T39pyez1C6wVhQZ48ItCD3y6wsIG9w\n"
"tj8BMIy3Q88PnT3zK0koGsj+zrW5DtleHNbLPbU6rfQPDgCSC7EhFi501TwN22IW\n"
"q6NxkkdTVcGvL0Gz+PvjcM3mo0xFfh9Ma1CWQYnEdGILEINBhzOKgbEwWOxaBDKM\n"
"aLOPHd5lc/9nXmW8Sdh2nzMUZaF3lMktAgMBAAGjggF6MIIBdjAOBgNVHQ8BAf8E\n"
"BAMCAQYwDwYDVR0TAQH/BAUwAwEB/zAdBgNVHQ4EFgQUK9BpR5R2Cf70a40uQKb3\n"
"R01/CF4wHwYDVR0jBBgwFoAUK9BpR5R2Cf70a40uQKb3R01/CF4wggERBgNVHSAE\n"
"ggEIMIIBBDCCAQAGCSqGSIb3Y2QFATCB8jAqBggrBgEFBQcCARYeaHR0cHM6Ly93\n"
"d3cuYXBwbGUuY29tL2FwcGxlY2EvMIHDBggrBgEFBQcCAjCBthqBs1JlbGlhbmNl\n"
"IG9uIHRoaXMgY2VydGlmaWNhdGUgYnkgYW55IHBhcnR5IGFzc3VtZXMgYWNjZXB0\n"
"YW5jZSBvZiB0aGUgdGhlbiBhcHBsaWNhYmxlIHN0YW5kYXJkIHRlcm1zIGFuZCBj\n"
"b25kaXRpb25zIG9mIHVzZSwgY2VydGlmaWNhdGUgcG9saWN5IGFuZCBjZXJ0aWZp\n"
"Y2F0aW9uIHByYWN0aWNlIHN0YXRlbWVudHMuMA0GCSqGSIb3DQEBBQUAA4IBAQBc\n"
"NplMLXi37Yyb3PN3m/J20ncwT8EfhYOFG5k9RzfyqZtAjizUsZAS2L70c5vu0mQP\n"
"y3lPNNiiPvl4/2vIB+x9OYOLUyDTOMSxv5pPCmv/K/xZpwUJfBdAVhEedNO3iyM7\n"
"R6PVbyTi69G3cN8PReEnyvFteO3ntRcXqNx+IjXKJdXZD9Zr1KIkIxH3oayPc4Fg\n"
"xhtbCS+SsvhESPBgOJ4V9T0mZyCKM2r3DYLP3uujL/lTaltkwGMzd/c6ByxW69oP\n"
"IQ7aunMZT7XZNn/Bh1XZp5m5MkL72NVxnn6hUrcbvZNCJBIqxw8dtk2cXmPIS4AX\n"
"UKqK1drk/NAJBzewdXUh\n"
"-----END CERTIFICATE-----\n";

ZSignAsset::OpenSSLInit::OpenSSLInit()
{
#if OPENSSL_VERSION_NUMBER < 0x10100000L
	OpenSSL_add_all_algorithms();
	ERR_load_crypto_strings();
#endif
}

bool ZSignAsset::CMSError()
{
	ERR_print_errors_fp(stdout);
	return false;
}

void* ZSignAsset::GenerateASN1Type(const string& value, const char* szDigest)
{
	long errline = -1;
	char* genstr = NULL;
	BIO* ldapbio = BIO_new(BIO_s_mem());
	CONF* cnf = NCONF_new(NULL);

	if (cnf == NULL) {
		ZLog::Error(">>> NCONF_new failed\n");
		BIO_free(ldapbio);
	}
	string a = string("asn1=SEQUENCE:A\n[A]\nC=OBJECT:") + szDigest + "\nB=FORMAT:HEX,OCT:" + value + "\n";
	int code = BIO_puts(ldapbio, a.c_str());
	if (NCONF_load_bio(cnf, ldapbio, &errline) <= 0) {
		BIO_free(ldapbio);
		NCONF_free(cnf);
		ZLog::PrintV(">>> NCONF_load_bio failed %d\n", errline);
	}
	BIO_free(ldapbio);
	genstr = NCONF_get_string(cnf, "default", "asn1");

	if (genstr == NULL) {
		ZLog::Error(">>> NCONF_get_string failed\n");
		NCONF_free(cnf);
	}
	ASN1_TYPE* ret = ASN1_generate_nconf(genstr, cnf);
	NCONF_free(cnf);
	return ret;
}

bool ZSignAsset::GenerateCMS(void* pscert, void* pspkey, const string& strCDHashData, const string& strCDHashesPlist, const string& strCodeDirectorySlotSHA1, const string& strAltnateCodeDirectorySlot256, string& strCMSOutput)
{
	if (!pscert || !pspkey) {
		return CMSError();
	}

	X509* scert = (X509*)pscert;
	EVP_PKEY* spkey = (EVP_PKEY*)pspkey;

	// The chain was chosen when the identity was loaded, by verifying the
	// certificate's signature (not by the issuer's name).
	if (NULL == m_x509Intermediate) {
		ZLog::Error(">>> The signing certificate's issuer was not verified!\n");
		return false;
	}
	STACK_OF(X509)* otherCerts = sk_X509_new_null();
	if (!otherCerts || !sk_X509_push(otherCerts, X509_dup((X509*)m_x509Intermediate))) {
		return CMSError();
	}
	if (m_bAppleChain) {
		BIO* broot = BIO_new_mem_buf(s_szAppleRootCACert, (int)strlen(s_szAppleRootCACert));
		X509* root = broot ? PEM_read_bio_X509(broot, NULL, 0, NULL) : NULL;
		BIO_free(broot);
		if (!root || !sk_X509_push(otherCerts, root)) {
			return CMSError();
		}
	}

	BIO* in = BIO_new_mem_buf(strCDHashData.c_str(), (int)strCDHashData.size());
	if (!in) {
		return CMSError();
	}

	int nFlags = CMS_PARTIAL | CMS_DETACHED | CMS_NOSMIMECAP | CMS_BINARY;
	CMS_ContentInfo* cms = CMS_sign(NULL, NULL, otherCerts, NULL, nFlags);
	if (!cms) {
		return CMSError();
	}

	CMS_SignerInfo* si = CMS_add1_signer(cms, scert, spkey, EVP_sha256(), nFlags);
	//    CMS_add1_signer(cms, NULL, NULL, EVP_sha1(), nFlags);
	if (!si) {
		return CMSError();
	}

	// add plist
	ASN1_OBJECT* obj = OBJ_txt2obj("1.2.840.113635.100.9.1", 1);
	if (!obj) {
		return CMSError();
	}

	int addHashPlist = CMS_signed_add1_attr_by_OBJ(si, obj, 0x4, strCDHashesPlist.c_str(), (int)strCDHashesPlist.size());

	if (!addHashPlist) {
		return CMSError();
	}

	// add CDHashes: one (digest, hash) per CodeDirectory, as codesign writes
	// them. Listing only the SHA-256 one made macOS reject the signature
	// (-67061) when a SHA-1 CodeDirectory is present.
	auto hex = [](const string& data) {
		string out;
		char buf[16] = { 0 };
		for (size_t i = 0; i < data.size(); i++) {
			snprintf(buf, sizeof(buf), "%02X", (uint8_t)data[i]);
			out += buf;
		}
		return out;
	};
	string sha256 = hex(strAltnateCodeDirectorySlot256);

	ASN1_OBJECT* obj2 = OBJ_txt2obj("1.2.840.113635.100.9.2", 1);
	if (!obj2) {
		return CMSError();
	}

	X509_ATTRIBUTE* attr = X509_ATTRIBUTE_new();
	X509_ATTRIBUTE_set1_object(attr, obj2);

	if (!strCodeDirectorySlotSHA1.empty()) {
		ASN1_TYPE* type_1 = (ASN1_TYPE*)GenerateASN1Type(hex(strCodeDirectorySlotSHA1), "sha1");
		X509_ATTRIBUTE_set1_data(attr, V_ASN1_SEQUENCE,
			type_1->value.asn1_string->data, type_1->value.asn1_string->length);
	}
	ASN1_TYPE* type_256 = (ASN1_TYPE*)GenerateASN1Type(sha256, "sha256");
	X509_ATTRIBUTE_set1_data(attr, V_ASN1_SEQUENCE,
		type_256->value.asn1_string->data, type_256->value.asn1_string->length);
	int addHashSHA = CMS_signed_add1_attr(si, attr);
	if (!addHashSHA) {
		return CMSError();
	}

	if (!CMS_final(cms, in, NULL, nFlags)) {
		return CMSError();
	}

	BIO* out = BIO_new(BIO_s_mem());
	if (!out) {
		return CMSError();
	}

	//PEM_write_bio_CMS(out, cms);
	if (!i2d_CMS_bio(out, cms)) {
		return CMSError();
	}

	BUF_MEM* bptr = NULL;
	BIO_get_mem_ptr(out, &bptr);
	if (!bptr) {
		return CMSError();
	}

	strCMSOutput.clear();
	strCMSOutput.append(bptr->data, bptr->length);
	ASN1_TYPE_free(type_256);
	return (!strCMSOutput.empty());
}

bool ZSignAsset::GetCMSContent(const string& strCMSDataInput, string& strContentOutput)
{
	if (strCMSDataInput.empty()) {
		return false;
	}

	BIO* in = BIO_new(BIO_s_mem());
	OPENSSL_assert((size_t)BIO_write(in, strCMSDataInput.data(), (int)strCMSDataInput.size()) == strCMSDataInput.size());
	CMS_ContentInfo* cms = d2i_CMS_bio(in, NULL);
	if (!cms) {
		return CMSError();
	}

	ASN1_OCTET_STRING** pos = CMS_get0_content(cms);
	if (!pos) {
		return CMSError();
	}

	if (!(*pos)) {
		return CMSError();
	}

	strContentOutput.clear();
	strContentOutput.append((const char*)(*pos)->data, (*pos)->length);
	return (!strContentOutput.empty());
}

bool ZSignAsset::GetCertSubjectCN(void* pcert, string& strSubjectCN)
{
	if (!pcert) {
		return CMSError();
	}

	X509* cert = (X509*)pcert;

	X509_NAME* name = X509_get_subject_name(cert);

	int common_name_loc = X509_NAME_get_index_by_NID(name, NID_commonName, -1);
	if (common_name_loc < 0) {
		return CMSError();
	}

	X509_NAME_ENTRY* common_name_entry = X509_NAME_get_entry(name, common_name_loc);
	if (common_name_entry == NULL) {
		return CMSError();
	}

	ASN1_STRING* common_name_asn1 = X509_NAME_ENTRY_get_data(common_name_entry);
	if (common_name_asn1 == NULL) {
		return CMSError();
	}

	strSubjectCN.clear();
	strSubjectCN.append((const char*)common_name_asn1->data, common_name_asn1->length);
	return (!strSubjectCN.empty());
}

bool ZSignAsset::GetCertSubjectCN(const string& strCertData, string& strSubjectCN)
{
	if (strCertData.empty()) {
		return false;
	}

	BIO* bcert = BIO_new_mem_buf(strCertData.c_str(), (int)strCertData.size());
	if (!bcert) {
		return CMSError();
	}

	X509* cert = PEM_read_bio_X509(bcert, NULL, 0, NULL);
	if (!cert) {
		return CMSError();
	}

	return GetCertSubjectCN(cert, strSubjectCN);
}

void ZSignAsset::ParseCertSubject(const string& strSubject, jvalue& jvSubject)
{
	vector<string> arrNodes;
	ZUtil::StringSplit(strSubject, "/", arrNodes);
	for (size_t i = 0; i < arrNodes.size(); i++) {
		vector<string> arrLines;
		ZUtil::StringSplit(arrNodes[i], "=", arrLines);
		if (2 == arrLines.size()) {
			jvSubject[arrLines[0]] = arrLines[1];
		}
	}
}

string ZSignAsset::ASN1_TIMEtoString(const void* time)
{
	BIO* out = BIO_new(BIO_s_mem());
	if (!out) {
		CMSError();
		return "";
	}

	ASN1_TIME_print(out, (const ASN1_TIME*)time);
	BUF_MEM* bptr = NULL;
	BIO_get_mem_ptr(out, &bptr);
	if (!bptr) {
		CMSError();
		return "";
	}
	string strTime;
	strTime.append(bptr->data, bptr->length);
	return strTime;
}

bool ZSignAsset::GetCertInfo(void* pcert, jvalue & jvCertInfo)
{
	if (!pcert) {
		return CMSError();
	}

	X509* cert = (X509*)pcert;

	jvCertInfo["Version"] = (int)X509_get_version(cert);

	ASN1_INTEGER* asn1_i = X509_get_serialNumber(cert);
	if (asn1_i) {
		BIGNUM* bignum = ASN1_INTEGER_to_BN(asn1_i, NULL);
		if (bignum) {
			jvCertInfo["SerialNumber"] = BN_bn2hex(bignum);
		}
	}

	jvCertInfo["SignatureAlgorithm"] = OBJ_nid2ln(X509_get_signature_nid(cert));

	EVP_PKEY* pubkey = X509_get_pubkey(cert);
	int type = EVP_PKEY_id(pubkey);
	jvCertInfo["PublicKey"]["Algorithm"] = OBJ_nid2ln(type);

#if OPENSSL_VERSION_NUMBER < 0x10100000L
	jvCertInfo["Validity"]["NotBefore"] = ASN1_TIMEtoString(X509_get_notBefore(cert));
	jvCertInfo["Validity"]["NotAfter"] = ASN1_TIMEtoString(X509_get_notAfter(cert));
#else
	jvCertInfo["Validity"]["NotBefore"] = ASN1_TIMEtoString(X509_get0_notBefore(cert));
	jvCertInfo["Validity"]["NotAfter"] = ASN1_TIMEtoString(X509_get0_notAfter(cert));
#endif

	string strIssuer = X509_NAME_oneline(X509_get_issuer_name(cert), NULL, 0);
	string strSubject = X509_NAME_oneline(X509_get_subject_name(cert), NULL, 0);

	ParseCertSubject(strIssuer, jvCertInfo["Issuer"]);
	ParseCertSubject(strSubject, jvCertInfo["Subject"]);

	return (!strIssuer.empty() && !strSubject.empty());
}

bool ZSignAsset::GetCMSInfo(uint8_t * pCMSData, uint32_t uCMSLength, jvalue & jvOutput)
{
	BIO* in = BIO_new(BIO_s_mem());
	OPENSSL_assert((size_t)BIO_write(in, pCMSData, uCMSLength) == uCMSLength);
	CMS_ContentInfo* cms = d2i_CMS_bio(in, NULL);
	if (!cms) {
		return CMSError();
	}

	int detached = CMS_is_detached(cms);
	jvOutput["detached"] = detached;

	const ASN1_OBJECT* obj = CMS_get0_type(cms);
	const char* sn = OBJ_nid2ln(OBJ_obj2nid(obj));
	jvOutput["contentType"] = sn;

	ASN1_OCTET_STRING** pos = CMS_get0_content(cms);
	if (pos) {
		if ((*pos)) {
			jbase64 b64;
			jvOutput["content"] = b64.encode((const char*)(*pos)->data, (*pos)->length);
		}
	}

	STACK_OF(X509)* certs = CMS_get1_certs(cms);
	for (int i = 0; i < sk_X509_num(certs); i++) {
		jvalue jvCertInfo;
		if (GetCertInfo(sk_X509_value(certs, i), jvCertInfo)) {
			jvOutput["certs"].push_back(jvCertInfo);
		}
	}

	STACK_OF(CMS_SignerInfo)* sis = CMS_get0_SignerInfos(cms);
	for (int i = 0; i < sk_CMS_SignerInfo_num(sis); i++) {
		CMS_SignerInfo* si = sk_CMS_SignerInfo_value(sis, i);
		//int CMS_SignerInfo_get0_signer_id(CMS_SignerInfo *si, ASN1_OCTET_STRING **keyid, X509_NAME **issuer, ASN1_INTEGER **sno);

		int nSignedAttsCount = CMS_signed_get_attr_count(si);
		for (int j = 0; j < nSignedAttsCount; j++) {
			X509_ATTRIBUTE* attr = CMS_signed_get_attr(si, j);
			if (!attr) {
				continue;
			}
			int nCount = X509_ATTRIBUTE_count(attr);
			if (nCount <= 0) {
				continue;
			}

			ASN1_OBJECT* obj = X509_ATTRIBUTE_get0_object(attr);
			if (!obj) {
				continue;
			}

			char txtobj[128] = { 0 };
			OBJ_obj2txt(txtobj, 128, obj, 1);

			if (0 == strcmp("1.2.840.113549.1.9.3", txtobj)) { //V_ASN1_OBJECT
				ASN1_TYPE* av = X509_ATTRIBUTE_get0_type(attr, 0);
				if (NULL != av) {
					jvOutput["attrs"]["ContentType"]["obj"] = txtobj;
					jvOutput["attrs"]["ContentType"]["data"] = OBJ_nid2ln(OBJ_obj2nid(av->value.object));
				}
			} else if (0 == strcmp("1.2.840.113549.1.9.4", txtobj)) { //V_ASN1_OCTET_STRING
				ASN1_TYPE* av = X509_ATTRIBUTE_get0_type(attr, 0);
				if (NULL != av) {
					string strSHASum;
					char buf[16] = { 0 };
					for (int m = 0; m < av->value.octet_string->length; m++) {
						snprintf(buf, sizeof(buf), "%02x", (uint8_t)av->value.octet_string->data[m]);
						strSHASum += buf;
					}
					jvOutput["attrs"]["MessageDigest"]["obj"] = txtobj;
					jvOutput["attrs"]["MessageDigest"]["data"] = strSHASum;
				}
			} else if (0 == strcmp("1.2.840.113549.1.9.5", txtobj)) { //V_ASN1_UTCTIME
				ASN1_TYPE* av = X509_ATTRIBUTE_get0_type(attr, 0);
				if (NULL != av) {
					BIO* mem = BIO_new(BIO_s_mem());
					ASN1_UTCTIME_print(mem, av->value.utctime);
					BUF_MEM* bptr = NULL;
					BIO_get_mem_ptr(mem, &bptr);
					BIO_set_close(mem, BIO_NOCLOSE);
					string strTime;
					strTime.append(bptr->data, bptr->length);
					BIO_free_all(mem);

					jvOutput["attrs"]["SigningTime"]["obj"] = txtobj;
					jvOutput["attrs"]["SigningTime"]["data"] = strTime;
				}
			} else if (0 == strcmp("1.2.840.113635.100.9.2", txtobj)) { //V_ASN1_SEQUENCE
				jvOutput["attrs"]["CDHashes2"]["obj"] = txtobj;
				for (int m = 0; m < nCount; m++) {
					ASN1_TYPE* av = X509_ATTRIBUTE_get0_type(attr, m);
					if (NULL != av) {
						ASN1_STRING* s = av->value.sequence;

						BIO* mem = BIO_new(BIO_s_mem());

						ASN1_parse_dump(mem, s->data, s->length, 2, 0);
						BUF_MEM* bptr = NULL;
						BIO_get_mem_ptr(mem, &bptr);
						BIO_set_close(mem, BIO_NOCLOSE);
						string strData;
						strData.append(bptr->data, bptr->length);
						BIO_free_all(mem);

						string strSHASum;
						size_t pos1 = strData.find("[HEX DUMP]:");
						if (string::npos != pos1) {
							size_t pos2 = strData.find("\n", pos1);
							if (string::npos != pos2) {
								strSHASum = strData.substr(pos1 + 11, pos2 - pos1 - 11);
							}
						}
						transform(strSHASum.begin(), strSHASum.end(), strSHASum.begin(), ::tolower);
						jvOutput["attrs"]["CDHashes2"]["data"].push_back(strSHASum);
					}
				}
			} else if (0 == strcmp("1.2.840.113635.100.9.1", txtobj)) { //V_ASN1_OCTET_STRING
				ASN1_TYPE* av = X509_ATTRIBUTE_get0_type(attr, 0);
				if (NULL != av) {
					string strPList;
					strPList.append((const char*)av->value.octet_string->data, av->value.octet_string->length);
					jvOutput["attrs"]["CDHashes"]["obj"] = txtobj;
					jvOutput["attrs"]["CDHashes"]["data"] = strPList;
				}
			} else {
				ASN1_TYPE* av = X509_ATTRIBUTE_get0_type(attr, 0);
				if (NULL != av) {
					jvalue jvAttr;
					jvAttr["obj"] = txtobj;
					jvAttr["name"] = OBJ_nid2ln(OBJ_obj2nid(obj));
					jvAttr["type"] = av->type;
					jvAttr["count"] = nCount;
					jvOutput["attrs"]["unknown"].push_back(jvAttr);
				}
			}
		}
	}

	return true;
}

ZSignAsset::ZSignAsset()
{
	m_evpPKey = NULL;
	m_x509Cert = NULL;
	m_x509Intermediate = NULL;
	m_bAppleChain = false;
	m_bStrict = false;
	m_bAdhoc = false;
	m_bSingleBinary = false;
	m_bSHA256Only = false;
}

bool ZSignAsset::Init(
	const string& strCertFile,
	const string& strPKeyFile, 
	const string& strProvFile, 
	const string& strEntitleFile, 
	const string& strPassword,
	bool bAdhoc,
	bool bSHA256Only,
	bool bSingleBinary)
{
	m_bAdhoc = bAdhoc;
	m_bSHA256Only = bSHA256Only;
	m_bSingleBinary = bSingleBinary;

	if (m_bAdhoc) {
		if (!strEntitleFile.empty()) {
			if (!ZFile::ReadFile(strEntitleFile.c_str(), m_strEntitleData)) {
				ZLog::Error(">>> Can't read entitlements file!\n");
				return false;
			}
		}
		return true;
	}

	ZFile::ReadFile(strProvFile.c_str(), m_strProvData);
	ZFile::ReadFile(strEntitleFile.c_str(), m_strEntitleData);
	if (m_strProvData.empty()) {
		ZLog::Error(">>> Can't find provision file!\n");
		return false;
	}

	jvalue jvProv;
	string strProvContent;
	if (GetCMSContent(m_strProvData, strProvContent)) {
		if (jvProv.read_plist(strProvContent)) {
			m_strTeamId = jvProv["TeamIdentifier"][0].as_cstr();
			if (m_strEntitleData.empty()) {
				jvProv["Entitlements"].style_write_plist(m_strEntitleData);
			}
		}
	}

	if (m_strTeamId.empty()) {
		ZLog::Error(">>> Can't find TeamId!\n");
		return false;
	}

	X509* x509Cert = NULL;
	EVP_PKEY* evpPKey = NULL;
	string strKeyData;
	if (ZFile::ReadFile(strPKeyFile.c_str(), strKeyData)) {
		LoadPrivateKey(strKeyData, strPassword, (void**)&evpPKey, (void**)&x509Cert);
	}

	if (NULL == evpPKey) {
		ZLog::Error(">>> Can't load p12 or private key file. Please input the correct file and password!\n");
		return false;
	}

	if (NULL == x509Cert && !strCertFile.empty()) {
		BIO* bioCert = BIO_new_file(strCertFile.c_str(), "r");
		if (NULL != bioCert) {
			x509Cert = PEM_read_bio_X509(bioCert, NULL, 0, NULL);
			if (NULL == x509Cert) {
				BIO_reset(bioCert);
				x509Cert = d2i_X509_bio(bioCert, NULL);
			}
			BIO_free(bioCert);
		}
	}

	if (NULL != x509Cert) {
		if (!X509_check_private_key(x509Cert, evpPKey)) {
			X509_free(x509Cert);
			x509Cert = NULL;
		}
	}

	if (NULL == x509Cert) {
		for (size_t i = 0; i < jvProv["DeveloperCertificates"].size(); i++) {
			string strCertData = jvProv["DeveloperCertificates"][i].as_data();
			BIO* bioCert = BIO_new_mem_buf(strCertData.c_str(), (int)strCertData.size());
			if (NULL != bioCert) {
				x509Cert = d2i_X509_bio(bioCert, NULL);
				if (NULL != x509Cert) {
					if (X509_check_private_key(x509Cert, evpPKey)) {
						break;
					}
					X509_free(x509Cert);
					x509Cert = NULL;
				}
				BIO_free(bioCert);
			}
		}
	}

	if (NULL == x509Cert) {
		ZLog::Error(">>> Can't find paired certificate and private key!\n");
		return false;
	}

	if (!GetCertSubjectCN(x509Cert, m_strSubjectCN)) {
		ZLog::Error(">>> Can't find paired certificate subject common name!\n");
		return false;
	}

	m_evpPKey = evpPKey;
	m_x509Cert = x509Cert;

	// Without a verified Apple chain no signature can be made. That is
	// reported by the signing entry point (zsign), not here, so callers that
	// only inspect a certificate (checkCert) behave as before.
	if (!SelectChain(m_strChainError)) {
		ZLog::ErrorV(">>> %s\n", m_strChainError.c_str());
	}
	return true;
}

bool ZSignAsset::LoadPrivateKey(const string& strKeyData, const string& strPassword, void** ppKey, void** ppCert)
{
	// Both providers first, whichever certificate operation runs first.
	zag::ensureOpenSSLProviders();
	EVP_PKEY* evpPKey = NULL;
	X509* x509Cert = NULL;
	BIO* bioPKey = BIO_new_mem_buf(strKeyData.data(), (int)strKeyData.size());
	if (NULL != bioPKey) {
		evpPKey = PEM_read_bio_PrivateKey(bioPKey, NULL, NULL, (void*)strPassword.c_str());
		if (NULL == evpPKey) {
			BIO_reset(bioPKey);
			evpPKey = d2i_PrivateKey_bio(bioPKey, NULL);
			if (NULL == evpPKey) {
				BIO_reset(bioPKey);
				PKCS12* p12 = d2i_PKCS12_bio(bioPKey, NULL);
				if (NULL != p12) {
					if (0 == PKCS12_parse(p12, strPassword.c_str(), &evpPKey, &x509Cert, NULL)) {
						CMSError();
					}
					PKCS12_free(p12);
				} else {
					CMSError();
				}
			}
		}
		BIO_free(bioPKey);
	}
	*ppKey = evpPKey;
	*ppCert = x509Cert;
	return NULL != evpPKey;
}

// Picks the intermediate that actually signed the certificate: its name and
// key identifiers must match and its key must verify the certificate's
// signature. A certificate merely naming an Apple intermediate as issuer is
// refused. Strict mode also requires the certificate to be valid now and,
// when it limits its use, to allow code signing.
bool ZSignAsset::SelectChain(string& strError)
{
	X509* cert = (X509*)m_x509Cert;
	if (NULL == cert) {
		strError = "No signing certificate.";
		return false;
	}

	vector<std::pair<X509*, bool>> candidates;
	for (const char* pem : { s_szAppleDevCACertG3, s_szAppleDevCACert }) {
		BIO* bio = BIO_new_mem_buf(pem, (int)strlen(pem));
		X509* c = bio ? PEM_read_bio_X509(bio, NULL, 0, NULL) : NULL;
		BIO_free(bio);
		if (c) {
			candidates.push_back(std::make_pair(c, true));
		}
	}
	for (const string& der : m_arrExtraIntermediates) {
		const unsigned char* p = (const unsigned char*)der.data();
		X509* c = d2i_X509(NULL, &p, (long)der.size());
		if (c) {
			candidates.push_back(std::make_pair(c, false));
		}
	}

	X509* chosen = NULL;
	bool bApple = false;
	for (auto& candidate : candidates) {
		if (NULL == chosen && X509_V_OK == X509_check_issued(candidate.first, cert)) {
			EVP_PKEY* pub = X509_get0_pubkey(candidate.first);
			if (pub && 1 == X509_verify(cert, pub)) {
				chosen = candidate.first;
				bApple = candidate.second;
				continue;
			}
		}
		X509_free(candidate.first);
	}
	ERR_clear_error();

	if (NULL == chosen) {
		strError = "The signing certificate is not issued by a supported Apple Worldwide Developer Relations intermediate.";
		return false;
	}

	if (m_bStrict) {
		if (X509_cmp_current_time(X509_get0_notBefore(cert)) >= 0) {
			X509_free(chosen);
			strError = "The signing certificate is not valid yet.";
			return false;
		}
		if (X509_cmp_current_time(X509_get0_notAfter(cert)) <= 0) {
			X509_free(chosen);
			strError = "The signing certificate has expired.";
			return false;
		}
		// The issuer must be a certificate authority, valid now.
		if (X509_check_ca(chosen) < 1) {
			X509_free(chosen);
			strError = "The signing certificate's issuer is not a certificate authority.";
			return false;
		}
		if (X509_cmp_current_time(X509_get0_notBefore(chosen)) >= 0 || X509_cmp_current_time(X509_get0_notAfter(chosen)) <= 0) {
			X509_free(chosen);
			strError = "The signing certificate's issuer is not valid now.";
			return false;
		}
		if ((X509_get_extension_flags(cert) & EXFLAG_XKUSAGE) && !(X509_get_extended_key_usage(cert) & XKU_CODE_SIGN)) {
			X509_free(chosen);
			strError = "The signing certificate does not allow code signing.";
			return false;
		}
	}

	if (m_x509Intermediate) {
		X509_free((X509*)m_x509Intermediate);
	}
	m_x509Intermediate = chosen;
	m_bAppleChain = bApple;
	return true;
}

// A key whose private operation is the caller's signer: OpenSSL only sees
// the public key (from the certificate) and asks the signer for each RSA
// PKCS #1 v1.5 signature, so the private key never enters this process's
// OpenSSL state.
static int s_nZagSignerIndex = -1;

static int ZagSignerPrivEnc(int flen, const unsigned char* from, unsigned char* to, RSA* rsa, int padding)
{
	ZagRawSigner* signer = (ZagRawSigner*)RSA_get_ex_data(rsa, s_nZagSignerIndex);
	if (NULL == signer || RSA_PKCS1_PADDING != padding) {
		return -1;
	}
	string strSignature;
	if (!(*signer)(string((const char*)from, flen), strSignature) || strSignature.size() != (size_t)RSA_size(rsa)) {
		return -1;
	}
	memcpy(to, strSignature.data(), strSignature.size());
	return (int)strSignature.size();
}

static int ZagSignerPrivDec(int, const unsigned char*, unsigned char*, RSA*, int)
{
	return -1;
}

static EVP_PKEY* ZagMakeSignerKey(X509* cert, ZagRawSigner* signer)
{
	static RSA_METHOD* s_pMethod = NULL;
	if (NULL == s_pMethod) {
		s_nZagSignerIndex = RSA_get_ex_new_index(0, NULL, NULL, NULL, NULL);
		s_pMethod = RSA_meth_dup(RSA_PKCS1_OpenSSL());
		RSA_meth_set1_name(s_pMethod, "zag-raw-signer");
		RSA_meth_set_priv_enc(s_pMethod, ZagSignerPrivEnc);
		RSA_meth_set_priv_dec(s_pMethod, ZagSignerPrivDec);
	}
	EVP_PKEY* pub = X509_get0_pubkey(cert);
	const RSA* pubRSA = pub ? EVP_PKEY_get0_RSA(pub) : NULL;
	if (NULL == pubRSA) {
		return NULL;
	}
	const BIGNUM* n = NULL;
	const BIGNUM* e = NULL;
	RSA_get0_key(pubRSA, &n, &e, NULL);
	RSA* rsa = RSA_new();
	EVP_PKEY* key = EVP_PKEY_new();
	if (!rsa || !key || !RSA_set_method(rsa, s_pMethod) || !RSA_set0_key(rsa, BN_dup(n), BN_dup(e), NULL)
		|| !RSA_set_ex_data(rsa, s_nZagSignerIndex, signer) || !EVP_PKEY_assign_RSA(key, rsa)) {
		RSA_free(rsa);
		EVP_PKEY_free(key);
		return NULL;
	}
	return key;
}

static bool ZagProfileContains(const jvalue& jvProv, X509* cert)
{
	unsigned char* der = NULL;
	int len = i2d_X509(cert, &der);
	if (len <= 0) {
		return false;
	}
	string strCert((const char*)der, len);
	OPENSSL_free(der);
	for (size_t i = 0; i < jvProv["DeveloperCertificates"].size(); i++) {
		if (jvProv["DeveloperCertificates"][i].as_data() == strCert) {
			return true;
		}
	}
	return false;
}

static bool ZagReadProfile(const string& strProvData, jvalue& jvProv, string& strTeamId, string& strError)
{
	string strContent;
	if (!ZSignAsset::GetCMSContent(strProvData, strContent) || !jvProv.read_plist(strContent) || !jvProv.is_object()) {
		strError = "The provisioning profile cannot be read.";
		return false;
	}
	strTeamId = jvProv["TeamIdentifier"][0].as_cstr();
	if (strTeamId.empty()) {
		strError = "The provisioning profile has no team.";
		return false;
	}
	return true;
}

bool ZSignAsset::InitStrict(const string& strCertDER,
							const string& strKeyData,
							const string& strKeyPassword,
							ZagRawSigner signer,
							const string& strProvData,
							const string& strEntitleData,
							const vector<string>& arrExtraIntermediatesDER,
							string& strError)
{
	m_bStrict = true;
	m_bSHA256Only = false;
	m_arrExtraIntermediates = arrExtraIntermediatesDER;
	m_strProvData = strProvData;
	m_strEntitleData = strEntitleData;

	jvalue jvProv;
	if (!ZagReadProfile(m_strProvData, jvProv, m_strTeamId, strError)) {
		return false;
	}
	if (m_strEntitleData.empty()) {
		strError = "No entitlements were given.";
		return false;
	}

	X509* cert = NULL;
	if (!strCertDER.empty()) {
		const unsigned char* p = (const unsigned char*)strCertDER.data();
		cert = d2i_X509(NULL, &p, (long)strCertDER.size());
		if (NULL == cert) {
			strError = "The signing certificate cannot be read.";
			return false;
		}
	}

	EVP_PKEY* key = NULL;
	if (signer) {
		if (NULL == cert) {
			strError = "A signer needs its certificate.";
			return false;
		}
		m_pSigner = std::make_shared<ZagRawSigner>(signer);
		key = ZagMakeSignerKey(cert, m_pSigner.get());
	} else {
		X509* bundled = NULL;
		LoadPrivateKey(strKeyData, strKeyPassword, (void**)&key, (void**)&bundled);
		if (NULL == cert) {
			cert = bundled;
		} else if (bundled) {
			X509_free(bundled);
		}
		if (key && NULL == cert) {
			// The certificate from the profile that matches the key.
			for (size_t i = 0; i < jvProv["DeveloperCertificates"].size() && NULL == cert; i++) {
				string strData = jvProv["DeveloperCertificates"][i].as_data();
				const unsigned char* p = (const unsigned char*)strData.data();
				X509* candidate = d2i_X509(NULL, &p, (long)strData.size());
				if (candidate && X509_check_private_key(candidate, key)) {
					cert = candidate;
				} else if (candidate) {
					X509_free(candidate);
				}
			}
		}
	}
	ERR_clear_error();
	if (NULL == key) {
		strError = "The signing key cannot be read.";
		return false;
	}
	if (NULL == cert || !X509_check_private_key(cert, key)) {
		strError = "The signing certificate is not for this key.";
		return false;
	}
	m_evpPKey = key;
	m_x509Cert = cert;

	if (!SelectChain(strError)) {
		return false;
	}
	if (!ZagProfileContains(jvProv, cert)) {
		strError = "The provisioning profile does not include the signing certificate.";
		return false;
	}
	if (!GetCertSubjectCN(cert, m_strSubjectCN)) {
		strError = "The signing certificate has no common name.";
		return false;
	}
	return true;
}

bool ZSignAsset::InitComponent(const ZSignAsset& identity, const string& strProvData, const string& strEntitleData, string& strError)
{
	m_bStrict = true;
	m_bSHA256Only = identity.m_bSHA256Only;
	m_strProvData = strProvData;
	m_strEntitleData = strEntitleData;
	jvalue jvProv;
	if (!ZagReadProfile(m_strProvData, jvProv, m_strTeamId, strError)) {
		return false;
	}
	if (m_strEntitleData.empty()) {
		strError = "No entitlements were given.";
		return false;
	}
	if (m_strTeamId != identity.m_strTeamId) {
		strError = "The provisioning profile is for another team.";
		return false;
	}
	if (!ZagProfileContains(jvProv, (X509*)identity.m_x509Cert)) {
		strError = "The provisioning profile does not include the signing certificate.";
		return false;
	}
	// Shared, not owned: the identity outlives its components.
	m_evpPKey = identity.m_evpPKey;
	m_x509Cert = identity.m_x509Cert;
	m_x509Intermediate = X509_dup((X509*)identity.m_x509Intermediate);
	m_bAppleChain = identity.m_bAppleChain;
	m_strSubjectCN = identity.m_strSubjectCN;
	return true;
}

bool ZSignAsset::GenerateCMS(const string& strCDHashData, const string& strCDHashesPlist, const string& strCodeDirectorySlotSHA1, const string& strAltnateCodeDirectorySlot256, string& strCMSOutput)
{
	return GenerateCMS((X509*)m_x509Cert, (EVP_PKEY*)m_evpPKey, strCDHashData, strCDHashesPlist, strCodeDirectorySlotSHA1, strAltnateCodeDirectorySlot256, strCMSOutput);
}
