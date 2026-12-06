#include "base64.h"
#include <string.h>

#define B0(a) (a & 0xFF)
#define B1(a) (a >> 8 & 0xFF)
#define B2(a) (a >> 16 & 0xFF)
#define B3(a) (a >> 24 & 0xFF)

// The loops below read and write one byte at a time: the earlier word-sized
// loads and stores were unaligned and ran past the input and the decode
// buffer. The arithmetic is unchanged; SHL is a left shift that stays
// defined for the -1 an invalid character yields, giving the same bits as
// before on two's-complement targets.
static inline int SHL(int v, int n) { return (int)((unsigned int)v << n); }

jbase64::jbase64()
{
}

jbase64::~jbase64()
{
	if (!m_array_encodes.empty()) {
		for (size_t i = 0; i < m_array_encodes.size(); i++) {
			delete[] m_array_encodes[i];
		}
		m_array_encodes.clear();
	}

	if (!m_array_decodes.empty()) {
		for (size_t i = 0; i < m_array_decodes.size(); i++) {
			delete[] m_array_decodes[i];
		}
		m_array_decodes.clear();
	}
}

char jbase64::get_b64_char(int index)
{
	static const char table[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	if (index >= 0 && index < 64) {
		return table[index];
	}
	return '=';
}

int jbase64::get_b64_index(char ch)
{
	int index = -1;
	if (ch >= 'A' && ch <= 'Z') {
		index = ch - 'A';
	} else if (ch >= 'a' && ch <= 'z') {
		index = ch - 'a' + 26;
	} else if (ch >= '0' && ch <= '9') {
		index = ch - '0' + 52;
	} else if (ch == '+') {
		index = 62;
	} else if (ch == '/') {
		index = 63;
	}
	return index;
}

const char* jbase64::encode(const char* src, int src_len)
{
	if (0 == src_len) {
		src_len = (int)strlen(src);
	}

	if (src_len <= 0) {
		return "";
	}

	char* enc = new char[src_len * 3 + 128];
	m_array_encodes.push_back(enc);

	int i = 0;
	char* p64 = enc;
	unsigned char* pcursor = (unsigned char*)src;
	for (i = 0; i < src_len - 3; i += 3) {
		unsigned long temp = (unsigned long)pcursor[0] | (unsigned long)pcursor[1] << 8 | (unsigned long)pcursor[2] << 16;
		p64[0] = get_b64_char((B0(temp) >> 2) & 0x3F);
		p64[1] = get_b64_char((B0(temp) << 6 >> 2 | B1(temp) >> 4) & 0x3F);
		p64[2] = get_b64_char((B1(temp) << 4 >> 2 | B2(temp) >> 6) & 0x3F);
		p64[3] = get_b64_char((B2(temp) << 2 >> 2) & 0x3F);
		p64 += 4;
		pcursor += 3;
	}

	if (i < src_len) {
		int rest = src_len - i;
		unsigned long temp = 0;
		for (int j = 0; j < rest; ++j) {
			*(((unsigned char*)&temp) + j) = *pcursor++;
		}
		p64[0] = get_b64_char((B0(temp) >> 2) & 0x3F);
		p64[1] = get_b64_char((B0(temp) << 6 >> 2 | B1(temp) >> 4) & 0x3F);
		p64[2] = rest > 1 ? get_b64_char((B1(temp) << 4 >> 2 | B2(temp) >> 6) & 0x3F) : '=';
		p64[3] = rest > 2 ? get_b64_char((B2(temp) << 2 >> 2) & 0x3F) : '=';
		p64 += 4;
	}
	*p64 = '\0';
	return enc;
}

const char* jbase64::encode(const string& input)
{
	return encode(input.data(), (int)input.size());
}

const char* jbase64::decode(const char* src, int src_len, int* pdecode_len)
{
	if (0 == src_len) {
		src_len = (int)strlen(src);
	}

	if (src_len <= 0) {
		return "";
	}

	// At most three bytes per group of four, three more for a partial last
	// group, and the terminator: src_len + 4 covers every length.
	char* dec = new char[src_len + 4];
	m_array_decodes.push_back(dec);

	int i = 0;
	char* pbuf = dec;
	unsigned char* psrc = (unsigned char*)src;
	for (i = 0; i < src_len - 4; i += 4) {
		int c0 = get_b64_index((char)psrc[0]), c1 = get_b64_index((char)psrc[1]);
		int c2 = get_b64_index((char)psrc[2]), c3 = get_b64_index((char)psrc[3]);
		pbuf[0] = (char)((SHL(c0, 2) | SHL(c1, 2) >> 6) & 0xFF);
		pbuf[1] = (char)((SHL(c1, 4) | SHL(c2, 2) >> 4) & 0xFF);
		pbuf[2] = (char)((SHL(c2, 6) | SHL(c3, 2) >> 2) & 0xFF);
		psrc += 4;
		pbuf += 3;
	}

	if (i < src_len) {
		int rest = src_len - i;
		unsigned long temp = 0;
		for (int j = 0; j < rest; ++j) {
			*(((unsigned char*)&temp) + j) = *psrc++;
		}

		int b0 = (SHL(get_b64_index((char)B0(temp)), 2) | SHL(get_b64_index((char)B1(temp)), 2) >> 6) & 0xFF;
		*pbuf++ = b0;

		if ('=' != B1(temp) && '=' != B2(temp)) {
			int b1 = (SHL(get_b64_index((char)B1(temp)), 4) | SHL(get_b64_index((char)B2(temp)), 2) >> 4) & 0xFF;
			*pbuf++ = b1;
		}

		if ('=' != B2(temp) && '=' != B3(temp)) {
			int b2 = (SHL(get_b64_index((char)B2(temp)), 6) | SHL(get_b64_index((char)B3(temp)), 2) >> 2) & 0xFF;
			*pbuf++ = b2;
		}
	}
	*pbuf = '\0';

	if (NULL != pdecode_len) {
		*pdecode_len = (int)(pbuf - dec);
	}

	return dec;
}

const char* jbase64::decode(const char* src, string& output)
{
	output.clear();
	int dec_len = 0;
	const char* p = decode(src, 0, &dec_len);
	output.append(p, dec_len);
	return output.data();
}
