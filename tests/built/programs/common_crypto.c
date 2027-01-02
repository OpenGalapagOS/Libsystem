// SPDX-License-Identifier: Apache-2.0
// What programs call of CommonCrypto, by its public headers alone. tests/sourced/common_*_test.py have more of it.
#include <bench.h>
#include <CommonCrypto/CommonCrypto.h>
#include <CommonCrypto/CommonRandom.h>
#include <string.h>

static int is(const void *bytes, size_t count, const char *wanted)
{
	char text[2 * 64 + 1] = "";

	for (size_t at = 0; at < count; at++) snprintf(text + 2 * at, 3, "%02x", ((const unsigned char *)bytes)[at]);
	return !strcmp(text, wanted);
}

int bench_main(void)
{
	unsigned char out[64], back[64], key[32], other[32];
	size_t count = 0;
	CC_SHA256_CTX state;
	CCCryptorRef cryptor = NULL;

	CC_SHA256("abc", 3, out);
	CHECK(is(out, 32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
	CC_SHA256_Init(&state);
	CC_SHA256_Update(&state, "a", 1);
	CC_SHA256_Update(&state, "bc", 2);
	CC_SHA256_Final(out, &state);
	CHECK(is(out, 32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
	CC_SHA512("abc", 3, out);
	CHECK(is(out, 16, "ddaf35a193617abacc417349ae204131"));

	// RFC 4231, the second.
	CCHmac(kCCHmacAlgSHA256, "Jefe", 4, "what do ya want for nothing?", 28, out);
	CHECK(is(out, 32, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));

	// RFC 6070, the second.
	CHECK(!CCKeyDerivationPBKDF(kCCPBKDF2, "password", 8, (const uint8_t *)"salt", 4, kCCPRFHmacAlgSHA1, 2, out, 20));
	CHECK(is(out, 20, "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"));

	// FIPS 197's key and text, without padding, and then a text of 20 bytes with it.
	for (int at = 0; at < 32; at++) key[at] = (unsigned char)at;
	for (int at = 0; at < 16; at++) back[at] = (unsigned char)(at * 0x11);
	CHECK(!CCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionECBMode, key, 32, NULL, back, 16, out, sizeof(out), &count));
	CHECK(count == 16 && is(out, 16, "8ea2b7ca516745bfeafc49904b496089"));
	CHECK(!CCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding, key, 16, key, "twenty bytes of text", 20, out,
	               sizeof(out), &count));
	CHECK(count == 32);
	CHECK(!CCCrypt(kCCDecrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding, key, 16, key, out, 32, back, sizeof(back), &count));
	CHECK(count == 20 && !memcmp(back, "twenty bytes of text", 20));
	CHECK(CCCrypt(kCCDecrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding, key, 5, key, out, 32, back, sizeof(back), &count)
	      == kCCKeySizeError);

	// A piece at a time.
	CHECK(!CCCryptorCreateWithMode(kCCEncrypt, kCCModeCTR, kCCAlgorithmAES, ccNoPadding, key, key, 16, NULL, 0, 0,
	                               kCCModeOptionCTR_BE, &cryptor));
	CHECK(!CCCryptorUpdate(cryptor, "twenty ", 7, out, sizeof(out), &count) && count == 7);
	CHECK(!CCCryptorUpdate(cryptor, "bytes of text", 13, out + 7, sizeof(out) - 7, &count) && count == 13);
	CHECK(!CCCryptorRelease(cryptor));
	CHECK(!CCCryptorCreateWithMode(kCCDecrypt, kCCModeCTR, kCCAlgorithmAES, ccNoPadding, key, key, 16, NULL, 0, 0,
	                               kCCModeOptionCTR_BE, &cryptor));
	CHECK(!CCCryptorUpdate(cryptor, out, 20, back, sizeof(back), &count) && count == 20);
	CHECK(!memcmp(back, "twenty bytes of text", 20));
	CHECK(!CCCryptorRelease(cryptor));

	CHECK(!CCRandomGenerateBytes(key, sizeof(key)) && !CCRandomGenerateBytes(other, sizeof(other)));
	CHECK(memcmp(key, other, sizeof(key)) != 0);
	return bench_wrong;
}
