/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/*
 * The names CommonCrypto-600035's lib/CommonDigest.c calls of Apple's cryptography library, read
 * off that file and not off that library's own headers, which were not opened.
 */
#include <stddef.h>
#include <stdint.h>

#define CC_MIN(a, b) ((a) < (b) ? (a) : (b))

/* Writes a word out big-endian, as CommonDigest.c lays a length and a hash into a block. */
#define CC_STORE32_BE(word, out) \
	do { \
		uint32_t cc_word = (uint32_t)(word); \
		uint8_t *cc_out = (uint8_t *)(out); \
		cc_out[0] = (uint8_t)(cc_word >> 24); \
		cc_out[1] = (uint8_t)(cc_word >> 16); \
		cc_out[2] = (uint8_t)(cc_word >> 8); \
		cc_out[3] = (uint8_t)cc_word; \
	} while (0)
#define CC_STORE64_BE(word, out) \
	do { \
		uint64_t cc_word = (uint64_t)(word); \
		uint8_t *cc_out = (uint8_t *)(out); \
		for (int cc_at = 0; cc_at < 8; cc_at++) \
			cc_out[cc_at] = (uint8_t)(cc_word >> (56 - 8 * cc_at)); \
	} while (0)

#ifdef __cplusplus
extern "C" {
#endif
/* Zeros memory that held a secret. The compiler may not leave it out. */
void cc_clear(size_t len, void *dst);
#ifdef __cplusplus
}
#endif
