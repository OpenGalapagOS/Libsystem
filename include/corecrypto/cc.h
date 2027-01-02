/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/*
 * The names CommonCrypto-600035's lib/CommonDigest.c calls of Apple's cryptography library, read
 * off that file and not off that library's own headers, which were not opened.
 */
#include <stddef.h>
#include <stdint.h>

#define CC_MIN(a, b) ((a) < (b) ? (a) : (b))
#define CC_MAX(a, b) ((a) > (b) ? (a) : (b))

#ifndef CCERR_OK
#define CCERR_OK 0
#endif
#ifndef CCERR_VALID_SIGNATURE
#define CCERR_VALID_SIGNATURE 0
#endif
#ifndef CCERR_INVALID_SIGNATURE
#define CCERR_INVALID_SIGNATURE -1
#endif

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
/* Constant-time byte comparison; returns 0 if equal, non-zero otherwise. */
int cc_cmp_safe(size_t num, const void *s1, const void *s2);
#ifdef __cplusplus
}
#endif
