/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/*
 * ChaCha20 and ChaCha20-Poly1305 (RFC 8439) interface called by CommonCrypto-600035's
 * lib/CommonCryptorChaCha20.c and lib/CommonCryptorChaCha20Poly1305.c.
 */
#include <corecrypto/ccmode.h>
#include <stddef.h>
#include <stdint.h>

#define CCCHACHA20_KEY_NBYTES 32
#define CCCHACHA20_NONCE_NBYTES 12
#define CCPOLY1305_TAG_NBYTES 16

struct ccchacha20poly1305_info {
	size_t size;
};

#ifdef __cplusplus
extern "C" {
#endif
int ccchacha20(const void *key, const void *nonce, uint32_t counter,
	size_t nbytes, const void *in, void *out);
const struct ccchacha20poly1305_info *ccchacha20poly1305_info(void);
int ccchacha20poly1305_encrypt_oneshot(const struct ccchacha20poly1305_info *info,
	const void *key, const void *nonce,
	size_t aad_nbytes, const void *aad,
	size_t ptext_nbytes, const void *ptext,
	void *ctext, void *tag);
int ccchacha20poly1305_decrypt_oneshot(const struct ccchacha20poly1305_info *info,
	const void *key, const void *nonce,
	size_t aad_nbytes, const void *aad,
	size_t ctext_nbytes, const void *ctext,
	void *ptext, const void *tag);
#ifdef __cplusplus
}
#endif
