/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/*
 * RFC 3394 AES Key Wrap interface called by CommonCrypto-600035's lib/CommonSymmetricKeywrap.c.
 */
#include <corecrypto/ccmode.h>
#include <stddef.h>

#define CCWRAP_SEMIBLOCK 8

#ifdef __cplusplus
extern "C" {
#endif
size_t ccwrap_wrapped_size(size_t raw_key_len);
size_t ccwrap_unwrapped_size(size_t wrapped_key_len);
int ccwrap_auth_encrypt_withiv(const struct ccmode_ecb *ecb, ccecb_ctx *ctx,
	size_t nbytes, const void *in, size_t *obytes, void *out, const void *iv);
int ccwrap_auth_decrypt_withiv(const struct ccmode_ecb *ecb, ccecb_ctx *ctx,
	size_t nbytes, const void *in, size_t *obytes, void *out, const void *iv);
#ifdef __cplusplus
}
#endif
