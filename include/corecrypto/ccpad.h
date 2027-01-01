/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/*
 * Padding routines called by CommonCrypto-600035's lib/corecryptoSymmetricBridge.c.
 */
#include <corecrypto/ccmode.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif
void ccpad_pkcs7_encrypt(const struct ccmode_cbc *cbc, cccbc_ctx *ctx, cccbc_iv *iv,
	size_t nbytes, const void *in, void *out);
size_t ccpad_pkcs7_decrypt(const struct ccmode_cbc *cbc, cccbc_ctx *ctx, cccbc_iv *iv,
	size_t nbytes, const void *in, void *out);

void ccpad_pkcs7_ecb_encrypt(const struct ccmode_ecb *ecb, ccecb_ctx *ctx,
	size_t nbytes, const void *in, void *out);
size_t ccpad_pkcs7_ecb_decrypt(const struct ccmode_ecb *ecb, ccecb_ctx *ctx,
	size_t nbytes, const void *in, void *out);

void ccpad_cts3_encrypt(const struct ccmode_cbc *cbc, cccbc_ctx *ctx, cccbc_iv *iv,
	size_t nbytes, const void *in, void *out);
void ccpad_cts3_decrypt(const struct ccmode_cbc *cbc, cccbc_ctx *ctx, cccbc_iv *iv,
	size_t nbytes, const void *in, void *out);

void ccpad_xts_encrypt(const struct ccmode_xts *xts, const ccxts_ctx *ctx, ccxts_tweak *tweak,
	size_t nbytes, const void *in, void *out);
void ccpad_xts_decrypt(const struct ccmode_xts *xts, const ccxts_ctx *ctx, ccxts_tweak *tweak,
	size_t nbytes, const void *in, void *out);
#ifdef __cplusplus
}
#endif
