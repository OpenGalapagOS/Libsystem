/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/*
 * Block cipher mode descriptors and types called by CommonCrypto-600035's
 * lib/corecryptoSymmetricBridge.{h,c}, lib/CommonCryptor.c, and lib/CommonCryptorGCM.c.
 */
#include <stddef.h>
#include <stdint.h>

#define CCERR_OK 0
#define CCERR_PARAMETER -1
#define CCMODE_INVALID_CALL_SEQUENCE -2
#define CCMODE_INTEGRITY_FAILURE -3

#ifndef cc_ctx_n
#define cc_ctx_n(type, size) (((size) + sizeof(type) - 1) / sizeof(type))
#endif

typedef struct { uint64_t word; } ccecb_ctx;
#include <corecrypto/cc.h>
#define ccecb_ctx_decl(size, name) ccecb_ctx name[cc_ctx_n(ccecb_ctx, (size))]
#define ccecb_ctx_clear(size, name) cc_clear((size), (name))


typedef struct { uint64_t word; } cccbc_ctx;
typedef struct { uint64_t word; } cccbc_iv;
typedef struct { uint64_t word; } cccfb_ctx;
typedef struct { uint64_t word; } cccfb8_ctx;
typedef struct { uint64_t word; } ccctr_ctx;
typedef struct { uint64_t word; } ccofb_ctx;
typedef struct { uint64_t word; } ccxts_ctx;
typedef struct { uint64_t word; } ccxts_tweak;
typedef struct { uint64_t word; } ccgcm_ctx;
typedef struct { uint64_t word; } ccccm_ctx;
typedef struct { uint64_t word; } ccccm_nonce;

struct _ccmode_ccm_nonce {
	size_t mac_size;
	size_t nonce_size;
	size_t ad_len;
	size_t total_len;
	size_t processed;
	size_t pad_len;
	unsigned char b[16];
	unsigned char y[16];
	unsigned char a0[16];
	unsigned char ctr[16];
	unsigned char keystream[16];
	unsigned char pad[16];
	uint64_t ctr_idx;
	int state;
};

#define ccxts_context_size(mode) ((mode)->tweak_size)
#define ccxts_tweak_decl(size, name) ccxts_tweak name[cc_ctx_n(ccxts_tweak, (size))]

struct ccmode_ecb {
	size_t size;
	size_t block_size;
	int (*init)(const struct ccmode_ecb *ecb, ccecb_ctx *ctx, size_t key_len, const void *key);
	int (*ecb)(const ccecb_ctx *ctx, size_t nblocks, const void *in, void *out);
};

struct ccmode_cbc {
	size_t size;
	size_t block_size;
	int (*init)(const struct ccmode_cbc *cbc, cccbc_ctx *ctx, size_t key_len, const void *key);
	int (*cbc)(const cccbc_ctx *ctx, cccbc_iv *iv, size_t nblocks, const void *in, void *out);
};

struct ccmode_cfb {
	size_t size;
	size_t block_size;
	int (*init)(const struct ccmode_cfb *cfb, cccfb_ctx *ctx, size_t key_len, const void *key,
		const void *iv);
	int (*cfb)(cccfb_ctx *ctx, size_t nbytes, const void *in, void *out);
};

struct ccmode_cfb8 {
	size_t size;
	size_t block_size;
	int (*init)(const struct ccmode_cfb8 *cfb8, cccfb8_ctx *ctx, size_t key_len, const void *key,
		const void *iv);
	int (*cfb8)(cccfb8_ctx *ctx, size_t nbytes, const void *in, void *out);
};

struct ccmode_ctr {
	size_t size;
	size_t block_size;
	size_t ecb_block_size;
	int (*init)(const struct ccmode_ctr *ctr, ccctr_ctx *ctx, size_t key_len, const void *key,
		const void *iv);
	int (*setctr)(const struct ccmode_ctr *ctr, ccctr_ctx *ctx, const void *iv);
	int (*ctr)(ccctr_ctx *ctx, size_t nbytes, const void *in, void *out);
};

struct ccmode_ofb {
	size_t size;
	size_t block_size;
	int (*init)(const struct ccmode_ofb *ofb, ccofb_ctx *ctx, size_t key_len, const void *key,
		const void *iv);
	int (*ofb)(ccofb_ctx *ctx, size_t nbytes, const void *in, void *out);
};

struct ccmode_xts {
	size_t size;
	size_t tweak_size;
	size_t block_size;
	int (*init)(const struct ccmode_xts *xts, ccxts_ctx *ctx, size_t key_len, const void *key,
		const void *tweak_key);
	int (*set_tweak)(const ccxts_ctx *ctx, ccxts_tweak *tweak, const void *iv);
	void *(*xts)(const ccxts_ctx *ctx, ccxts_tweak *tweak, size_t nblocks, const void *in,
		void *out);
};

struct ccmode_gcm {
	size_t size;
	size_t block_size;
	int (*init)(const struct ccmode_gcm *gcm, ccgcm_ctx *ctx, size_t key_len, const void *key);
	int (*set_iv)(ccgcm_ctx *ctx, size_t iv_nbytes, const void *iv);
	int (*gmac)(ccgcm_ctx *ctx, size_t nbytes, const void *in);
	int (*gcm)(ccgcm_ctx *ctx, size_t nbytes, const void *in, void *out);
	int (*finalize)(ccgcm_ctx *ctx, size_t tag_nbytes, void *tag);
	int (*reset)(ccgcm_ctx *ctx);
};

struct ccmode_ccm {
	size_t size;
	size_t block_size;
	int (*init)(const struct ccmode_ccm *ccm, ccccm_ctx *ctx, size_t key_len, const void *key);
	int (*set_iv)(ccccm_ctx *ctx, ccccm_nonce *nonce_ctx, size_t nonce_nbytes, const void *nonce,
		size_t mac_size, size_t auth_len, size_t data_len);
	int (*cbcmac)(ccccm_ctx *ctx, ccccm_nonce *nonce_ctx, size_t nbytes, const void *in);
	int (*ccm)(ccccm_ctx *ctx, ccccm_nonce *nonce_ctx, size_t nbytes, const void *in, void *out);
	int (*finalize)(ccccm_ctx *ctx, ccccm_nonce *nonce_ctx, void *mac);
	int (*reset)(ccccm_ctx *ctx, ccccm_nonce *nonce_ctx);
};

#ifdef __cplusplus
extern "C" {
#endif
int ccgcm_set_iv_legacy(const struct ccmode_gcm *gcm, ccgcm_ctx *ctx, size_t iv_nbytes,
	const void *iv);
int ccgcm_set_iv(const struct ccmode_gcm *gcm, ccgcm_ctx *ctx, size_t iv_nbytes, const void *iv);
int ccgcm_aad(const struct ccmode_gcm *gcm, ccgcm_ctx *ctx, size_t nbytes, const void *in);
int ccgcm_update(const struct ccmode_gcm *gcm, ccgcm_ctx *ctx, size_t nbytes, const void *in,
	void *out);
int ccgcm_finalize(const struct ccmode_gcm *gcm, ccgcm_ctx *ctx, size_t tag_nbytes, void *tag);
int ccgcm_reset(const struct ccmode_gcm *gcm, ccgcm_ctx *ctx);
int ccgcm_one_shot(const struct ccmode_gcm *gcm, size_t key_len, const void *key,
	size_t iv_len, const void *iv, size_t adata_len, const void *adata,
	size_t nbytes, const void *in, void *out, size_t tag_len, void *tag);

int ccccm_set_iv(const struct ccmode_ccm *ccm, ccccm_ctx *ctx, ccccm_nonce *nonce_ctx,
	size_t nonce_nbytes, const void *nonce, size_t mac_size, size_t auth_len, size_t data_len);
int ccccm_cbcmac(const struct ccmode_ccm *ccm, ccccm_ctx *ctx, ccccm_nonce *nonce_ctx,
	size_t nbytes, const void *in);
#ifdef __cplusplus
}
#endif
