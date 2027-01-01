/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include <corecrypto/cc.h>
#include <corecrypto/ccn.h>
#include <corecrypto/ccrng.h>
#include <stddef.h>
#include <stdint.h>

#ifndef CCERR_OK
#define CCERR_OK 0
#endif
#ifndef CCERR_PARAMETER
#define CCERR_PARAMETER -1
#endif
#ifndef CC_BITLEN_TO_BYTELEN
#define CC_BITLEN_TO_BYTELEN(x) (((x) + 7) / 8)
#endif

struct ccdh_gp {
	size_t prime_bitlen;
	size_t prime_nbytes;
	const uint8_t *prime;
	size_t g_nbytes;
	const uint8_t *g;
};
typedef const struct ccdh_gp *ccdh_const_gp_t;

struct ccdh_pub_ctx {
	ccdh_const_gp_t gp;
	cc_size n;
	int has_priv;
	cc_unit y[];
};
typedef struct ccdh_pub_ctx *ccdh_pub_ctx_t;

struct ccdh_full_ctx {
	ccdh_const_gp_t gp;
	cc_size n;
	int has_priv;
	/* Laid out as: y[n], x[n]. */
	cc_unit data[];
};
typedef struct ccdh_full_ctx *ccdh_full_ctx_t;

static inline size_t ccdh_gp_prime_bitlen(ccdh_const_gp_t gp)
{
	return gp ? gp->prime_bitlen : 0;
}

static inline size_t ccdh_ccn_size(ccdh_const_gp_t gp)
{
	return gp ? ccn_sizeof_n(ccn_nof_size(gp->prime_nbytes)) : 0;
}

static inline size_t ccdh_pub_ctx_size(size_t key_size_bytes)
{
	return sizeof(struct ccdh_pub_ctx) + ccn_sizeof_n(ccn_nof_size(key_size_bytes));
}

static inline size_t ccdh_full_ctx_size(size_t key_size_bytes)
{
	return sizeof(struct ccdh_full_ctx) + 2 * ccn_sizeof_n(ccn_nof_size(key_size_bytes));
}

#define ccdh_ctx_gp(ctx) ((ctx)->gp)
#define ccdh_ctx_public(ctx) ((ccdh_pub_ctx_t)(ctx))

#define ccdh_pub_ctx_decl_gp(gp, name) \
	uint8_t name##_buf[ccdh_pub_ctx_size(ccdh_ccn_size(gp))]; \
	ccdh_pub_ctx_t name = (ccdh_pub_ctx_t)name##_buf

#ifdef __cplusplus
extern "C" {
#endif

void ccdh_ctx_init(ccdh_const_gp_t gp, ccdh_pub_ctx_t ctx);
int ccdh_generate_key(ccdh_const_gp_t gp, struct ccrng_state *rng, ccdh_full_ctx_t key);
size_t ccdh_export_pub_size(ccdh_pub_ctx_t key);
void ccdh_export_pub(ccdh_pub_ctx_t key, void *out);
int ccdh_import_pub(ccdh_const_gp_t gp, size_t in_len, const void *in, ccdh_pub_ctx_t key);
int ccdh_compute_shared_secret(ccdh_full_ctx_t private_key, ccdh_pub_ctx_t public_key,
	size_t *computed_len, void *computed_key, struct ccrng_state *rng);

#ifdef __cplusplus
}
#endif
