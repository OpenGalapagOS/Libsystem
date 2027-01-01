/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/*
 * RSA interface called by CommonCrypto-600035's lib/CommonRSACryptor.c.
 * Derived from the caller and RFC 8017 only; Apple's corecrypto headers
 * and sources were not opened.
 */
#include <stddef.h>
#include <stdint.h>

#include <corecrypto/cc.h>
#include <corecrypto/ccdigest.h>
#include <corecrypto/ccn.h>
#include <corecrypto/ccrng.h>
#include <corecrypto/cczp.h>

struct ccrsa_pub_ctx {
	struct cczp zm;
	cc_unit e[CCRSA_MAX_UNITS];
};

struct ccrsa_full_ctx {
	struct ccrsa_pub_ctx pub;
	cc_unit d[CCRSA_MAX_UNITS];
	struct cczp zp;
	struct cczp zq;
	cc_unit dp[CCRSA_MAX_UNITS];
	cc_unit dq[CCRSA_MAX_UNITS];
	cc_unit qinv[CCRSA_MAX_UNITS];
};

typedef struct ccrsa_pub_ctx *ccrsa_pub_ctx_t;
typedef struct ccrsa_full_ctx *ccrsa_full_ctx_t;

#define ccrsa_ctx_public(fk) (&((fk)->pub))
#define ccrsa_ctx_zm(fk) (&((fk)->pub.zm))
#define ccrsa_ctx_n(ctx) (((struct cczp *)(ctx))->n)
#define ccrsa_ctx_m(fk) ((fk)->pub.zm.prime)
#define ccrsa_ctx_e(fk) ((fk)->pub.e)
#define ccrsa_ctx_private_d(fk) ((fk)->d)
#define ccrsa_ctx_private_zp(fk) (&((fk)->zp))
#define ccrsa_ctx_private_zq(fk) (&((fk)->zq))
#define ccrsa_ctx_private_dp(fk) ((fk)->dp)
#define ccrsa_ctx_private_dq(fk) ((fk)->dq)
#define ccrsa_ctx_private_qinv(fk) ((fk)->qinv)

static inline size_t ccrsa_full_ctx_size(size_t size)
{
	(void)size;
	return sizeof(struct ccrsa_full_ctx);
}

/* Written beside a yes. Arrays, not pointers: the caller makes room with sizeof. */
#define CCRSA_CANARY_SIZE 16
static const uint8_t CCRSA_PKCS1_FAULT_CANARY[CCRSA_CANARY_SIZE] __attribute__((unused)) = {
	'c', 'c', 'r', 's', 'a', '_', 'p', 'k', 'c', 's', '1', '_', 'o', 'k', '!', '!'
};
static const uint8_t CCRSA_PSS_FAULT_CANARY[CCRSA_CANARY_SIZE] __attribute__((unused)) = {
	'c', 'c', 'r', 's', 'a', '_', 'p', 's', 's', '_', 'o', 'k', '!', '!', '!', '!'
};

#ifdef __cplusplus
extern "C" {
#endif

int ccrsa_init_pub(ccrsa_pub_ctx_t key, const cc_unit *modulus, const cc_unit *e);
int ccrsa_make_pub(ccrsa_pub_ctx_t key, size_t exp_nbytes, const uint8_t *exp,
	size_t mod_nbytes, const uint8_t *mod);
int ccrsa_make_priv(ccrsa_full_ctx_t fk, size_t exp_nbytes, const uint8_t *exp,
	size_t p_nbytes, const uint8_t *p, size_t q_nbytes, const uint8_t *q);
int ccrsa_recover_priv(ccrsa_full_ctx_t fk,
	size_t mod_nbytes, const uint8_t *mod,
	size_t e_nbytes, const uint8_t *e,
	size_t d_nbytes, const uint8_t *d,
	struct ccrng_state *rng);

int ccrsa_generate_key(size_t nbits, ccrsa_full_ctx_t fk,
	size_t e_size, const void *e, struct ccrng_state *rng);
int ccrsa_generate_fips186_key(size_t nbits, ccrsa_full_ctx_t fk,
	size_t e_size, const void *e,
	struct ccrng_state *rng1, struct ccrng_state *rng2);

cc_size ccrsa_import_pub_n(size_t inlen, const uint8_t *der);
int ccrsa_import_pub(ccrsa_pub_ctx_t key, size_t inlen, const uint8_t *der);
size_t ccrsa_export_pub_size(const ccrsa_pub_ctx_t key);
int ccrsa_export_pub(const ccrsa_pub_ctx_t key, size_t out_len, uint8_t *out);

cc_size ccrsa_import_priv_n(size_t inlen, const uint8_t *der);
int ccrsa_import_priv(ccrsa_full_ctx_t key, size_t inlen, const uint8_t *der);
size_t ccrsa_export_priv_size(const ccrsa_full_ctx_t key);
int ccrsa_export_priv(const ccrsa_full_ctx_t key, size_t out_len, uint8_t *out);

int ccrsa_get_pubkey_components(const ccrsa_pub_ctx_t pubkey,
	uint8_t *modulus, size_t *modulusLength,
	uint8_t *exponent, size_t *exponentLength);
int ccrsa_get_fullkey_components(const ccrsa_full_ctx_t key,
	uint8_t *modulus, size_t *modulusLength,
	uint8_t *exponent, size_t *exponentLength,
	uint8_t *p, size_t *pLength,
	uint8_t *q, size_t *qLength);

int ccrsa_pub_crypt(ccrsa_pub_ctx_t key, cc_unit *out, const cc_unit *in);
int ccrsa_priv_crypt(ccrsa_full_ctx_t key, cc_unit *out, const cc_unit *in);

int ccrsa_encrypt_eme_pkcs1v15(ccrsa_pub_ctx_t key, struct ccrng_state *rng,
	size_t *r_size, uint8_t *r, size_t s_size, const uint8_t *s);
int ccrsa_decrypt_eme_pkcs1v15(ccrsa_full_ctx_t key,
	size_t *r_size, uint8_t *r, size_t s_size, const uint8_t *s);

int ccrsa_encrypt_oaep(ccrsa_pub_ctx_t key, const struct ccdigest_info *di,
	struct ccrng_state *rng, size_t *r_size, uint8_t *r,
	size_t s_size, const uint8_t *s, size_t parameter_data_len, const uint8_t *parameter_data);
int ccrsa_decrypt_oaep(ccrsa_full_ctx_t key, const struct ccdigest_info *di,
	size_t *r_size, uint8_t *r, size_t s_size, const uint8_t *s,
	size_t parameter_data_len, const uint8_t *parameter_data);

int ccrsa_sign_pkcs1v15(ccrsa_full_ctx_t key, const uint8_t *oid,
	size_t digest_len, const uint8_t *digest,
	size_t *sig_len, uint8_t *sig);
int ccrsa_verify_pkcs1v15_digest(ccrsa_pub_ctx_t key, const uint8_t *oid,
	size_t digest_len, const uint8_t *digest,
	size_t sig_len, const uint8_t *sig, uint8_t *valid_canary);

int ccrsa_sign_pss(ccrsa_full_ctx_t key,
	const struct ccdigest_info *hashAlgorithm, const struct ccdigest_info *MgfHashAlgorithm,
	size_t saltSize, struct ccrng_state *rng,
	size_t hSize, const uint8_t *hData,
	size_t *sigSize, uint8_t *sig);
int ccrsa_verify_pss_digest(ccrsa_pub_ctx_t key,
	const struct ccdigest_info *hashAlgorithm, const struct ccdigest_info *MgfHashAlgorithm,
	size_t hSize, const uint8_t *hData,
	size_t sigSize, const uint8_t *sig,
	size_t saltSize, uint8_t *valid_canary);

#ifdef __cplusplus
}
#endif
