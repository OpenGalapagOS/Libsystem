/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include <corecrypto/cc.h>
#include <corecrypto/ccdigest.h>
#include <corecrypto/ccn.h>
#include <corecrypto/ccrng.h>
#include <corecrypto/cczp.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifndef CCERR_OK
#define CCERR_OK 0
#endif
#ifndef CCERR_PARAMETER
#define CCERR_PARAMETER -1
#endif
#ifndef CCERR_VALID_SIGNATURE
#define CCERR_VALID_SIGNATURE 0
#endif
#ifndef CCERR_INVALID_SIGNATURE
#define CCERR_INVALID_SIGNATURE -1
#endif

/* Fault-injection canaries checked by CommonRSACryptor.c after verify calls. */
#define CCRSA_PKCS1_FAULT_CANARY ((const uint8_t *)"\x35\x79\xb3\xd1\x4e\x8a\xc2\x61")
#define CCRSA_PSS_FAULT_CANARY   ((const uint8_t *)"\x9a\x2e\x7f\x44\xd8\x13\x6c\xb5")

/*
 * Flat layout sized for up to max_n = ccn_nof_size(key_size_bytes) units per slot.
 * All public/private accessors return pointers directly inside the caller-allocated buffer.
 */
struct ccrsa_pub_ctx {
	cc_size n;
	struct cczp *zm;
	cc_unit *m;
	cc_unit *e;
};
typedef struct ccrsa_pub_ctx *ccrsa_pub_ctx_t;

struct ccrsa_full_ctx {
	cc_size n;
	cc_size max_n;
	int has_priv;
	struct ccrsa_pub_ctx pub;
	cc_unit data[];
};
typedef struct ccrsa_full_ctx *ccrsa_full_ctx_t;

/*
 * Each slot in ccrsa_full_ctx.data has (1 + max_n) cc_units so cczp headers fit inline:
 *   0: zm (n + m[max_n])
 *   1: e  (n + e[max_n])
 *   2: d  (d[max_n])
 *   3: zp (n + p[max_n])
 *   4: zq (n + q[max_n])
 *   5: dp (dp[max_n])
 *   6: dq (dq[max_n])
 *   7: qinv (qinv[max_n])
 */
#define CCRSA_SLOT_WORDS(max_n) (1 + (max_n))

static inline size_t ccrsa_full_ctx_size(size_t key_size_bytes)
{
	cc_size max_n = ccn_nof_size(key_size_bytes);
	if (max_n < 1) max_n = 1;
	return sizeof(struct ccrsa_full_ctx) + 8 * CCRSA_SLOT_WORDS(max_n) * sizeof(cc_unit);
}

static inline struct cczp *ccrsa_slot_zp(ccrsa_full_ctx_t fk, size_t slot)
{
	return (struct cczp *)(fk->data + slot * CCRSA_SLOT_WORDS(fk->max_n));
}

static inline cc_unit *ccrsa_slot_val(ccrsa_full_ctx_t fk, size_t slot)
{
	return fk->data + slot * CCRSA_SLOT_WORDS(fk->max_n) + 1;
}

#define ccrsa_ctx_n(ctx) ((ctx)->n)
#define ccrsa_ctx_public(fk) (&(fk)->pub)
#define ccrsa_ctx_zm(fk) (ccrsa_slot_zp((fk), 0))
#define ccrsa_ctx_m(fk) (ccrsa_slot_val((fk), 0))
#define ccrsa_ctx_e(fk) (ccrsa_slot_val((fk), 1))
#define ccrsa_ctx_private_zp(fk) (ccrsa_slot_zp((fk), 3))
#define ccrsa_ctx_private_zq(fk) (ccrsa_slot_zp((fk), 4))
#define ccrsa_ctx_private_dp(fk) (ccrsa_slot_val((fk), 5))
#define ccrsa_ctx_private_dq(fk) (ccrsa_slot_val((fk), 6))
#define ccrsa_ctx_private_qinv(fk) (ccrsa_slot_val((fk), 7))

#ifdef __cplusplus
extern "C" {
#endif

int ccrsa_init_pub(ccrsa_pub_ctx_t key, const cc_unit *modulus, const cc_unit *e);
int ccrsa_make_pub(ccrsa_pub_ctx_t pubk, size_t exp_nbytes, const uint8_t *exp,
	size_t mod_nbytes, const uint8_t *mod);
int ccrsa_make_priv(ccrsa_full_ctx_t fullk, size_t exp_nbytes, const uint8_t *exp,
	size_t p_nbytes, const uint8_t *p, size_t q_nbytes, const uint8_t *q);
int ccrsa_recover_priv(ccrsa_full_ctx_t fullk, size_t mod_nbytes, const uint8_t *mod,
	size_t e_nbytes, const uint8_t *e, size_t d_nbytes, const uint8_t *d,
	struct ccrng_state *rng);

int ccrsa_generate_key(size_t nbits, ccrsa_full_ctx_t fk, size_t e_size,
	const void *e, struct ccrng_state *rng);
int ccrsa_generate_fips186_key(size_t nbits, ccrsa_full_ctx_t fk, size_t e_size,
	const void *e, struct ccrng_state *rng1, struct ccrng_state *rng2);

int ccrsa_get_pubkey_components(const ccrsa_pub_ctx_t pubk,
	uint8_t *modulus, size_t *modulusLength,
	uint8_t *exponent, size_t *exponentLength);
int ccrsa_get_fullkey_components(const ccrsa_full_ctx_t key,
	uint8_t *modulus, size_t *modulusLength,
	uint8_t *exponent, size_t *exponentLength,
	uint8_t *p, size_t *pLength,
	uint8_t *q, size_t *qLength);

cc_size ccrsa_import_pub_n(size_t inlen, const uint8_t *der);
int ccrsa_import_pub(ccrsa_pub_ctx_t key, size_t inlen, const uint8_t *der);
size_t ccrsa_export_pub_size(const ccrsa_pub_ctx_t key);
int ccrsa_export_pub(const ccrsa_pub_ctx_t key, size_t out_len, uint8_t *out);

cc_size ccrsa_import_priv_n(size_t inlen, const uint8_t *der);
int ccrsa_import_priv(ccrsa_full_ctx_t key, size_t inlen, const uint8_t *der);
size_t ccrsa_export_priv_size(const ccrsa_full_ctx_t key);
int ccrsa_export_priv(const ccrsa_full_ctx_t key, size_t out_len, uint8_t *out);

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
	size_t digest_len, const uint8_t *digest, size_t *sig_len, uint8_t *sig);
int ccrsa_verify_pkcs1v15_digest(ccrsa_pub_ctx_t key, const uint8_t *oid,
	size_t digest_len, const uint8_t *digest, size_t sig_len, const uint8_t *sig,
	uint8_t *fault_canary);

int ccrsa_sign_pss(ccrsa_full_ctx_t key, const struct ccdigest_info *hashAlgorithm,
	const struct ccdigest_info *MgfHashAlgorithm, size_t saltSize,
	struct ccrng_state *rng, size_t hSize, const uint8_t *h,
	size_t *sigSize, uint8_t *sig);
int ccrsa_verify_pss_digest(ccrsa_pub_ctx_t key, const struct ccdigest_info *di,
	const struct ccdigest_info *MgfDi, size_t digestSize, const uint8_t *digest,
	size_t sigSize, const uint8_t *sig, size_t saltSize, uint8_t *fault_canary);

#ifdef __cplusplus
}
#endif
