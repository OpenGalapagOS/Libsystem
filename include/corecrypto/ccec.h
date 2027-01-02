/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/*
 * Elliptic curve types and declarations for CommonCrypto's CommonECCryptor.c,
 * read from CommonCrypto-600035's lib/CommonECCryptor.c and not from Apple's
 * corecrypto headers.
 */
#include <corecrypto/cc.h>
#include <corecrypto/ccn.h>
#include <corecrypto/ccrng.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CCEC_MAX_BITLEN 521
#define CCEC_MAX_BYTES  66 /* CC_BITLEN_TO_BYTELEN(521) */

struct ccec_cp {
	int nid;
	size_t bitlen;
	size_t nbytes;
	cc_size n;
};

typedef const struct ccec_cp *ccec_const_cp_t;

struct ccec_pub_ctx {
	ccec_const_cp_t cp;
	uint8_t x[CCEC_MAX_BYTES];
	uint8_t y[CCEC_MAX_BYTES];
	int has_pub;
};

struct ccec_full_ctx {
	struct ccec_pub_ctx pub;
	uint8_t d[CCEC_MAX_BYTES];
	int has_priv;
	cc_unit k_units[ccn_nof(CCEC_MAX_BITLEN)];
};

typedef struct ccec_pub_ctx *ccec_pub_ctx_t;
typedef struct ccec_full_ctx *ccec_full_ctx_t;

static inline size_t ccec_ccn_size(ccec_const_cp_t cp)
{
	return cp ? ccn_sizeof_n(cp->n) : 0;
}

static inline size_t ccec_cp_prime_bitlen(ccec_const_cp_t cp)
{
	return cp ? cp->bitlen : 0;
}

static inline size_t ccec_pub_ctx_size(size_t len)
{
	(void)len;
	return sizeof(struct ccec_pub_ctx);
}

static inline size_t ccec_full_ctx_size(size_t len)
{
	(void)len;
	return sizeof(struct ccec_full_ctx);
}

static inline void ccec_ctx_init(ccec_const_cp_t cp, ccec_pub_ctx_t key)
{
	if (!key)
		return;
	memset(key, 0, sizeof(struct ccec_pub_ctx));
	key->cp = cp;
}

/* Room for a key on the stack, and clearing it. */
#define ccec_pub_ctx_decl_cp(curve, name) struct ccec_pub_ctx name[1]
#define ccec_full_ctx_decl_cp(curve, name) struct ccec_full_ctx name[1]
#define ccec_pub_ctx_clear_cp(curve, name) cc_clear(sizeof(struct ccec_pub_ctx), (name))
#define ccec_full_ctx_clear_cp(curve, name) cc_clear(sizeof(struct ccec_full_ctx), (name))

static inline ccec_const_cp_t ccec_ctx_cp(ccec_pub_ctx_t key)
{
	return key ? key->cp : NULL;
}

static inline ccec_pub_ctx_t ccec_ctx_public(ccec_full_ctx_t key)
{
	return key ? &key->pub : NULL;
}

static inline cc_unit *ccec_ctx_k(ccec_full_ctx_t key)
{
	return key ? key->k_units : NULL;
}

/* Curve parameters (NIST P-192, P-224, P-256, P-384, P-521). */
ccec_const_cp_t ccec_cp_192(void);
ccec_const_cp_t ccec_cp_224(void);
ccec_const_cp_t ccec_cp_256(void);
ccec_const_cp_t ccec_cp_384(void);
ccec_const_cp_t ccec_cp_521(void);

bool ccec_keysize_is_supported(size_t keysize);
ccec_const_cp_t ccec_get_cp(size_t keysize);

/* Key generation & construction. */
int ccec_generate_key(ccec_const_cp_t cp, struct ccrng_state *rng,
    ccec_full_ctx_t key);
int ccec_make_pub(size_t nbits,
    size_t qx_len, const uint8_t *qx,
    size_t qy_len, const uint8_t *qy,
    ccec_pub_ctx_t key);
int ccec_get_pubkey_components(ccec_pub_ctx_t key, size_t *nbits,
    uint8_t *qx, size_t *qx_len,
    uint8_t *qy, size_t *qy_len);
int ccec_get_fullkey_components(ccec_full_ctx_t key, size_t *nbits,
    uint8_t *qx, size_t *qx_len,
    uint8_t *qy, size_t *qy_len,
    uint8_t *d, size_t *d_len);

/* X9.63 import/export. */
size_t ccec_x963_export_size(int fullkey, ccec_pub_ctx_t key);
static inline size_t ccec_x963_export_size_cp(int fullkey, ccec_const_cp_t cp)
{
	return 1 + (fullkey ? 3 : 2) * cp->nbytes;
}
void ccec_x963_export(int fullkey, void *out, ccec_full_ctx_t key);
size_t ccec_x963_import_pub_size(size_t in_len);
int ccec_x963_import_pub(ccec_const_cp_t cp, size_t in_len, const uint8_t *in,
    ccec_pub_ctx_t key);
size_t ccec_x963_import_priv_size(size_t in_len);
int ccec_x963_import_priv(ccec_const_cp_t cp, size_t in_len, const uint8_t *in,
    ccec_full_ctx_t key);

/* Compact public key import/export (x-coordinate only, SEC1/x9.63 even-y rule). */
size_t ccec_compact_export_size(int fullkey, ccec_pub_ctx_t key);
void ccec_compact_export_pub(void *out, ccec_pub_ctx_t key);
size_t ccec_compact_import_pub_size(size_t in_len);
int ccec_compact_import_pub(ccec_const_cp_t cp, size_t in_len, const uint8_t *in,
    ccec_pub_ctx_t key);

/* ECDSA sign and verify (ASN.1 DER signature). */
int ccec_sign(ccec_full_ctx_t key, size_t digest_len, const uint8_t *digest,
    size_t *sig_len, uint8_t *sig, struct ccrng_state *rng);
int ccec_verify(ccec_pub_ctx_t key, size_t digest_len, const uint8_t *digest,
    size_t sig_len, const uint8_t *sig, bool *valid);

/* ECDH shared secret (big-endian x-coordinate). */
int ccecdh_compute_shared_secret(ccec_full_ctx_t private_key,
    ccec_pub_ctx_t public_key,
    size_t *out_len, void *out,
    struct ccrng_state *masking_rng);

#ifdef __cplusplus
}
#endif
