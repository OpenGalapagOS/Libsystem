// SPDX-License-Identifier: Apache-2.0
// Diffie-Hellman (ccdh_*) backed by unmodified OpenSSL 3.5 crypto/bn.
#include <corecrypto/cc.h>
#include <corecrypto/ccdh.h>
#include <corecrypto/ccdh_gp.h>
#include <corecrypto/ccn.h>
#include <corecrypto/ccrng.h>
#include <openssl/bn.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

// RFC 3526 Section 2: 1536-bit MODP Group (Group 5), generator g = 2.
static const uint8_t rfc3526_g5_p[192] = {
	0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xc9,0x0f,0xda,0xa2,0x21,0x68,0xc2,0x34,
	0xc4,0xc6,0x62,0x8b,0x80,0xdc,0x1c,0xd1,0x29,0x02,0x4e,0x08,0x8a,0x67,0xcc,0x74,
	0x02,0x0b,0xbe,0xa6,0x3b,0x13,0x9b,0x22,0x51,0x4a,0x08,0x79,0x8e,0x34,0x04,0xdd,
	0xef,0x95,0x19,0xb3,0xcd,0x3a,0x43,0x1b,0x30,0x2b,0x0a,0x6d,0xf2,0x5f,0x14,0x37,
	0x4f,0xe1,0x35,0x6d,0x6d,0x51,0xc2,0x45,0xe4,0x85,0xb5,0x76,0x62,0x5e,0x7e,0xc6,
	0xf4,0x4c,0x42,0xe9,0xa6,0x37,0xed,0x6b,0x0b,0xff,0x5c,0xb6,0xf4,0x06,0xb7,0xed,
	0xee,0x38,0x6b,0xfb,0x5a,0x89,0x9f,0xa5,0xae,0x9f,0x24,0x11,0x7c,0x4b,0x1f,0xe6,
	0x49,0x28,0x66,0x51,0xec,0xe4,0x5b,0x3d,0xc2,0x00,0x7c,0xb8,0xa1,0x63,0xbf,0x05,
	0x98,0xda,0x48,0x36,0x1c,0x55,0xd3,0x9a,0x69,0x16,0x3f,0xa8,0xfd,0x24,0xcf,0x5f,
	0x83,0x65,0x5d,0x23,0xdc,0xa3,0xad,0x96,0x1c,0x62,0xf3,0x56,0x20,0x85,0x52,0xbb,
	0x9e,0xd5,0x29,0x07,0x70,0x96,0x96,0x6d,0x67,0x0c,0x35,0x4e,0x4a,0xbc,0x98,0x04,
	0xf1,0x74,0x6c,0x08,0xca,0x23,0x73,0x27,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
};
static const uint8_t rfc3526_g5_g[1] = { 0x02 };

ccdh_const_gp_t ccdh_gp_rfc3526group05(void)
{
	static const struct ccdh_gp gp = {
		.prime_bitlen = 1536,
		.prime_nbytes = sizeof(rfc3526_g5_p),
		.prime = rfc3526_g5_p,
		.g_nbytes = sizeof(rfc3526_g5_g),
		.g = rfc3526_g5_g,
	};
	return &gp;
}

static BIGNUM *dh_bn_new_ct(void)
{
	BIGNUM *b = BN_new();
	if (b)
		BN_set_flags(b, BN_FLG_CONSTTIME);
	return b;
}

static int dh_bn_to_ccn(const BIGNUM *b, cc_size n, cc_unit *out)
{
	memset(out, 0, n * sizeof(cc_unit));
	if (!b || BN_is_zero(b))
		return 0;
	size_t nbytes = (size_t)BN_num_bytes(b);
	if (nbytes > n * CCN_UNIT_SIZE)
		return -1;
	uint8_t *buf = malloc(nbytes);
	if (!buf)
		return -1;
	BN_bn2bin(b, buf);
	int rc = ccn_read_uint(n, out, nbytes, buf);
	cc_clear(nbytes, buf);
	free(buf);
	return rc;
}

static BIGNUM *dh_bn_from_ccn(cc_size n, const cc_unit *s)
{
	size_t nbytes = ccn_write_uint_size(n, s);
	uint8_t *buf = malloc(nbytes);
	if (!buf)
		return NULL;
	ccn_write_uint(n, s, nbytes, buf);
	BIGNUM *b = BN_bin2bn(buf, (int)nbytes, NULL);
	if (b)
		BN_set_flags(b, BN_FLG_CONSTTIME);
	cc_clear(nbytes, buf);
	free(buf);
	return b;
}

static int dh_rng_fill(struct ccrng_state *rng, size_t nbytes, uint8_t *out)
{
	if (!rng) {
		int err = 0;
		rng = ccrng(&err);
		if (!rng)
			return -1;
	}
	return ccrng_generate(rng, nbytes, out);
}

void ccdh_ctx_init(ccdh_const_gp_t gp, ccdh_pub_ctx_t ctx)
{
	if (!gp || !ctx)
		return;
	ctx->gp = gp;
	ctx->n = ccn_nof_size(gp->prime_nbytes);
	ctx->has_priv = 0;
}

int ccdh_generate_key(ccdh_const_gp_t gp, struct ccrng_state *rng, ccdh_full_ctx_t key)
{
	if (!gp || !key)
		return CCERR_PARAMETER;
	cc_size n = ccn_nof_size(gp->prime_nbytes);
	key->gp = gp;
	key->n = n;
	key->has_priv = 0;

	BN_CTX *ctx = BN_CTX_new();
	BIGNUM *p = BN_bin2bn(gp->prime, (int)gp->prime_nbytes, NULL);
	BIGNUM *g = BN_bin2bn(gp->g, (int)gp->g_nbytes, NULL);
	BIGNUM *x = dh_bn_new_ct();
	BIGNUM *y = dh_bn_new_ct();
	BIGNUM *pm2 = dh_bn_new_ct();
	uint8_t *buf = malloc(gp->prime_nbytes);
	int rc = CCERR_PARAMETER;
	if (!ctx || !p || !g || !x || !y || !pm2 || !buf)
		goto out;
	BN_copy(pm2, p);
	BN_sub_word(pm2, 2);

	int got = 0;
	for (int tries = 0; tries < 64; tries++) {
		if (dh_rng_fill(rng, gp->prime_nbytes, buf) != 0)
			goto out;
		if (!BN_bin2bn(buf, (int)gp->prime_nbytes, x))
			goto out;
		BN_set_flags(x, BN_FLG_CONSTTIME);
		if (BN_cmp(x, BN_value_one()) > 0 && BN_cmp(x, pm2) < 0) {
			got = 1;
			break;
		}
	}
	if (!got)
		goto out;
	if (!BN_mod_exp_mont_consttime(y, g, x, p, ctx, NULL))
		goto out;
	if (dh_bn_to_ccn(y, n, key->data) != 0)
		goto out;
	if (dh_bn_to_ccn(x, n, key->data + n) != 0)
		goto out;
	key->has_priv = 1;
	rc = CCERR_OK;
out:
	if (buf) { cc_clear(gp->prime_nbytes, buf); free(buf); }
	BN_clear_free(pm2);
	BN_clear_free(y);
	BN_clear_free(x);
	BN_clear_free(g);
	BN_clear_free(p);
	BN_CTX_free(ctx);
	return rc;
}

size_t ccdh_export_pub_size(ccdh_pub_ctx_t key)
{
	if (!key || !key->gp)
		return 0;
	return key->gp->prime_nbytes;
}

void ccdh_export_pub(ccdh_pub_ctx_t key, void *out)
{
	if (!key || !key->gp || !out)
		return;
	ccn_write_uint_padded(key->n, key->data, key->gp->prime_nbytes, (uint8_t *)out);
}

int ccdh_import_pub(ccdh_const_gp_t gp, size_t in_len, const void *in, ccdh_pub_ctx_t key)
{
	if (!gp || !in || !key || in_len == 0 || in_len > gp->prime_nbytes)
		return CCERR_PARAMETER;
	cc_size n = ccn_nof_size(gp->prime_nbytes);
	key->gp = gp;
	key->n = n;
	key->has_priv = 0;
	if (ccn_read_uint(n, key->data, in_len, (const uint8_t *)in) != 0)
		return CCERR_PARAMETER;
	// Reject invalid peer public key: must satisfy 2 <= y <= p - 2.
	BIGNUM *p = BN_bin2bn(gp->prime, (int)gp->prime_nbytes, NULL);
	BIGNUM *y = dh_bn_from_ccn(n, key->data);
	BIGNUM *pm2 = dh_bn_new_ct();
	int ok = 0;
	if (p && y && pm2) {
		BN_copy(pm2, p);
		BN_sub_word(pm2, 2);
		if (BN_cmp(y, BN_value_one()) > 0 && BN_cmp(y, pm2) <= 0)
			ok = 1;
	}
	BN_clear_free(pm2);
	BN_clear_free(y);
	BN_clear_free(p);
	return ok ? CCERR_OK : CCERR_PARAMETER;
}

int ccdh_compute_shared_secret(ccdh_full_ctx_t private_key, ccdh_pub_ctx_t public_key,
	size_t *computed_len, void *computed_key, struct ccrng_state *rng)
{
	(void)rng;
	if (!private_key || !public_key || !computed_len || !computed_key ||
		!private_key->has_priv || !private_key->gp || private_key->gp != public_key->gp)
		return CCERR_PARAMETER;
	ccdh_const_gp_t gp = private_key->gp;
	if (*computed_len < gp->prime_nbytes)
		return CCERR_PARAMETER;

	cc_size n = private_key->n;
	BN_CTX *ctx = BN_CTX_new();
	BIGNUM *p = BN_bin2bn(gp->prime, (int)gp->prime_nbytes, NULL);
	BIGNUM *x = dh_bn_from_ccn(n, private_key->data + n);
	BIGNUM *y = dh_bn_from_ccn(n, public_key->data);
	BIGNUM *z = dh_bn_new_ct();
	BIGNUM *pm1 = dh_bn_new_ct();
	int rc = CCERR_PARAMETER;
	if (!ctx || !p || !x || !y || !z || !pm1)
		goto out;
	BN_sub(pm1, p, BN_value_one());
	if (BN_cmp(y, BN_value_one()) <= 0 || BN_cmp(y, pm1) >= 0)
		goto out;
	if (!BN_mod_exp_mont_consttime(z, y, x, p, ctx, NULL))
		goto out;
	if (BN_is_one(z) || BN_cmp(z, pm1) == 0)
		goto out;
	uint8_t *buf = calloc(1, gp->prime_nbytes);
	if (!buf)
		goto out;
	BN_bn2binpad(z, buf, (int)gp->prime_nbytes);
	memcpy(computed_key, buf, gp->prime_nbytes);
	*computed_len = gp->prime_nbytes;
	cc_clear(gp->prime_nbytes, buf);
	free(buf);
	rc = CCERR_OK;
out:
	BN_clear_free(pm1);
	BN_clear_free(z);
	BN_clear_free(y);
	BN_clear_free(x);
	BN_clear_free(p);
	BN_CTX_free(ctx);
	return rc;
}
