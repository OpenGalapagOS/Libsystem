// SPDX-License-Identifier: Apache-2.0
// Elliptic curve cryptography (ccec_*, ccecdh_*) backed by unmodified OpenSSL 3.5 crypto/ec.
// Sources consulted: SEC 1 v2.0 (EC point/key formats & compact encoding),
// FIPS 186-5 (NIST curves P-192/224/256/384/521, ECDSA), RFC 6090 (ECDH),
// and CommonCrypto-600035 lib/CommonECCryptor.c for call signatures.
#include <corecrypto/cc.h>
#include <corecrypto/ccec.h>
#include <corecrypto/ccec_priv.h>
#include <corecrypto/ccn.h>
#include <corecrypto/ccrng.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <crypto/ec.h>
#include <ec_local.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static const struct ccec_cp cp_192 = {
	.nid = NID_X9_62_prime192v1,
	.bitlen = 192,
	.nbytes = 24,
	.n = ccn_nof(192),
};
static const struct ccec_cp cp_224 = {
	.nid = NID_secp224r1,
	.bitlen = 224,
	.nbytes = 28,
	.n = ccn_nof(224),
};
static const struct ccec_cp cp_256 = {
	.nid = NID_X9_62_prime256v1,
	.bitlen = 256,
	.nbytes = 32,
	.n = ccn_nof(256),
};
static const struct ccec_cp cp_384 = {
	.nid = NID_secp384r1,
	.bitlen = 384,
	.nbytes = 48,
	.n = ccn_nof(384),
};
static const struct ccec_cp cp_521 = {
	.nid = NID_secp521r1,
	.bitlen = 521,
	.nbytes = 66,
	.n = ccn_nof(521),
};

ccec_const_cp_t ccec_cp_192(void) { return &cp_192; }
ccec_const_cp_t ccec_cp_224(void) { return &cp_224; }
ccec_const_cp_t ccec_cp_256(void) { return &cp_256; }
ccec_const_cp_t ccec_cp_384(void) { return &cp_384; }
ccec_const_cp_t ccec_cp_521(void) { return &cp_521; }

ccec_const_cp_t ccec_get_cp(size_t keysize)
{
	switch (keysize) {
	case 192: return &cp_192;
	case 224: return &cp_224;
	case 256: return &cp_256;
	case 384: return &cp_384;
	case 521: return &cp_521;
	default:  return NULL;
	}
}

bool ccec_keysize_is_supported(size_t keysize)
{
	return ccec_get_cp(keysize) != NULL;
}

static ccec_const_cp_t cp_from_nbytes(size_t nbytes)
{
	switch (nbytes) {
	case 24: return &cp_192;
	case 28: return &cp_224;
	case 32: return &cp_256;
	case 48: return &cp_384;
	case 66: return &cp_521;
	default: return NULL;
	}
}

static void bytes_to_ccn(const uint8_t *in, size_t in_len, cc_size n, cc_unit *out)
{
	memset(out, 0, n * sizeof(cc_unit));
	for (size_t i = 0; i < in_len; i++) {
		size_t byte_pos = in_len - 1 - i;
		size_t limb = byte_pos / sizeof(cc_unit);
		size_t shift = (byte_pos % sizeof(cc_unit)) * 8;
		if (limb < n)
			out[limb] |= ((cc_unit)in[i]) << shift;
	}
}

static void ccn_to_bytes(cc_size n, const cc_unit *in, uint8_t *out, size_t out_len)
{
	memset(out, 0, out_len);
	for (size_t i = 0; i < out_len; i++) {
		size_t byte_pos = out_len - 1 - i;
		size_t limb = byte_pos / sizeof(cc_unit);
		size_t shift = (byte_pos % sizeof(cc_unit)) * 8;
		if (limb < n)
			out[i] = (uint8_t)(in[limb] >> shift);
	}
}

static EC_GROUP *ec_new_group(ccec_const_cp_t cp)
{
	if (!cp)
		return NULL;
	EC_GROUP *g = EC_GROUP_new_by_curve_name(cp->nid);
	if (!g)
		return NULL;
	EC_GROUP_set_point_conversion_form(g, POINT_CONVERSION_UNCOMPRESSED);
	return g;
}

static int ec_bn_export(const BIGNUM *bn, uint8_t *out, size_t len)
{
	if (!bn || BN_is_negative(bn))
		return -1;
	return BN_bn2binpad(bn, out, (int)len) == (int)len ? 0 : -1;
}

static int ec_store_point(const EC_GROUP *group, const EC_POINT *pt,
    ccec_pub_ctx_t key, BN_CTX *ctx)
{
	BIGNUM *x = BN_new();
	BIGNUM *y = BN_new();
	int rc = -1;
	if (!x || !y)
		goto out;
	if (EC_POINT_is_at_infinity(group, pt))
		goto out;
	if (!EC_POINT_is_on_curve(group, pt, ctx))
		goto out;
	if (!EC_POINT_get_affine_coordinates(group, pt, x, y, ctx))
		goto out;
	if (ec_bn_export(x, key->x, key->cp->nbytes) != 0)
		goto out;
	if (ec_bn_export(y, key->y, key->cp->nbytes) != 0)
		goto out;
	key->has_pub = 1;
	rc = 0;
out:
	BN_free(x);
	BN_free(y);
	return rc;
}

static EC_POINT *ec_load_point(const EC_GROUP *group, const ccec_pub_ctx_t key,
    BN_CTX *ctx)
{
	if (!key || !key->cp || !key->has_pub)
		return NULL;
	BIGNUM *x = BN_bin2bn(key->x, (int)key->cp->nbytes, NULL);
	BIGNUM *y = BN_bin2bn(key->y, (int)key->cp->nbytes, NULL);
	EC_POINT *pt = EC_POINT_new(group);
	if (!x || !y || !pt)
		goto err;
	if (!EC_POINT_set_affine_coordinates(group, pt, x, y, ctx))
		goto err;
	if (EC_POINT_is_at_infinity(group, pt))
		goto err;
	if (!EC_POINT_is_on_curve(group, pt, ctx))
		goto err;
	BN_free(x);
	BN_free(y);
	return pt;
err:
	BN_free(x);
	BN_free(y);
	EC_POINT_free(pt);
	return NULL;
}

static BIGNUM *ec_load_priv(const EC_GROUP *group, const ccec_full_ctx_t key)
{
	if (!key || !key->pub.cp || !key->has_priv)
		return NULL;
	const BIGNUM *order = EC_GROUP_get0_order(group);
	BIGNUM *d = BN_bin2bn(key->d, (int)key->pub.cp->nbytes, NULL);
	if (!d || !order) {
		BN_clear_free(d);
		return NULL;
	}
	BN_set_flags(d, BN_FLG_CONSTTIME);
	if (BN_is_zero(d) || BN_cmp(d, order) >= 0) {
		BN_clear_free(d);
		return NULL;
	}
	return d;
}

static int ec_random_scalar(const BIGNUM *order, struct ccrng_state *rng, BIGNUM *out)
{
	if (!order || !out)
		return -1;
	int err = 0;
	if (!rng)
		rng = ccrng(&err);
	if (!rng || err != 0)
		return -1;
	size_t nbytes = (size_t)BN_num_bytes(order);
	uint8_t buf[CCEC_MAX_BYTES];
	if (nbytes == 0 || nbytes > sizeof(buf))
		return -1;
	unsigned int top_bits = (unsigned int)(BN_num_bits(order) % 8);
	uint8_t mask = top_bits ? (uint8_t)((1u << top_bits) - 1u) : 0xffu;

	for (int tries = 0; tries < 256; tries++) {
		if (ccrng_generate(rng, nbytes, buf) != 0) {
			cc_clear(nbytes, buf);
			return -1;
		}
		buf[0] &= mask;
		if (!BN_bin2bn(buf, (int)nbytes, out)) {
			cc_clear(nbytes, buf);
			return -1;
		}
		BN_set_flags(out, BN_FLG_CONSTTIME);
		if (!BN_is_zero(out) && BN_cmp(out, order) < 0) {
			cc_clear(nbytes, buf);
			return 0;
		}
	}
	cc_clear(nbytes, buf);
	return -1;
}

int ccec_generate_key(ccec_const_cp_t cp, struct ccrng_state *rng, ccec_full_ctx_t key)
{
	if (!cp || !key)
		return CCERR_PARAMETER;
	memset(key, 0, sizeof(*key));
	key->pub.cp = cp;

	BN_CTX *ctx = BN_CTX_new();
	EC_GROUP *g = ec_new_group(cp);
	BIGNUM *d = BN_new();
	EC_POINT *pt = g ? EC_POINT_new(g) : NULL;
	int rc = CCERR_PARAMETER;
	if (!ctx || !g || !d || !pt)
		goto out;
	const BIGNUM *order = EC_GROUP_get0_order(g);
	if (ec_random_scalar(order, rng, d) != 0)
		goto out;
	if (!EC_POINT_mul(g, pt, d, NULL, NULL, ctx))
		goto out;
	if (ec_store_point(g, pt, &key->pub, ctx) != 0)
		goto out;
	if (ec_bn_export(d, key->d, cp->nbytes) != 0)
		goto out;
	bytes_to_ccn(key->d, cp->nbytes, cp->n, key->k_units);
	key->has_priv = 1;
	rc = CCERR_OK;
out:
	if (rc != CCERR_OK)
		cc_clear(sizeof(*key), key);
	EC_POINT_free(pt);
	BN_clear_free(d);
	EC_GROUP_free(g);
	BN_CTX_free(ctx);
	return rc;
}

int ccec_make_pub(size_t nbits,
    size_t qx_len, const uint8_t *qx,
    size_t qy_len, const uint8_t *qy,
    ccec_pub_ctx_t key)
{
	ccec_const_cp_t cp = ccec_get_cp(nbits);
	if (!cp || !qx || !qy || !key || qx_len == 0 || qy_len == 0)
		return CCERR_PARAMETER;
	if (qx_len > cp->nbytes || qy_len > cp->nbytes)
		return CCERR_PARAMETER;
	memset(key, 0, sizeof(*key));
	key->cp = cp;

	BN_CTX *ctx = BN_CTX_new();
	EC_GROUP *g = ec_new_group(cp);
	BIGNUM *x = BN_bin2bn(qx, (int)qx_len, NULL);
	BIGNUM *y = BN_bin2bn(qy, (int)qy_len, NULL);
	EC_POINT *pt = g ? EC_POINT_new(g) : NULL;
	int rc = CCERR_PARAMETER;
	if (!ctx || !g || !x || !y || !pt)
		goto out;
	if (!EC_POINT_set_affine_coordinates(g, pt, x, y, ctx))
		goto out;
	if (ec_store_point(g, pt, key, ctx) != 0)
		goto out;
	rc = CCERR_OK;
out:
	EC_POINT_free(pt);
	BN_free(x);
	BN_free(y);
	EC_GROUP_free(g);
	BN_CTX_free(ctx);
	return rc;
}

int ccec_get_pubkey_components(ccec_pub_ctx_t key, size_t *nbits,
    uint8_t *qx, size_t *qx_len,
    uint8_t *qy, size_t *qy_len)
{
	if (!key || !key->cp || !key->has_pub)
		return CCERR_PARAMETER;
	size_t nbytes = key->cp->nbytes;
	if (nbits)
		*nbits = key->cp->bitlen;
	if (qx && qx_len) {
		if (*qx_len < nbytes) {
			*qx_len = nbytes;
			return CCERR_PARAMETER;
		}
		memcpy(qx, key->x, nbytes);
		*qx_len = nbytes;
	} else if (qx_len) {
		*qx_len = nbytes;
	}
	if (qy && qy_len) {
		if (*qy_len < nbytes) {
			*qy_len = nbytes;
			return CCERR_PARAMETER;
		}
		memcpy(qy, key->y, nbytes);
		*qy_len = nbytes;
	} else if (qy_len) {
		*qy_len = nbytes;
	}
	return CCERR_OK;
}

int ccec_get_fullkey_components(ccec_full_ctx_t key, size_t *nbits,
    uint8_t *qx, size_t *qx_len,
    uint8_t *qy, size_t *qy_len,
    uint8_t *d, size_t *d_len)
{
	if (!key || !key->pub.cp || !key->has_priv)
		return CCERR_PARAMETER;
	int rc = ccec_get_pubkey_components(&key->pub, nbits, qx, qx_len, qy, qy_len);
	if (rc != CCERR_OK)
		return rc;
	size_t nbytes = key->pub.cp->nbytes;
	if (d && d_len) {
		if (*d_len < nbytes) {
			*d_len = nbytes;
			return CCERR_PARAMETER;
		}
		memcpy(d, key->d, nbytes);
		*d_len = nbytes;
	} else if (d_len) {
		*d_len = nbytes;
	}
	return CCERR_OK;
}

size_t ccec_x963_export_size(int fullkey, ccec_pub_ctx_t key)
{
	if (!key || !key->cp)
		return 0;
	return 1 + (fullkey ? 3 : 2) * key->cp->nbytes;
}

void ccec_x963_export(int fullkey, void *out, ccec_full_ctx_t key)
{
	if (!out || !key || !key->pub.cp)
		return;
	uint8_t *p = (uint8_t *)out;
	size_t nbytes = key->pub.cp->nbytes;
	p[0] = 0x04;
	memcpy(p + 1, key->pub.x, nbytes);
	memcpy(p + 1 + nbytes, key->pub.y, nbytes);
	if (fullkey && key->has_priv)
		memcpy(p + 1 + 2 * nbytes, key->d, nbytes);
}

size_t ccec_x963_import_pub_size(size_t in_len)
{
	if (in_len >= 1) {
		if ((in_len - 1) % 2 == 0) {
			ccec_const_cp_t cp = cp_from_nbytes((in_len - 1) / 2);
			if (cp)
				return cp->bitlen;
		}
		ccec_const_cp_t cp = cp_from_nbytes(in_len - 1);
		if (cp)
			return cp->bitlen;
	}
	return 0;
}

int ccec_x963_import_pub(ccec_const_cp_t cp, size_t in_len, const uint8_t *in,
    ccec_pub_ctx_t key)
{
	if (!cp || !in || !key || in_len < 1)
		return CCERR_PARAMETER;
	size_t uncomp = 1 + 2 * cp->nbytes;
	size_t comp = 1 + cp->nbytes;
	if (!((in_len == uncomp && in[0] == 0x04) ||
	      (in_len == comp && (in[0] == 0x02 || in[0] == 0x03))))
		return CCERR_PARAMETER;
	memset(key, 0, sizeof(*key));
	key->cp = cp;

	BN_CTX *ctx = BN_CTX_new();
	EC_GROUP *g = ec_new_group(cp);
	EC_POINT *pt = g ? EC_POINT_new(g) : NULL;
	int rc = CCERR_PARAMETER;
	if (!ctx || !g || !pt)
		goto out;
	if (!EC_POINT_oct2point(g, pt, in, in_len, ctx))
		goto out;
	if (ec_store_point(g, pt, key, ctx) != 0)
		goto out;
	rc = CCERR_OK;
out:
	EC_POINT_free(pt);
	EC_GROUP_free(g);
	BN_CTX_free(ctx);
	return rc;
}

size_t ccec_x963_import_priv_size(size_t in_len)
{
	if (in_len >= 1 && (in_len - 1) % 3 == 0) {
		ccec_const_cp_t cp = cp_from_nbytes((in_len - 1) / 3);
		if (cp)
			return cp->bitlen;
	}
	return 0;
}

int ccec_x963_import_priv(ccec_const_cp_t cp, size_t in_len, const uint8_t *in,
    ccec_full_ctx_t key)
{
	if (!cp || !in || !key)
		return CCERR_PARAMETER;
	size_t nbytes = cp->nbytes;
	if (in_len != 1 + 3 * nbytes || in[0] != 0x04)
		return CCERR_PARAMETER;
	memset(key, 0, sizeof(*key));
	key->pub.cp = cp;

	BN_CTX *ctx = BN_CTX_new();
	EC_GROUP *g = ec_new_group(cp);
	EC_POINT *pt = g ? EC_POINT_new(g) : NULL;
	EC_POINT *derived = g ? EC_POINT_new(g) : NULL;
	BIGNUM *d = BN_bin2bn(in + 1 + 2 * nbytes, (int)nbytes, NULL);
	int rc = CCERR_PARAMETER;
	if (!ctx || !g || !pt || !derived || !d)
		goto out;
	BN_set_flags(d, BN_FLG_CONSTTIME);
	const BIGNUM *order = EC_GROUP_get0_order(g);
	if (BN_is_zero(d) || BN_cmp(d, order) >= 0)
		goto out;
	if (!EC_POINT_oct2point(g, pt, in, 1 + 2 * nbytes, ctx))
		goto out;
	if (EC_POINT_is_at_infinity(g, pt) || !EC_POINT_is_on_curve(g, pt, ctx))
		goto out;
	if (!EC_POINT_mul(g, derived, d, NULL, NULL, ctx))
		goto out;
	if (EC_POINT_cmp(g, pt, derived, ctx) != 0)
		goto out;
	if (ec_store_point(g, pt, &key->pub, ctx) != 0)
		goto out;
	if (ec_bn_export(d, key->d, nbytes) != 0)
		goto out;
	bytes_to_ccn(key->d, nbytes, cp->n, key->k_units);
	key->has_priv = 1;
	rc = CCERR_OK;
out:
	if (rc != CCERR_OK)
		cc_clear(sizeof(*key), key);
	BN_clear_free(d);
	EC_POINT_free(derived);
	EC_POINT_free(pt);
	EC_GROUP_free(g);
	BN_CTX_free(ctx);
	return rc;
}

size_t ccec_compact_export_size(int fullkey, ccec_pub_ctx_t key)
{
	(void)fullkey;
	return (key && key->cp) ? key->cp->nbytes : 0;
}

void ccec_compact_export_pub(void *out, ccec_pub_ctx_t key)
{
	if (!out || !key || !key->cp || !key->has_pub)
		return;
	memcpy(out, key->x, key->cp->nbytes);
}

size_t ccec_compact_import_pub_size(size_t in_len)
{
	ccec_const_cp_t cp = cp_from_nbytes(in_len);
	return cp ? cp->bitlen : 0;
}

int ccec_compact_import_pub(ccec_const_cp_t cp, size_t in_len, const uint8_t *in,
    ccec_pub_ctx_t key)
{
	if (!cp || !in || !key || in_len != cp->nbytes)
		return CCERR_PARAMETER;
	memset(key, 0, sizeof(*key));
	key->cp = cp;

	BN_CTX *ctx = BN_CTX_new();
	EC_GROUP *g = ec_new_group(cp);
	BIGNUM *x = BN_bin2bn(in, (int)in_len, NULL);
	EC_POINT *pt = g ? EC_POINT_new(g) : NULL;
	int rc = CCERR_PARAMETER;
	if (!ctx || !g || !x || !pt)
		goto out;
	if (!EC_POINT_set_compressed_coordinates(g, pt, x, 0, ctx))
		goto out;
	if (ec_store_point(g, pt, key, ctx) != 0)
		goto out;
	// Of the two points with this x, the one with the smaller y is meant (draft-jivsov-ecc-compact-05, 4.1).
	if (!EC_POINT_invert(g, pt, ctx))
		goto out;
	struct ccec_pub_ctx other = { .cp = cp };
	if (ec_store_point(g, pt, &other, ctx) != 0)
		goto out;
	if (memcmp(other.y, key->y, cp->nbytes) < 0)
		memcpy(key->y, other.y, cp->nbytes);
	rc = CCERR_OK;
out:
	EC_POINT_free(pt);
	BN_free(x);
	EC_GROUP_free(g);
	BN_CTX_free(ctx);
	return rc;
}

/* Minimal strict DER encoder/decoder for ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }. */
static size_t der_len_bytes(size_t len)
{
	if (len < 128) return 1;
	if (len < 256) return 2;
	return 3;
}

static size_t der_put_len(uint8_t *out, size_t len)
{
	if (len < 128) {
		out[0] = (uint8_t)len;
		return 1;
	}
	if (len < 256) {
		out[0] = 0x81;
		out[1] = (uint8_t)len;
		return 2;
	}
	out[0] = 0x82;
	out[1] = (uint8_t)(len >> 8);
	out[2] = (uint8_t)len;
	return 3;
}

static int der_read_len(const uint8_t **p, const uint8_t *end, size_t *out)
{
	if (*p >= end)
		return -1;
	uint8_t b = *(*p)++;
	if ((b & 0x80) == 0) {
		*out = b;
		return 0;
	}
	size_t n = b & 0x7f;
	if (n == 0 || n > 2 || (size_t)(end - *p) < n)
		return -1;
	if ((*p)[0] == 0)
		return -1; /* non-minimal */
	size_t val = 0;
	for (size_t i = 0; i < n; i++)
		val = (val << 8) | *(*p)++;
	if (val < 128)
		return -1; /* non-minimal */
	*out = val;
	return 0;
}

static int der_encode_sig(const BIGNUM *r, const BIGNUM *s, uint8_t *out, size_t *out_len)
{
	uint8_t rb[CCEC_MAX_BYTES + 1], sb[CCEC_MAX_BYTES + 1];
	int rraw = BN_num_bytes(r);
	int sraw = BN_num_bytes(s);
	if (rraw <= 0 || sraw <= 0 ||
	    rraw > (int)CCEC_MAX_BYTES || sraw > (int)CCEC_MAX_BYTES)
		return -1;
	BN_bn2bin(r, rb + 1);
	BN_bn2bin(s, sb + 1);
	size_t rlen = (size_t)rraw;
	const uint8_t *rp = rb + 1;
	if (rp[0] & 0x80) {
		rb[0] = 0x00;
		rp = rb;
		rlen++;
	}
	size_t slen = (size_t)sraw;
	const uint8_t *sp = sb + 1;
	if (sp[0] & 0x80) {
		sb[0] = 0x00;
		sp = sb;
		slen++;
	}
	size_t seq_body = 1 + der_len_bytes(rlen) + rlen + 1 + der_len_bytes(slen) + slen;
	size_t total = 1 + der_len_bytes(seq_body) + seq_body;
	if (total > *out_len) {
		*out_len = total;
		return -1;
	}
	uint8_t *p = out;
	*p++ = 0x30;
	p += der_put_len(p, seq_body);
	*p++ = 0x02;
	p += der_put_len(p, rlen);
	memcpy(p, rp, rlen);
	p += rlen;
	*p++ = 0x02;
	p += der_put_len(p, slen);
	memcpy(p, sp, slen);
	p += slen;
	*out_len = (size_t)(p - out);
	return 0;
}

static int der_read_int(const uint8_t **p, const uint8_t *end, BIGNUM **out)
{
	if (*p >= end || *(*p)++ != 0x02)
		return -1;
	size_t len = 0;
	if (der_read_len(p, end, &len) != 0 || len == 0 || (size_t)(end - *p) < len)
		return -1;
	const uint8_t *d = *p;
	if (d[0] & 0x80)
		return -1; /* negative */
	if (len > 1 && d[0] == 0x00 && (d[1] & 0x80) == 0)
		return -1; /* unnecessary leading zero */
	BIGNUM *bn = BN_bin2bn(d, (int)len, NULL);
	if (!bn || BN_is_zero(bn)) {
		BN_free(bn);
		return -1;
	}
	*p += len;
	*out = bn;
	return 0;
}

static int der_decode_sig(const uint8_t *in, size_t in_len, BIGNUM **r, BIGNUM **s)
{
	const uint8_t *p = in;
	const uint8_t *end = in + in_len;
	size_t seq_len = 0;
	if (in_len < 6 || *p++ != 0x30)
		return -1;
	if (der_read_len(&p, end, &seq_len) != 0 || (size_t)(end - p) != seq_len)
		return -1;
	return der_read_int(&p, end, r) == 0 && der_read_int(&p, end, s) == 0 && p == end ? 0 : -1;
}

// The number a digest stands for: as many of its first bits as the order has.
static int ec_digest_number(const BIGNUM *order, size_t digest_len, const uint8_t *digest, BIGNUM *z)
{
	int bits = BN_num_bits(order);
	size_t most = (size_t)BN_num_bytes(order);
	size_t taken = digest_len < most ? digest_len : most;
	if (!BN_bin2bn(digest, (int)taken, z))
		return -1;
	if (8 * (int)taken > bits && !BN_rshift(z, z, 8 * (int)taken - bits))
		return -1;
	return 0;
}

// ECDSA (FIPS 186-5, 6.4). The secret numbers are multiplied by a random one before anything is divided by
// them or added to them, so that the time it takes says nothing of them:
// s = (k b)^-1 (b z + b d r) is k^-1 (z + d r).
int ccec_sign(ccec_full_ctx_t key, size_t digest_len, const uint8_t *digest,
    size_t *sig_len, uint8_t *sig, struct ccrng_state *rng)
{
	if (!key || !digest || !sig_len || !sig || digest_len == 0)
		return CCERR_PARAMETER;
	BN_CTX *ctx = BN_CTX_new();
	EC_GROUP *g = ec_new_group(key->pub.cp);
	EC_POINT *pt = g ? EC_POINT_new(g) : NULL;
	BIGNUM *d = g ? ec_load_priv(g, key) : NULL;
	BIGNUM *k = BN_new(), *b = BN_new(), *r = BN_new(), *s = BN_new(), *z = BN_new(), *t = BN_new();
	int rc = CCERR_PARAMETER;
	if (!ctx || !pt || !d || !k || !b || !r || !s || !z || !t)
		goto out;
	BN_set_flags(t, BN_FLG_CONSTTIME);
	BN_set_flags(s, BN_FLG_CONSTTIME);
	const BIGNUM *order = EC_GROUP_get0_order(g);
	if (ec_digest_number(order, digest_len, digest, z) != 0)
		goto out;
	for (int tries = 0; tries < 32; tries++) {
		if (ec_random_scalar(order, rng, k) != 0 || ec_random_scalar(order, rng, b) != 0)
			goto out;
		if (!EC_POINT_mul(g, pt, k, NULL, NULL, ctx) ||
		    !EC_POINT_get_affine_coordinates(g, pt, t, NULL, ctx) || !BN_nnmod(r, t, order, ctx))
			goto out;
		if (BN_is_zero(r))
			continue;
		if (!BN_mod_mul(s, b, d, order, ctx) || !BN_mod_mul(s, s, r, order, ctx) ||
		    !BN_mod_mul(t, b, z, order, ctx) || !BN_mod_add_quick(s, s, t, order))
			goto out;
		if (!BN_mod_mul(t, k, b, order, ctx) || !ossl_ec_group_do_inverse_ord(g, t, t, ctx) ||
		    !BN_mod_mul(s, s, t, order, ctx))
			goto out;
		if (BN_is_zero(s))
			continue;
		rc = der_encode_sig(r, s, sig, sig_len) == 0 ? CCERR_OK : CCERR_PARAMETER;
		break;
	}
out:
	BN_clear_free(t);
	BN_clear_free(z);
	BN_free(s);
	BN_free(r);
	BN_clear_free(b);
	BN_clear_free(k);
	BN_clear_free(d);
	EC_POINT_clear_free(pt);
	EC_GROUP_free(g);
	BN_CTX_free(ctx);
	return rc;
}

int ccec_verify(ccec_pub_ctx_t key, size_t digest_len, const uint8_t *digest,
    size_t sig_len, const uint8_t *sig, bool *valid)
{
	if (valid)
		*valid = false;
	if (!key || !digest || !sig || !valid || digest_len == 0)
		return CCERR_PARAMETER;
	BN_CTX *ctx = BN_CTX_new();
	EC_GROUP *g = ec_new_group(key->cp);
	EC_POINT *q = g ? ec_load_point(g, key, ctx) : NULL;
	EC_POINT *pt = g ? EC_POINT_new(g) : NULL;
	BIGNUM *z = BN_new(), *u = BN_new(), *v = BN_new(), *r = NULL, *s = NULL;
	int rc = CCERR_PARAMETER;
	if (!ctx || !q || !pt || !z || !u || !v)
		goto out;
	const BIGNUM *order = EC_GROUP_get0_order(g);
	rc = CCERR_OK;
	// Neither is 0: der_read_int() refuses that.
	if (der_decode_sig(sig, sig_len, &r, &s) != 0 || BN_cmp(r, order) >= 0 || BN_cmp(s, order) >= 0)
		goto out;
	rc = CCERR_PARAMETER;
	if (ec_digest_number(order, digest_len, digest, z) != 0 || !ossl_ec_group_do_inverse_ord(g, v, s, ctx) ||
	    !BN_mod_mul(u, z, v, order, ctx) || !BN_mod_mul(v, r, v, order, ctx) ||
	    !EC_POINT_mul(g, pt, u, q, v, ctx))
		goto out;
	rc = CCERR_OK;
	if (EC_POINT_is_at_infinity(g, pt))
		goto out;
	if (!EC_POINT_get_affine_coordinates(g, pt, u, NULL, ctx) || !BN_nnmod(v, u, order, ctx)) {
		rc = CCERR_PARAMETER;
		goto out;
	}
	*valid = BN_cmp(v, r) == 0;
out:
	BN_free(s);
	BN_free(r);
	BN_free(v);
	BN_free(u);
	BN_free(z);
	EC_POINT_free(pt);
	EC_POINT_free(q);
	EC_GROUP_free(g);
	BN_CTX_free(ctx);
	return rc;
}

int ccecdh_compute_shared_secret(ccec_full_ctx_t private_key,
    ccec_pub_ctx_t public_key,
    size_t *out_len, void *out,
    struct ccrng_state *masking_rng)
{
	(void)masking_rng;
	if (!private_key || !public_key || !out_len || !out)
		return CCERR_PARAMETER;
	if (!private_key->pub.cp || private_key->pub.cp != public_key->cp)
		return CCERR_PARAMETER;
	size_t nbytes = private_key->pub.cp->nbytes;
	if (*out_len < nbytes) {
		*out_len = nbytes;
		return CCERR_PARAMETER;
	}
	BN_CTX *ctx = BN_CTX_new();
	EC_GROUP *g = ec_new_group(public_key->cp);
	BIGNUM *d = g ? ec_load_priv(g, private_key) : NULL;
	EC_POINT *other = g ? ec_load_point(g, public_key, ctx) : NULL;
	EC_POINT *pt = g ? EC_POINT_new(g) : NULL;
	BIGNUM *x = BN_new();
	int rc = CCERR_PARAMETER;
	if (!ctx || !d || !other || !pt || !x)
		goto out;
	// The curves have no other subgroup, so a point on the curve is enough.
	if (!EC_POINT_mul(g, pt, NULL, other, d, ctx) || EC_POINT_is_at_infinity(g, pt) ||
	    !EC_POINT_get_affine_coordinates(g, pt, x, NULL, ctx) || ec_bn_export(x, out, nbytes) != 0)
		goto out;
	*out_len = nbytes;
	rc = CCERR_OK;
out:
	BN_clear_free(x);
	EC_POINT_clear_free(pt);
	EC_POINT_free(other);
	BN_clear_free(d);
	EC_GROUP_free(g);
	BN_CTX_free(ctx);
	return rc;
}

size_t ccec_diversify_min_entropy_len(ccec_const_cp_t cp)
{
	return cp ? cp->nbytes + 8 : 0;
}

static int diversify_scalars(const BIGNUM *order, size_t entropy_len,
    const uint8_t *entropy, BIGNUM *u, BIGNUM *v, BN_CTX *ctx)
{
	size_t half = entropy_len / 2;
	BIGNUM *om1 = BN_dup(order);
	BIGNUM *e1 = BN_bin2bn(entropy, (int)half, NULL);
	BIGNUM *e2 = BN_bin2bn(entropy + half, (int)half, NULL);
	int rc = -1;
	if (!om1 || !e1 || !e2)
		goto out;
	if (!BN_sub_word(om1, 1))
		goto out;
	if (!BN_mod(u, e1, om1, ctx) || !BN_add_word(u, 1))
		goto out;
	if (!BN_mod(v, e2, om1, ctx) || !BN_add_word(v, 1))
		goto out;
	rc = 0;
out:
	BN_clear_free(e2);
	BN_clear_free(e1);
	BN_free(om1);
	return rc;
}

int ccec_diversify_pub_twin(ccec_const_cp_t cp, ccec_pub_ctx_t pub,
    size_t entropy_len, const void *entropy,
    struct ccrng_state *masking_rng, ccec_pub_ctx_t out_pub)
{
	(void)masking_rng;
	if (!cp || !pub || !entropy || !out_pub ||
	    entropy_len < ccec_diversify_min_entropy_len(cp) * 2)
		return CCERR_PARAMETER;
	memset(out_pub, 0, sizeof(*out_pub));
	out_pub->cp = cp;

	BN_CTX *ctx = BN_CTX_new();
	EC_GROUP *g = ec_new_group(cp);
	EC_POINT *pt = g ? ec_load_point(g, pub, ctx) : NULL;
	EC_POINT *res = g ? EC_POINT_new(g) : NULL;
	BIGNUM *u = BN_new();
	BIGNUM *v = BN_new();
	int rc = CCERR_PARAMETER;
	if (!ctx || !g || !pt || !res || !u || !v)
		goto out;
	if (diversify_scalars(EC_GROUP_get0_order(g), entropy_len, entropy, u, v, ctx) != 0)
		goto out;
	if (!EC_POINT_mul(g, res, v, pt, u, ctx))
		goto out;
	if (ec_store_point(g, res, out_pub, ctx) != 0)
		goto out;
	rc = CCERR_OK;
out:
	BN_clear_free(v);
	BN_clear_free(u);
	EC_POINT_free(res);
	EC_POINT_free(pt);
	EC_GROUP_free(g);
	BN_CTX_free(ctx);
	return rc;
}

int ccec_diversify_priv_twin(ccec_const_cp_t cp, const cc_unit *k,
    size_t entropy_len, const void *entropy,
    struct ccrng_state *masking_rng, ccec_full_ctx_t out_priv)
{
	(void)masking_rng;
	if (!cp || !k || !entropy || !out_priv ||
	    entropy_len < ccec_diversify_min_entropy_len(cp) * 2)
		return CCERR_PARAMETER;
	memset(out_priv, 0, sizeof(*out_priv));
	out_priv->pub.cp = cp;

	uint8_t kbuf[CCEC_MAX_BYTES];
	ccn_to_bytes(cp->n, k, kbuf, cp->nbytes);

	BN_CTX *ctx = BN_CTX_new();
	EC_GROUP *g = ec_new_group(cp);
	BIGNUM *kb = BN_bin2bn(kbuf, (int)cp->nbytes, NULL);
	BIGNUM *u = BN_new();
	BIGNUM *v = BN_new();
	BIGNUM *d = BN_new();
	EC_POINT *pt = g ? EC_POINT_new(g) : NULL;
	int rc = CCERR_PARAMETER;
	if (!ctx || !g || !kb || !u || !v || !d || !pt)
		goto out;
	const BIGNUM *order = EC_GROUP_get0_order(g);
	BN_set_flags(kb, BN_FLG_CONSTTIME);
	BN_set_flags(d, BN_FLG_CONSTTIME);
	if (BN_is_zero(kb) || BN_cmp(kb, order) >= 0)
		goto out;
	if (diversify_scalars(order, entropy_len, entropy, u, v, ctx) != 0)
		goto out;
	if (!BN_mod_mul(d, u, kb, order, ctx) || !BN_mod_add(d, d, v, order, ctx))
		goto out;
	if (BN_is_zero(d))
		goto out;
	if (!EC_POINT_mul(g, pt, d, NULL, NULL, ctx))
		goto out;
	if (ec_store_point(g, pt, &out_priv->pub, ctx) != 0)
		goto out;
	if (ec_bn_export(d, out_priv->d, cp->nbytes) != 0)
		goto out;
	bytes_to_ccn(out_priv->d, cp->nbytes, cp->n, out_priv->k_units);
	out_priv->has_priv = 1;
	rc = CCERR_OK;
out:
	cc_clear(sizeof(kbuf), kbuf);
	if (rc != CCERR_OK)
		cc_clear(sizeof(*out_priv), out_priv);
	EC_POINT_free(pt);
	BN_clear_free(d);
	BN_clear_free(v);
	BN_clear_free(u);
	BN_clear_free(kb);
	EC_GROUP_free(g);
	BN_CTX_free(ctx);
	return rc;
}

int ccec_generate_blinding_keys(ccec_const_cp_t cp, struct ccrng_state *rng,
    ccec_full_ctx_t k, ccec_full_ctx_t kinv)
{
	if (!cp || !k || !kinv)
		return CCERR_PARAMETER;
	memset(k, 0, sizeof(*k));
	memset(kinv, 0, sizeof(*kinv));
	k->pub.cp = cp;
	kinv->pub.cp = cp;

	BN_CTX *ctx = BN_CTX_new();
	EC_GROUP *g = ec_new_group(cp);
	BIGNUM *kb = BN_new();
	BIGNUM *kib = BN_new();
	EC_POINT *p1 = g ? EC_POINT_new(g) : NULL;
	EC_POINT *p2 = g ? EC_POINT_new(g) : NULL;
	int rc = CCERR_PARAMETER;
	if (!ctx || !g || !kb || !kib || !p1 || !p2)
		goto out;
	const BIGNUM *order = EC_GROUP_get0_order(g);
	if (ec_random_scalar(order, rng, kb) != 0)
		goto out;
	if (!BN_mod_inverse(kib, kb, order, ctx))
		goto out;
	if (!EC_POINT_mul(g, p1, kb, NULL, NULL, ctx) ||
	    !EC_POINT_mul(g, p2, kib, NULL, NULL, ctx))
		goto out;
	if (ec_store_point(g, p1, &k->pub, ctx) != 0 ||
	    ec_store_point(g, p2, &kinv->pub, ctx) != 0)
		goto out;
	if (ec_bn_export(kb, k->d, cp->nbytes) != 0 ||
	    ec_bn_export(kib, kinv->d, cp->nbytes) != 0)
		goto out;
	bytes_to_ccn(k->d, cp->nbytes, cp->n, k->k_units);
	bytes_to_ccn(kinv->d, cp->nbytes, cp->n, kinv->k_units);
	k->has_priv = 1;
	kinv->has_priv = 1;
	rc = CCERR_OK;
out:
	if (rc != CCERR_OK) {
		cc_clear(sizeof(*k), k);
		cc_clear(sizeof(*kinv), kinv);
	}
	EC_POINT_free(p2);
	EC_POINT_free(p1);
	BN_clear_free(kib);
	BN_clear_free(kb);
	EC_GROUP_free(g);
	BN_CTX_free(ctx);
	return rc;
}

static int ec_scalar_mul_pub(ccec_full_ctx_t scalar_key,
    ccec_pub_ctx_t pk, ccec_pub_ctx_t out)
{
	if (!scalar_key || !pk || !out || !scalar_key->pub.cp || !pk->cp ||
	    scalar_key->pub.cp->nid != pk->cp->nid)
		return CCERR_PARAMETER;
	memset(out, 0, sizeof(*out));
	out->cp = pk->cp;

	BN_CTX *ctx = BN_CTX_new();
	EC_GROUP *g = ec_new_group(pk->cp);
	BIGNUM *s = g ? ec_load_priv(g, scalar_key) : NULL;
	EC_POINT *pt = g ? ec_load_point(g, pk, ctx) : NULL;
	EC_POINT *res = g ? EC_POINT_new(g) : NULL;
	int rc = CCERR_PARAMETER;
	if (!ctx || !g || !s || !pt || !res)
		goto out;
	if (!EC_POINT_mul(g, res, NULL, pt, s, ctx))
		goto out;
	if (ec_store_point(g, res, out, ctx) != 0)
		goto out;
	rc = CCERR_OK;
out:
	EC_POINT_free(res);
	EC_POINT_free(pt);
	BN_clear_free(s);
	EC_GROUP_free(g);
	BN_CTX_free(ctx);
	return rc;
}

int ccec_blind(struct ccrng_state *rng, ccec_full_ctx_t k,
    ccec_pub_ctx_t pk, ccec_pub_ctx_t blinded)
{
	(void)rng;
	return ec_scalar_mul_pub(k, pk, blinded);
}

int ccec_unblind(struct ccrng_state *rng, ccec_full_ctx_t kinv,
    ccec_pub_ctx_t blinded, ccec_pub_ctx_t unblinded)
{
	(void)rng;
	return ec_scalar_mul_pub(kinv, blinded, unblinded);
}

// What the curves' tables and ec_curve.c name of the parts of OpenSSL that are not here: its keys, their
// signatures, and the names of curves in certificates. Nothing above reaches any of it.
#define INSIDE __attribute__((visibility("hidden")))
INSIDE size_t ossl_ec_key_simple_priv2oct(const EC_KEY *key, unsigned char *buf, size_t len) { return 0; }
INSIDE int ossl_ec_key_simple_oct2priv(EC_KEY *key, const unsigned char *buf, size_t len) { return 0; }
INSIDE int ossl_ec_key_simple_generate_key(EC_KEY *key) { return 0; }
INSIDE int ossl_ec_key_simple_check_key(const EC_KEY *key) { return 0; }
INSIDE int ossl_ec_key_simple_generate_public_key(EC_KEY *key) { return 0; }
INSIDE int ossl_ecdh_simple_compute_key(unsigned char **out, size_t *len, const EC_POINT *point, const EC_KEY *key)
{ return 0; }
INSIDE int ossl_ecdsa_simple_sign_setup(EC_KEY *key, BN_CTX *ctx, BIGNUM **kinv, BIGNUM **r) { return 0; }
INSIDE ECDSA_SIG *ossl_ecdsa_simple_sign_sig(const unsigned char *digest, int len, const BIGNUM *kinv,
    const BIGNUM *r, EC_KEY *key) { return NULL; }
INSIDE int ossl_ecdsa_simple_verify_sig(const unsigned char *digest, int len, const ECDSA_SIG *sig, EC_KEY *key)
{ return 0; }
// A curve asks whether it has a name at all, and is a nameless one otherwise.
static const char named;
INSIDE ASN1_OBJECT *OBJ_nid2obj(int nid) { return (ASN1_OBJECT *)&named; }
INSIDE size_t OBJ_length(const ASN1_OBJECT *object) { return 1; }
INSIDE void ASN1_OBJECT_free(ASN1_OBJECT *object) { }
