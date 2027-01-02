// SPDX-License-Identifier: Apache-2.0
// Hash-to-curve (RFC 9380) using expand_message_xmd and Simplified SWU (Section 6.6.2)
// backed by OpenSSL 3.5 crypto/bn and crypto/ec.
// Sources consulted: RFC 9380 Sections 5.3.1, 6.6.2, 8.2, 8.3, 8.4, and Appendix J.
#include <corecrypto/cc.h>
#include <corecrypto/ccec.h>
#include <corecrypto/cch2c.h>
#include <corecrypto/ccsha2.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

const struct cch2c_info cch2c_p256_sha256_sswu_ro_info = {
	.cp_fn = ccec_cp_256,
	.di_fn = ccsha256_di,
	.L = 48,
	.Z = -10,
	.count = 2,
};

const struct cch2c_info cch2c_p384_sha384_sswu_ro_info = {
	.cp_fn = ccec_cp_384,
	.di_fn = ccsha384_di,
	.L = 72,
	.Z = -12,
	.count = 2,
};

/* CommonCrypto-600035 CommonECCryptor.c references this symbol for P-384. */
const struct cch2c_info cch2c_p384_sha512_sswu_ro_info = {
	.cp_fn = ccec_cp_384,
	.di_fn = ccsha512_di,
	.L = 72,
	.Z = -12,
	.count = 2,
};

const struct cch2c_info cch2c_p521_sha512_sswu_ro_info = {
	.cp_fn = ccec_cp_521,
	.di_fn = ccsha512_di,
	.L = 98,
	.Z = -4,
	.count = 2,
};

/* RFC 9380 Section 5.3.1: expand_message_xmd */
static int expand_message_xmd(const struct ccdigest_info *di,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *dst, size_t dst_len,
    size_t len_in_bytes, uint8_t *out)
{
	if (!di || !out || len_in_bytes == 0 || len_in_bytes > 65535)
		return -1;
	size_t b_in_bytes = di->output_size;
	size_t s_in_bytes = di->block_size;
	if (b_in_bytes == 0 || b_in_bytes > 64 || s_in_bytes == 0 || s_in_bytes > 128)
		return -1;

	size_t ell = (len_in_bytes + b_in_bytes - 1) / b_in_bytes;
	if (ell > 255)
		return -1;

	/* Oversized DST per RFC 9380 Section 5.3.3. */
	uint8_t dst_hash[64];
	const uint8_t *dst_prime = dst;
	size_t dst_prime_len = dst_len;
	if (dst_len > 255) {
		static const uint8_t prefix[] = "H2C-OVERSIZE-DST-";
		ccdigest_di_decl(di, hctx);
		ccdigest_init(di, hctx);
		ccdigest_update(di, hctx, sizeof(prefix) - 1, prefix);
		ccdigest_update(di, hctx, dst_len, dst);
		ccdigest_final(di, hctx, dst_hash);
		dst_prime = dst_hash;
		dst_prime_len = b_in_bytes;
	}

	uint8_t dst_len_byte = (uint8_t)dst_prime_len;
	uint8_t z_pad[128];
	memset(z_pad, 0, s_in_bytes);
	uint8_t l_i_b_str[2] = {
		(uint8_t)(len_in_bytes >> 8),
		(uint8_t)(len_in_bytes & 0xff),
	};
	uint8_t zero = 0;

	/* b_0 = H(Z_pad || msg || l_i_b_str || I2OSP(0, 1) || DST_prime) */
	uint8_t b0[64];
	ccdigest_di_decl(di, ctx);
	ccdigest_init(di, ctx);
	ccdigest_update(di, ctx, s_in_bytes, z_pad);
	if (msg_len > 0)
		ccdigest_update(di, ctx, msg_len, msg);
	ccdigest_update(di, ctx, 2, l_i_b_str);
	ccdigest_update(di, ctx, 1, &zero);
	if (dst_prime_len > 0)
		ccdigest_update(di, ctx, dst_prime_len, dst_prime);
	ccdigest_update(di, ctx, 1, &dst_len_byte);
	ccdigest_final(di, ctx, b0);

	/* b_1 = H(b_0 || I2OSP(1, 1) || DST_prime) */
	uint8_t prev[64], tmp[64];
	uint8_t idx = 1;
	ccdigest_init(di, ctx);
	ccdigest_update(di, ctx, b_in_bytes, b0);
	ccdigest_update(di, ctx, 1, &idx);
	if (dst_prime_len > 0)
		ccdigest_update(di, ctx, dst_prime_len, dst_prime);
	ccdigest_update(di, ctx, 1, &dst_len_byte);
	ccdigest_final(di, ctx, prev);

	size_t written = 0;
	size_t copy = CC_MIN(b_in_bytes, len_in_bytes);
	memcpy(out, prev, copy);
	written += copy;

	for (size_t i = 2; i <= ell; i++) {
		for (size_t j = 0; j < b_in_bytes; j++)
			tmp[j] = (uint8_t)(b0[j] ^ prev[j]);
		idx = (uint8_t)i;
		ccdigest_init(di, ctx);
		ccdigest_update(di, ctx, b_in_bytes, tmp);
		ccdigest_update(di, ctx, 1, &idx);
		if (dst_prime_len > 0)
			ccdigest_update(di, ctx, dst_prime_len, dst_prime);
		ccdigest_update(di, ctx, 1, &dst_len_byte);
		ccdigest_final(di, ctx, prev);

		copy = CC_MIN(b_in_bytes, len_in_bytes - written);
		memcpy(out + written, prev, copy);
		written += copy;
	}

	cc_clear(sizeof(b0), b0);
	cc_clear(sizeof(prev), prev);
	cc_clear(sizeof(tmp), tmp);
	return 0;
}

static int sgn0(const BIGNUM *x)
{
	return BN_is_odd(x) ? 1 : 0;
}

/* RFC 9380 Section 6.6.2: Simplified SWU for AB != 0. */
static int map_to_curve_sswu(const EC_GROUP *group, const BIGNUM *p,
    const BIGNUM *A, const BIGNUM *B, const BIGNUM *Z,
    const BIGNUM *u, EC_POINT *out, BN_CTX *ctx)
{
	BIGNUM *tv1 = BN_new(), *tv2 = BN_new(), *tv3 = BN_new();
	BIGNUM *tv4 = BN_new(), *tv5 = BN_new(), *tv6 = BN_new();
	BIGNUM *x = BN_new(), *y = BN_new(), *y2 = BN_new();
	BIGNUM *x1 = BN_new(), *gx1 = BN_new(), *gx2 = BN_new();
	BIGNUM *c1 = BN_new(), *c2 = BN_new(), *t = BN_new();
	int rc = -1;

	if (!tv1 || !tv2 || !tv3 || !tv4 || !tv5 || !tv6 ||
	    !x || !y || !y2 || !x1 || !gx1 || !gx2 || !c1 || !c2 || !t)
		goto out;

	/* 1. tv1 = Z * u^2 */
	if (!BN_mod_sqr(tv1, u, p, ctx)) goto out;
	if (!BN_mod_mul(tv1, Z, tv1, p, ctx)) goto out;
	/* 2. tv2 = tv1^2 */
	if (!BN_mod_sqr(tv2, tv1, p, ctx)) goto out;
	/* 3. tv2 = tv2 + tv1 */
	if (!BN_mod_add(tv2, tv2, tv1, p, ctx)) goto out;
	/* 4. tv3 = tv2 + 1 */
	if (!BN_mod_add(tv3, tv2, BN_value_one(), p, ctx)) goto out;
	/* 5. tv3 = B * tv3 */
	if (!BN_mod_mul(tv3, B, tv3, p, ctx)) goto out;
	/* 6. tv4 = CMOV(Z, -tv2, tv2 != 0) */
	if (BN_is_zero(tv2)) {
		if (!BN_copy(tv4, Z)) goto out;
	} else {
		if (!BN_mod_sub(tv4, p, tv2, p, ctx)) goto out;
	}
	/* 7. tv4 = A * tv4 */
	if (!BN_mod_mul(tv4, A, tv4, p, ctx)) goto out;
	/* 8. gx1 = tv3^2 */
	if (!BN_mod_sqr(gx1, tv3, p, ctx)) goto out;
	/* 9. tv2 = tv4^2 */
	if (!BN_mod_sqr(tv2, tv4, p, ctx)) goto out;
	/* 10. tv6 = A * tv2 */
	if (!BN_mod_mul(tv6, A, tv2, p, ctx)) goto out;
	/* 11. gx1 = gx1 + tv6 */
	if (!BN_mod_add(gx1, gx1, tv6, p, ctx)) goto out;
	/* 12. gx1 = gx1 * tv3 */
	if (!BN_mod_mul(gx1, gx1, tv3, p, ctx)) goto out;
	/* 13. tv2 = tv2 * tv4 */
	if (!BN_mod_mul(tv2, tv2, tv4, p, ctx)) goto out;
	/* 14. tv6 = B * tv2 */
	if (!BN_mod_mul(tv6, B, tv2, p, ctx)) goto out;
	/* 15. gx1 = gx1 + tv6 */
	if (!BN_mod_add(gx1, gx1, tv6, p, ctx)) goto out;

	/* Standard SSWU branch using x1 = tv3 / tv4 and x2 = tv1 * x1 (valid since tv4 != 0). */
	if (!BN_mod_inverse(tv5, tv4, p, ctx)) goto out;
	if (!BN_mod_mul(x1, tv3, tv5, p, ctx)) goto out;

	/* gx1_norm = x1^3 + A*x1 + B */
	if (!BN_mod_sqr(t, x1, p, ctx)) goto out;
	if (!BN_mod_mul(gx1, t, x1, p, ctx)) goto out;
	if (!BN_mod_mul(t, A, x1, p, ctx)) goto out;
	if (!BN_mod_add(gx1, gx1, t, p, ctx)) goto out;
	if (!BN_mod_add(gx1, gx1, B, p, ctx)) goto out;

	/* x2 = tv1 * x1; gx2 = x2^3 + A*x2 + B */
	if (!BN_mod_mul(c1, tv1, x1, p, ctx)) goto out;
	if (!BN_mod_sqr(t, c1, p, ctx)) goto out;
	if (!BN_mod_mul(gx2, t, c1, p, ctx)) goto out;
	if (!BN_mod_mul(t, A, c1, p, ctx)) goto out;
	if (!BN_mod_add(gx2, gx2, t, p, ctx)) goto out;
	if (!BN_mod_add(gx2, gx2, B, p, ctx)) goto out;

	if (BN_mod_sqrt(y, gx1, p, ctx) != NULL) {
		if (!BN_copy(x, x1)) goto out;
	} else {
		if (BN_mod_sqrt(y, gx2, p, ctx) == NULL) goto out;
		if (!BN_copy(x, c1)) goto out;
	}

	/* Ensure sgn0(u) == sgn0(y). */
	if (sgn0(u) != sgn0(y)) {
		if (!BN_mod_sub(y2, p, y, p, ctx)) goto out;
		if (!BN_copy(y, y2)) goto out;
	}

	if (!EC_POINT_set_affine_coordinates(group, out, x, y, ctx))
		goto out;
	rc = 0;

out:
	BN_free(t); BN_free(c2); BN_free(c1);
	BN_free(gx2); BN_free(gx1); BN_free(x1);
	BN_free(y2); BN_free(y); BN_free(x);
	BN_free(tv6); BN_free(tv5); BN_free(tv4);
	BN_free(tv3); BN_free(tv2); BN_free(tv1);
	return rc;
}

int cch2c(const struct cch2c_info *info,
    size_t dst_nbytes, const void *dst,
    size_t data_nbytes, const void *data,
    ccec_pub_ctx_t out)
{
	if (!info || !info->cp_fn || !info->di_fn || !out)
		return CCERR_PARAMETER;
	if (dst_nbytes > 0 && !dst)
		return CCERR_PARAMETER;
	if (data_nbytes > 0 && !data)
		return CCERR_PARAMETER;

	ccec_const_cp_t cp = info->cp_fn();
	const struct ccdigest_info *di = info->di_fn();
	if (!cp || !di)
		return CCERR_PARAMETER;

	memset(out, 0, sizeof(*out));
	out->cp = cp;

	size_t uniform_len = (size_t)info->count * info->L;
	uint8_t *uniform = calloc(1, uniform_len);
	BN_CTX *ctx = BN_CTX_new();
	EC_GROUP *group = EC_GROUP_new_by_curve_name(cp->nid);
	BIGNUM *p = BN_new(), *A = BN_new(), *B = BN_new(), *Z = BN_new();
	BIGNUM *u0 = BN_new(), *u1 = BN_new();
	BIGNUM *px = BN_new(), *py = BN_new();
	EC_POINT *q0 = group ? EC_POINT_new(group) : NULL;
	EC_POINT *q1 = group ? EC_POINT_new(group) : NULL;
	EC_POINT *pt = group ? EC_POINT_new(group) : NULL;
	int rc = CCERR_PARAMETER;

	if (!uniform || !ctx || !group || !p || !A || !B || !Z ||
	    !u0 || !u1 || !px || !py || !q0 || !q1 || !pt)
		goto out;

	if (!EC_GROUP_get_curve(group, p, A, B, ctx))
		goto out;
	if (info->Z < 0) {
		if (!BN_set_word(Z, (BN_ULONG)(-info->Z))) goto out;
		if (!BN_mod_sub(Z, p, Z, p, ctx)) goto out;
	} else {
		if (!BN_set_word(Z, (BN_ULONG)info->Z)) goto out;
	}

	if (expand_message_xmd(di, (const uint8_t *)data, data_nbytes,
	    (const uint8_t *)dst, dst_nbytes, uniform_len, uniform) != 0)
		goto out;

	if (!BN_bin2bn(uniform, (int)info->L, u0) || !BN_mod(u0, u0, p, ctx))
		goto out;
	if (!BN_bin2bn(uniform + info->L, (int)info->L, u1) || !BN_mod(u1, u1, p, ctx))
		goto out;

	if (map_to_curve_sswu(group, p, A, B, Z, u0, q0, ctx) != 0)
		goto out;
	if (map_to_curve_sswu(group, p, A, B, Z, u1, q1, ctx) != 0)
		goto out;
	if (!EC_POINT_add(group, pt, q0, q1, ctx))
		goto out;

	/* P-256, P-384, P-521 all have cofactor h = 1. */
	if (EC_POINT_is_at_infinity(group, pt))
		goto out;
	if (!EC_POINT_get_affine_coordinates(group, pt, px, py, ctx))
		goto out;
	if (BN_bn2binpad(px, out->x, (int)cp->nbytes) != (int)cp->nbytes)
		goto out;
	if (BN_bn2binpad(py, out->y, (int)cp->nbytes) != (int)cp->nbytes)
		goto out;
	out->has_pub = 1;
	rc = CCERR_OK;

out:
	if (uniform) { cc_clear(uniform_len, uniform); free(uniform); }
	EC_POINT_free(pt); EC_POINT_free(q1); EC_POINT_free(q0);
	BN_free(py); BN_free(px);
	BN_free(u1); BN_free(u0);
	BN_free(Z); BN_free(B); BN_free(A); BN_free(p);
	EC_GROUP_free(group);
	BN_CTX_free(ctx);
	return rc;
}
