// SPDX-License-Identifier: Apache-2.0
// RSA (ccrsa_*, cczp_*, ccn_*) backed by unmodified OpenSSL 3.5 crypto/bn.
// Private-key operations use BN_FLG_CONSTTIME, BN_mod_exp_mont_consttime, random blinding,
// and verify m^e == c (mod n) before returning output.
#include <corecrypto/cc.h>
#include <corecrypto/ccdigest.h>
#include <corecrypto/ccn.h>
#include <corecrypto/ccrng.h>
#include <corecrypto/ccrsa.h>
#include <corecrypto/cczp.h>
#include <openssl/bn.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

// =========================================================================
// ccn_* helpers (little-endian array of cc_unit)
// =========================================================================

size_t ccn_bitlen(cc_size n, const cc_unit *s)
{
	while (n > 0 && s[n - 1] == 0)
		n--;
	if (n == 0)
		return 0;
	cc_unit top = s[n - 1];
	size_t bits = (n - 1) * CCN_UNIT_BITS;
	while (top != 0) {
		bits++;
		top >>= 1;
	}
	return bits;
}

int ccn_cmpn(cc_size ns, const cc_unit *s, cc_size nt, const cc_unit *t)
{
	while (ns > 0 && s[ns - 1] == 0) ns--;
	while (nt > 0 && t[nt - 1] == 0) nt--;
	if (ns != nt)
		return ns < nt ? -1 : 1;
	for (cc_size i = ns; i > 0; i--) {
		if (s[i - 1] != t[i - 1])
			return s[i - 1] < t[i - 1] ? -1 : 1;
	}
	return 0;
}

size_t ccn_write_uint_size(cc_size n, const cc_unit *s)
{
	size_t bits = ccn_bitlen(n, s);
	return bits == 0 ? 1 : (bits + 7) / 8;
}

size_t ccn_write_int_size(cc_size n, const cc_unit *s)
{
	size_t bits = ccn_bitlen(n, s);
	if (bits == 0)
		return 1;
	// If MSB of highest byte is set, prepend a 0x00 sign byte.
	return (bits + 8) / 8;
}

void ccn_write_uint(cc_size n, const cc_unit *s, size_t out_size, void *out)
{
	uint8_t *dst = (uint8_t *)out;
	for (size_t i = 0; i < out_size; i++) {
		size_t byte_idx = out_size - 1 - i;
		size_t limb = byte_idx / CCN_UNIT_SIZE;
		size_t shift = (byte_idx % CCN_UNIT_SIZE) * 8;
		dst[i] = (limb < n) ? (uint8_t)(s[limb] >> shift) : 0;
	}
}

void ccn_write_uint_padded(cc_size n, const cc_unit *s, size_t out_size, uint8_t *out)
{
	ccn_write_uint(n, s, out_size, out);
}

void ccn_write_int(cc_size n, const cc_unit *s, size_t out_size, void *out)
{
	ccn_write_uint(n, s, out_size, out);
}

int ccn_read_uint(cc_size n, cc_unit *r, size_t data_size, const uint8_t *data)
{
	memset(r, 0, n * sizeof(cc_unit));
	// Skip leading zero bytes.
	while (data_size > 0 && *data == 0) {
		data++;
		data_size--;
	}
	if (data_size > n * CCN_UNIT_SIZE)
		return CCERR_PARAMETER;
	for (size_t i = 0; i < data_size; i++) {
		size_t byte_idx = data_size - 1 - i;
		size_t limb = byte_idx / CCN_UNIT_SIZE;
		size_t shift = (byte_idx % CCN_UNIT_SIZE) * 8;
		r[limb] |= ((cc_unit)data[i]) << shift;
	}
	return CCERR_OK;
}

// =========================================================================
// Internal BN <-> ccn conversion and context wiring
// =========================================================================

static BIGNUM *bn_new_ct(void)
{
	BIGNUM *b = BN_new();
	if (b)
		BN_set_flags(b, BN_FLG_CONSTTIME);
	return b;
}

static BIGNUM *bn_from_ccn(cc_size n, const cc_unit *s)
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

static int bn_to_ccn(const BIGNUM *b, cc_size n, cc_unit *out)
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

static void rsa_wire_ctx(ccrsa_full_ctx_t fk, cc_size n)
{
	fk->n = n;
	if (fk->max_n == 0 || fk->max_n < n)
		fk->max_n = n;
	fk->pub.n = n;
	fk->pub.zm = ccrsa_slot_zp(fk, 0);
	fk->pub.m = ccrsa_slot_val(fk, 0);
	fk->pub.e = ccrsa_slot_val(fk, 1);
	fk->pub.zm->n = n;
}

static void rsa_sync_pub(ccrsa_full_ctx_t fk)
{
	if (fk->pub.m == NULL || fk->pub.zm == NULL || fk->max_n == 0)
		rsa_wire_ctx(fk, fk->n);
}

static int rng_fill(struct ccrng_state *rng, size_t nbytes, uint8_t *out)
{
	if (!rng) {
		int err = 0;
		rng = ccrng(&err);
		if (!rng)
			return -1;
	}
	return ccrng_generate(rng, nbytes, out);
}

static int bn_rand_below(BIGNUM *r, const BIGNUM *max_val, struct ccrng_state *rng)
{
	int nbits = BN_num_bits(max_val);
	size_t nbytes = (size_t)((nbits + 7) / 8);
	uint8_t *buf = malloc(nbytes ? nbytes : 1);
	if (!buf)
		return 0;
	int ok = 0;
	for (int tries = 0; tries < 256; tries++) {
		if (rng_fill(rng, nbytes, buf) != 0)
			break;
		if (nbytes > 0 && (nbits % 8) != 0)
			buf[0] &= (uint8_t)((1u << (nbits % 8)) - 1u);
		if (!BN_bin2bn(buf, (int)nbytes, r))
			break;
		if (BN_cmp(r, max_val) < 0) {
			ok = 1;
			break;
		}
	}
	cc_clear(nbytes, buf);
	free(buf);
	return ok;
}

static int bn_is_probable_prime(const BIGNUM *n, BN_CTX *ctx, struct ccrng_state *rng)
{
	if (BN_is_negative(n) || BN_is_zero(n) || BN_is_one(n))
		return 0;
	if (BN_is_word(n, 2) || BN_is_word(n, 3))
		return 1;
	if (!BN_is_odd(n))
		return 0;
	static const BN_ULONG small_primes[] = {
		3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59,
		61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127,
		131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191,
		193, 197, 199, 211, 223, 227, 229, 233, 239, 241, 251, 257
	};
	for (size_t i = 0; i < sizeof(small_primes) / sizeof(small_primes[0]); i++) {
		if (BN_is_word(n, small_primes[i]))
			return 1;
		if (BN_mod_word(n, small_primes[i]) == 0)
			return 0;
	}
	BIGNUM *nm1 = bn_new_ct();
	BIGNUM *d = bn_new_ct();
	BIGNUM *a = bn_new_ct();
	BIGNUM *x = bn_new_ct();
	BIGNUM *range = bn_new_ct();
	int ok = 1;
	if (!nm1 || !d || !a || !x || !range) {
		ok = 0;
		goto out;
	}
	BN_sub(nm1, n, BN_value_one());
	BN_sub(range, nm1, BN_value_one());
	BN_copy(d, nm1);
	unsigned s_cnt = 0;
	while (!BN_is_odd(d)) {
		BN_rshift1(d, d);
		s_cnt++;
	}
	int rounds = BN_num_bits(n) >= 1024 ? 12 : 20;
	for (int i = 0; i < rounds; i++) {
		if (!bn_rand_below(a, range, rng)) { ok = 0; goto out; }
		BN_add_word(a, 2);
		if (!BN_mod_exp_mont_consttime(x, a, d, n, ctx, NULL)) { ok = 0; goto out; }
		if (BN_is_one(x) || BN_cmp(x, nm1) == 0)
			continue;
		int comp = 1;
		for (unsigned r = 1; r < s_cnt; r++) {
			if (!BN_mod_sqr(x, x, n, ctx)) { ok = 0; goto out; }
			if (BN_cmp(x, nm1) == 0) {
				comp = 0;
				break;
			}
		}
		if (comp) {
			ok = 0;
			goto out;
		}
	}
out:
	BN_clear_free(range);
	BN_clear_free(x);
	BN_clear_free(a);
	BN_clear_free(d);
	BN_clear_free(nm1);
	return ok;
}

static int bn_gen_prime(BIGNUM *p, size_t bits, const BIGNUM *e, BN_CTX *ctx, struct ccrng_state *rng)
{
	size_t nbytes = (bits + 7) / 8;
	uint8_t *buf = malloc(nbytes);
	BIGNUM *pm1 = bn_new_ct();
	BIGNUM *g = bn_new_ct();
	int ok = 0;
	if (!buf || !pm1 || !g)
		goto out;
	for (int tries = 0; tries < 20000; tries++) {
		if (rng_fill(rng, nbytes, buf) != 0)
			break;
		size_t top = bits % 8;
		if (top != 0)
			buf[0] &= (uint8_t)((1u << top) - 1u);
		// Set top two bits so p * q hits exact target bit length.
		if (top >= 2) {
			buf[0] |= (uint8_t)(3u << (top - 2));
		} else if (top == 1) {
			buf[0] |= 1u;
			if (nbytes > 1) buf[1] |= 0x80u;
		} else {
			buf[0] |= 0xc0u;
		}
		buf[nbytes - 1] |= 1u;
		if (!BN_bin2bn(buf, (int)nbytes, p))
			break;
		BN_set_flags(p, BN_FLG_CONSTTIME);
		BN_sub(pm1, p, BN_value_one());
		if (!BN_gcd(g, pm1, e, ctx) || !BN_is_one(g))
			continue;
		if (bn_is_probable_prime(p, ctx, rng)) {
			ok = 1;
			break;
		}
	}
out:
	if (buf) { cc_clear(nbytes, buf); free(buf); }
	BN_clear_free(g);
	BN_clear_free(pm1);
	return ok;
}

static int rsa_populate_priv(ccrsa_full_ctx_t fk, const BIGNUM *e, const BIGNUM *p_in, const BIGNUM *q_in)
{
	BN_CTX *ctx = BN_CTX_new();
	BIGNUM *p = bn_new_ct();
	BIGNUM *q = bn_new_ct();
	BIGNUM *n = bn_new_ct();
	BIGNUM *pm1 = bn_new_ct();
	BIGNUM *qm1 = bn_new_ct();
	BIGNUM *phi = bn_new_ct();
	BIGNUM *d = bn_new_ct();
	BIGNUM *dp = bn_new_ct();
	BIGNUM *dq = bn_new_ct();
	BIGNUM *qinv = bn_new_ct();
	int rc = CCERR_PARAMETER;

	if (!ctx || !p || !q || !n || !pm1 || !qm1 || !phi || !d || !dp || !dq || !qinv)
		goto out;
	if (BN_cmp(p_in, q_in) >= 0) {
		BN_copy(p, p_in);
		BN_copy(q, q_in);
	} else {
		BN_copy(p, q_in);
		BN_copy(q, p_in);
	}
	if (!BN_mul(n, p, q, ctx)) goto out;
	BN_sub(pm1, p, BN_value_one());
	BN_sub(qm1, q, BN_value_one());
	if (!BN_mul(phi, pm1, qm1, ctx)) goto out;
	if (!BN_mod_inverse(d, e, phi, ctx)) goto out;
	if (!BN_mod(dp, d, pm1, ctx)) goto out;
	if (!BN_mod(dq, d, qm1, ctx)) goto out;
	if (!BN_mod_inverse(qinv, q, p, ctx)) goto out;

	cc_size units = ccn_nof_size((size_t)BN_num_bytes(n));
	rsa_wire_ctx(fk, units);
	cc_size half = ccn_nof_size((size_t)BN_num_bytes(p));
	if (half < ccn_nof_size((size_t)BN_num_bytes(q)))
		half = ccn_nof_size((size_t)BN_num_bytes(q));
	if (half > fk->max_n)
		half = fk->max_n;

	if (bn_to_ccn(n, units, ccrsa_ctx_m(fk)) != 0) goto out;
	if (bn_to_ccn(e, units, ccrsa_ctx_e(fk)) != 0) goto out;
	if (bn_to_ccn(d, units, ccrsa_slot_val(fk, 2)) != 0) goto out;
	cczp_n(ccrsa_ctx_private_zp(fk)) = half;
	cczp_n(ccrsa_ctx_private_zq(fk)) = half;
	if (bn_to_ccn(p, half, cczp_prime(ccrsa_ctx_private_zp(fk))) != 0) goto out;
	if (bn_to_ccn(q, half, cczp_prime(ccrsa_ctx_private_zq(fk))) != 0) goto out;
	if (bn_to_ccn(dp, half, ccrsa_ctx_private_dp(fk)) != 0) goto out;
	if (bn_to_ccn(dq, half, ccrsa_ctx_private_dq(fk)) != 0) goto out;
	if (bn_to_ccn(qinv, half, ccrsa_ctx_private_qinv(fk)) != 0) goto out;
	fk->has_priv = 1;
	rc = CCERR_OK;
out:
	BN_clear_free(qinv);
	BN_clear_free(dq);
	BN_clear_free(dp);
	BN_clear_free(d);
	BN_clear_free(phi);
	BN_clear_free(qm1);
	BN_clear_free(pm1);
	BN_clear_free(n);
	BN_clear_free(q);
	BN_clear_free(p);
	BN_CTX_free(ctx);
	return rc;
}

// =========================================================================
// Key creation, generation, and component accessors
// =========================================================================

int ccrsa_init_pub(ccrsa_pub_ctx_t key, const cc_unit *modulus, const cc_unit *e)
{
	if (!key || !modulus || !e || key->n == 0)
		return CCERR_PARAMETER;
	if (key->m && key->m != modulus)
		memcpy(key->m, modulus, key->n * sizeof(cc_unit));
	if (key->e && key->e != e)
		memcpy(key->e, e, key->n * sizeof(cc_unit));
	if (key->zm)
		key->zm->n = key->n;
	return CCERR_OK;
}

int ccrsa_make_pub(ccrsa_pub_ctx_t pubk, size_t exp_nbytes, const uint8_t *exp,
	size_t mod_nbytes, const uint8_t *mod)
{
	if (!pubk || !exp || !mod || exp_nbytes == 0 || mod_nbytes == 0)
		return CCERR_PARAMETER;
	cc_size n = pubk->zm ? pubk->zm->n : pubk->n;
	if (n == 0)
		n = ccn_nof_size(mod_nbytes);
	pubk->n = n;
	if (pubk->zm)
		pubk->zm->n = n;
	if (ccn_read_uint(n, pubk->m, mod_nbytes, mod) != 0)
		return CCERR_PARAMETER;
	if (ccn_read_uint(n, pubk->e, exp_nbytes, exp) != 0)
		return CCERR_PARAMETER;
	return CCERR_OK;
}

int ccrsa_make_priv(ccrsa_full_ctx_t fullk, size_t exp_nbytes, const uint8_t *exp,
	size_t p_nbytes, const uint8_t *p_bytes, size_t q_nbytes, const uint8_t *q_bytes)
{
	if (!fullk || !exp || !p_bytes || !q_bytes)
		return CCERR_PARAMETER;
	BIGNUM *e = BN_bin2bn(exp, (int)exp_nbytes, NULL);
	BIGNUM *p = BN_bin2bn(p_bytes, (int)p_nbytes, NULL);
	BIGNUM *q = BN_bin2bn(q_bytes, (int)q_nbytes, NULL);
	int rc = CCERR_PARAMETER;
	if (e && p && q && !BN_is_zero(e) && !BN_is_zero(p) && !BN_is_zero(q)) {
		BN_set_flags(p, BN_FLG_CONSTTIME);
		BN_set_flags(q, BN_FLG_CONSTTIME);
		rc = rsa_populate_priv(fullk, e, p, q);
	}
	BN_clear_free(q);
	BN_clear_free(p);
	BN_clear_free(e);
	return rc;
}

int ccrsa_recover_priv(ccrsa_full_ctx_t fullk, size_t mod_nbytes, const uint8_t *mod,
	size_t e_nbytes, const uint8_t *e_bytes, size_t d_nbytes, const uint8_t *d_bytes,
	struct ccrng_state *rng)
{
	if (!fullk || !mod || !e_bytes || !d_bytes)
		return CCERR_PARAMETER;
	BN_CTX *ctx = BN_CTX_new();
	BIGNUM *n = BN_bin2bn(mod, (int)mod_nbytes, NULL);
	BIGNUM *e = BN_bin2bn(e_bytes, (int)e_nbytes, NULL);
	BIGNUM *d = BN_bin2bn(d_bytes, (int)d_nbytes, NULL);
	BIGNUM *k = bn_new_ct();
	BIGNUM *t = bn_new_ct();
	BIGNUM *g = bn_new_ct();
	BIGNUM *x = bn_new_ct();
	BIGNUM *y = bn_new_ct();
	BIGNUM *p = bn_new_ct();
	BIGNUM *q = bn_new_ct();
	BIGNUM *nm1 = bn_new_ct();
	int rc = CCERR_PARAMETER;
	if (!ctx || !n || !e || !d || !k || !t || !g || !x || !y || !p || !q || !nm1)
		goto out;
	BN_set_flags(d, BN_FLG_CONSTTIME);
	// k = e*d - 1 = 2^s * t
	if (!BN_mul(k, e, d, ctx) || !BN_sub(k, k, BN_value_one()))
		goto out;
	if (BN_is_zero(k) || BN_is_odd(k))
		goto out;
	BN_copy(t, k);
	unsigned s = 0;
	while (!BN_is_odd(t)) {
		BN_rshift1(t, t);
		s++;
	}
	BN_sub(nm1, n, BN_value_one());
	int found = 0;
	for (int tries = 0; tries < 200 && !found; tries++) {
		if (!bn_rand_below(g, nm1, rng))
			break;
		BN_add_word(g, 2);
		if (!BN_mod_exp_mont_consttime(x, g, t, n, ctx, NULL))
			break;
		for (unsigned i = 0; i < s; i++) {
			if (!BN_mod_sqr(y, x, n, ctx))
				break;
			if (BN_is_one(y) && !BN_is_one(x) && BN_cmp(x, nm1) != 0) {
				BN_sub(x, x, BN_value_one());
				if (BN_gcd(p, x, n, ctx) && !BN_is_one(p) && BN_cmp(p, n) < 0) {
					if (BN_div(q, NULL, n, p, ctx)) {
						found = 1;
						break;
					}
				}
			}
			BN_copy(x, y);
		}
	}
	if (found)
		rc = rsa_populate_priv(fullk, e, p, q);
out:
	BN_clear_free(nm1);
	BN_clear_free(q);
	BN_clear_free(p);
	BN_clear_free(y);
	BN_clear_free(x);
	BN_clear_free(g);
	BN_clear_free(t);
	BN_clear_free(k);
	BN_clear_free(d);
	BN_clear_free(e);
	BN_clear_free(n);
	BN_CTX_free(ctx);
	return rc;
}

int ccrsa_generate_key(size_t nbits, ccrsa_full_ctx_t fk, size_t e_size,
	const void *e_bytes, struct ccrng_state *rng)
{
	if (!fk || nbits < 16 || !e_bytes || e_size == 0)
		return CCERR_PARAMETER;
	BN_CTX *ctx = BN_CTX_new();
	BIGNUM *e = BN_bin2bn((const unsigned char *)e_bytes, (int)e_size, NULL);
	BIGNUM *p = bn_new_ct();
	BIGNUM *q = bn_new_ct();
	BIGNUM *n = bn_new_ct();
	int rc = CCERR_PARAMETER;
	if (!ctx || !e || !p || !q || !n || !BN_is_odd(e) || BN_cmp(e, BN_value_one()) <= 0)
		goto out;
	size_t pbits = (nbits + 1) / 2;
	size_t qbits = nbits - pbits;
	for (int attempt = 0; attempt < 32; attempt++) {
		if (!bn_gen_prime(p, pbits, e, ctx, rng))
			goto out;
		if (!bn_gen_prime(q, qbits, e, ctx, rng))
			goto out;
		if (BN_cmp(p, q) == 0)
			continue;
		if (!BN_mul(n, p, q, ctx))
			goto out;
		if ((size_t)BN_num_bits(n) == nbits) {
			rc = rsa_populate_priv(fk, e, p, q);
			break;
		}
	}
out:
	BN_clear_free(n);
	BN_clear_free(q);
	BN_clear_free(p);
	BN_clear_free(e);
	BN_CTX_free(ctx);
	return rc;
}

int ccrsa_generate_fips186_key(size_t nbits, ccrsa_full_ctx_t fk, size_t e_size,
	const void *e_bytes, struct ccrng_state *rng1, struct ccrng_state *rng2)
{
	(void)rng2;
	return ccrsa_generate_key(nbits, fk, e_size, e_bytes, rng1);
}

int ccrsa_get_pubkey_components(const ccrsa_pub_ctx_t pubk,
	uint8_t *modulus, size_t *modulusLength,
	uint8_t *exponent, size_t *exponentLength)
{
	if (!pubk || !pubk->m || !pubk->e)
		return CCERR_PARAMETER;
	size_t mlen = ccn_write_uint_size(pubk->n, pubk->m);
	size_t elen = ccn_write_uint_size(pubk->n, pubk->e);
	if (modulus && modulusLength) {
		if (*modulusLength < mlen) return CCERR_PARAMETER;
		ccn_write_uint(pubk->n, pubk->m, mlen, modulus);
		*modulusLength = mlen;
	}
	if (exponent && exponentLength) {
		if (*exponentLength < elen) return CCERR_PARAMETER;
		ccn_write_uint(pubk->n, pubk->e, elen, exponent);
		*exponentLength = elen;
	}
	return CCERR_OK;
}

int ccrsa_get_fullkey_components(const ccrsa_full_ctx_t key,
	uint8_t *modulus, size_t *modulusLength,
	uint8_t *exponent, size_t *exponentLength,
	uint8_t *p, size_t *pLength,
	uint8_t *q, size_t *qLength)
{
	if (!key || !key->has_priv)
		return CCERR_PARAMETER;
	rsa_sync_pub(key);
	cc_size n = key->n;
	size_t mlen = ccn_write_uint_size(n, ccrsa_ctx_m(key));
	size_t dlen = ccn_write_uint_size(n, ccrsa_slot_val(key, 2));
	cc_size pn = cczp_n(ccrsa_ctx_private_zp(key));
	cc_size qn = cczp_n(ccrsa_ctx_private_zq(key));
	size_t plen = ccn_write_uint_size(pn, cczp_prime(ccrsa_ctx_private_zp(key)));
	size_t qlen = ccn_write_uint_size(qn, cczp_prime(ccrsa_ctx_private_zq(key)));
	if (modulus && modulusLength) {
		if (*modulusLength < mlen) return CCERR_PARAMETER;
		ccn_write_uint(n, ccrsa_ctx_m(key), mlen, modulus);
		*modulusLength = mlen;
	}
	if (exponent && exponentLength) {
		if (*exponentLength < dlen) return CCERR_PARAMETER;
		ccn_write_uint(n, ccrsa_slot_val(key, 2), dlen, exponent);
		*exponentLength = dlen;
	}
	if (p && pLength) {
		if (*pLength < plen) return CCERR_PARAMETER;
		ccn_write_uint(pn, cczp_prime(ccrsa_ctx_private_zp(key)), plen, p);
		*pLength = plen;
	}
	if (q && qLength) {
		if (*qLength < qlen) return CCERR_PARAMETER;
		ccn_write_uint(qn, cczp_prime(ccrsa_ctx_private_zq(key)), qlen, q);
		*qLength = qlen;
	}
	return CCERR_OK;
}

// =========================================================================
// Minimal PKCS#1 ASN.1 DER encoder/decoder
// =========================================================================

static size_t der_len_size(size_t len)
{
	if (len < 128) return 1;
	size_t n = 1;
	while (len > 0) { n++; len >>= 8; }
	return n;
}

static size_t der_write_len(uint8_t *out, size_t len)
{
	if (len < 128) {
		out[0] = (uint8_t)len;
		return 1;
	}
	uint8_t tmp[8];
	size_t k = 0;
	while (len > 0) { tmp[k++] = (uint8_t)(len & 0xff); len >>= 8; }
	out[0] = (uint8_t)(0x80 | k);
	for (size_t i = 0; i < k; i++)
		out[1 + i] = tmp[k - 1 - i];
	return 1 + k;
}

static size_t der_uint_size(cc_size n, const cc_unit *val)
{
	size_t b = ccn_write_int_size(n, val);
	return 1 + der_len_size(b) + b;
}

static size_t der_write_uint(uint8_t *out, cc_size n, const cc_unit *val)
{
	size_t b = ccn_write_int_size(n, val);
	out[0] = 0x02;
	size_t pos = 1 + der_write_len(out + 1, b);
	ccn_write_uint(n, val, b, out + pos);
	return pos + b;
}

static int der_read_tlv(const uint8_t **p, const uint8_t *end, uint8_t expected_tag,
	const uint8_t **val, size_t *vlen)
{
	if (*p >= end || **p != expected_tag)
		return -1;
	(*p)++;
	if (*p >= end) return -1;
	size_t len = **p;
	(*p)++;
	if (len & 0x80) {
		size_t nlen = len & 0x7f;
		if (nlen == 0 || nlen > 4 || (size_t)(end - *p) < nlen)
			return -1;
		len = 0;
		for (size_t i = 0; i < nlen; i++)
			len = (len << 8) | *(*p)++;
	}
	if ((size_t)(end - *p) < len)
		return -1;
	*val = *p;
	*vlen = len;
	*p += len;
	return 0;
}

static int der_read_uint(const uint8_t **p, const uint8_t *end, const uint8_t **val, size_t *vlen)
{
	if (der_read_tlv(p, end, 0x02, val, vlen) != 0)
		return -1;
	while (*vlen > 1 && (*val)[0] == 0x00) {
		(*val)++;
		(*vlen)--;
	}
	return 0;
}

cc_size ccrsa_import_pub_n(size_t inlen, const uint8_t *der)
{
	if (!der || inlen == 0) return 0;
	const uint8_t *p = der, *end = der + inlen;
	const uint8_t *seq, *m, *e;
	size_t seqlen, mlen, elen;
	if (der_read_tlv(&p, end, 0x30, &seq, &seqlen) != 0) return 0;
	const uint8_t *sp = seq, *send = seq + seqlen;
	if (der_read_uint(&sp, send, &m, &mlen) != 0) return 0;
	if (der_read_uint(&sp, send, &e, &elen) != 0) return 0;
	if (sp != send || mlen == 0) return 0;
	return ccn_nof_size(mlen);
}

int ccrsa_import_pub(ccrsa_pub_ctx_t key, size_t inlen, const uint8_t *der)
{
	if (!key || !der || inlen == 0) return CCERR_PARAMETER;
	const uint8_t *p = der, *end = der + inlen;
	const uint8_t *seq, *m, *e;
	size_t seqlen, mlen, elen;
	if (der_read_tlv(&p, end, 0x30, &seq, &seqlen) != 0) return CCERR_PARAMETER;
	const uint8_t *sp = seq, *send = seq + seqlen;
	if (der_read_uint(&sp, send, &m, &mlen) != 0) return CCERR_PARAMETER;
	if (der_read_uint(&sp, send, &e, &elen) != 0) return CCERR_PARAMETER;
	if (sp != send) return CCERR_PARAMETER;
	return ccrsa_make_pub(key, elen, e, mlen, m);
}

size_t ccrsa_export_pub_size(const ccrsa_pub_ctx_t key)
{
	if (!key || !key->m || !key->e) return 0;
	size_t body = der_uint_size(key->n, key->m) + der_uint_size(key->n, key->e);
	return 1 + der_len_size(body) + body;
}

int ccrsa_export_pub(const ccrsa_pub_ctx_t key, size_t out_len, uint8_t *out)
{
	if (!key || !out) return CCERR_PARAMETER;
	size_t need = ccrsa_export_pub_size(key);
	if (need == 0 || out_len < need) return CCERR_PARAMETER;
	size_t body = der_uint_size(key->n, key->m) + der_uint_size(key->n, key->e);
	out[0] = 0x30;
	size_t pos = 1 + der_write_len(out + 1, body);
	pos += der_write_uint(out + pos, key->n, key->m);
	pos += der_write_uint(out + pos, key->n, key->e);
	return CCERR_OK;
}

cc_size ccrsa_import_priv_n(size_t inlen, const uint8_t *der)
{
	if (!der || inlen == 0) return 0;
	const uint8_t *p = der, *end = der + inlen;
	const uint8_t *seq, *v, *m, *e, *d, *pr, *qr, *dp, *dq, *qinv;
	size_t seqlen, vlen, mlen, elen, dlen, plen, qlen, dplen, dqlen, qinvlen;
	if (der_read_tlv(&p, end, 0x30, &seq, &seqlen) != 0) return 0;
	const uint8_t *sp = seq, *send = seq + seqlen;
	if (der_read_uint(&sp, send, &v, &vlen) != 0) return 0;
	if (der_read_uint(&sp, send, &m, &mlen) != 0) return 0;
	if (der_read_uint(&sp, send, &e, &elen) != 0) return 0;
	if (der_read_uint(&sp, send, &d, &dlen) != 0) return 0;
	if (der_read_uint(&sp, send, &pr, &plen) != 0) return 0;
	if (der_read_uint(&sp, send, &qr, &qlen) != 0) return 0;
	if (der_read_uint(&sp, send, &dp, &dplen) != 0) return 0;
	if (der_read_uint(&sp, send, &dq, &dqlen) != 0) return 0;
	if (der_read_uint(&sp, send, &qinv, &qinvlen) != 0) return 0;
	if (mlen == 0) return 0;
	return ccn_nof_size(mlen);
}

int ccrsa_import_priv(ccrsa_full_ctx_t key, size_t inlen, const uint8_t *der)
{
	if (!key || !der || inlen == 0) return CCERR_PARAMETER;
	const uint8_t *p = der, *end = der + inlen;
	const uint8_t *seq, *v, *m, *e, *d, *pr, *qr, *dp, *dq, *qinv;
	size_t seqlen, vlen, mlen, elen, dlen, plen, qlen, dplen, dqlen, qinvlen;
	if (der_read_tlv(&p, end, 0x30, &seq, &seqlen) != 0) return CCERR_PARAMETER;
	const uint8_t *sp = seq, *send = seq + seqlen;
	if (der_read_uint(&sp, send, &v, &vlen) != 0) return CCERR_PARAMETER;
	if (der_read_uint(&sp, send, &m, &mlen) != 0) return CCERR_PARAMETER;
	if (der_read_uint(&sp, send, &e, &elen) != 0) return CCERR_PARAMETER;
	if (der_read_uint(&sp, send, &d, &dlen) != 0) return CCERR_PARAMETER;
	if (der_read_uint(&sp, send, &pr, &plen) != 0) return CCERR_PARAMETER;
	if (der_read_uint(&sp, send, &qr, &qlen) != 0) return CCERR_PARAMETER;
	if (der_read_uint(&sp, send, &dp, &dplen) != 0) return CCERR_PARAMETER;
	if (der_read_uint(&sp, send, &dq, &dqlen) != 0) return CCERR_PARAMETER;
	if (der_read_uint(&sp, send, &qinv, &qinvlen) != 0) return CCERR_PARAMETER;
	return ccrsa_make_priv(key, elen, e, plen, pr, qlen, qr);
}

size_t ccrsa_export_priv_size(const ccrsa_full_ctx_t key)
{
	if (!key || !key->has_priv) return 0;
	cc_size n = key->n;
	cc_size pn = cczp_n(ccrsa_ctx_private_zp(key));
	cc_size qn = cczp_n(ccrsa_ctx_private_zq(key));
	size_t body = 3 /* version 0: 02 01 00 */
		+ der_uint_size(n, ccrsa_ctx_m(key))
		+ der_uint_size(n, ccrsa_ctx_e(key))
		+ der_uint_size(n, ccrsa_slot_val(key, 2))
		+ der_uint_size(pn, cczp_prime(ccrsa_ctx_private_zp(key)))
		+ der_uint_size(qn, cczp_prime(ccrsa_ctx_private_zq(key)))
		+ der_uint_size(pn, ccrsa_ctx_private_dp(key))
		+ der_uint_size(qn, ccrsa_ctx_private_dq(key))
		+ der_uint_size(pn, ccrsa_ctx_private_qinv(key));
	return 1 + der_len_size(body) + body;
}

int ccrsa_export_priv(const ccrsa_full_ctx_t key, size_t out_len, uint8_t *out)
{
	if (!key || !key->has_priv || !out) return CCERR_PARAMETER;
	size_t need = ccrsa_export_priv_size(key);
	if (need == 0 || out_len < need) return CCERR_PARAMETER;
	cc_size n = key->n;
	cc_size pn = cczp_n(ccrsa_ctx_private_zp(key));
	cc_size qn = cczp_n(ccrsa_ctx_private_zq(key));
	size_t body = 3
		+ der_uint_size(n, ccrsa_ctx_m(key))
		+ der_uint_size(n, ccrsa_ctx_e(key))
		+ der_uint_size(n, ccrsa_slot_val(key, 2))
		+ der_uint_size(pn, cczp_prime(ccrsa_ctx_private_zp(key)))
		+ der_uint_size(qn, cczp_prime(ccrsa_ctx_private_zq(key)))
		+ der_uint_size(pn, ccrsa_ctx_private_dp(key))
		+ der_uint_size(qn, ccrsa_ctx_private_dq(key))
		+ der_uint_size(pn, ccrsa_ctx_private_qinv(key));
	out[0] = 0x30;
	size_t pos = 1 + der_write_len(out + 1, body);
	out[pos++] = 0x02; out[pos++] = 0x01; out[pos++] = 0x00;
	pos += der_write_uint(out + pos, n, ccrsa_ctx_m(key));
	pos += der_write_uint(out + pos, n, ccrsa_ctx_e(key));
	pos += der_write_uint(out + pos, n, ccrsa_slot_val(key, 2));
	pos += der_write_uint(out + pos, pn, cczp_prime(ccrsa_ctx_private_zp(key)));
	pos += der_write_uint(out + pos, qn, cczp_prime(ccrsa_ctx_private_zq(key)));
	pos += der_write_uint(out + pos, pn, ccrsa_ctx_private_dp(key));
	pos += der_write_uint(out + pos, qn, ccrsa_ctx_private_dq(key));
	pos += der_write_uint(out + pos, pn, ccrsa_ctx_private_qinv(key));
	return CCERR_OK;
}

// =========================================================================
// Raw RSA public and blinded/fault-checked private operations
// =========================================================================

int ccrsa_pub_crypt(ccrsa_pub_ctx_t key, cc_unit *out, const cc_unit *in)
{
	if (!key || !out || !in || !key->m || !key->e)
		return CCERR_PARAMETER;
	BN_CTX *ctx = BN_CTX_new();
	BIGNUM *m = bn_from_ccn(key->n, key->m);
	BIGNUM *e = bn_from_ccn(key->n, key->e);
	BIGNUM *x = bn_from_ccn(key->n, in);
	BIGNUM *r = bn_new_ct();
	int rc = CCERR_PARAMETER;
	if (!ctx || !m || !e || !x || !r || BN_cmp(x, m) >= 0)
		goto out;
	if (!BN_mod_exp(r, x, e, m, ctx))
		goto out;
	rc = bn_to_ccn(r, key->n, out) == 0 ? CCERR_OK : CCERR_PARAMETER;
out:
	BN_clear_free(r);
	BN_clear_free(x);
	BN_clear_free(e);
	BN_clear_free(m);
	BN_CTX_free(ctx);
	return rc;
}

int ccrsa_priv_crypt(ccrsa_full_ctx_t key, cc_unit *out, const cc_unit *in)
{
	if (!key || !out || !in || !key->has_priv)
		return CCERR_PARAMETER;
	rsa_sync_pub(key);
	cc_size n = key->n;
	cc_size pn = cczp_n(ccrsa_ctx_private_zp(key));
	cc_size qn = cczp_n(ccrsa_ctx_private_zq(key));

	BN_CTX *ctx = BN_CTX_new();
	BIGNUM *mod = bn_from_ccn(n, ccrsa_ctx_m(key));
	BIGNUM *e = bn_from_ccn(n, ccrsa_ctx_e(key));
	BIGNUM *p = bn_from_ccn(pn, cczp_prime(ccrsa_ctx_private_zp(key)));
	BIGNUM *q = bn_from_ccn(qn, cczp_prime(ccrsa_ctx_private_zq(key)));
	BIGNUM *dp = bn_from_ccn(pn, ccrsa_ctx_private_dp(key));
	BIGNUM *dq = bn_from_ccn(qn, ccrsa_ctx_private_dq(key));
	BIGNUM *qinv = bn_from_ccn(pn, ccrsa_ctx_private_qinv(key));
	BIGNUM *c = bn_from_ccn(n, in);
	BIGNUM *r = bn_new_ct();
	BIGNUM *rinv = bn_new_ct();
	BIGNUM *re = bn_new_ct();
	BIGNUM *cb = bn_new_ct();
	BIGNUM *cp = bn_new_ct();
	BIGNUM *cq = bn_new_ct();
	BIGNUM *m1 = bn_new_ct();
	BIGNUM *m2 = bn_new_ct();
	BIGNUM *h = bn_new_ct();
	BIGNUM *mb = bn_new_ct();
	BIGNUM *m = bn_new_ct();
	BIGNUM *check = bn_new_ct();
	BIGNUM *nm1 = bn_new_ct();
	BIGNUM *g = bn_new_ct();
	int rc = CCERR_PARAMETER;

	if (!ctx || !mod || !e || !p || !q || !dp || !dq || !qinv || !c ||
		!r || !rinv || !re || !cb || !cp || !cq || !m1 || !m2 || !h ||
		!mb || !m || !check || !nm1 || !g)
		goto out;
	if (BN_cmp(c, mod) >= 0)
		goto out;

	// Choose blinding factor r in [2, mod-1) with gcd(r, mod) == 1.
	BN_sub(nm1, mod, BN_value_one());
	int got_r = 0;
	for (int tries = 0; tries < 64; tries++) {
		if (!bn_rand_below(r, nm1, NULL))
			goto out;
		if (BN_cmp(r, BN_value_one()) <= 0)
			continue;
		if (BN_gcd(g, r, mod, ctx) && BN_is_one(g)) {
			got_r = 1;
			break;
		}
	}
	if (!got_r) goto out;
	if (!BN_mod_inverse(rinv, r, mod, ctx)) goto out;
	if (!BN_mod_exp_mont_consttime(re, r, e, mod, ctx, NULL)) goto out;
	if (!BN_mod_mul(cb, c, re, mod, ctx)) goto out;

	// CRT exponentiation with constant-time Montgomery expmod.
	if (!BN_mod(cp, cb, p, ctx)) goto out;
	if (!BN_mod(cq, cb, q, ctx)) goto out;
	if (!BN_mod_exp_mont_consttime(m1, cp, dp, p, ctx, NULL)) goto out;
	if (!BN_mod_exp_mont_consttime(m2, cq, dq, q, ctx, NULL)) goto out;
	if (!BN_mod_sub(h, m1, m2, p, ctx)) goto out;
	if (!BN_mod_mul(h, h, qinv, p, ctx)) goto out;
	if (!BN_mul(mb, h, q, ctx)) goto out;
	if (!BN_add(mb, mb, m2)) goto out;

	// Unblind.
	if (!BN_mod_mul(m, mb, rinv, mod, ctx)) goto out;

	// Fault-injection check: verify m^e == c (mod n) before returning.
	if (!BN_mod_exp(check, m, e, mod, ctx) || BN_cmp(check, c) != 0) {
		cc_clear(n * sizeof(cc_unit), out);
		goto out;
	}

	rc = bn_to_ccn(m, n, out) == 0 ? CCERR_OK : CCERR_PARAMETER;
out:
	BN_clear_free(g);
	BN_clear_free(nm1);
	BN_clear_free(check);
	BN_clear_free(m);
	BN_clear_free(mb);
	BN_clear_free(h);
	BN_clear_free(m2);
	BN_clear_free(m1);
	BN_clear_free(cq);
	BN_clear_free(cp);
	BN_clear_free(cb);
	BN_clear_free(re);
	BN_clear_free(rinv);
	BN_clear_free(r);
	BN_clear_free(c);
	BN_clear_free(qinv);
	BN_clear_free(dq);
	BN_clear_free(dp);
	BN_clear_free(q);
	BN_clear_free(p);
	BN_clear_free(e);
	BN_clear_free(mod);
	BN_CTX_free(ctx);
	return rc;
}

// =========================================================================
// Helper: byte-array raw pub/priv crypt & MGF1
// =========================================================================

static int rsa_raw_pub_bytes(ccrsa_pub_ctx_t key, size_t k, const uint8_t *in, uint8_t *out)
{
	cc_size n = key->n;
	cc_unit *x = calloc(n, sizeof(cc_unit));
	cc_unit *y = calloc(n, sizeof(cc_unit));
	int rc = CCERR_PARAMETER;
	if (x && y && ccn_read_uint(n, x, k, in) == 0 && ccrsa_pub_crypt(key, y, x) == 0) {
		ccn_write_uint_padded(n, y, k, out);
		rc = CCERR_OK;
	}
	if (x) { cc_clear(n * sizeof(cc_unit), x); free(x); }
	if (y) { cc_clear(n * sizeof(cc_unit), y); free(y); }
	return rc;
}

static int rsa_raw_priv_bytes(ccrsa_full_ctx_t key, size_t k, const uint8_t *in, uint8_t *out)
{
	cc_size n = key->n;
	cc_unit *x = calloc(n, sizeof(cc_unit));
	cc_unit *y = calloc(n, sizeof(cc_unit));
	int rc = CCERR_PARAMETER;
	if (x && y && ccn_read_uint(n, x, k, in) == 0 && ccrsa_priv_crypt(key, y, x) == 0) {
		ccn_write_uint_padded(n, y, k, out);
		rc = CCERR_OK;
	}
	if (x) { cc_clear(n * sizeof(cc_unit), x); free(x); }
	if (y) { cc_clear(n * sizeof(cc_unit), y); free(y); }
	return rc;
}

static void mgf1_xor(const struct ccdigest_info *di, const uint8_t *seed, size_t seed_len,
	uint8_t *mask, size_t mask_len)
{
	size_t hlen = di->output_size;
	uint8_t *digest = malloc(hlen);
	if (!digest)
		return;
	uint32_t counter = 0;
	for (size_t off = 0; off < mask_len; off += hlen, counter++) {
		uint8_t c[4];
		CC_STORE32_BE(counter, c);
		ccdigest_di_decl(di, ctx);
		ccdigest_init(di, ctx);
		ccdigest_update(di, ctx, seed_len, seed);
		ccdigest_update(di, ctx, 4, c);
		ccdigest_final(di, ctx, digest);
		ccdigest_di_clear(di, ctx);
		size_t take = mask_len - off;
		if (take > hlen) take = hlen;
		for (size_t i = 0; i < take; i++)
			mask[off + i] ^= digest[i];
	}
	cc_clear(hlen, digest);
	free(digest);
}

// =========================================================================
// PKCS#1 v1.5 EME encryption / constant-time decryption
// =========================================================================

int ccrsa_encrypt_eme_pkcs1v15(ccrsa_pub_ctx_t key, struct ccrng_state *rng,
	size_t *r_size, uint8_t *r, size_t s_size, const uint8_t *s)
{
	if (!key || !r_size || !r || (!s && s_size > 0))
		return CCERR_PARAMETER;
	size_t k = ccn_write_uint_size(key->n, key->m);
	if (k < 11 || s_size > k - 11 || *r_size < k)
		return CCERR_PARAMETER;
	uint8_t *em = calloc(1, k);
	if (!em)
		return CCERR_PARAMETER;
	em[0] = 0x00;
	em[1] = 0x02;
	size_t ps_len = k - s_size - 3;
	for (size_t i = 0; i < ps_len; i++) {
		uint8_t b = 0;
		while (b == 0) {
			if (rng_fill(rng, 1, &b) != 0) {
				cc_clear(k, em);
				free(em);
				return CCERR_PARAMETER;
			}
		}
		em[2 + i] = b;
	}
	em[2 + ps_len] = 0x00;
	if (s_size > 0)
		memcpy(em + 3 + ps_len, s, s_size);
	int rc = rsa_raw_pub_bytes(key, k, em, r);
	if (rc == CCERR_OK)
		*r_size = k;
	cc_clear(k, em);
	free(em);
	return rc;
}

static unsigned int ct_is_zero(unsigned int x)
{
	return (unsigned int)((((uint64_t)x - 1ULL) >> 63) & 1ULL);
}

int ccrsa_decrypt_eme_pkcs1v15(ccrsa_full_ctx_t key,
	size_t *r_size, uint8_t *r, size_t s_size, const uint8_t *s)
{
	if (!key || !r_size || !r || !s)
		return CCERR_PARAMETER;
	rsa_sync_pub(key);
	size_t k = ccn_write_uint_size(key->n, ccrsa_ctx_m(key));
	if (k < 11 || s_size != k)
		return CCERR_PARAMETER;
	uint8_t *em = calloc(1, k);
	if (!em)
		return CCERR_PARAMETER;
	if (rsa_raw_priv_bytes(key, k, s, em) != CCERR_OK) {
		cc_clear(k, em);
		free(em);
		return CCERR_PARAMETER;
	}
	// Constant-time scan: check em[0] == 0x00, em[1] == 0x02, and first 0x00 at index >= 10.
	unsigned int bad = 0;
	bad |= em[0];
	bad |= (unsigned int)(em[1] ^ 0x02);
	unsigned int seen_zero = 0;
	size_t sep_idx = 0;
	for (size_t i = 2; i < k; i++) {
		unsigned int is_z = ct_is_zero(em[i]);
		unsigned int first = is_z & (seen_zero ^ 1u);
		sep_idx |= first ? i : 0;
		seen_zero |= is_z;
	}
	bad |= (seen_zero ^ 1u);
	bad |= (sep_idx < 10) ? 1u : 0u;
	size_t mlen = (bad == 0) ? (k - sep_idx - 1) : 0;
	if (mlen > *r_size)
		bad |= 1u;
	if (bad == 0) {
		if (mlen > 0)
			memcpy(r, em + sep_idx + 1, mlen);
		*r_size = mlen;
	}
	cc_clear(k, em);
	free(em);
	return bad == 0 ? CCERR_OK : CCERR_PARAMETER;
}

// =========================================================================
// OAEP encryption / constant-time decryption
// =========================================================================

int ccrsa_encrypt_oaep(ccrsa_pub_ctx_t key, const struct ccdigest_info *di,
	struct ccrng_state *rng, size_t *r_size, uint8_t *r,
	size_t s_size, const uint8_t *s, size_t parameter_data_len, const uint8_t *parameter_data)
{
	if (!key || !di || !r_size || !r || (!s && s_size > 0))
		return CCERR_PARAMETER;
	size_t k = ccn_write_uint_size(key->n, key->m);
	size_t hlen = di->output_size;
	if (k < 2 * hlen + 2 || s_size > k - 2 * hlen - 2 || *r_size < k)
		return CCERR_PARAMETER;
	uint8_t *em = calloc(1, k);
	if (!em)
		return CCERR_PARAMETER;
	uint8_t *seed = em + 1;
	uint8_t *db = em + 1 + hlen;
	size_t db_len = k - 1 - hlen;
	ccdigest(di, parameter_data_len, parameter_data ? parameter_data : (const uint8_t *)"", db);
	db[db_len - s_size - 1] = 0x01;
	if (s_size > 0)
		memcpy(db + db_len - s_size, s, s_size);
	if (rng_fill(rng, hlen, seed) != 0) {
		cc_clear(k, em);
		free(em);
		return CCERR_PARAMETER;
	}
	mgf1_xor(di, seed, hlen, db, db_len);
	mgf1_xor(di, db, db_len, seed, hlen);
	int rc = rsa_raw_pub_bytes(key, k, em, r);
	if (rc == CCERR_OK)
		*r_size = k;
	cc_clear(k, em);
	free(em);
	return rc;
}

int ccrsa_decrypt_oaep(ccrsa_full_ctx_t key, const struct ccdigest_info *di,
	size_t *r_size, uint8_t *r, size_t s_size, const uint8_t *s,
	size_t parameter_data_len, const uint8_t *parameter_data)
{
	if (!key || !di || !r_size || !r || !s)
		return CCERR_PARAMETER;
	rsa_sync_pub(key);
	size_t k = ccn_write_uint_size(key->n, ccrsa_ctx_m(key));
	size_t hlen = di->output_size;
	if (k < 2 * hlen + 2 || s_size != k)
		return CCERR_PARAMETER;
	uint8_t *em = calloc(1, k);
	uint8_t *lhash = calloc(1, hlen);
	if (!em || !lhash) {
		free(em); free(lhash);
		return CCERR_PARAMETER;
	}
	if (rsa_raw_priv_bytes(key, k, s, em) != CCERR_OK) {
		cc_clear(k, em);
		free(em); free(lhash);
		return CCERR_PARAMETER;
	}
	ccdigest(di, parameter_data_len, parameter_data ? parameter_data : (const uint8_t *)"", lhash);
	uint8_t *seed = em + 1;
	uint8_t *db = em + 1 + hlen;
	size_t db_len = k - 1 - hlen;
	mgf1_xor(di, db, db_len, seed, hlen);
	mgf1_xor(di, seed, hlen, db, db_len);

	// Branchless verification of em[0], lHash', PS (zeros), and 0x01 delimiter.
	unsigned int bad = em[0];
	bad |= (unsigned int)cc_cmp_safe(hlen, db, lhash);
	unsigned int seen_one = 0;
	size_t one_idx = 0;
	for (size_t i = hlen; i < db_len; i++) {
		unsigned int is_one = ct_is_zero(db[i] ^ 0x01u);
		unsigned int is_zero = ct_is_zero(db[i]);
		unsigned int first = is_one & (seen_one ^ 1u);
		one_idx |= first ? i : 0;
		seen_one |= is_one;
		// Any byte before the first 0x01 that is neither 0x00 nor 0x01 marks bad.
		bad |= ((seen_one ^ 1u) & (is_zero ^ 1u));
	}
	bad |= (seen_one ^ 1u);
	size_t mlen = (bad == 0) ? (db_len - one_idx - 1) : 0;
	if (mlen > *r_size)
		bad |= 1u;
	if (bad == 0) {
		if (mlen > 0)
			memcpy(r, db + one_idx + 1, mlen);
		*r_size = mlen;
	}
	cc_clear(k, em);
	cc_clear(hlen, lhash);
	free(em);
	free(lhash);
	return bad == 0 ? CCERR_OK : CCERR_PARAMETER;
}

// =========================================================================
// PKCS#1 v1.5 Sign / Verify (with DER DigestInfo prefixes for common hashes)
// =========================================================================

static const uint8_t *pkcs1_digest_prefix(const uint8_t *oid, size_t digest_len, size_t *prefix_len)
{
	// OID bytes match corecrypto/ccdigest.h conventions; match by length if oid is absent.
	(void)oid;
	static const uint8_t p_sha1[] = {
		0x30,0x21,0x30,0x09,0x06,0x05,0x2b,0x0e,0x03,0x02,0x1a,0x05,0x00,0x04,0x14
	};
	static const uint8_t p_sha224[] = {
		0x30,0x2d,0x30,0x0d,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x04,0x05,0x00,0x04,0x1c
	};
	static const uint8_t p_sha256[] = {
		0x30,0x31,0x30,0x0d,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x01,0x05,0x00,0x04,0x20
	};
	static const uint8_t p_sha384[] = {
		0x30,0x41,0x30,0x0d,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x02,0x05,0x00,0x04,0x30
	};
	static const uint8_t p_sha512[] = {
		0x30,0x51,0x30,0x0d,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x03,0x05,0x00,0x04,0x40
	};
	switch (digest_len) {
	case 20: *prefix_len = sizeof(p_sha1); return p_sha1;
	case 28: *prefix_len = sizeof(p_sha224); return p_sha224;
	case 32: *prefix_len = sizeof(p_sha256); return p_sha256;
	case 48: *prefix_len = sizeof(p_sha384); return p_sha384;
	case 64: *prefix_len = sizeof(p_sha512); return p_sha512;
	default: *prefix_len = 0; return NULL;
	}
}

int ccrsa_sign_pkcs1v15(ccrsa_full_ctx_t key, const uint8_t *oid,
	size_t digest_len, const uint8_t *digest, size_t *sig_len, uint8_t *sig)
{
	if (!key || !digest || !sig_len || !sig)
		return CCERR_PARAMETER;
	rsa_sync_pub(key);
	size_t k = ccn_write_uint_size(key->n, ccrsa_ctx_m(key));
	size_t plen = 0;
	const uint8_t *prefix = pkcs1_digest_prefix(oid, digest_len, &plen);
	if (*sig_len < k || k < plen + digest_len + 11)
		return CCERR_PARAMETER;
	uint8_t *em = calloc(1, k);
	if (!em)
		return CCERR_PARAMETER;
	size_t tlen = plen + digest_len;
	size_t ps_len = k - tlen - 3;
	em[0] = 0x00;
	em[1] = 0x01;
	memset(em + 2, 0xff, ps_len);
	em[2 + ps_len] = 0x00;
	if (plen > 0)
		memcpy(em + 3 + ps_len, prefix, plen);
	memcpy(em + 3 + ps_len + plen, digest, digest_len);
	int rc = rsa_raw_priv_bytes(key, k, em, sig);
	if (rc == CCERR_OK)
		*sig_len = k;
	cc_clear(k, em);
	free(em);
	return rc;
}

int ccrsa_verify_pkcs1v15_digest(ccrsa_pub_ctx_t key, const uint8_t *oid,
	size_t digest_len, const uint8_t *digest, size_t sig_len, const uint8_t *sig,
	uint8_t *fault_canary)
{
	if (fault_canary)
		memset(fault_canary, 0, sizeof(CCRSA_PKCS1_FAULT_CANARY));
	if (!key || !digest || !sig)
		return CCERR_INVALID_SIGNATURE;
	size_t k = ccn_write_uint_size(key->n, key->m);
	size_t plen = 0;
	const uint8_t *prefix = pkcs1_digest_prefix(oid, digest_len, &plen);
	if (sig_len != k || k < plen + digest_len + 11)
		return CCERR_INVALID_SIGNATURE;
	uint8_t *em = calloc(1, k);
	uint8_t *exp = calloc(1, k);
	if (!em || !exp) {
		free(em); free(exp);
		return CCERR_INVALID_SIGNATURE;
	}
	int ok = 0;
	if (rsa_raw_pub_bytes(key, k, sig, em) == CCERR_OK) {
		size_t tlen = plen + digest_len;
		size_t ps_len = k - tlen - 3;
		exp[0] = 0x00;
		exp[1] = 0x01;
		memset(exp + 2, 0xff, ps_len);
		exp[2 + ps_len] = 0x00;
		if (plen > 0)
			memcpy(exp + 3 + ps_len, prefix, plen);
		memcpy(exp + 3 + ps_len + plen, digest, digest_len);
		if (cc_cmp_safe(k, em, exp) == 0)
			ok = 1;
	}
	cc_clear(k, em);
	cc_clear(k, exp);
	free(em);
	free(exp);
	if (ok) {
		if (fault_canary)
			memcpy(fault_canary, CCRSA_PKCS1_FAULT_CANARY, sizeof(CCRSA_PKCS1_FAULT_CANARY));
		return CCERR_VALID_SIGNATURE;
	}
	return CCERR_INVALID_SIGNATURE;
}

// =========================================================================
// RSASSA-PSS Sign / Verify
// =========================================================================

int ccrsa_sign_pss(ccrsa_full_ctx_t key, const struct ccdigest_info *di,
	const struct ccdigest_info *mgf_di, size_t salt_len, struct ccrng_state *rng,
	size_t h_len, const uint8_t *h, size_t *sig_len, uint8_t *sig)
{
	if (!key || !di || !mgf_di || !h || !sig_len || !sig)
		return CCERR_PARAMETER;
	rsa_sync_pub(key);
	size_t mod_bits = ccn_bitlen(key->n, ccrsa_ctx_m(key));
	size_t em_bits = mod_bits - 1;
	size_t em_len = (em_bits + 7) / 8;
	size_t k = ccn_write_uint_size(key->n, ccrsa_ctx_m(key));
	size_t hlen = di->output_size;
	if (*sig_len < k || h_len != hlen || em_len < hlen + salt_len + 2)
		return CCERR_PARAMETER;

	uint8_t *em = calloc(1, k);
	uint8_t *salt = salt_len ? malloc(salt_len) : NULL;
	if (!em || (salt_len && !salt)) {
		free(em); free(salt);
		return CCERR_PARAMETER;
	}
	if (salt_len && rng_fill(rng, salt_len, salt) != 0) {
		cc_clear(salt_len, salt); free(salt); free(em);
		return CCERR_PARAMETER;
	}
	size_t off = k - em_len;
	size_t db_len = em_len - hlen - 1;
	uint8_t *db = em + off;
	uint8_t *hash = em + off + db_len;

	static const uint8_t zeros8[8] = {0};
	ccdigest_di_decl(di, ctx);
	ccdigest_init(di, ctx);
	ccdigest_update(di, ctx, 8, zeros8);
	ccdigest_update(di, ctx, h_len, h);
	if (salt_len)
		ccdigest_update(di, ctx, salt_len, salt);
	ccdigest_final(di, ctx, hash);
	ccdigest_di_clear(di, ctx);

	db[db_len - salt_len - 1] = 0x01;
	if (salt_len)
		memcpy(db + db_len - salt_len, salt, salt_len);
	mgf1_xor(mgf_di, hash, hlen, db, db_len);
	size_t top_zero_bits = 8 * em_len - em_bits;
	if (top_zero_bits > 0)
		db[0] &= (uint8_t)(0xffu >> top_zero_bits);
	em[k - 1] = 0xbc;

	int rc = rsa_raw_priv_bytes(key, k, em, sig);
	if (rc == CCERR_OK)
		*sig_len = k;
	if (salt) { cc_clear(salt_len, salt); free(salt); }
	cc_clear(k, em);
	free(em);
	return rc;
}

int ccrsa_verify_pss_digest(ccrsa_pub_ctx_t key, const struct ccdigest_info *di,
	const struct ccdigest_info *mgf_di, size_t digest_len, const uint8_t *digest,
	size_t sig_len, const uint8_t *sig, size_t salt_len, uint8_t *fault_canary)
{
	if (fault_canary)
		memset(fault_canary, 0, sizeof(CCRSA_PSS_FAULT_CANARY));
	if (!key || !di || !mgf_di || !digest || !sig)
		return CCERR_INVALID_SIGNATURE;
	size_t mod_bits = ccn_bitlen(key->n, key->m);
	size_t em_bits = mod_bits - 1;
	size_t em_len = (em_bits + 7) / 8;
	size_t k = ccn_write_uint_size(key->n, key->m);
	size_t hlen = di->output_size;
	if (sig_len != k || digest_len != hlen || em_len < hlen + salt_len + 2)
		return CCERR_INVALID_SIGNATURE;

	uint8_t *em = calloc(1, k);
	uint8_t *hp = calloc(1, hlen);
	if (!em || !hp) {
		free(em); free(hp);
		return CCERR_INVALID_SIGNATURE;
	}
	int ok = 0;
	if (rsa_raw_pub_bytes(key, k, sig, em) == CCERR_OK) {
		size_t off = k - em_len;
		size_t db_len = em_len - hlen - 1;
		uint8_t *db = em + off;
		uint8_t *hash = em + off + db_len;
		unsigned int bad = 0;
		for (size_t i = 0; i < off; i++) bad |= em[i];
		bad |= (unsigned int)(em[k - 1] ^ 0xbc);
		size_t top_zero_bits = 8 * em_len - em_bits;
		uint8_t top_mask = top_zero_bits > 0 ? (uint8_t)(0xffu << (8 - top_zero_bits)) : 0;
		bad |= (unsigned int)(db[0] & top_mask);
		mgf1_xor(mgf_di, hash, hlen, db, db_len);
		if (top_zero_bits > 0)
			db[0] &= (uint8_t)(0xffu >> top_zero_bits);
		for (size_t i = 0; i < db_len - salt_len - 1; i++)
			bad |= db[i];
		bad |= (unsigned int)(db[db_len - salt_len - 1] ^ 0x01);

		static const uint8_t zeros8[8] = {0};
		ccdigest_di_decl(di, ctx);
		ccdigest_init(di, ctx);
		ccdigest_update(di, ctx, 8, zeros8);
		ccdigest_update(di, ctx, digest_len, digest);
		if (salt_len)
			ccdigest_update(di, ctx, salt_len, db + db_len - salt_len);
		ccdigest_final(di, ctx, hp);
		ccdigest_di_clear(di, ctx);
		bad |= (unsigned int)cc_cmp_safe(hlen, hp, hash);
		ok = (bad == 0);
	}
	cc_clear(k, em);
	cc_clear(hlen, hp);
	free(em);
	free(hp);
	if (ok) {
		if (fault_canary)
			memcpy(fault_canary, CCRSA_PSS_FAULT_CANARY, sizeof(CCRSA_PSS_FAULT_CANARY));
		return CCERR_VALID_SIGNATURE;
	}
	return CCERR_INVALID_SIGNATURE;
}
