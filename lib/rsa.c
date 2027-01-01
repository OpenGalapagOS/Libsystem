/* SPDX-License-Identifier: Apache-2.0 */
#include <corecrypto/cc.h>
#include <corecrypto/ccdigest.h>
#include <corecrypto/ccn.h>
#include <corecrypto/ccrng.h>
#include <corecrypto/ccrsa.h>
#include <corecrypto/cczp.h>

#include <openssl/bn.h>

#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* ---- Constant-time helpers ---- */

int cc_cmp_safe(size_t num, const void *s1, const void *s2)
{
	const volatile uint8_t *a = (const volatile uint8_t *)s1;
	const volatile uint8_t *b = (const volatile uint8_t *)s2;
	uint8_t diff = 0;
	size_t i;
	for (i = 0; i < num; i++)
		diff |= (uint8_t)(a[i] ^ b[i]);
	return diff ? 1 : 0;
}

static uint32_t ct_is_zero_u32(uint32_t x)
{
	return (uint32_t)((~(x | (0u - x))) >> 31);
}

static uint32_t ct_eq_u32(uint32_t a, uint32_t b)
{
	return ct_is_zero_u32(a ^ b);
}

static uint32_t ct_lt_u32(uint32_t a, uint32_t b)
{
	return (uint32_t)((a ^ ((a ^ b) | ((a - b) ^ b))) >> 31);
}

/* ---- ccn & cczp helpers (little-endian 64-bit limbs) ---- */

size_t ccn_bitlen(cc_size n, const cc_unit *s)
{
	size_t i;
	if (!s)
		return 0;
	for (i = n; i > 0; i--) {
		cc_unit w = s[i - 1];
		if (w != 0) {
			size_t bits = (i - 1) * CCN_UNIT_BITS;
			while (w) {
				bits++;
				w >>= 1;
			}
			return bits;
		}
	}
	return 0;
}

size_t cczp_bitlen(cczp_const_t zp)
{
	if (!zp)
		return 0;
	return ccn_bitlen(zp->n, zp->prime);
}

int ccn_cmpn(cc_size ns, const cc_unit *s, cc_size nt, const cc_unit *t)
{
	size_t maxn = ns > nt ? ns : nt;
	size_t i;
	for (i = maxn; i > 0; i--) {
		cc_unit vs = (i - 1 < ns) ? s[i - 1] : 0;
		cc_unit vt = (i - 1 < nt) ? t[i - 1] : 0;
		if (vs != vt)
			return vs < vt ? -1 : 1;
	}
	return 0;
}

int ccn_read_uint(cc_size n, cc_unit *r, size_t data_size, const uint8_t *data)
{
	size_t i;
	if (!r)
		return -1;
	while (data_size > 0 && data && data[0] == 0) {
		data++;
		data_size--;
	}
	if (data_size > ccn_sizeof_n(n))
		return -1;
	memset(r, 0, ccn_sizeof_n(n));
	for (i = 0; i < data_size; i++) {
		uint8_t b = data[data_size - 1 - i];
		size_t limb = i / CCN_UNIT_SIZE;
		size_t shift = (i % CCN_UNIT_SIZE) * 8;
		r[limb] |= ((cc_unit)b) << shift;
	}
	return CCERR_OK;
}

size_t ccn_write_uint_size(cc_size n, const cc_unit *s)
{
	size_t bits = ccn_bitlen(n, s);
	return (bits + 7) / 8;
}

void ccn_write_uint(cc_size n, const cc_unit *s, size_t out_size, void *out)
{
	uint8_t *dst = (uint8_t *)out;
	size_t need = ccn_write_uint_size(n, s);
	size_t i;
	if (!dst || out_size == 0)
		return;
	if (need == 0) {
		memset(dst, 0, out_size);
		return;
	}
	if (out_size < need)
		need = out_size;
	for (i = 0; i < out_size; i++) {
		size_t byte_pos = out_size - 1 - i;
		size_t limb = i / CCN_UNIT_SIZE;
		size_t shift = (i % CCN_UNIT_SIZE) * 8;
		uint8_t b = (limb < n) ? (uint8_t)(s[limb] >> shift) : 0;
		dst[byte_pos] = b;
	}
	(void)need;
}

void ccn_write_uint_padded(cc_size n, const cc_unit *s, size_t out_size, void *out)
{
	ccn_write_uint(n, s, out_size, out);
}

size_t ccn_write_int_size(cc_size n, const cc_unit *s)
{
	size_t bits = ccn_bitlen(n, s);
	if (bits == 0)
		return 1;
	return (bits + 8) / 8;
}

void ccn_write_int(cc_size n, const cc_unit *s, size_t out_size, void *out)
{
	ccn_write_uint(n, s, out_size, out);
}

/* ---- Internal ccn <-> BIGNUM helpers ---- */

static BIGNUM *ccn_to_bn(cc_size n, const cc_unit *u, int consttime)
{
	uint8_t buf[CCRSA_MAX_BYTES];
	size_t sz;
	BIGNUM *bn;
	if (n > CCRSA_MAX_UNITS)
		return NULL;
	bn = BN_new();
	if (!bn)
		return NULL;
	if (consttime)
		BN_set_flags(bn, BN_FLG_CONSTTIME);
	sz = ccn_write_uint_size(n, u);
	if (sz > 0) {
		ccn_write_uint(n, u, sz, buf);
		if (!BN_bin2bn(buf, (int)sz, bn)) {
			cc_clear(sz, buf);
			BN_clear_free(bn);
			return NULL;
		}
		cc_clear(sz, buf);
	}
	return bn;
}

static int bn_to_ccn(const BIGNUM *bn, cc_size n, cc_unit *u)
{
	uint8_t buf[CCRSA_MAX_BYTES];
	int sz;
	int rc;
	if (!bn || !u || n > CCRSA_MAX_UNITS)
		return -1;
	sz = BN_num_bytes(bn);
	if (sz < 0 || (size_t)sz > ccn_sizeof_n(n))
		return -1;
	if (sz == 0) {
		memset(u, 0, ccn_sizeof_n(n));
		return 0;
	}
	if (BN_bn2bin(bn, buf) != sz) {
		cc_clear((size_t)sz, buf);
		return -1;
	}
	rc = ccn_read_uint(n, u, (size_t)sz, buf);
	cc_clear((size_t)sz, buf);
	return rc;
}

static int ccrng_fill(struct ccrng_state *rng, uint8_t *out, size_t len)
{
	int err = 0;
	if (len == 0)
		return 0;
	if (!rng) {
		rng = ccrng(&err);
		if (!rng || err != 0)
			return -1;
	}
	return ccrng_generate(rng, len, out);
}

static int bn_rand_coprime(BIGNUM *r, const BIGNUM *m, BN_CTX *ctx, struct ccrng_state *rng)
{
	uint8_t buf[CCRSA_MAX_BYTES];
	int nbytes = BN_num_bytes(m);
	BIGNUM *g = BN_new();
	int attempt;
	if (!g || nbytes <= 0 || (size_t)nbytes > sizeof(buf)) {
		BN_clear_free(g);
		return 0;
	}
	for (attempt = 0; attempt < 64; attempt++) {
		if (ccrng_fill(rng, buf, (size_t)nbytes) != 0)
			break;
		if (!BN_bin2bn(buf, nbytes, r))
			break;
		if (!BN_nnmod(r, r, m, ctx))
			break;
		if (BN_is_zero(r) || BN_is_one(r))
			continue;
		if (BN_gcd(g, r, m, ctx) && BN_is_one(g)) {
			cc_clear((size_t)nbytes, buf);
			BN_clear_free(g);
			return 1;
		}
	}
	cc_clear((size_t)nbytes, buf);
	BN_clear_free(g);
	return 0;
}

/* ---- Digest / MGF1 helpers ---- */

static int hash_one(const struct ccdigest_info *di, const void *data, size_t len, uint8_t *out)
{
	ccdigest(di, len, data, out);
	return 0;
}

static int mgf1(const struct ccdigest_info *di, const uint8_t *seed, size_t seed_len,
	uint8_t *mask, size_t mask_len)
{
	uint8_t ctr[4];
	uint8_t digest[128];
	uint8_t *tmp;
	uint32_t counter = 0;
	size_t off = 0;
	if (!di || di->output_size == 0 || di->output_size > sizeof(digest))
		return -1;
	tmp = malloc(seed_len + 4);
	if (!tmp)
		return -1;
	if (seed_len)
		memcpy(tmp, seed, seed_len);
	while (off < mask_len) {
		size_t take = mask_len - off;
		if (take > di->output_size)
			take = di->output_size;
		CC_STORE32_BE(counter, ctr);
		memcpy(tmp + seed_len, ctr, 4);
		hash_one(di, tmp, seed_len + 4, digest);
		memcpy(mask + off, digest, take);
		off += take;
		counter++;
	}
	cc_clear(seed_len + 4, tmp);
	cc_clear(sizeof(digest), digest);
	free(tmp);
	return 0;
}

/* RFC 8017 Section 9.2 Table 1 DigestInfo DER prefixes. */
static const uint8_t kDI_SHA1[] = {
	0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14
};
static const uint8_t kDI_SHA224[] = {
	0x30, 0x2d, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04,
	0x05, 0x00, 0x04, 0x1c
};
static const uint8_t kDI_SHA256[] = {
	0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
	0x05, 0x00, 0x04, 0x20
};
static const uint8_t kDI_SHA384[] = {
	0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02,
	0x05, 0x00, 0x04, 0x30
};
static const uint8_t kDI_SHA512[] = {
	0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03,
	0x05, 0x00, 0x04, 0x40
};

static const uint8_t *lookup_digest_info(const uint8_t *oid, size_t digest_len, size_t *out_len)
{
	if (oid) {
		if (memcmp(oid, kDI_SHA1 + 6, 5) == 0 && digest_len == 20) {
			*out_len = sizeof(kDI_SHA1);
			return kDI_SHA1;
		}
		if (memcmp(oid, kDI_SHA224 + 6, 9) == 0 && digest_len == 28) {
			*out_len = sizeof(kDI_SHA224);
			return kDI_SHA224;
		}
		if (memcmp(oid, kDI_SHA256 + 6, 9) == 0 && digest_len == 32) {
			*out_len = sizeof(kDI_SHA256);
			return kDI_SHA256;
		}
		if (memcmp(oid, kDI_SHA384 + 6, 9) == 0 && digest_len == 48) {
			*out_len = sizeof(kDI_SHA384);
			return kDI_SHA384;
		}
		if (memcmp(oid, kDI_SHA512 + 6, 9) == 0 && digest_len == 64) {
			*out_len = sizeof(kDI_SHA512);
			return kDI_SHA512;
		}
		return NULL;
	}
	/* Fallback when ccdigest_info.oid is NULL in this repo's digest tables. */
	switch (digest_len) {
	case 20:
		*out_len = sizeof(kDI_SHA1);
		return kDI_SHA1;
	case 28:
		*out_len = sizeof(kDI_SHA224);
		return kDI_SHA224;
	case 32:
		*out_len = sizeof(kDI_SHA256);
		return kDI_SHA256;
	case 48:
		*out_len = sizeof(kDI_SHA384);
		return kDI_SHA384;
	case 64:
		*out_len = sizeof(kDI_SHA512);
		return kDI_SHA512;
	default:
		return NULL;
	}
}

/* ---- Minimal strict ASN.1 DER helpers for PKCS#1 RSAPublicKey / RSAPrivateKey ---- */

static size_t der_len_size(size_t len)
{
	if (len < 128)
		return 1;
	if (len <= 0xff)
		return 2;
	if (len <= 0xffff)
		return 3;
	return 4;
}

static size_t der_write_len(uint8_t *out, size_t len)
{
	if (len < 128) {
		if (out)
			out[0] = (uint8_t)len;
		return 1;
	}
	if (len <= 0xff) {
		if (out) {
			out[0] = 0x81;
			out[1] = (uint8_t)len;
		}
		return 2;
	}
	if (len <= 0xffff) {
		if (out) {
			out[0] = 0x82;
			out[1] = (uint8_t)(len >> 8);
			out[2] = (uint8_t)len;
		}
		return 3;
	}
	if (out) {
		out[0] = 0x83;
		out[1] = (uint8_t)(len >> 16);
		out[2] = (uint8_t)(len >> 8);
		out[3] = (uint8_t)len;
	}
	return 4;
}

static size_t der_uint_body_size(cc_size n, const cc_unit *u)
{
	uint8_t buf[CCRSA_MAX_BYTES];
	size_t sz = ccn_write_uint_size(n, u);
	if (sz == 0)
		return 1;
	ccn_write_uint(n, u, sz, buf);
	if (buf[0] & 0x80)
		sz++;
	cc_clear(sizeof(buf), buf);
	return sz;
}

static size_t der_uint_size(cc_size n, const cc_unit *u)
{
	size_t body = der_uint_body_size(n, u);
	return 1 + der_len_size(body) + body;
}

static size_t der_write_uint(uint8_t *out, cc_size n, const cc_unit *u)
{
	uint8_t buf[CCRSA_MAX_BYTES];
	size_t sz = ccn_write_uint_size(n, u);
	size_t body, off = 0;
	int pad = 0;
	if (sz == 0) {
		body = 1;
		buf[0] = 0;
	} else {
		ccn_write_uint(n, u, sz, buf);
		if (buf[0] & 0x80)
			pad = 1;
		body = sz + (size_t)pad;
	}
	out[off++] = 0x02;
	off += der_write_len(out + off, body);
	if (pad)
		out[off++] = 0x00;
	if (sz == 0) {
		out[off++] = 0x00;
	} else {
		memcpy(out + off, buf, sz);
		off += sz;
	}
	cc_clear(sizeof(buf), buf);
	return off;
}

static int der_read_tlv(const uint8_t *in, size_t inlen, uint8_t expected_tag,
	const uint8_t **val, size_t *vlen, size_t *consumed)
{
	size_t off = 0, len = 0;
	if (!in || inlen < 2 || in[0] != expected_tag)
		return -1;
	off = 1;
	if ((in[off] & 0x80) == 0) {
		len = in[off++];
	} else {
		size_t nbytes = in[off++] & 0x7f;
		size_t i;
		if (nbytes == 0 || nbytes > 4 || off + nbytes > inlen)
			return -1;
		for (i = 0; i < nbytes; i++)
			len = (len << 8) | in[off++];
		if (len < 128)
			return -1; /* non-minimal length */
	}
	if (off + len > inlen)
		return -1;
	*val = in + off;
	*vlen = len;
	*consumed = off + len;
	return 0;
}

static int der_read_uint_bytes(const uint8_t *in, size_t inlen,
	const uint8_t **mag, size_t *mag_len, size_t *consumed)
{
	const uint8_t *v = NULL;
	size_t vlen = 0;
	if (der_read_tlv(in, inlen, 0x02, &v, &vlen, consumed) != 0)
		return -1;
	if (vlen == 0 || (v[0] & 0x80) != 0)
		return -1; /* negative integer rejected */
	if (vlen > 1 && v[0] == 0 && (v[1] & 0x80) == 0)
		return -1; /* non-minimal DER integer */
	if (vlen > 1 && v[0] == 0) {
		v++;
		vlen--;
	}
	*mag = v;
	*mag_len = vlen;
	return 0;
}

/* ---- Key initialization / setup ---- */

static int populate_crt_from_pq(ccrsa_full_ctx_t fk, const BIGNUM *p_in, const BIGNUM *q_in,
	const BIGNUM *e_in, BN_CTX *ctx)
{
	BIGNUM *p = BN_dup(p_in);
	BIGNUM *q = BN_dup(q_in);
	BIGNUM *n = BN_new(), *p1 = BN_new(), *q1 = BN_new(), *phi = BN_new();
	BIGNUM *d = BN_new(), *dp = BN_new(), *dq = BN_new(), *qinv = BN_new();
	cc_size kn, pn, qn;
	int ok = 0;

	if (!p || !q || !n || !p1 || !q1 || !phi || !d || !dp || !dq || !qinv)
		goto out;
	BN_set_flags(p, BN_FLG_CONSTTIME);
	BN_set_flags(q, BN_FLG_CONSTTIME);
	BN_set_flags(d, BN_FLG_CONSTTIME);
	BN_set_flags(dp, BN_FLG_CONSTTIME);
	BN_set_flags(dq, BN_FLG_CONSTTIME);
	BN_set_flags(qinv, BN_FLG_CONSTTIME);

	/* Ensure p > q as required by CommonRSACryptor.c CCRSAGetCRTComponents. */
	if (BN_cmp(p, q) < 0)
		BN_swap(p, q);
	if (!BN_mul(n, p, q, ctx))
		goto out;
	if (!BN_sub(p1, p, BN_value_one()) || !BN_sub(q1, q, BN_value_one()))
		goto out;
	if (!BN_mul(phi, p1, q1, ctx))
		goto out;
	if (!BN_mod_inverse(d, e_in, phi, ctx))
		goto out;
	if (!BN_nnmod(dp, d, p1, ctx) || !BN_nnmod(dq, d, q1, ctx))
		goto out;
	if (!BN_mod_inverse(qinv, q, p, ctx))
		goto out;

	kn = ccn_nof((size_t)BN_num_bits(n));
	pn = ccn_nof((size_t)BN_num_bits(p));
	qn = ccn_nof((size_t)BN_num_bits(q));
	if (kn > CCRSA_MAX_UNITS || pn > CCRSA_MAX_UNITS || qn > CCRSA_MAX_UNITS)
		goto out;

	memset(fk, 0, sizeof(*fk));
	fk->pub.zm.n = kn;
	fk->zp.n = pn;
	fk->zq.n = qn;
	if (bn_to_ccn(n, kn, fk->pub.zm.prime) != 0)
		goto out;
	if (bn_to_ccn(e_in, kn, fk->pub.e) != 0)
		goto out;
	if (bn_to_ccn(d, kn, fk->d) != 0)
		goto out;
	if (bn_to_ccn(p, pn, fk->zp.prime) != 0)
		goto out;
	if (bn_to_ccn(q, qn, fk->zq.prime) != 0)
		goto out;
	if (bn_to_ccn(dp, pn, fk->dp) != 0)
		goto out;
	if (bn_to_ccn(dq, qn, fk->dq) != 0)
		goto out;
	if (bn_to_ccn(qinv, pn, fk->qinv) != 0)
		goto out;

	ok = 1;
out:
	BN_clear_free(p);
	BN_clear_free(q);
	BN_clear_free(n);
	BN_clear_free(p1);
	BN_clear_free(q1);
	BN_clear_free(phi);
	BN_clear_free(d);
	BN_clear_free(dp);
	BN_clear_free(dq);
	BN_clear_free(qinv);
	return ok ? CCERR_OK : -1;
}

int ccrsa_init_pub(ccrsa_pub_ctx_t key, const cc_unit *modulus, const cc_unit *e)
{
	cc_size n;
	if (!key || !modulus || !e)
		return -1;
	n = key->zm.n;
	if (n == 0 || n > CCRSA_MAX_UNITS)
		return -1;
	memcpy(key->zm.prime, modulus, ccn_sizeof_n(n));
	memcpy(key->e, e, ccn_sizeof_n(n));
	return CCERR_OK;
}

int ccrsa_make_pub(ccrsa_pub_ctx_t key, size_t exp_nbytes, const uint8_t *exp,
	size_t mod_nbytes, const uint8_t *mod)
{
	cc_size n;
	if (!key || !exp || !mod || mod_nbytes == 0 || exp_nbytes == 0)
		return -1;
	n = key->zm.n;
	if (n == 0 || n > CCRSA_MAX_UNITS)
		return -1;
	if (ccn_read_uint(n, key->zm.prime, mod_nbytes, mod) != 0)
		return -1;
	if (ccn_read_uint(n, key->e, exp_nbytes, exp) != 0)
		return -1;
	if (ccn_bitlen(n, key->zm.prime) < 2 || ccn_bitlen(n, key->e) < 2)
		return -1;
	return CCERR_OK;
}

int ccrsa_make_priv(ccrsa_full_ctx_t fk, size_t exp_nbytes, const uint8_t *exp,
	size_t p_nbytes, const uint8_t *p_bytes, size_t q_nbytes, const uint8_t *q_bytes)
{
	BIGNUM *e = NULL, *p = NULL, *q = NULL;
	BN_CTX *ctx = BN_CTX_secure_new();
	int rc = -1;

	if (!fk || !exp || !p_bytes || !q_bytes || !ctx)
		goto out;
	e = BN_bin2bn(exp, (int)exp_nbytes, NULL);
	p = BN_bin2bn(p_bytes, (int)p_nbytes, NULL);
	q = BN_bin2bn(q_bytes, (int)q_nbytes, NULL);
	if (!e || !p || !q || BN_is_zero(e) || BN_is_zero(p) || BN_is_zero(q))
		goto out;
	rc = populate_crt_from_pq(fk, p, q, e, ctx);
out:
	BN_CTX_free(ctx);
	BN_clear_free(e);
	BN_clear_free(p);
	BN_clear_free(q);
	return rc;
}

int ccrsa_recover_priv(ccrsa_full_ctx_t fk,
	size_t mod_nbytes, const uint8_t *mod,
	size_t e_nbytes, const uint8_t *e_bytes,
	size_t d_nbytes, const uint8_t *d_bytes,
	struct ccrng_state *rng)
{
	BIGNUM *n = NULL, *e = NULL, *d = NULL, *k = NULL, *r = NULL;
	BIGNUM *g = NULL, *x = NULL, *y = NULL, *p = NULL, *q = NULL, *tmp = NULL;
	BN_CTX *ctx = BN_CTX_secure_new();
	int t = 0, i, attempt, rc = -1;

	if (!fk || !mod || !e_bytes || !d_bytes || !ctx)
		goto out;
	n = BN_bin2bn(mod, (int)mod_nbytes, NULL);
	e = BN_bin2bn(e_bytes, (int)e_nbytes, NULL);
	d = BN_bin2bn(d_bytes, (int)d_nbytes, NULL);
	k = BN_new();
	r = BN_new();
	g = BN_new();
	x = BN_new();
	y = BN_new();
	p = BN_new();
	q = BN_new();
	tmp = BN_new();
	if (!n || !e || !d || !k || !r || !g || !x || !y || !p || !q || !tmp)
		goto out;
	BN_set_flags(d, BN_FLG_CONSTTIME);
	if (!BN_mul(k, e, d, ctx) || !BN_sub(k, k, BN_value_one()))
		goto out;
	if (!BN_copy(r, k))
		goto out;
	while (!BN_is_odd(r) && !BN_is_zero(r)) {
		if (!BN_rshift1(r, r))
			goto out;
		t++;
	}
	for (attempt = 0; attempt < 128 && rc != CCERR_OK; attempt++) {
		if (!bn_rand_coprime(g, n, ctx, rng))
			break;
		if (!BN_mod_exp(x, g, r, n, ctx))
			break;
		for (i = 0; i < t; i++) {
			if (!BN_mod_sqr(y, x, n, ctx))
				break;
			if (BN_is_one(y) && !BN_is_one(x)) {
				if (!BN_sub(tmp, n, BN_value_one()))
					break;
				if (BN_cmp(x, tmp) != 0) {
					if (!BN_sub(tmp, x, BN_value_one()))
						break;
					if (BN_gcd(p, tmp, n, ctx) && !BN_is_one(p) && BN_cmp(p, n) != 0) {
						if (BN_div(q, NULL, n, p, ctx)) {
							rc = populate_crt_from_pq(fk, p, q, e, ctx);
							break;
						}
					}
				}
			}
			if (!BN_copy(x, y))
				break;
		}
	}
out:
	BN_CTX_free(ctx);
	BN_clear_free(n);
	BN_clear_free(e);
	BN_clear_free(d);
	BN_clear_free(k);
	BN_clear_free(r);
	BN_clear_free(g);
	BN_clear_free(x);
	BN_clear_free(y);
	BN_clear_free(p);
	BN_clear_free(q);
	BN_clear_free(tmp);
	return rc;
}

static int gen_rsa_prime(BIGNUM *p, int bits, const BIGNUM *e, BN_CTX *ctx)
{
	BIGNUM *p1 = BN_new(), *g = BN_new();
	int attempt;
	if (!p1 || !g) {
		BN_clear_free(p1);
		BN_clear_free(g);
		return 0;
	}
	for (attempt = 0; attempt < 128; attempt++) {
		if (!BN_generate_prime_ex2(p, bits, 0, NULL, NULL, NULL, ctx))
			break;
		if (!BN_sub(p1, p, BN_value_one()))
			break;
		if (BN_gcd(g, p1, e, ctx) && BN_is_one(g)) {
			BN_clear_free(p1);
			BN_clear_free(g);
			return 1;
		}
	}
	BN_clear_free(p1);
	BN_clear_free(g);
	return 0;
}

int ccrsa_generate_fips186_key(size_t nbits, ccrsa_full_ctx_t fk,
	size_t e_size, const void *e_bytes,
	struct ccrng_state *rng1, struct ccrng_state *rng2)
{
	BIGNUM *e = NULL, *p = BN_new(), *q = BN_new();
	BN_CTX *ctx = BN_CTX_secure_new();
	int pbits, qbits, attempt, rc = -1;
	(void)rng1;
	(void)rng2;

	if (!fk || !e_bytes || e_size == 0 || !ctx || !p || !q)
		goto out;
	if (nbits < 512 || nbits > CCRSA_MAX_BYTES * 8)
		goto out;
	e = BN_bin2bn((const unsigned char *)e_bytes, (int)e_size, NULL);
	if (!e || !BN_is_odd(e) || BN_cmp(e, BN_value_one()) <= 0)
		goto out;

	pbits = (int)((nbits + 1) / 2);
	qbits = (int)(nbits - (size_t)pbits);
	for (attempt = 0; attempt < 32; attempt++) {
		BIGNUM *n = BN_new();
		int n_ok = 0;
		if (!n)
			break;
		if (gen_rsa_prime(p, pbits, e, ctx) && gen_rsa_prime(q, qbits, e, ctx)
			&& BN_cmp(p, q) != 0 && BN_mul(n, p, q, ctx)
			&& BN_num_bits(n) == (int)nbits) {
			n_ok = 1;
		}
		BN_clear_free(n);
		if (n_ok) {
			rc = populate_crt_from_pq(fk, p, q, e, ctx);
			if (rc == CCERR_OK) {
				/* Pairwise consistency check with raw crypt. */
				cc_unit msg[CCRSA_MAX_UNITS];
				cc_unit ct[CCRSA_MAX_UNITS];
				cc_unit pt[CCRSA_MAX_UNITS];
				cc_size kn = fk->pub.zm.n;
				memset(msg, 0, ccn_sizeof_n(kn));
				msg[0] = 0x123456789abcdef1ULL;
				if (ccrsa_pub_crypt(&fk->pub, ct, msg) != CCERR_OK
					|| ccrsa_priv_crypt(fk, pt, ct) != CCERR_OK
					|| cc_cmp_safe(ccn_sizeof_n(kn), msg, pt) != 0) {
					cc_clear(sizeof(*fk), fk);
					rc = -1;
				}
			}
			break;
		}
	}
out:
	BN_CTX_free(ctx);
	BN_clear_free(e);
	BN_clear_free(p);
	BN_clear_free(q);
	return rc;
}

int ccrsa_generate_key(size_t nbits, ccrsa_full_ctx_t fk,
	size_t e_size, const void *e, struct ccrng_state *rng)
{
	return ccrsa_generate_fips186_key(nbits, fk, e_size, e, rng, rng);
}

/* ---- DER Import / Export ---- */

cc_size ccrsa_import_pub_n(size_t inlen, const uint8_t *der)
{
	const uint8_t *seq = NULL, *m = NULL, *e = NULL;
	size_t seq_len = 0, consumed = 0, mlen = 0, elen = 0, c1 = 0, c2 = 0;
	if (der_read_tlv(der, inlen, 0x30, &seq, &seq_len, &consumed) != 0 || consumed > inlen)
		return 0;
	if (der_read_uint_bytes(seq, seq_len, &m, &mlen, &c1) != 0)
		return 0;
	if (der_read_uint_bytes(seq + c1, seq_len - c1, &e, &elen, &c2) != 0 || c1 + c2 != seq_len)
		return 0;
	if (mlen == 0 || mlen > CCRSA_MAX_BYTES)
		return 0;
	return ccn_nof_size(mlen);
}

int ccrsa_import_pub(ccrsa_pub_ctx_t key, size_t inlen, const uint8_t *der)
{
	const uint8_t *seq = NULL, *m = NULL, *e = NULL;
	size_t seq_len = 0, consumed = 0, mlen = 0, elen = 0, c1 = 0, c2 = 0;
	if (!key)
		return -1;
	if (der_read_tlv(der, inlen, 0x30, &seq, &seq_len, &consumed) != 0 || consumed > inlen)
		return -1;
	if (der_read_uint_bytes(seq, seq_len, &m, &mlen, &c1) != 0)
		return -1;
	if (der_read_uint_bytes(seq + c1, seq_len - c1, &e, &elen, &c2) != 0 || c1 + c2 != seq_len)
		return -1;
	return ccrsa_make_pub(key, elen, e, mlen, m);
}

size_t ccrsa_export_pub_size(const ccrsa_pub_ctx_t key)
{
	size_t body;
	if (!key || key->zm.n == 0 || key->zm.n > CCRSA_MAX_UNITS)
		return 0;
	body = der_uint_size(key->zm.n, key->zm.prime) + der_uint_size(key->zm.n, key->e);
	return 1 + der_len_size(body) + body;
}

int ccrsa_export_pub(const ccrsa_pub_ctx_t key, size_t out_len, uint8_t *out)
{
	size_t body, total, off = 0;
	if (!key || !out)
		return -1;
	body = der_uint_size(key->zm.n, key->zm.prime) + der_uint_size(key->zm.n, key->e);
	total = 1 + der_len_size(body) + body;
	if (out_len < total)
		return -1;
	out[off++] = 0x30;
	off += der_write_len(out + off, body);
	off += der_write_uint(out + off, key->zm.n, key->zm.prime);
	off += der_write_uint(out + off, key->zm.n, key->e);
	return CCERR_OK;
}

static int parse_priv_der(size_t inlen, const uint8_t *der,
	const uint8_t *fields[8], size_t flens[8])
{
	const uint8_t *seq = NULL, *ver = NULL;
	size_t seq_len = 0, consumed = 0, off = 0, vlen = 0, c = 0;
	int i;
	if (der_read_tlv(der, inlen, 0x30, &seq, &seq_len, &consumed) != 0 || consumed > inlen)
		return -1;
	if (der_read_uint_bytes(seq, seq_len, &ver, &vlen, &c) != 0 || vlen != 1 || ver[0] != 0)
		return -1;
	off += c;
	for (i = 0; i < 8; i++) {
		if (der_read_uint_bytes(seq + off, seq_len - off, &fields[i], &flens[i], &c) != 0)
			return -1;
		off += c;
	}
	if (off != seq_len)
		return -1;
	return 0;
}

cc_size ccrsa_import_priv_n(size_t inlen, const uint8_t *der)
{
	const uint8_t *fields[8];
	size_t flens[8];
	if (parse_priv_der(inlen, der, fields, flens) != 0)
		return 0;
	if (flens[0] == 0 || flens[0] > CCRSA_MAX_BYTES)
		return 0;
	return ccn_nof_size(flens[0]);
}

int ccrsa_import_priv(ccrsa_full_ctx_t key, size_t inlen, const uint8_t *der)
{
	const uint8_t *fields[8];
	size_t flens[8];
	if (!key || parse_priv_der(inlen, der, fields, flens) != 0)
		return -1;
	return ccrsa_make_priv(key, flens[1], fields[1], flens[3], fields[3], flens[4], fields[4]);
}

size_t ccrsa_export_priv_size(const ccrsa_full_ctx_t key)
{
	cc_unit zero = 0;
	size_t body;
	if (!key || key->pub.zm.n == 0 || key->pub.zm.n > CCRSA_MAX_UNITS)
		return 0;
	body = der_uint_size(1, &zero)
		+ der_uint_size(key->pub.zm.n, key->pub.zm.prime)
		+ der_uint_size(key->pub.zm.n, key->pub.e)
		+ der_uint_size(key->pub.zm.n, key->d)
		+ der_uint_size(key->zp.n, key->zp.prime)
		+ der_uint_size(key->zq.n, key->zq.prime)
		+ der_uint_size(key->zp.n, key->dp)
		+ der_uint_size(key->zq.n, key->dq)
		+ der_uint_size(key->zp.n, key->qinv);
	return 1 + der_len_size(body) + body;
}

int ccrsa_export_priv(const ccrsa_full_ctx_t key, size_t out_len, uint8_t *out)
{
	cc_unit zero = 0;
	size_t body, total, off = 0;
	if (!key || !out)
		return -1;
	body = der_uint_size(1, &zero)
		+ der_uint_size(key->pub.zm.n, key->pub.zm.prime)
		+ der_uint_size(key->pub.zm.n, key->pub.e)
		+ der_uint_size(key->pub.zm.n, key->d)
		+ der_uint_size(key->zp.n, key->zp.prime)
		+ der_uint_size(key->zq.n, key->zq.prime)
		+ der_uint_size(key->zp.n, key->dp)
		+ der_uint_size(key->zq.n, key->dq)
		+ der_uint_size(key->zp.n, key->qinv);
	total = 1 + der_len_size(body) + body;
	if (out_len < total)
		return -1;
	out[off++] = 0x30;
	off += der_write_len(out + off, body);
	off += der_write_uint(out + off, 1, &zero);
	off += der_write_uint(out + off, key->pub.zm.n, key->pub.zm.prime);
	off += der_write_uint(out + off, key->pub.zm.n, key->pub.e);
	off += der_write_uint(out + off, key->pub.zm.n, key->d);
	off += der_write_uint(out + off, key->zp.n, key->zp.prime);
	off += der_write_uint(out + off, key->zq.n, key->zq.prime);
	off += der_write_uint(out + off, key->zp.n, key->dp);
	off += der_write_uint(out + off, key->zq.n, key->dq);
	off += der_write_uint(out + off, key->zp.n, key->qinv);
	return CCERR_OK;
}

/* ---- Component getters ---- */

static int write_component(cc_size n, const cc_unit *u, uint8_t *out, size_t *out_len)
{
	size_t need;
	if (!out_len)
		return -1;
	need = ccn_write_uint_size(n, u);
	if (!out) {
		*out_len = need;
		return CCERR_OK;
	}
	if (*out_len < need) {
		*out_len = need;
		return -1;
	}
	ccn_write_uint(n, u, need, out);
	*out_len = need;
	return CCERR_OK;
}

int ccrsa_get_pubkey_components(const ccrsa_pub_ctx_t pubkey,
	uint8_t *modulus, size_t *modulusLength,
	uint8_t *exponent, size_t *exponentLength)
{
	if (!pubkey)
		return -1;
	if (modulusLength && write_component(pubkey->zm.n, pubkey->zm.prime, modulus, modulusLength) != 0)
		return -1;
	if (exponentLength && write_component(pubkey->zm.n, pubkey->e, exponent, exponentLength) != 0)
		return -1;
	return CCERR_OK;
}

int ccrsa_get_fullkey_components(const ccrsa_full_ctx_t key,
	uint8_t *modulus, size_t *modulusLength,
	uint8_t *exponent, size_t *exponentLength,
	uint8_t *p, size_t *pLength,
	uint8_t *q, size_t *qLength)
{
	if (!key)
		return -1;
	if (modulusLength && write_component(key->pub.zm.n, key->pub.zm.prime, modulus, modulusLength) != 0)
		return -1;
	if (exponentLength && write_component(key->pub.zm.n, key->d, exponent, exponentLength) != 0)
		return -1;
	if (pLength && write_component(key->zp.n, key->zp.prime, p, pLength) != 0)
		return -1;
	if (qLength && write_component(key->zq.n, key->zq.prime, q, qLength) != 0)
		return -1;
	return CCERR_OK;
}

/* ---- Raw RSA operations (with blinding & fault verification on private ops) ---- */

int ccrsa_pub_crypt(ccrsa_pub_ctx_t key, cc_unit *out, const cc_unit *in)
{
	BIGNUM *bm = NULL, *be = NULL, *bx = NULL, *br = BN_new();
	BN_CTX *ctx = BN_CTX_secure_new();
	int rc = -1;

	if (!key || !out || !in || !ctx || !br)
		goto out;
	bm = ccn_to_bn(key->zm.n, key->zm.prime, 0);
	be = ccn_to_bn(key->zm.n, key->e, 0);
	bx = ccn_to_bn(key->zm.n, in, 0);
	if (!bm || !be || !bx || BN_is_zero(bm) || !BN_is_odd(bm))
		goto out;
	if (BN_cmp(bx, bm) >= 0)
		goto out;
	if (!BN_mod_exp(br, bx, be, bm, ctx))
		goto out;
	rc = bn_to_ccn(br, key->zm.n, out);
out:
	BN_CTX_free(ctx);
	BN_clear_free(bm);
	BN_clear_free(be);
	BN_clear_free(bx);
	BN_clear_free(br);
	return rc;
}

int ccrsa_priv_crypt(ccrsa_full_ctx_t key, cc_unit *out, const cc_unit *in)
{
	BIGNUM *n = NULL, *e = NULL, *c = NULL, *p = NULL, *q = NULL;
	BIGNUM *dp = NULL, *dq = NULL, *qinv = NULL;
	BIGNUM *r = BN_new(), *r_e = BN_new(), *r_inv = BN_new(), *cb = BN_new();
	BIGNUM *cp = BN_new(), *cq = BN_new(), *m1 = BN_new(), *m2 = BN_new();
	BIGNUM *h = BN_new(), *m = BN_new(), *check = BN_new();
	BN_CTX *ctx = BN_CTX_secure_new();
	int rc = -1;

	if (!key || !out || !in || !ctx || !r || !r_e || !r_inv || !cb || !cp || !cq
		|| !m1 || !m2 || !h || !m || !check)
		goto out;

	n = ccn_to_bn(key->pub.zm.n, key->pub.zm.prime, 1);
	e = ccn_to_bn(key->pub.zm.n, key->pub.e, 1);
	c = ccn_to_bn(key->pub.zm.n, in, 1);
	p = ccn_to_bn(key->zp.n, key->zp.prime, 1);
	q = ccn_to_bn(key->zq.n, key->zq.prime, 1);
	dp = ccn_to_bn(key->zp.n, key->dp, 1);
	dq = ccn_to_bn(key->zq.n, key->dq, 1);
	qinv = ccn_to_bn(key->zp.n, key->qinv, 1);
	if (!n || !e || !c || !p || !q || !dp || !dq || !qinv)
		goto out;
	if (BN_is_zero(n) || !BN_is_odd(n) || BN_cmp(c, n) >= 0)
		goto out;

	/* Blind: c_b = c * r^e mod n, with random r coprime to n. */
	if (!bn_rand_coprime(r, n, ctx, NULL))
		goto out;
	if (!BN_mod_inverse(r_inv, r, n, ctx))
		goto out;
	if (!BN_mod_exp_mont_consttime(r_e, r, e, n, ctx, NULL))
		goto out;
	if (!BN_mod_mul(cb, c, r_e, n, ctx))
		goto out;

	/* CRT with constant-time Montgomery exponentiation. */
	if (!BN_nnmod(cp, cb, p, ctx) || !BN_nnmod(cq, cb, q, ctx))
		goto out;
	if (!BN_mod_exp_mont_consttime(m1, cp, dp, p, ctx, NULL))
		goto out;
	if (!BN_mod_exp_mont_consttime(m2, cq, dq, q, ctx, NULL))
		goto out;
	if (!BN_mod_sub(h, m1, m2, p, ctx))
		goto out;
	if (!BN_mod_mul(h, h, qinv, p, ctx))
		goto out;
	if (!BN_mul(m, h, q, ctx) || !BN_add(m, m, m2))
		goto out;

	/* Unblind: m = m_b * r^(-1) mod n. */
	if (!BN_mod_mul(m, m, r_inv, n, ctx))
		goto out;

	/* Fault verification: verify m^e mod n == c mod n before returning. */
	if (!BN_mod_exp_mont_consttime(check, m, e, n, ctx, NULL))
		goto out;
	if (BN_cmp(check, c) != 0)
		goto out;

	rc = bn_to_ccn(m, key->pub.zm.n, out);
out:
	BN_CTX_free(ctx);
	BN_clear_free(n);
	BN_clear_free(e);
	BN_clear_free(c);
	BN_clear_free(p);
	BN_clear_free(q);
	BN_clear_free(dp);
	BN_clear_free(dq);
	BN_clear_free(qinv);
	BN_clear_free(r);
	BN_clear_free(r_e);
	BN_clear_free(r_inv);
	BN_clear_free(cb);
	BN_clear_free(cp);
	BN_clear_free(cq);
	BN_clear_free(m1);
	BN_clear_free(m2);
	BN_clear_free(h);
	BN_clear_free(m);
	BN_clear_free(check);
	return rc;
}

/* ---- EME-PKCS1-v1_5 encrypt / decrypt (constant-time unpadding) ---- */

int ccrsa_encrypt_eme_pkcs1v15(ccrsa_pub_ctx_t key, struct ccrng_state *rng,
	size_t *r_size, uint8_t *r, size_t s_size, const uint8_t *s)
{
	size_t k, ps_len, i;
	uint8_t em[CCRSA_MAX_BYTES];
	cc_unit buf[CCRSA_MAX_UNITS];
	int rc = -1;

	if (!key || !r_size || !r || (!s && s_size > 0))
		return -1;
	k = (cczp_bitlen(&key->zm) + 7) / 8;
	if (k < 11 || k > sizeof(em) || s_size > k - 11 || *r_size < k)
		return -1;

	ps_len = k - s_size - 3;
	em[0] = 0x00;
	em[1] = 0x02;
	for (i = 0; i < ps_len; i++) {
		uint8_t b = 0;
		do {
			if (ccrng_fill(rng, &b, 1) != 0)
				goto out;
		} while (b == 0);
		em[2 + i] = b;
	}
	em[2 + ps_len] = 0x00;
	if (s_size)
		memcpy(em + 3 + ps_len, s, s_size);

	if (ccn_read_uint(key->zm.n, buf, k, em) != 0)
		goto out;
	if (ccrsa_pub_crypt(key, buf, buf) != 0)
		goto out;
	ccn_write_uint_padded(key->zm.n, buf, k, r);
	*r_size = k;
	rc = CCERR_OK;
out:
	cc_clear(sizeof(em), em);
	cc_clear(sizeof(buf), buf);
	return rc;
}

int ccrsa_decrypt_eme_pkcs1v15(ccrsa_full_ctx_t key,
	size_t *r_size, uint8_t *r, size_t s_size, const uint8_t *s)
{
	size_t k, i, sep_idx = 0, mlen;
	uint32_t good, found = 0;
	uint8_t em[CCRSA_MAX_BYTES];
	cc_unit buf[CCRSA_MAX_UNITS];
	int rc = -1;

	if (!key || !r_size || !r || !s)
		return -1;
	k = (cczp_bitlen(&key->pub.zm) + 7) / 8;
	if (k < 11 || k > sizeof(em) || s_size != k)
		return -1;
	if (ccn_read_uint(key->pub.zm.n, buf, s_size, s) != 0)
		return -1;
	if (ccrsa_priv_crypt(key, buf, buf) != 0)
		goto out;
	ccn_write_uint_padded(key->pub.zm.n, buf, k, em);

	/* Constant-time scan for 0x00 0x02 PS(>=8 non-zero) 0x00 M. */
	good = ct_eq_u32(em[0], 0x00) & ct_eq_u32(em[1], 0x02);
	for (i = 2; i < k; i++) {
		uint32_t is_zero = ct_eq_u32(em[i], 0x00);
		uint32_t first_zero = is_zero & (1u - found);
		uint32_t mask = 0u - first_zero;
		sep_idx = (sep_idx & ~((size_t)mask)) | (i & (size_t)mask);
		found |= is_zero;
	}
	good &= found;
	good &= (1u - ct_lt_u32((uint32_t)sep_idx, 10u));
	mlen = k - (sep_idx + 1);
	good &= (1u - ct_lt_u32((uint32_t)(*r_size), (uint32_t)mlen));

	/* Copy payload unconditionally when valid without leaking failure index. */
	if (good) {
		if (mlen > 0)
			memmove(r, em + sep_idx + 1, mlen);
		*r_size = mlen;
		rc = CCERR_OK;
	} else {
		rc = -1;
	}
out:
	cc_clear(sizeof(em), em);
	cc_clear(sizeof(buf), buf);
	return rc;
}

/* ---- OAEP encrypt / decrypt (constant-time unpadding) ---- */

int ccrsa_encrypt_oaep(ccrsa_pub_ctx_t key, const struct ccdigest_info *di,
	struct ccrng_state *rng, size_t *r_size, uint8_t *r,
	size_t s_size, const uint8_t *s, size_t parameter_data_len, const uint8_t *parameter_data)
{
	size_t k, hlen, db_len, i;
	uint8_t em[CCRSA_MAX_BYTES], seed[128], seed_mask[128];
	uint8_t *db = NULL, *db_mask = NULL;
	cc_unit buf[CCRSA_MAX_UNITS];
	int rc = -1;

	if (!key || !di || !r_size || !r || (!s && s_size > 0))
		return -1;
	k = (cczp_bitlen(&key->zm) + 7) / 8;
	hlen = di->output_size;
	if (hlen == 0 || hlen > sizeof(seed) || k > sizeof(em) || k < 2 * hlen + 2)
		return -1;
	if (s_size > k - 2 * hlen - 2 || *r_size < k)
		return -1;

	db_len = k - hlen - 1;
	db = calloc(1, db_len);
	db_mask = malloc(db_len);
	if (!db || !db_mask)
		goto out;

	hash_one(di, parameter_data ? parameter_data : (const uint8_t *)"", parameter_data_len, db);
	db[db_len - s_size - 1] = 0x01;
	if (s_size)
		memcpy(db + db_len - s_size, s, s_size);

	if (ccrng_fill(rng, seed, hlen) != 0)
		goto out;
	if (mgf1(di, seed, hlen, db_mask, db_len) != 0)
		goto out;
	for (i = 0; i < db_len; i++)
		db[i] ^= db_mask[i];
	if (mgf1(di, db, db_len, seed_mask, hlen) != 0)
		goto out;

	em[0] = 0x00;
	for (i = 0; i < hlen; i++)
		em[1 + i] = (uint8_t)(seed[i] ^ seed_mask[i]);
	memcpy(em + 1 + hlen, db, db_len);

	if (ccn_read_uint(key->zm.n, buf, k, em) != 0)
		goto out;
	if (ccrsa_pub_crypt(key, buf, buf) != 0)
		goto out;
	ccn_write_uint_padded(key->zm.n, buf, k, r);
	*r_size = k;
	rc = CCERR_OK;
out:
	if (db) {
		cc_clear(db_len, db);
		free(db);
	}
	if (db_mask) {
		cc_clear(db_len, db_mask);
		free(db_mask);
	}
	cc_clear(sizeof(em), em);
	cc_clear(sizeof(seed), seed);
	cc_clear(sizeof(seed_mask), seed_mask);
	cc_clear(sizeof(buf), buf);
	return rc;
}

int ccrsa_decrypt_oaep(ccrsa_full_ctx_t key, const struct ccdigest_info *di,
	size_t *r_size, uint8_t *r, size_t s_size, const uint8_t *s,
	size_t parameter_data_len, const uint8_t *parameter_data)
{
	size_t k, hlen, db_len, i, msg_idx = 0, mlen;
	uint32_t good, found_one = 0, saw_bad = 0;
	uint8_t em[CCRSA_MAX_BYTES], seed[128], seed_mask[128], lhash[128];
	uint8_t *db = NULL, *db_mask = NULL;
	cc_unit buf[CCRSA_MAX_UNITS];
	int rc = -1;

	if (!key || !di || !r_size || !r || !s)
		return -1;
	k = (cczp_bitlen(&key->pub.zm) + 7) / 8;
	hlen = di->output_size;
	if (hlen == 0 || hlen > sizeof(seed) || k > sizeof(em) || k < 2 * hlen + 2 || s_size != k)
		return -1;
	db_len = k - hlen - 1;
	db = malloc(db_len);
	db_mask = malloc(db_len);
	if (!db || !db_mask)
		goto out;

	if (ccn_read_uint(key->pub.zm.n, buf, s_size, s) != 0)
		goto out;
	if (ccrsa_priv_crypt(key, buf, buf) != 0)
		goto out;
	ccn_write_uint_padded(key->pub.zm.n, buf, k, em);

	hash_one(di, parameter_data ? parameter_data : (const uint8_t *)"", parameter_data_len, lhash);
	if (mgf1(di, em + 1 + hlen, db_len, seed_mask, hlen) != 0)
		goto out;
	for (i = 0; i < hlen; i++)
		seed[i] = (uint8_t)(em[1 + i] ^ seed_mask[i]);
	if (mgf1(di, seed, hlen, db_mask, db_len) != 0)
		goto out;
	for (i = 0; i < db_len; i++)
		db[i] = (uint8_t)(em[1 + hlen + i] ^ db_mask[i]);

	/* Constant-time checks for leading 0x00, lHash, and 0x00* 0x01 delimiter. */
	good = ct_eq_u32(em[0], 0x00);
	good &= ct_is_zero_u32((uint32_t)cc_cmp_safe(hlen, db, lhash));
	for (i = hlen; i < db_len; i++) {
		uint32_t is_one = ct_eq_u32(db[i], 0x01);
		uint32_t is_zero = ct_eq_u32(db[i], 0x00);
		uint32_t first_one = is_one & (1u - found_one);
		uint32_t mask = 0u - first_one;
		saw_bad |= (1u - found_one) & (1u - is_zero) & (1u - is_one);
		msg_idx = (msg_idx & ~((size_t)mask)) | ((i + 1) & (size_t)mask);
		found_one |= is_one;
	}
	good &= found_one & (1u - saw_bad);
	mlen = db_len - msg_idx;
	good &= (1u - ct_lt_u32((uint32_t)(*r_size), (uint32_t)mlen));

	if (good) {
		if (mlen > 0)
			memmove(r, db + msg_idx, mlen);
		*r_size = mlen;
		rc = CCERR_OK;
	} else {
		rc = -1;
	}
out:
	if (db) {
		cc_clear(db_len, db);
		free(db);
	}
	if (db_mask) {
		cc_clear(db_len, db_mask);
		free(db_mask);
	}
	cc_clear(sizeof(em), em);
	cc_clear(sizeof(seed), seed);
	cc_clear(sizeof(seed_mask), seed_mask);
	cc_clear(sizeof(lhash), lhash);
	cc_clear(sizeof(buf), buf);
	return rc;
}

/* ---- RSASSA-PKCS1-v1_5 sign / verify ---- */

int ccrsa_sign_pkcs1v15(ccrsa_full_ctx_t key, const uint8_t *oid,
	size_t digest_len, const uint8_t *digest,
	size_t *sig_len, uint8_t *sig)
{
	size_t k, di_len = 0, t_len;
	const uint8_t *di_prefix;
	uint8_t em[CCRSA_MAX_BYTES];
	cc_unit buf[CCRSA_MAX_UNITS];
	int rc = -1;

	if (!key || !digest || !sig_len || !sig)
		return -1;
	k = (cczp_bitlen(&key->pub.zm) + 7) / 8;
	if (k > sizeof(em) || *sig_len < k)
		return -1;
	di_prefix = lookup_digest_info(oid, digest_len, &di_len);
	if (!di_prefix)
		return -1;
	t_len = di_len + digest_len;
	if (k < t_len + 11)
		return -1;

	em[0] = 0x00;
	em[1] = 0x01;
	memset(em + 2, 0xff, k - t_len - 3);
	em[k - t_len - 1] = 0x00;
	memcpy(em + k - t_len, di_prefix, di_len);
	memcpy(em + k - digest_len, digest, digest_len);

	if (ccn_read_uint(key->pub.zm.n, buf, k, em) != 0)
		goto out;
	if (ccrsa_priv_crypt(key, buf, buf) != 0)
		goto out;
	ccn_write_uint_padded(key->pub.zm.n, buf, k, sig);
	*sig_len = k;
	rc = CCERR_OK;
out:
	cc_clear(sizeof(em), em);
	cc_clear(sizeof(buf), buf);
	return rc;
}

int ccrsa_verify_pkcs1v15_digest(ccrsa_pub_ctx_t key, const uint8_t *oid,
	size_t digest_len, const uint8_t *digest,
	size_t sig_len, const uint8_t *sig, uint8_t *valid_canary)
{
	size_t k, di_len = 0, t_len;
	const uint8_t *di_prefix;
	uint8_t em[CCRSA_MAX_BYTES], expected[CCRSA_MAX_BYTES];
	cc_unit buf[CCRSA_MAX_UNITS];
	int rc = CCERR_INVALID_SIGNATURE;

	if (valid_canary)
		memset(valid_canary, 0, 16);
	if (!key || !digest || !sig)
		return CCERR_INVALID_SIGNATURE;
	k = (cczp_bitlen(&key->zm) + 7) / 8;
	if (k > sizeof(em) || sig_len != k)
		return CCERR_INVALID_SIGNATURE;
	di_prefix = lookup_digest_info(oid, digest_len, &di_len);
	if (!di_prefix)
		return CCERR_INVALID_SIGNATURE;
	t_len = di_len + digest_len;
	if (k < t_len + 11)
		return CCERR_INVALID_SIGNATURE;

	if (ccn_read_uint(key->zm.n, buf, sig_len, sig) != 0)
		return CCERR_INVALID_SIGNATURE;
	if (ccrsa_pub_crypt(key, buf, buf) != 0)
		return CCERR_INVALID_SIGNATURE;
	ccn_write_uint_padded(key->zm.n, buf, k, em);

	expected[0] = 0x00;
	expected[1] = 0x01;
	memset(expected + 2, 0xff, k - t_len - 3);
	expected[k - t_len - 1] = 0x00;
	memcpy(expected + k - t_len, di_prefix, di_len);
	memcpy(expected + k - digest_len, digest, digest_len);

	if (cc_cmp_safe(k, em, expected) == 0) {
		if (valid_canary)
			memcpy(valid_canary, CCRSA_PKCS1_FAULT_CANARY, 16);
		rc = CCERR_VALID_SIGNATURE;
	}
	cc_clear(sizeof(em), em);
	cc_clear(sizeof(expected), expected);
	cc_clear(sizeof(buf), buf);
	return rc;
}

/* ---- RSASSA-PSS sign / verify ---- */

int ccrsa_sign_pss(ccrsa_full_ctx_t key,
	const struct ccdigest_info *hash_di, const struct ccdigest_info *mgf_di,
	size_t salt_len, struct ccrng_state *rng,
	size_t h_len, const uint8_t *h_data,
	size_t *sig_len, uint8_t *sig)
{
	size_t mod_bits, em_bits, em_len, db_len, top_bits, i;
	uint8_t em[CCRSA_MAX_BYTES], h[128], m_prime[8 + 128 + CCRSA_MAX_BYTES];
	uint8_t *db = NULL, *db_mask = NULL;
	cc_unit buf[CCRSA_MAX_UNITS];
	int rc = -1;

	if (!key || !hash_di || !mgf_di || !h_data || !sig_len || !sig)
		return -1;
	mod_bits = cczp_bitlen(&key->pub.zm);
	if (mod_bits < 2)
		return -1;
	em_bits = mod_bits - 1;
	em_len = (em_bits + 7) / 8;
	if (h_len != hash_di->output_size || h_len > sizeof(h))
		return -1;
	if (em_len > sizeof(em) || *sig_len < (mod_bits + 7) / 8)
		return -1;
	if (em_len < h_len + salt_len + 2)
		return -1;

	db_len = em_len - h_len - 1;
	db = calloc(1, db_len);
	db_mask = malloc(db_len);
	if (!db || !db_mask)
		goto out;

	memset(m_prime, 0, 8);
	memcpy(m_prime + 8, h_data, h_len);
	if (salt_len > 0 && ccrng_fill(rng, m_prime + 8 + h_len, salt_len) != 0)
		goto out;
	hash_one(hash_di, m_prime, 8 + h_len + salt_len, h);

	db[db_len - salt_len - 1] = 0x01;
	if (salt_len > 0)
		memcpy(db + db_len - salt_len, m_prime + 8 + h_len, salt_len);

	if (mgf1(mgf_di, h, h_len, db_mask, db_len) != 0)
		goto out;
	for (i = 0; i < db_len; i++)
		em[i] = (uint8_t)(db[i] ^ db_mask[i]);
	top_bits = 8 * em_len - em_bits;
	if (top_bits > 0)
		em[0] &= (uint8_t)(0xffu >> top_bits);
	memcpy(em + db_len, h, h_len);
	em[em_len - 1] = 0xbc;

	if (ccn_read_uint(key->pub.zm.n, buf, em_len, em) != 0)
		goto out;
	if (ccrsa_priv_crypt(key, buf, buf) != 0)
		goto out;
	*sig_len = (mod_bits + 7) / 8;
	ccn_write_uint_padded(key->pub.zm.n, buf, *sig_len, sig);
	rc = CCERR_OK;
out:
	if (db) {
		cc_clear(db_len, db);
		free(db);
	}
	if (db_mask) {
		cc_clear(db_len, db_mask);
		free(db_mask);
	}
	cc_clear(sizeof(em), em);
	cc_clear(sizeof(h), h);
	cc_clear(sizeof(m_prime), m_prime);
	cc_clear(sizeof(buf), buf);
	return rc;
}

int ccrsa_verify_pss_digest(ccrsa_pub_ctx_t key,
	const struct ccdigest_info *hash_di, const struct ccdigest_info *mgf_di,
	size_t h_len, const uint8_t *h_data,
	size_t sig_len, const uint8_t *sig,
	size_t salt_len, uint8_t *valid_canary)
{
	size_t mod_bits, k, em_bits, em_len, db_len, top_bits, i;
	uint8_t em[CCRSA_MAX_BYTES], h_prime[128], m_prime[8 + 128 + CCRSA_MAX_BYTES];
	uint8_t *db = NULL, *db_mask = NULL;
	cc_unit buf[CCRSA_MAX_UNITS];
	int rc = CCERR_INVALID_SIGNATURE;

	if (valid_canary)
		memset(valid_canary, 0, 16);
	if (!key || !hash_di || !mgf_di || !h_data || !sig)
		return CCERR_INVALID_SIGNATURE;
	mod_bits = cczp_bitlen(&key->zm);
	k = (mod_bits + 7) / 8;
	if (mod_bits < 2 || sig_len != k || h_len != hash_di->output_size || h_len > sizeof(h_prime))
		return CCERR_INVALID_SIGNATURE;
	em_bits = mod_bits - 1;
	em_len = (em_bits + 7) / 8;
	if (em_len > sizeof(em) || em_len < h_len + salt_len + 2)
		return CCERR_INVALID_SIGNATURE;

	if (ccn_read_uint(key->zm.n, buf, sig_len, sig) != 0)
		return CCERR_INVALID_SIGNATURE;
	if (ccrsa_pub_crypt(key, buf, buf) != 0)
		return CCERR_INVALID_SIGNATURE;
	ccn_write_uint_padded(key->zm.n, buf, em_len, em);

	if (em[em_len - 1] != 0xbc)
		goto out;
	top_bits = 8 * em_len - em_bits;
	if (top_bits > 0 && (em[0] & (uint8_t)(0xffu << (8 - top_bits))) != 0)
		goto out;

	db_len = em_len - h_len - 1;
	db = malloc(db_len);
	db_mask = malloc(db_len);
	if (!db || !db_mask)
		goto out;
	if (mgf1(mgf_di, em + db_len, h_len, db_mask, db_len) != 0)
		goto out;
	for (i = 0; i < db_len; i++)
		db[i] = (uint8_t)(em[i] ^ db_mask[i]);
	if (top_bits > 0)
		db[0] &= (uint8_t)(0xffu >> top_bits);

	for (i = 0; i < db_len - salt_len - 1; i++) {
		if (db[i] != 0x00)
			goto out;
	}
	if (db[db_len - salt_len - 1] != 0x01)
		goto out;

	memset(m_prime, 0, 8);
	memcpy(m_prime + 8, h_data, h_len);
	if (salt_len > 0)
		memcpy(m_prime + 8 + h_len, db + db_len - salt_len, salt_len);
	hash_one(hash_di, m_prime, 8 + h_len + salt_len, h_prime);

	if (cc_cmp_safe(h_len, h_prime, em + db_len) == 0) {
		if (valid_canary)
			memcpy(valid_canary, CCRSA_PSS_FAULT_CANARY, 16);
		rc = CCERR_VALID_SIGNATURE;
	}
out:
	if (db) {
		cc_clear(db_len, db);
		free(db);
	}
	if (db_mask) {
		cc_clear(db_len, db_mask);
		free(db_mask);
	}
	cc_clear(sizeof(em), em);
	cc_clear(sizeof(h_prime), h_prime);
	cc_clear(sizeof(m_prime), m_prime);
	cc_clear(sizeof(buf), buf);
	return rc;
}
