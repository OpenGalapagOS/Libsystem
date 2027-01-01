/* SPDX-License-Identifier: Apache-2.0 */
#include <corecrypto/cc.h>
#include <corecrypto/ccrng.h>
#include <corecrypto/ccz.h>

#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* ---- Hidden OpenSSL runtime hooks (no system libcrypto/libssl dependency) ---- */

OSSL_HIDDEN void *CRYPTO_malloc(size_t num, const char *file, int line)
{
	(void)file;
	(void)line;
	return malloc(num ? num : 1);
}

OSSL_HIDDEN void *CRYPTO_zalloc(size_t num, const char *file, int line)
{
	(void)file;
	(void)line;
	return calloc(1, num ? num : 1);
}

OSSL_HIDDEN void *CRYPTO_realloc(void *addr, size_t num, const char *file, int line)
{
	(void)file;
	(void)line;
	if (!addr)
		return malloc(num ? num : 1);
	if (num == 0) {
		free(addr);
		return NULL;
	}
	return realloc(addr, num);
}

OSSL_HIDDEN void *CRYPTO_clear_realloc(void *addr, size_t old_num, size_t num,
	const char *file, int line)
{
	void *ret;
	(void)file;
	(void)line;
	if (!addr)
		return malloc(num ? num : 1);
	if (num == 0) {
		OPENSSL_cleanse(addr, old_num);
		free(addr);
		return NULL;
	}
	if (num <= old_num) {
		OPENSSL_cleanse((uint8_t *)addr + num, old_num - num);
		return addr;
	}
	ret = malloc(num);
	if (!ret)
		return NULL;
	memcpy(ret, addr, old_num);
	OPENSSL_cleanse(addr, old_num);
	free(addr);
	return ret;
}

OSSL_HIDDEN void CRYPTO_free(void *ptr, const char *file, int line)
{
	(void)file;
	(void)line;
	free(ptr);
}

OSSL_HIDDEN void CRYPTO_clear_free(void *ptr, size_t num, const char *file, int line)
{
	(void)file;
	(void)line;
	if (!ptr)
		return;
	if (num)
		OPENSSL_cleanse(ptr, num);
	free(ptr);
}

OSSL_HIDDEN char *CRYPTO_strdup(const char *str, const char *file, int line)
{
	size_t len;
	char *copy;
	(void)file;
	(void)line;
	if (!str)
		return NULL;
	len = strlen(str) + 1;
	copy = malloc(len);
	if (copy)
		memcpy(copy, str, len);
	return copy;
}

OSSL_HIDDEN int ossl_isdigit(int c)
{
	return c >= '0' && c <= '9';
}

OSSL_HIDDEN int ossl_ctype_check(int c, unsigned int mask)
{
	unsigned int m = 0;
	if (c < 0 || c > 127)
		return 0;
	if (c >= 'a' && c <= 'z')
		m |= 0x1;
	if (c >= 'A' && c <= 'Z')
		m |= 0x2;
	if (c >= '0' && c <= '9')
		m |= 0x4;
	if (c == ' ' || c == '\t' || c == '\n' || c == '\v' || c == '\f' || c == '\r')
		m |= 0x8;
	if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))
		m |= 0x10;
	if (c == ' ' || c == '\t')
		m |= 0x20;
	if (c < 32 || c == 127)
		m |= 0x40;
	if (c > 32 && c < 127)
		m |= 0x80;
	if (c >= 32 && c < 127)
		m |= 0x100;
	if (mask == (unsigned int)~0)
		return 1;
	return (m & mask) != 0;
}

OSSL_HIDDEN int OPENSSL_hexchar2int(unsigned char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

OSSL_HIDDEN void OPENSSL_die(const char *assertion, const char *file, int line)
{
	(void)assertion;
	(void)file;
	(void)line;
	abort();
}

OSSL_HIDDEN int RAND_bytes(unsigned char *buf, int num)
{
	int err = 0;
	struct ccrng_state *rng;
	if (!buf || num < 0)
		return 0;
	if (num == 0)
		return 1;
	rng = ccrng(&err);
	if (!rng || err != 0)
		return 0;
	return ccrng_generate(rng, (size_t)num, buf) == 0 ? 1 : 0;
}

OSSL_HIDDEN int RAND_priv_bytes(unsigned char *buf, int num)
{
	return RAND_bytes(buf, num);
}

OSSL_HIDDEN int RAND_bytes_ex(OSSL_LIB_CTX *ctx, unsigned char *buf, size_t num,
	unsigned int strength)
{
	(void)ctx;
	(void)strength;
	if (!buf)
		return 0;
	if (num == 0)
		return 1;
	if (num > (size_t)INT_MAX)
		return 0;
	return RAND_bytes(buf, (int)num);
}

OSSL_HIDDEN int RAND_priv_bytes_ex(OSSL_LIB_CTX *ctx, unsigned char *buf, size_t num,
	unsigned int strength)
{
	return RAND_bytes_ex(ctx, buf, num, strength);
}

/* Minimal hidden stubs for ossl_bn_gen_dsa_nonce_fixed_top (not called). */
OSSL_HIDDEN EVP_MD_CTX *EVP_MD_CTX_new(void) { return NULL; }
OSSL_HIDDEN void EVP_MD_CTX_free(EVP_MD_CTX *ctx) { (void)ctx; }
OSSL_HIDDEN EVP_MD *EVP_MD_fetch(OSSL_LIB_CTX *ctx, const char *alg, const char *props)
{
	(void)ctx;
	(void)alg;
	(void)props;
	return NULL;
}
OSSL_HIDDEN void EVP_MD_free(EVP_MD *md) { (void)md; }
OSSL_HIDDEN int EVP_DigestInit_ex(EVP_MD_CTX *ctx, const EVP_MD *type, ENGINE *impl)
{
	(void)ctx;
	(void)type;
	(void)impl;
	return 0;
}
OSSL_HIDDEN int EVP_DigestUpdate(EVP_MD_CTX *ctx, const void *d, size_t cnt)
{
	(void)ctx;
	(void)d;
	(void)cnt;
	return 0;
}
OSSL_HIDDEN int EVP_DigestFinal_ex(EVP_MD_CTX *ctx, unsigned char *md, unsigned int *s)
{
	(void)ctx;
	(void)md;
	(void)s;
	return 0;
}

/* ---- Internal helpers for ccz <-> BIGNUM ---- */

static int ccz_ensure_cap(ccz *r, size_t need)
{
	size_t new_cap;
	uint8_t *nb;

	if (!r || !r->cls)
		return -1;
	if (need <= r->cap)
		return 0;

	new_cap = r->cap ? r->cap : 16;
	while (new_cap < need) {
		if (new_cap > SIZE_MAX / 2) {
			new_cap = need;
			break;
		}
		new_cap *= 2;
	}

	if (!r->bytes) {
		nb = r->cls->ccz_alloc(r->cls->ctx, new_cap);
	} else {
		nb = r->cls->ccz_realloc(r->cls->ctx, r->cap, r->bytes, new_cap);
	}
	if (!nb)
		return -1;
	r->bytes = nb;
	r->cap = new_cap;
	return 0;
}

static void ccz_store_bytes(ccz *r, const uint8_t *src, size_t len, int neg)
{
	while (len > 0 && src[0] == 0) {
		src++;
		len--;
	}
	if (len == 0) {
		ccz_zero(r);
		return;
	}
	if (ccz_ensure_cap(r, len) != 0)
		return;
	memmove(r->bytes, src, len);
	if (r->len > len)
		cc_clear(r->len - len, r->bytes + len);
	r->len = len;
	r->neg = neg ? 1 : 0;
}

static BIGNUM *ccz_to_bn_ex(const ccz *s, int consttime)
{
	BIGNUM *bn = BN_new();
	if (!bn)
		return NULL;
	if (consttime)
		BN_set_flags(bn, BN_FLG_CONSTTIME);
	if (s && s->len > 0 && s->bytes) {
		if (!BN_bin2bn(s->bytes, (int)s->len, bn)) {
			BN_clear_free(bn);
			return NULL;
		}
		if (s->neg)
			BN_set_negative(bn, 1);
	}
	return bn;
}

static BIGNUM *ccz_to_bn(const ccz *s)
{
	return ccz_to_bn_ex(s, 1);
}

static int ccz_from_bn(ccz *r, const BIGNUM *bn)
{
	int nbytes;
	if (!r || !bn)
		return -1;
	if (BN_is_zero(bn)) {
		ccz_zero(r);
		return 0;
	}
	nbytes = BN_num_bytes(bn);
	if (nbytes <= 0) {
		ccz_zero(r);
		return 0;
	}
	if (ccz_ensure_cap(r, (size_t)nbytes) != 0)
		return -1;
	if (BN_bn2bin(bn, r->bytes) != nbytes) {
		ccz_zero(r);
		return -1;
	}
	if (r->len > (size_t)nbytes)
		cc_clear(r->len - (size_t)nbytes, r->bytes + nbytes);
	r->len = (size_t)nbytes;
	r->neg = BN_is_negative(bn) ? 1 : 0;
	return 0;
}

/* ---- ccz API ---- */

size_t ccz_size(const struct ccz_class *cls)
{
	(void)cls;
	return sizeof(ccz);
}

void ccz_init(const struct ccz_class *cls, ccz *r)
{
	if (!r)
		return;
	r->cls = cls;
	r->bytes = NULL;
	r->len = 0;
	r->cap = 0;
	r->neg = 0;
}

void ccz_free(ccz *r)
{
	if (!r)
		return;
	if (r->bytes && r->cls && r->cls->ccz_free)
		r->cls->ccz_free(r->cls->ctx, r->cap, r->bytes);
	r->bytes = NULL;
	r->len = 0;
	r->cap = 0;
	r->neg = 0;
}

void ccz_zero(ccz *r)
{
	if (!r)
		return;
	if (r->bytes && r->len > 0)
		cc_clear(r->len, r->bytes);
	r->len = 0;
	r->neg = 0;
}

void ccz_set(ccz *r, const ccz *s)
{
	if (!r || !s || r == s)
		return;
	ccz_store_bytes(r, s->bytes, s->len, s->neg);
}

void ccz_seti(ccz *r, uint64_t v)
{
	uint8_t buf[8];
	size_t i;
	if (!r)
		return;
	if (v == 0) {
		ccz_zero(r);
		return;
	}
	for (i = 0; i < 8; i++)
		buf[i] = (uint8_t)(v >> (56 - 8 * i));
	ccz_store_bytes(r, buf, 8, 0);
}

void ccz_neg(ccz *r)
{
	if (!r || r->len == 0)
		return;
	r->neg = r->neg ? 0 : 1;
}

size_t ccz_bitlen(const ccz *s)
{
	uint8_t msb;
	size_t bits;
	if (!s || s->len == 0 || !s->bytes)
		return 0;
	msb = s->bytes[0];
	bits = (s->len - 1) * 8;
	while (msb) {
		bits++;
		msb >>= 1;
	}
	return bits;
}

size_t ccz_trailing_zeros(const ccz *s)
{
	size_t count = 0;
	size_t i;
	if (!s || s->len == 0 || !s->bytes)
		return 0;
	for (i = s->len; i > 0; i--) {
		uint8_t b = s->bytes[i - 1];
		if (b == 0) {
			count += 8;
		} else {
			while ((b & 1) == 0) {
				count++;
				b >>= 1;
			}
			break;
		}
	}
	return count;
}

size_t ccz_write_uint_size(const ccz *s)
{
	if (!s || s->len == 0)
		return 0;
	return s->len;
}

size_t ccz_write_int_size(const ccz *s)
{
	if (!s || s->len == 0)
		return 0;
	return s->len;
}

void ccz_write_uint(const ccz *s, size_t out_size, void *out)
{
	uint8_t *dst = out;
	if (!dst || out_size == 0)
		return;
	memset(dst, 0, out_size);
	if (!s || s->len == 0 || !s->bytes)
		return;
	if (s->len <= out_size) {
		memcpy(dst + (out_size - s->len), s->bytes, s->len);
	} else {
		memcpy(dst, s->bytes + (s->len - out_size), out_size);
	}
}

void ccz_read_uint(ccz *r, size_t data_size, const uint8_t *data)
{
	if (!r)
		return;
	if (!data || data_size == 0) {
		ccz_zero(r);
		return;
	}
	ccz_store_bytes(r, data, data_size, 0);
}

int ccz_read_radix(ccz *r, size_t data_size, const char *data, unsigned radix)
{
	char *buf;
	BIGNUM *bn = NULL;
	int ret = 0;

	if (!r || !data || (radix != 10 && radix != 16))
		return -1;

	buf = malloc(data_size + 1);
	if (!buf)
		return -1;
	memcpy(buf, data, data_size);
	buf[data_size] = '\0';

	/* Reject empty string or invalid trailing characters. */
	{
		size_t i = 0;
		if (i < data_size && buf[i] == '-')
			i++;
		if (i == data_size) {
			free(buf);
			return -1;
		}
		for (; i < data_size; i++) {
			unsigned char c = (unsigned char)buf[i];
			if (radix == 10) {
				if (c < '0' || c > '9') {
					free(buf);
					return -1;
				}
			} else {
				if (OPENSSL_hexchar2int(c) < 0) {
					free(buf);
					return -1;
				}
			}
		}
	}

	if (radix == 16)
		ret = BN_hex2bn(&bn, buf);
	else
		ret = BN_dec2bn(&bn, buf);
	free(buf);

	if (ret <= 0 || !bn) {
		BN_clear_free(bn);
		return -1;
	}
	ret = ccz_from_bn(r, bn);
	BN_clear_free(bn);
	return ret;
}

static char *ccz_format_radix(const ccz *s, unsigned radix)
{
	BIGNUM *bn;
	char *str;
	if (!s || (radix != 10 && radix != 16))
		return NULL;
	bn = ccz_to_bn(s);
	if (!bn)
		return NULL;
	if (radix == 16)
		str = BN_bn2hex(bn);
	else
		str = BN_bn2dec(bn);
	BN_clear_free(bn);
	if (!str)
		return NULL;

	/* Normalize hex output to lowercase without redundant leading zero byte. */
	if (radix == 16) {
		char *p = str;
		if (*p == '-')
			p++;
		if (p[0] == '0' && p[1] != '\0')
			memmove(p, p + 1, strlen(p));
		for (; *p; p++) {
			if (*p >= 'A' && *p <= 'F')
				*p = (char)(*p - 'A' + 'a');
		}
	}
	return str;
}

size_t ccz_write_radix_size(const ccz *s, unsigned radix)
{
	char *str = ccz_format_radix(s, radix);
	size_t len;
	if (!str)
		return 0;
	len = strlen(str);
	OPENSSL_clear_free(str, len);
	return len;
}

int ccz_write_radix(const ccz *s, size_t out_size, void *out, unsigned radix)
{
	char *str;
	size_t len;
	if (!out)
		return -1;
	str = ccz_format_radix(s, radix);
	if (!str)
		return -1;
	len = strlen(str);
	if (out_size < len) {
		OPENSSL_clear_free(str, len);
		return -1;
	}
	memcpy(out, str, len);
	OPENSSL_clear_free(str, len);
	return 0;
}

int ccz_cmp(const ccz *s, const ccz *t)
{
	size_t i;
	int mag_cmp = 0;
	int sn = (s && s->len > 0) ? s->neg : 0;
	int tn = (t && t->len > 0) ? t->neg : 0;
	size_t sl = (s && s->bytes) ? s->len : 0;
	size_t tl = (t && t->bytes) ? t->len : 0;

	if (sn != tn)
		return sn ? -1 : 1;
	if (sl < tl)
		mag_cmp = -1;
	else if (sl > tl)
		mag_cmp = 1;
	else {
		for (i = 0; i < sl; i++) {
			if (s->bytes[i] != t->bytes[i]) {
				mag_cmp = s->bytes[i] < t->bytes[i] ? -1 : 1;
				break;
			}
		}
	}
	return sn ? -mag_cmp : mag_cmp;
}

int ccz_cmpi(const ccz *s, uint32_t v)
{
	ccz tmp;
	uint8_t buf[4];
	if (!s || s->len == 0)
		return v == 0 ? 0 : -1;
	buf[0] = (uint8_t)(v >> 24);
	buf[1] = (uint8_t)(v >> 16);
	buf[2] = (uint8_t)(v >> 8);
	buf[3] = (uint8_t)v;
	tmp.cls = NULL;
	tmp.bytes = buf;
	tmp.len = 4;
	tmp.cap = 4;
	tmp.neg = 0;
	while (tmp.len > 0 && tmp.bytes[0] == 0) {
		tmp.bytes++;
		tmp.len--;
	}
	return ccz_cmp(s, &tmp);
}

void ccz_random_bits(ccz *r, size_t nbits, struct ccrng_state *rng)
{
	size_t nbytes, rem;
	uint8_t *buf;
	int err = 0;

	if (!r)
		return;
	if (nbits == 0) {
		ccz_zero(r);
		return;
	}
	if (!rng) {
		rng = ccrng(&err);
		if (!rng || err != 0)
			return;
	}
	nbytes = (nbits + 7) / 8;
	buf = malloc(nbytes);
	if (!buf)
		return;
	if (ccrng_generate(rng, nbytes, buf) != 0) {
		cc_clear(nbytes, buf);
		free(buf);
		return;
	}
	rem = nbits & 7;
	if (rem != 0)
		buf[0] &= (uint8_t)((1u << rem) - 1u);
	ccz_store_bytes(r, buf, nbytes, 0);
	cc_clear(nbytes, buf);
	free(buf);
}

void ccz_add(ccz *r, const ccz *s, const ccz *t)
{
	BIGNUM *bs = ccz_to_bn(s), *bt = ccz_to_bn(t), *br = BN_new();
	if (bs && bt && br && BN_add(br, bs, bt))
		ccz_from_bn(r, br);
	BN_clear_free(bs);
	BN_clear_free(bt);
	BN_clear_free(br);
}

void ccz_addi(ccz *r, const ccz *s, uint32_t v)
{
	BIGNUM *bs = ccz_to_bn(s);
	if (bs && BN_add_word(bs, v))
		ccz_from_bn(r, bs);
	BN_clear_free(bs);
}

void ccz_sub(ccz *r, const ccz *s, const ccz *t)
{
	BIGNUM *bs = ccz_to_bn(s), *bt = ccz_to_bn(t), *br = BN_new();
	if (bs && bt && br && BN_sub(br, bs, bt))
		ccz_from_bn(r, br);
	BN_clear_free(bs);
	BN_clear_free(bt);
	BN_clear_free(br);
}

void ccz_subi(ccz *r, const ccz *s, uint32_t v)
{
	BIGNUM *bs = ccz_to_bn(s);
	if (bs && BN_sub_word(bs, v))
		ccz_from_bn(r, bs);
	BN_clear_free(bs);
}

void ccz_mul(ccz *r, const ccz *s, const ccz *t)
{
	BIGNUM *bs = ccz_to_bn(s), *bt = ccz_to_bn(t), *br = BN_new();
	BN_CTX *ctx = BN_CTX_secure_new();
	if (bs && bt && br && ctx && BN_mul(br, bs, bt, ctx))
		ccz_from_bn(r, br);
	BN_CTX_free(ctx);
	BN_clear_free(bs);
	BN_clear_free(bt);
	BN_clear_free(br);
}

void ccz_muli(ccz *r, const ccz *s, uint32_t v)
{
	BIGNUM *bs = ccz_to_bn(s);
	if (bs && BN_mul_word(bs, v))
		ccz_from_bn(r, bs);
	BN_clear_free(bs);
}

void ccz_divmod(ccz *q, ccz *r, const ccz *s, const ccz *t)
{
	BIGNUM *bs = ccz_to_bn(s), *bt = ccz_to_bn(t);
	BIGNUM *bq = q ? BN_new() : NULL;
	BIGNUM *br = r ? BN_new() : NULL;
	BN_CTX *ctx = BN_CTX_secure_new();
	if (bs && bt && ctx && !BN_is_zero(bt)) {
		if (BN_div(bq, br, bs, bt, ctx)) {
			if (q)
				ccz_from_bn(q, bq);
			if (r)
				ccz_from_bn(r, br);
		}
	}
	BN_CTX_free(ctx);
	BN_clear_free(bs);
	BN_clear_free(bt);
	BN_clear_free(bq);
	BN_clear_free(br);
}

void ccz_mod(ccz *r, const ccz *s, const ccz *t)
{
	BIGNUM *bs = ccz_to_bn(s), *bt = ccz_to_bn(t), *br = BN_new();
	BN_CTX *ctx = BN_CTX_secure_new();
	if (bs && bt && br && ctx && !BN_is_zero(bt) && BN_nnmod(br, bs, bt, ctx))
		ccz_from_bn(r, br);
	BN_CTX_free(ctx);
	BN_clear_free(bs);
	BN_clear_free(bt);
	BN_clear_free(br);
}

void ccz_mulmod(ccz *r, const ccz *s, const ccz *t, const ccz *m)
{
	BIGNUM *bs = ccz_to_bn(s), *bt = ccz_to_bn(t), *bm = ccz_to_bn(m), *br = BN_new();
	BN_CTX *ctx = BN_CTX_secure_new();
	if (bs && bt && bm && br && ctx && !BN_is_zero(bm) && BN_mod_mul(br, bs, bt, bm, ctx))
		ccz_from_bn(r, br);
	BN_CTX_free(ctx);
	BN_clear_free(bs);
	BN_clear_free(bt);
	BN_clear_free(bm);
	BN_clear_free(br);
}

int ccz_expmod(ccz *r, const ccz *s, const ccz *t, const ccz *m)
{
	BIGNUM *bs = ccz_to_bn(s), *bt = ccz_to_bn(t), *bm = ccz_to_bn(m), *br = BN_new();
	BN_CTX *ctx = BN_CTX_secure_new();
	int ok = 0;

	if (bs && bt && bm && br && ctx && !BN_is_zero(bm) && !BN_is_negative(bm)
		&& !BN_is_negative(bt)) {
		if (BN_nnmod(bs, bs, bm, ctx)) {
			if (BN_is_odd(bm)) {
				ok = BN_mod_exp_mont_consttime(br, bs, bt, bm, ctx, NULL);
			} else {
				BIGNUM *es = ccz_to_bn_ex(s, 0);
				BIGNUM *et = ccz_to_bn_ex(t, 0);
				BIGNUM *em = ccz_to_bn_ex(m, 0);
				if (es && et && em && BN_nnmod(es, es, em, ctx))
					ok = BN_mod_exp_recp(br, es, et, em, ctx);
				BN_clear_free(es);
				BN_clear_free(et);
				BN_clear_free(em);
			}
			if (ok)
				ok = (ccz_from_bn(r, br) == 0);
		}
	}
	BN_CTX_free(ctx);
	BN_clear_free(bs);
	BN_clear_free(bt);
	BN_clear_free(bm);
	BN_clear_free(br);
	return ok ? 0 : -1;
}

void ccz_lsl(ccz *r, const ccz *s, size_t k)
{
	BIGNUM *bs = ccz_to_bn(s), *br = BN_new();
	if (bs && br && k <= (size_t)INT_MAX && BN_lshift(br, bs, (int)k))
		ccz_from_bn(r, br);
	BN_clear_free(bs);
	BN_clear_free(br);
}

void ccz_lsr(ccz *r, const ccz *s, size_t k)
{
	BIGNUM *bs = ccz_to_bn(s), *br = BN_new();
	if (bs && br && k <= (size_t)INT_MAX && BN_rshift(br, bs, (int)k))
		ccz_from_bn(r, br);
	BN_clear_free(bs);
	BN_clear_free(br);
}

bool ccz_is_prime(const ccz *s, unsigned depth)
{
	BIGNUM *bn;
	BN_CTX *ctx;
	int res = 0;
	(void)depth;
	if (!s || s->len == 0 || s->neg)
		return false;
	bn = ccz_to_bn(s);
	ctx = BN_CTX_secure_new();
	if (bn && ctx)
		res = BN_check_prime(bn, ctx, NULL);
	BN_CTX_free(ctx);
	BN_clear_free(bn);
	return res == 1;
}

bool ccz_is_zero(const ccz *s)
{
	return !s || s->len == 0;
}

bool ccz_is_negative(const ccz *s)
{
	return s && s->len > 0 && s->neg != 0;
}
