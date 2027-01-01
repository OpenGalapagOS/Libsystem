// SPDX-License-Identifier: Apache-2.0
// AES-XTS (IEEE 1619), AES-GCM (NIST SP 800-38D), and AES-CCM (NIST SP 800-38C)
// over OpenSSL's low-level AES_encrypt/AES_decrypt.
#include <corecrypto/cc.h>
#include <corecrypto/ccaes.h>
#include <corecrypto/ccpad.h>
#include <openssl/aes.h>
#include <stdint.h>
#include <string.h>
#include "aes_hw.h"

static inline void aes_block_enc(const unsigned char in[16], unsigned char out[16], const AES_KEY *ks)
{
#if defined(AES_HW_X86) || defined(AES_HW_ARM64)
	if (aes_hw_available()) { aes_ni_enc_block(ks, in, out); return; }
#endif
	AES_encrypt(in, out, ks);
}

static inline void aes_block_dec(const unsigned char in[16], unsigned char out[16], const AES_KEY *ks)
{
#if defined(AES_HW_X86) || defined(AES_HW_ARM64)
	if (aes_hw_available()) { aes_ni_dec_block(ks, in, out); return; }
#endif
	AES_decrypt(in, out, ks);
}

static void put_be64(unsigned char out[8], uint64_t v)
{
	for (int i = 7; i >= 0; i--) {
		out[i] = (unsigned char)(v & 0xff);
		v >>= 8;
	}
}

static uint64_t get_be64(const unsigned char in[8])
{
	uint64_t v = 0;
	for (int i = 0; i < 8; i++)
		v = (v << 8) | in[i];
	return v;
}

static int ct_memcmp(const unsigned char *a, const unsigned char *b, size_t len)
{
	unsigned char diff = 0;
	for (size_t i = 0; i < len; i++)
		diff |= (unsigned char)(a[i] ^ b[i]);
	return diff;
}

static void xor16(unsigned char out[16], const unsigned char a[16], const unsigned char b[16])
{
	for (int i = 0; i < 16; i++)
		out[i] = (unsigned char)(a[i] ^ b[i]);
}

static int valid_aes_keylen(size_t key_len)
{
	return key_len == 16 || key_len == 24 || key_len == 32;
}

// =========================================================================
// AES-XTS (IEEE 1619)
// =========================================================================

struct xts_ctx {
	AES_KEY ks1;
	AES_KEY ks2;
	int decrypt;
};

static void xts_gf128_mul_alpha(unsigned char t[16])
{
	unsigned char carry = 0;
	for (int i = 0; i < 16; i++) {
		unsigned char next = (unsigned char)(t[i] >> 7);
		t[i] = (unsigned char)((t[i] << 1) | carry);
		carry = next;
	}
	if (carry)
		t[0] ^= 0x87;
}

static int xts_init(int decrypt, ccxts_ctx *ctx, size_t key_len, const void *key,
	const void *tweak_key)
{
	if (!ctx || !key || !tweak_key || !valid_aes_keylen(key_len))
		return CCERR_PARAMETER;
	struct xts_ctx *xc = (struct xts_ctx *)ctx;
	xc->decrypt = decrypt;
	int rc;
	if (decrypt)
		rc = AES_set_decrypt_key(key, (int)(key_len * 8), &xc->ks1);
	else
		rc = AES_set_encrypt_key(key, (int)(key_len * 8), &xc->ks1);
	if (rc != 0)
		return CCERR_PARAMETER;
	if (AES_set_encrypt_key(tweak_key, (int)(key_len * 8), &xc->ks2) != 0)
		return CCERR_PARAMETER;
	return CCERR_OK;
}

static int xts_enc_init(const struct ccmode_xts *m, ccxts_ctx *ctx, size_t key_len,
	const void *key, const void *tweak_key)
{
	(void)m;
	return xts_init(0, ctx, key_len, key, tweak_key);
}

static int xts_dec_init(const struct ccmode_xts *m, ccxts_ctx *ctx, size_t key_len,
	const void *key, const void *tweak_key)
{
	(void)m;
	return xts_init(1, ctx, key_len, key, tweak_key);
}

static int xts_set_tweak(const ccxts_ctx *ctx, ccxts_tweak *tweak, const void *iv)
{
	if (!ctx || !tweak || !iv)
		return CCERR_PARAMETER;
	const struct xts_ctx *xc = (const struct xts_ctx *)ctx;
	aes_block_enc((const unsigned char *)iv, (unsigned char *)tweak, &xc->ks2);
	return CCERR_OK;
}

static void *xts_crypt_blocks(const ccxts_ctx *ctx, ccxts_tweak *tweak, size_t nblocks,
	const void *in, void *out)
{
	const struct xts_ctx *xc = (const struct xts_ctx *)ctx;
	unsigned char *t = (unsigned char *)tweak;
	const unsigned char *src = (const unsigned char *)in;
	unsigned char *dst = (unsigned char *)out;
	unsigned char tmp[16];

#if defined(AES_HW_X86) || defined(AES_HW_ARM64)
	if (aes_hw_available()) {
		aes_ni_xts_blocks(&xc->ks1, xc->decrypt, t, nblocks, src, dst);
		return tweak;
	}
#endif
	for (size_t i = 0; i < nblocks; i++) {
		xor16(tmp, src + i * 16, t);
		if (xc->decrypt)
			aes_block_dec(tmp, tmp, &xc->ks1);
		else
			aes_block_enc(tmp, tmp, &xc->ks1);
		xor16(dst + i * 16, tmp, t);
		xts_gf128_mul_alpha(t);
	}
	return tweak;
}

const struct ccmode_xts *ccaes_xts_encrypt_mode(void)
{
	static const struct ccmode_xts m = {
		.size = sizeof(struct xts_ctx),
		.tweak_size = 16,
		.block_size = 16,
		.init = xts_enc_init,
		.set_tweak = xts_set_tweak,
		.xts = xts_crypt_blocks,
	};
	return &m;
}

const struct ccmode_xts *ccaes_xts_decrypt_mode(void)
{
	static const struct ccmode_xts m = {
		.size = sizeof(struct xts_ctx),
		.tweak_size = 16,
		.block_size = 16,
		.init = xts_dec_init,
		.set_tweak = xts_set_tweak,
		.xts = xts_crypt_blocks,
	};
	return &m;
}

void ccpad_xts_encrypt(const struct ccmode_xts *xts, const ccxts_ctx *ctx, ccxts_tweak *tweak,
	size_t nbytes, const void *in, void *out)
{
	if (!xts || !ctx || !tweak || nbytes < 16)
		return;
	size_t full = nbytes / 16;
	size_t rem = nbytes % 16;
	if (rem == 0) {
		xts->xts(ctx, tweak, full, in, out);
		return;
	}
	const unsigned char *src = (const unsigned char *)in;
	unsigned char *dst = (unsigned char *)out;
	if (full > 1)
		xts->xts(ctx, tweak, full - 1, src, dst);

	unsigned char cc[16], pp[16];
	xts->xts(ctx, tweak, 1, src + (full - 1) * 16, cc);
	memcpy(pp, src + full * 16, rem);
	memcpy(pp + rem, cc + rem, 16 - rem);
	memcpy(dst + full * 16, cc, rem);
	xts->xts(ctx, tweak, 1, pp, dst + (full - 1) * 16);
}

void ccpad_xts_decrypt(const struct ccmode_xts *xts, const ccxts_ctx *ctx, ccxts_tweak *tweak,
	size_t nbytes, const void *in, void *out)
{
	if (!xts || !ctx || !tweak || nbytes < 16)
		return;
	size_t full = nbytes / 16;
	size_t rem = nbytes % 16;
	if (rem == 0) {
		xts->xts(ctx, tweak, full, in, out);
		return;
	}
	const unsigned char *src = (const unsigned char *)in;
	unsigned char *dst = (unsigned char *)out;
	if (full > 1)
		xts->xts(ctx, tweak, full - 1, src, dst);

	unsigned char t1[16], t2[16];
	memcpy(t1, tweak, 16);
	memcpy(t2, tweak, 16);
	xts_gf128_mul_alpha(t2);

	unsigned char pp[16], cc[16];
	// Decrypt C_{m-1} using T2.
	xts->xts(ctx, (ccxts_tweak *)t2, 1, src + (full - 1) * 16, pp);
	// Form C_m || pp[rem..15] and decrypt using T1.
	memcpy(cc, src + full * 16, rem);
	memcpy(cc + rem, pp + rem, 16 - rem);
	memcpy(dst + full * 16, pp, rem);
	xts->xts(ctx, (ccxts_tweak *)t1, 1, cc, dst + (full - 1) * 16);
	memcpy(tweak, t2, 16);
}

// =========================================================================
// AES-GCM (NIST SP 800-38D)
// =========================================================================

#define GCM_STATE_NEED_IV 0
#define GCM_STATE_AAD     1
#define GCM_STATE_DATA    2

struct gcm_ctx {
	AES_KEY ks;
	unsigned char h[16];
	unsigned char h_pow[4][16];
	unsigned char j0[16];
	unsigned char ctr[16];
	unsigned char ghash[16];
	unsigned char ks_buf[16];
	unsigned char partial[16];
	uint64_t aad_len;
	uint64_t data_len;
	size_t ks_pos;
	size_t partial_len;
	int decrypt;
	int state;
};

static void ghash_mul(unsigned char x[16], const unsigned char h[16])
{
#if defined(AES_HW_X86) || defined(AES_HW_ARM64)
	if (aes_hw_available()) { ghash_hw_mul(x, h); return; }
#endif
	uint64_t vh = get_be64(h);
	uint64_t vl = get_be64(h + 8);
	uint64_t zh = 0, zl = 0;

	for (int i = 0; i < 16; i++) {
		unsigned char byte = x[i];
		for (int bit = 7; bit >= 0; bit--) {
			uint64_t mask = 0ULL - (uint64_t)((byte >> bit) & 1);
			zh ^= vh & mask;
			zl ^= vl & mask;
			uint64_t lsb = vl & 1ULL;
			vl = (vl >> 1) | (vh << 63);
			vh >>= 1;
			vh ^= (0ULL - lsb) & 0xe100000000000000ULL;
		}
	}
	put_be64(x, zh);
	put_be64(x + 8, zl);
}

static void ghash_update_block(struct gcm_ctx *gc, const unsigned char block[16])
{
	xor16(gc->ghash, gc->ghash, block);
	ghash_mul(gc->ghash, gc->h);
}

static void ghash_update(struct gcm_ctx *gc, const unsigned char *data, size_t len)
{
	if (gc->partial_len > 0) {
		size_t take = 16 - gc->partial_len;
		if (len < take)
			take = len;
		memcpy(gc->partial + gc->partial_len, data, take);
		gc->partial_len += take;
		data += take;
		len -= take;
		if (gc->partial_len == 16) {
			ghash_update_block(gc, gc->partial);
			gc->partial_len = 0;
		}
	}
#if defined(AES_HW_X86) || defined(AES_HW_ARM64)
	if (len >= 16 && aes_hw_available()) {
		size_t nblocks = len / 16;
		ghash_hw_update_blocks(gc->ghash, gc->h_pow, nblocks, data);
		data += nblocks * 16;
		len -= nblocks * 16;
	}
#endif
	while (len >= 16) {
		ghash_update_block(gc, data);
		data += 16;
		len -= 16;
	}
	if (len > 0) {
		memcpy(gc->partial, data, len);
		gc->partial_len = len;
	}
}

static void ghash_flush(struct gcm_ctx *gc)
{
	if (gc->partial_len > 0) {
		memset(gc->partial + gc->partial_len, 0, 16 - gc->partial_len);
		ghash_update_block(gc, gc->partial);
		gc->partial_len = 0;
	}
}

static void gcm_inc32(unsigned char ctr[16])
{
	for (int i = 15; i >= 12; i--) {
		if (++ctr[i] != 0)
			break;
	}
}

static int gcm_reset_fn(ccgcm_ctx *ctx)
{
	if (!ctx)
		return CCERR_PARAMETER;
	struct gcm_ctx *gc = (struct gcm_ctx *)ctx;
	memset(gc->j0, 0, 16);
	memset(gc->ctr, 0, 16);
	memset(gc->ghash, 0, 16);
	memset(gc->ks_buf, 0, 16);
	memset(gc->partial, 0, 16);
	gc->aad_len = 0;
	gc->data_len = 0;
	gc->ks_pos = 0;
	gc->partial_len = 0;
	gc->state = GCM_STATE_NEED_IV;
	return CCERR_OK;
}

static int gcm_init_common(int decrypt, ccgcm_ctx *ctx, size_t key_len, const void *key)
{
	if (!ctx || !key || !valid_aes_keylen(key_len))
		return CCERR_PARAMETER;
	struct gcm_ctx *gc = (struct gcm_ctx *)ctx;
	memset(gc, 0, sizeof(*gc));
	gc->decrypt = decrypt;
	if (AES_set_encrypt_key(key, (int)(key_len * 8), &gc->ks) != 0)
		return CCERR_PARAMETER;
	unsigned char zero[16] = {0};
	aes_block_enc(zero, gc->h, &gc->ks);
	memcpy(gc->h_pow[0], gc->h, 16);
	for (int p = 1; p < 4; p++) {
		memcpy(gc->h_pow[p], gc->h_pow[p - 1], 16);
		ghash_mul(gc->h_pow[p], gc->h);
	}
	gc->state = GCM_STATE_NEED_IV;
	return CCERR_OK;
}

static int gcm_enc_init(const struct ccmode_gcm *m, ccgcm_ctx *ctx, size_t key_len, const void *key)
{
	(void)m;
	return gcm_init_common(0, ctx, key_len, key);
}

static int gcm_dec_init(const struct ccmode_gcm *m, ccgcm_ctx *ctx, size_t key_len, const void *key)
{
	(void)m;
	return gcm_init_common(1, ctx, key_len, key);
}

static int gcm_set_iv_fn(ccgcm_ctx *ctx, size_t iv_nbytes, const void *iv)
{
	if (!ctx)
		return CCERR_PARAMETER;
	if (iv_nbytes > 0 && iv == NULL)
		return CCERR_PARAMETER;
	struct gcm_ctx *gc = (struct gcm_ctx *)ctx;
	gcm_reset_fn(ctx);

	if (iv_nbytes == 12) {
		memcpy(gc->j0, iv, 12);
		gc->j0[12] = 0;
		gc->j0[13] = 0;
		gc->j0[14] = 0;
		gc->j0[15] = 1;
	} else {
		if (iv_nbytes > 0)
			ghash_update(gc, (const unsigned char *)iv, iv_nbytes);
		ghash_flush(gc);
		unsigned char len_block[16] = {0};
		put_be64(len_block + 8, (uint64_t)iv_nbytes * 8);
		ghash_update_block(gc, len_block);
		memcpy(gc->j0, gc->ghash, 16);
		memset(gc->ghash, 0, 16);
	}
	memcpy(gc->ctr, gc->j0, 16);
	gcm_inc32(gc->ctr);
	gc->state = GCM_STATE_AAD;
	return CCERR_OK;
}

static int gcm_gmac_fn(ccgcm_ctx *ctx, size_t nbytes, const void *in)
{
	if (!ctx || (nbytes > 0 && in == NULL))
		return CCERR_PARAMETER;
	struct gcm_ctx *gc = (struct gcm_ctx *)ctx;
	if (gc->state != GCM_STATE_AAD)
		return CCMODE_INVALID_CALL_SEQUENCE;
	if (nbytes > 0) {
		ghash_update(gc, (const unsigned char *)in, nbytes);
		gc->aad_len += nbytes;
	}
	return CCERR_OK;
}

static int gcm_crypt_fn(ccgcm_ctx *ctx, size_t nbytes, const void *in, void *out)
{
	if (!ctx || (nbytes > 0 && (in == NULL || out == NULL)))
		return CCERR_PARAMETER;
	struct gcm_ctx *gc = (struct gcm_ctx *)ctx;
	if (gc->state == GCM_STATE_NEED_IV)
		return CCMODE_INVALID_CALL_SEQUENCE;
	if (gc->state == GCM_STATE_AAD) {
		ghash_flush(gc);
		gc->state = GCM_STATE_DATA;
	}

	const unsigned char *src = (const unsigned char *)in;
	unsigned char *dst = (unsigned char *)out;
	size_t i = 0;
#if defined(AES_HW_X86) || defined(AES_HW_ARM64)
	if (aes_hw_available()) {
		while (i < nbytes && (gc->ks_pos != 0 || gc->partial_len != 0)) {
			if (gc->ks_pos == 0) {
				aes_block_enc(gc->ctr, gc->ks_buf, &gc->ks);
				gcm_inc32(gc->ctr);
			}
			unsigned char c_in = src[i];
			unsigned char c_out = (unsigned char)(c_in ^ gc->ks_buf[gc->ks_pos]);
			unsigned char auth_byte = gc->decrypt ? c_in : c_out;
			ghash_update(gc, &auth_byte, 1);
			dst[i] = c_out;
			gc->ks_pos = (gc->ks_pos + 1) & 15;
			i++;
		}
		size_t rem = nbytes - i;
		if (rem >= 16) {
			size_t nblocks = rem / 16;
			if (gc->decrypt) {
				// Hash ciphertext before decrypting so in-place buffers work.
				ghash_hw_update_blocks(gc->ghash, gc->h_pow, nblocks, src + i);
				aes_ni_ctr_blocks(&gc->ks, gc->ctr, nblocks, src + i, dst + i, 1);
			} else {
				aes_ni_ctr_blocks(&gc->ks, gc->ctr, nblocks, src + i, dst + i, 1);
				ghash_hw_update_blocks(gc->ghash, gc->h_pow, nblocks, dst + i);
			}
			i += nblocks * 16;
		}
	}
#endif
	for (; i < nbytes; i++) {
		if (gc->ks_pos == 0) {
			aes_block_enc(gc->ctr, gc->ks_buf, &gc->ks);
			gcm_inc32(gc->ctr);
		}
		unsigned char c_in = src[i];
		unsigned char c_out = (unsigned char)(c_in ^ gc->ks_buf[gc->ks_pos]);
		unsigned char auth_byte = gc->decrypt ? c_in : c_out;
		ghash_update(gc, &auth_byte, 1);
		dst[i] = c_out;
		gc->ks_pos = (gc->ks_pos + 1) & 15;
	}
	gc->data_len += nbytes;
	return CCERR_OK;
}

static int gcm_finalize_fn(ccgcm_ctx *ctx, size_t tag_nbytes, void *tag)
{
	if (!ctx || !tag || tag_nbytes == 0 || tag_nbytes > 16)
		return CCERR_PARAMETER;
	struct gcm_ctx *gc = (struct gcm_ctx *)ctx;
	if (gc->state == GCM_STATE_NEED_IV)
		return CCMODE_INVALID_CALL_SEQUENCE;
	ghash_flush(gc);

	unsigned char len_block[16];
	put_be64(len_block, gc->aad_len * 8);
	put_be64(len_block + 8, gc->data_len * 8);
	ghash_update_block(gc, len_block);

	unsigned char s[16];
	aes_block_enc(gc->j0, s, &gc->ks);
	xor16(s, s, gc->ghash);

	// The tag is written when decrypting too. CCCryptorGCMFinal reports success even for a wrong
	// tag and leaves the comparison to the app, so the app must find the tag that was computed.
	int rc = CCERR_OK;
	if (gc->decrypt && ct_memcmp(s, (const unsigned char *)tag, tag_nbytes) != 0)
		rc = CCMODE_INTEGRITY_FAILURE;
	memcpy(tag, s, tag_nbytes);
	cc_clear(sizeof(s), s);
	gcm_reset_fn(ctx);
	return rc;
}

const struct ccmode_gcm *ccaes_gcm_encrypt_mode(void)
{
	static const struct ccmode_gcm m = {
		.size = sizeof(struct gcm_ctx),
		.block_size = 1,
		.init = gcm_enc_init,
		.set_iv = gcm_set_iv_fn,
		.gmac = gcm_gmac_fn,
		.gcm = gcm_crypt_fn,
		.finalize = gcm_finalize_fn,
		.reset = gcm_reset_fn,
	};
	return &m;
}

const struct ccmode_gcm *ccaes_gcm_decrypt_mode(void)
{
	static const struct ccmode_gcm m = {
		.size = sizeof(struct gcm_ctx),
		.block_size = 1,
		.init = gcm_dec_init,
		.set_iv = gcm_set_iv_fn,
		.gmac = gcm_gmac_fn,
		.gcm = gcm_crypt_fn,
		.finalize = gcm_finalize_fn,
		.reset = gcm_reset_fn,
	};
	return &m;
}

int ccgcm_set_iv_legacy(const struct ccmode_gcm *gcm, ccgcm_ctx *ctx, size_t iv_nbytes,
	const void *iv)
{
	if (!gcm || !gcm->set_iv)
		return CCERR_PARAMETER;
	return gcm->set_iv(ctx, iv_nbytes, iv);
}

int ccgcm_set_iv(const struct ccmode_gcm *gcm, ccgcm_ctx *ctx, size_t iv_nbytes, const void *iv)
{
	if (!gcm || !gcm->set_iv || iv == NULL || iv_nbytes == 0)
		return CCERR_PARAMETER;
	return gcm->set_iv(ctx, iv_nbytes, iv);
}

int ccgcm_aad(const struct ccmode_gcm *gcm, ccgcm_ctx *ctx, size_t nbytes, const void *in)
{
	if (!gcm || !gcm->gmac)
		return CCERR_PARAMETER;
	return gcm->gmac(ctx, nbytes, in);
}

int ccgcm_update(const struct ccmode_gcm *gcm, ccgcm_ctx *ctx, size_t nbytes, const void *in,
	void *out)
{
	if (!gcm || !gcm->gcm)
		return CCERR_PARAMETER;
	return gcm->gcm(ctx, nbytes, in, out);
}

int ccgcm_finalize(const struct ccmode_gcm *gcm, ccgcm_ctx *ctx, size_t tag_nbytes, void *tag)
{
	if (!gcm || !gcm->finalize)
		return CCERR_PARAMETER;
	return gcm->finalize(ctx, tag_nbytes, tag);
}

int ccgcm_reset(const struct ccmode_gcm *gcm, ccgcm_ctx *ctx)
{
	if (!gcm || !gcm->reset)
		return CCERR_PARAMETER;
	return gcm->reset(ctx);
}

int ccgcm_one_shot(const struct ccmode_gcm *gcm, size_t key_len, const void *key,
	size_t iv_len, const void *iv, size_t adata_len, const void *adata,
	size_t nbytes, const void *in, void *out, size_t tag_len, void *tag)
{
	if (!gcm || !gcm->init)
		return CCERR_PARAMETER;
	struct gcm_ctx ctx;
	int rc = gcm->init(gcm, (ccgcm_ctx *)&ctx, key_len, key);
	if (rc == CCERR_OK)
		rc = gcm->set_iv((ccgcm_ctx *)&ctx, iv_len, iv);
	if (rc == CCERR_OK && adata_len > 0)
		rc = gcm->gmac((ccgcm_ctx *)&ctx, adata_len, adata);
	if (rc == CCERR_OK && nbytes > 0)
		rc = gcm->gcm((ccgcm_ctx *)&ctx, nbytes, in, out);
	if (rc == CCERR_OK)
		rc = gcm->finalize((ccgcm_ctx *)&ctx, tag_len, tag);
	cc_clear(sizeof(ctx), &ctx);
	return rc;
}

// =========================================================================
// AES-CCM (NIST SP 800-38C)
// =========================================================================

#define CCM_STATE_AAD  1
#define CCM_STATE_DATA 2

struct ccm_ctx {
	AES_KEY ks;
	int decrypt;
};

static void ccm_mac_bytes(const AES_KEY *ks, struct _ccmode_ccm_nonce *nc,
	const unsigned char *data, size_t len)
{
	for (size_t i = 0; i < len; i++) {
		nc->b[nc->pad_len++] ^= data[i];
		if (nc->pad_len == 16) {
			aes_block_enc(nc->b, nc->b, ks);
			nc->pad_len = 0;
		}
	}
}

static void ccm_ctr_inc(unsigned char ctr[16], size_t q)
{
	for (size_t i = 0; i < q; i++) {
		if (++ctr[15 - i] != 0)
			break;
	}
}

static int ccm_init_common(int decrypt, ccccm_ctx *ctx, size_t key_len, const void *key)
{
	if (!ctx || !key || !valid_aes_keylen(key_len))
		return CCERR_PARAMETER;
	struct ccm_ctx *cc = (struct ccm_ctx *)ctx;
	cc->decrypt = decrypt;
	if (AES_set_encrypt_key(key, (int)(key_len * 8), &cc->ks) != 0)
		return CCERR_PARAMETER;
	return CCERR_OK;
}

static int ccm_enc_init(const struct ccmode_ccm *m, ccccm_ctx *ctx, size_t key_len, const void *key)
{
	(void)m;
	return ccm_init_common(0, ctx, key_len, key);
}

static int ccm_dec_init(const struct ccmode_ccm *m, ccccm_ctx *ctx, size_t key_len, const void *key)
{
	(void)m;
	return ccm_init_common(1, ctx, key_len, key);
}

static int ccm_set_iv_fn(ccccm_ctx *ctx, ccccm_nonce *nonce_ctx, size_t nonce_nbytes,
	const void *nonce, size_t mac_size, size_t auth_len, size_t data_len)
{
	if (!ctx || !nonce_ctx || !nonce)
		return CCERR_PARAMETER;
	if (nonce_nbytes < 7 || nonce_nbytes > 13)
		return CCERR_PARAMETER;
	if (mac_size < 4 || mac_size > 16 || (mac_size & 1) != 0)
		return CCERR_PARAMETER;

	struct ccm_ctx *cc = (struct ccm_ctx *)ctx;
	struct _ccmode_ccm_nonce *nc = (struct _ccmode_ccm_nonce *)nonce_ctx;
	size_t q = 15 - nonce_nbytes;
	if (q < 8 && (uint64_t)data_len >= (1ULL << (q * 8)))
		return CCERR_PARAMETER;

	memset(nc, 0, sizeof(*nc));
	nc->mac_size = mac_size;
	nc->nonce_size = nonce_nbytes;
	nc->ad_len = auth_len;
	nc->total_len = data_len;

	// Format B_0: Flags | N | Q
	unsigned char b0[16] = {0};
	unsigned char flags = (unsigned char)((auth_len > 0 ? 0x40 : 0x00) |
		(((mac_size - 2) / 2) << 3) | (q - 1));
	b0[0] = flags;
	memcpy(b0 + 1, nonce, nonce_nbytes);
	uint64_t rem = (uint64_t)data_len;
	for (size_t i = 0; i < q; i++) {
		b0[15 - i] = (unsigned char)(rem & 0xff);
		rem >>= 8;
	}
	aes_block_enc(b0, nc->b, &cc->ks);

	// Format A_0 (counter block 0) for final tag encryption.
	nc->a0[0] = (unsigned char)(q - 1);
	memcpy(nc->a0 + 1, nonce, nonce_nbytes);
	memcpy(nc->ctr, nc->a0, 16);
	ccm_ctr_inc(nc->ctr, q);
	nc->ctr_idx = 0;
	nc->pad_len = 0;
	nc->state = CCM_STATE_AAD;

	if (auth_len > 0) {
		unsigned char hdr[10];
		size_t hdr_len = 0;
		if (auth_len < 0xff00u) {
			hdr[0] = (unsigned char)(auth_len >> 8);
			hdr[1] = (unsigned char)(auth_len & 0xff);
			hdr_len = 2;
		} else if (auth_len <= 0xffffffffu) {
			hdr[0] = 0xff;
			hdr[1] = 0xfe;
			hdr[2] = (unsigned char)(auth_len >> 24);
			hdr[3] = (unsigned char)(auth_len >> 16);
			hdr[4] = (unsigned char)(auth_len >> 8);
			hdr[5] = (unsigned char)(auth_len & 0xff);
			hdr_len = 6;
		} else {
			hdr[0] = 0xff;
			hdr[1] = 0xff;
			put_be64(hdr + 2, (uint64_t)auth_len);
			hdr_len = 10;
		}
		ccm_mac_bytes(&cc->ks, nc, hdr, hdr_len);
	}
	return CCERR_OK;
}

static int ccm_cbcmac_fn(ccccm_ctx *ctx, ccccm_nonce *nonce_ctx, size_t nbytes, const void *in)
{
	if (!ctx || !nonce_ctx || (nbytes > 0 && !in))
		return CCERR_PARAMETER;
	struct ccm_ctx *cc = (struct ccm_ctx *)ctx;
	struct _ccmode_ccm_nonce *nc = (struct _ccmode_ccm_nonce *)nonce_ctx;
	if (nc->state != CCM_STATE_AAD)
		return CCMODE_INVALID_CALL_SEQUENCE;
	if (nbytes > 0)
		ccm_mac_bytes(&cc->ks, nc, (const unsigned char *)in, nbytes);
	return CCERR_OK;
}

static int ccm_crypt_fn(ccccm_ctx *ctx, ccccm_nonce *nonce_ctx, size_t nbytes,
	const void *in, void *out)
{
	if (!ctx || !nonce_ctx || (nbytes > 0 && (!in || !out)))
		return CCERR_PARAMETER;
	struct ccm_ctx *cc = (struct ccm_ctx *)ctx;
	struct _ccmode_ccm_nonce *nc = (struct _ccmode_ccm_nonce *)nonce_ctx;
	if (nc->state == CCM_STATE_AAD) {
		if (nc->pad_len > 0) {
			aes_block_enc(nc->b, nc->b, &cc->ks);
			nc->pad_len = 0;
		}
		nc->state = CCM_STATE_DATA;
	}

	size_t q = 15 - nc->nonce_size;
	const unsigned char *src = (const unsigned char *)in;
	unsigned char *dst = (unsigned char *)out;

	for (size_t i = 0; i < nbytes; i++) {
		if (nc->ctr_idx == 0) {
			aes_block_enc(nc->ctr, nc->keystream, &cc->ks);
			ccm_ctr_inc(nc->ctr, q);
		}
		unsigned char x = src[i];
		unsigned char y = (unsigned char)(x ^ nc->keystream[nc->ctr_idx]);
		unsigned char pt_byte = cc->decrypt ? y : x;
		ccm_mac_bytes(&cc->ks, nc, &pt_byte, 1);
		dst[i] = y;
		nc->ctr_idx = (nc->ctr_idx + 1) & 15;
	}
	nc->processed += nbytes;
	return CCERR_OK;
}

static int ccm_finalize_fn(ccccm_ctx *ctx, ccccm_nonce *nonce_ctx, void *mac)
{
	if (!ctx || !nonce_ctx || !mac)
		return CCERR_PARAMETER;
	struct ccm_ctx *cc = (struct ccm_ctx *)ctx;
	struct _ccmode_ccm_nonce *nc = (struct _ccmode_ccm_nonce *)nonce_ctx;
	if (nc->pad_len > 0) {
		aes_block_enc(nc->b, nc->b, &cc->ks);
		nc->pad_len = 0;
	}
	unsigned char s0[16];
	aes_block_enc(nc->a0, s0, &cc->ks);
	unsigned char *m = (unsigned char *)mac;
	for (size_t i = 0; i < nc->mac_size; i++)
		m[i] = (unsigned char)(nc->b[i] ^ s0[i]);
	cc_clear(sizeof(s0), s0);
	return CCERR_OK;
}

static int ccm_reset_fn(ccccm_ctx *ctx, ccccm_nonce *nonce_ctx)
{
	(void)ctx;
	if (!nonce_ctx)
		return CCERR_PARAMETER;
	memset(nonce_ctx, 0, sizeof(struct _ccmode_ccm_nonce));
	return CCERR_OK;
}

const struct ccmode_ccm *ccaes_ccm_encrypt_mode(void)
{
	static const struct ccmode_ccm m = {
		.size = sizeof(struct ccm_ctx),
		.block_size = 1,
		.init = ccm_enc_init,
		.set_iv = ccm_set_iv_fn,
		.cbcmac = ccm_cbcmac_fn,
		.ccm = ccm_crypt_fn,
		.finalize = ccm_finalize_fn,
		.reset = ccm_reset_fn,
	};
	return &m;
}

const struct ccmode_ccm *ccaes_ccm_decrypt_mode(void)
{
	static const struct ccmode_ccm m = {
		.size = sizeof(struct ccm_ctx),
		.block_size = 1,
		.init = ccm_dec_init,
		.set_iv = ccm_set_iv_fn,
		.cbcmac = ccm_cbcmac_fn,
		.ccm = ccm_crypt_fn,
		.finalize = ccm_finalize_fn,
		.reset = ccm_reset_fn,
	};
	return &m;
}

int ccccm_set_iv(const struct ccmode_ccm *ccm, ccccm_ctx *ctx, ccccm_nonce *nonce_ctx,
	size_t nonce_nbytes, const void *nonce, size_t mac_size, size_t auth_len, size_t data_len)
{
	if (!ccm || !ccm->set_iv)
		return CCERR_PARAMETER;
	return ccm->set_iv(ctx, nonce_ctx, nonce_nbytes, nonce, mac_size, auth_len, data_len);
}

int ccccm_cbcmac(const struct ccmode_ccm *ccm, ccccm_ctx *ctx, ccccm_nonce *nonce_ctx,
	size_t nbytes, const void *in)
{
	if (!ccm || !ccm->cbcmac)
		return CCERR_PARAMETER;
	return ccm->cbcmac(ctx, nonce_ctx, nbytes, in);
}
