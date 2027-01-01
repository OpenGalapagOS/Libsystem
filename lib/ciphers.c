// SPDX-License-Identifier: Apache-2.0
// Block ciphers (AES, DES, 3DES, CAST, RC2, Blowfish), stream cipher RC4, and the six classic
// modes (ECB, CBC, CFB, CFB8, CTR, OFB) called by CommonCrypto-600035.
// Each mode is implemented once over a single-block transform callback so ciphers supply only
// key setup and block encryption/decryption.
#include <corecrypto/cc.h>
#include <corecrypto/ccaes.h>
#include <corecrypto/ccblowfish.h>
#include <corecrypto/cccast.h>
#include <corecrypto/ccdes.h>
#include <corecrypto/ccrc2.h>
#include <corecrypto/ccrc4.h>
#include <limits.h>
#include <openssl/aes.h>
#include <openssl/blowfish.h>
#include <openssl/cast.h>
#include <openssl/crypto.h>
#include <openssl/des.h>
#include <openssl/rc2.h>
#include <openssl/rc4.h>
#include <stdint.h>
#include <string.h>
#include "aes_hw.h"

#define MAX_BLOCK_SIZE 16

typedef void (*block_fn)(const void *ks, const unsigned char *in, unsigned char *out);
typedef int (*key_init_fn)(void *ks, size_t key_len, const void *key);

struct cipher_desc {
	size_t block_size;
	size_t key_size;
	key_init_fn enc_init;
	key_init_fn dec_init;
	block_fn enc_block;
	block_fn dec_block;
};

struct block_ctx {
	const struct cipher_desc *desc;
	_Alignas(8) unsigned char ks[];
};

struct stream_ctx {
	const struct cipher_desc *desc;
	unsigned char iv[MAX_BLOCK_SIZE];
	unsigned char buf[MAX_BLOCK_SIZE];
	size_t pos;
	int decrypt;
	_Alignas(8) unsigned char ks[];
};

static void xor_bytes(unsigned char *dst, const unsigned char *a, const unsigned char *b, size_t n)
{
	for (size_t i = 0; i < n; i++)
		dst[i] = a[i] ^ b[i];
}

// Generic mode implementations (parameterized by cipher_desc).

static int ecb_init(const struct cipher_desc *desc, int decrypt, ccecb_ctx *ctx,
	size_t key_len, const void *key)
{
	struct block_ctx *bc = (struct block_ctx *)ctx;
	bc->desc = desc;
	return (decrypt ? desc->dec_init : desc->enc_init)(bc->ks, key_len, key);
}

static const struct cipher_desc aes_desc;

static int ecb_crypt(const ccecb_ctx *ctx, int decrypt, size_t nblocks,
	const void *in, void *out)
{
	const struct block_ctx *bc = (const struct block_ctx *)ctx;
#if defined(AES_HW_X86) || defined(AES_HW_ARM64)
	if (bc->desc == &aes_desc && aes_hw_available()) {
		if (decrypt)
			aes_ni_ecb_decrypt_blocks((const AES_KEY *)bc->ks, nblocks,
				(const unsigned char *)in, (unsigned char *)out);
		else
			aes_ni_ecb_encrypt_blocks((const AES_KEY *)bc->ks, nblocks,
				(const unsigned char *)in, (unsigned char *)out);
		return CCERR_OK;
	}
#endif
	size_t bs = bc->desc->block_size;
	block_fn fn = decrypt ? bc->desc->dec_block : bc->desc->enc_block;
	const unsigned char *src = (const unsigned char *)in;
	unsigned char *dst = (unsigned char *)out;
	for (size_t i = 0; i < nblocks; i++)
		fn(bc->ks, src + i * bs, dst + i * bs);
	return CCERR_OK;
}

static int cbc_init(const struct cipher_desc *desc, int decrypt, cccbc_ctx *ctx,
	size_t key_len, const void *key)
{
	struct block_ctx *bc = (struct block_ctx *)ctx;
	bc->desc = desc;
	return (decrypt ? desc->dec_init : desc->enc_init)(bc->ks, key_len, key);
}

static int cbc_encrypt(const cccbc_ctx *ctx, cccbc_iv *ivp, size_t nblocks,
	const void *in, void *out)
{
	const struct block_ctx *bc = (const struct block_ctx *)ctx;
#if defined(AES_HW_X86) || defined(AES_HW_ARM64)
	if (bc->desc == &aes_desc && aes_hw_available()) {
		aes_ni_cbc_encrypt((const AES_KEY *)bc->ks, (unsigned char *)ivp, nblocks,
			(const unsigned char *)in, (unsigned char *)out);
		return CCERR_OK;
	}
#endif
	size_t bs = bc->desc->block_size;
	unsigned char *iv = (unsigned char *)ivp;
	const unsigned char *src = (const unsigned char *)in;
	unsigned char *dst = (unsigned char *)out;
	unsigned char tmp[MAX_BLOCK_SIZE];

	for (size_t i = 0; i < nblocks; i++) {
		xor_bytes(tmp, src + i * bs, iv, bs);
		bc->desc->enc_block(bc->ks, tmp, dst + i * bs);
		memcpy(iv, dst + i * bs, bs);
	}
	return CCERR_OK;
}

static int cbc_decrypt(const cccbc_ctx *ctx, cccbc_iv *ivp, size_t nblocks,
	const void *in, void *out)
{
	const struct block_ctx *bc = (const struct block_ctx *)ctx;
#if defined(AES_HW_X86) || defined(AES_HW_ARM64)
	if (bc->desc == &aes_desc && aes_hw_available()) {
		aes_ni_cbc_decrypt((const AES_KEY *)bc->ks, (unsigned char *)ivp, nblocks,
			(const unsigned char *)in, (unsigned char *)out);
		return CCERR_OK;
	}
#endif
	size_t bs = bc->desc->block_size;
	unsigned char *iv = (unsigned char *)ivp;
	const unsigned char *src = (const unsigned char *)in;
	unsigned char *dst = (unsigned char *)out;
	unsigned char ct_saved[MAX_BLOCK_SIZE];
	unsigned char pt_block[MAX_BLOCK_SIZE];

	for (size_t i = 0; i < nblocks; i++) {
		memcpy(ct_saved, src + i * bs, bs);
		bc->desc->dec_block(bc->ks, ct_saved, pt_block);
		xor_bytes(dst + i * bs, pt_block, iv, bs);
		memcpy(iv, ct_saved, bs);
	}
	return CCERR_OK;
}

static int stream_init(const struct cipher_desc *desc, int decrypt, struct stream_ctx *sc,
	size_t key_len, const void *key, const void *iv)
{
	sc->desc = desc;
	sc->decrypt = decrypt;
	sc->pos = 0;
	if (iv != NULL)
		memcpy(sc->iv, iv, desc->block_size);
	else
		memset(sc->iv, 0, desc->block_size);
	memset(sc->buf, 0, MAX_BLOCK_SIZE);
	return desc->enc_init(sc->ks, key_len, key);
}

static int cfb_crypt(cccfb_ctx *ctx, size_t nbytes, const void *in, void *out)
{
	struct stream_ctx *sc = (struct stream_ctx *)ctx;
	size_t bs = sc->desc->block_size;
	const unsigned char *src = (const unsigned char *)in;
	unsigned char *dst = (unsigned char *)out;

	for (size_t i = 0; i < nbytes; i++) {
		if (sc->pos == 0)
			sc->desc->enc_block(sc->ks, sc->iv, sc->buf);
		unsigned char c = src[i];
		unsigned char o = c ^ sc->buf[sc->pos];
		sc->iv[sc->pos] = sc->decrypt ? c : o;
		dst[i] = o;
		sc->pos = (sc->pos + 1) % bs;
	}
	return CCERR_OK;
}

static int cfb8_crypt(cccfb8_ctx *ctx, size_t nbytes, const void *in, void *out)
{
	struct stream_ctx *sc = (struct stream_ctx *)ctx;
	size_t bs = sc->desc->block_size;
	const unsigned char *src = (const unsigned char *)in;
	unsigned char *dst = (unsigned char *)out;

	for (size_t i = 0; i < nbytes; i++) {
		sc->desc->enc_block(sc->ks, sc->iv, sc->buf);
		unsigned char c = src[i];
		unsigned char o = c ^ sc->buf[0];
		memmove(sc->iv, sc->iv + 1, bs - 1);
		sc->iv[bs - 1] = sc->decrypt ? c : o;
		dst[i] = o;
	}
	return CCERR_OK;
}

// The counter is the last 64 bits and does not carry into the rest, as the vectors in
// CommonCrypto's own CommonCryptoSymCTR.c have it.
static void ctr_increment(unsigned char *ctr, size_t bs)
{
	for (size_t i = bs; i > bs - 8; i--) {
		if (++ctr[i - 1] != 0)
			break;
	}
}

static int ctr_setctr(const struct ccmode_ctr *ctr, ccctr_ctx *ctx, const void *iv)
{
	struct stream_ctx *sc = (struct stream_ctx *)ctx;
	if (iv != NULL)
		memcpy(sc->iv, iv, ctr->ecb_block_size);
	else
		memset(sc->iv, 0, ctr->ecb_block_size);
	sc->pos = 0;
	return CCERR_OK;
}

static int ctr_crypt(ccctr_ctx *ctx, size_t nbytes, const void *in, void *out)
{
	struct stream_ctx *sc = (struct stream_ctx *)ctx;
	size_t bs = sc->desc->block_size;
	const unsigned char *src = (const unsigned char *)in;
	unsigned char *dst = (unsigned char *)out;
	size_t i = 0;

#if defined(AES_HW_X86) || defined(AES_HW_ARM64)
	if (sc->desc == &aes_desc && aes_hw_available()) {
		// Consume any partial keystream block first.
		while (i < nbytes && sc->pos != 0) {
			dst[i] = src[i] ^ sc->buf[sc->pos];
			sc->pos = (sc->pos + 1) & 15;
			i++;
		}
		size_t rem = nbytes - i;
		if (rem >= 16) {
			size_t nblocks = rem / 16;
			aes_ni_ctr_blocks((const AES_KEY *)sc->ks, sc->iv, nblocks, src + i, dst + i, 0);
			i += nblocks * 16;
		}
	}
#endif
	for (; i < nbytes; i++) {
		if (sc->pos == 0) {
			sc->desc->enc_block(sc->ks, sc->iv, sc->buf);
			ctr_increment(sc->iv, bs);
		}
		dst[i] = src[i] ^ sc->buf[sc->pos];
		sc->pos = (sc->pos + 1) % bs;
	}
	return CCERR_OK;
}

static int ofb_crypt(ccofb_ctx *ctx, size_t nbytes, const void *in, void *out)
{
	struct stream_ctx *sc = (struct stream_ctx *)ctx;
	size_t bs = sc->desc->block_size;
	const unsigned char *src = (const unsigned char *)in;
	unsigned char *dst = (unsigned char *)out;

	for (size_t i = 0; i < nbytes; i++) {
		if (sc->pos == 0) {
			sc->desc->enc_block(sc->ks, sc->iv, sc->buf);
			memcpy(sc->iv, sc->buf, bs);
		}
		dst[i] = src[i] ^ sc->buf[sc->pos];
		sc->pos = (sc->pos + 1) % bs;
	}
	return CCERR_OK;
}

// Per-cipher key setup and single-block callbacks.

// AES (128, 192, 256)
static int aes_enc_init(void *ks, size_t key_len, const void *key)
{
	if (key == NULL || (key_len != 16 && key_len != 24 && key_len != 32))
		return CCERR_PARAMETER;
	return AES_set_encrypt_key(key, (int)(key_len * 8), ks) == 0 ? CCERR_OK : CCERR_PARAMETER;
}
static int aes_dec_init(void *ks, size_t key_len, const void *key)
{
	if (key == NULL || (key_len != 16 && key_len != 24 && key_len != 32))
		return CCERR_PARAMETER;
	return AES_set_decrypt_key(key, (int)(key_len * 8), ks) == 0 ? CCERR_OK : CCERR_PARAMETER;
}
static void aes_enc_block(const void *ks, const unsigned char *in, unsigned char *out)
{
#if defined(AES_HW_X86) || defined(AES_HW_ARM64)
	if (aes_hw_available()) {
		aes_ni_enc_block((const AES_KEY *)ks, in, out);
		return;
	}
#endif
	AES_encrypt(in, out, ks);
}
static void aes_dec_block(const void *ks, const unsigned char *in, unsigned char *out)
{
#if defined(AES_HW_X86) || defined(AES_HW_ARM64)
	if (aes_hw_available()) {
		aes_ni_dec_block((const AES_KEY *)ks, in, out);
		return;
	}
#endif
	AES_decrypt(in, out, ks);
}
static const struct cipher_desc aes_desc = {
	16, sizeof(AES_KEY), aes_enc_init, aes_dec_init, aes_enc_block, aes_dec_block
};

// DES (fixed 8-byte key)
static int des_init(void *ks, size_t key_len, const void *key)
{
	if (key == NULL || key_len != 8)
		return CCERR_PARAMETER;
	DES_set_key_unchecked((const_DES_cblock *)key, ks);
	return CCERR_OK;
}
// One block with DES_encrypt1 and not DES_ecb_encrypt, whose file asks for OpenSSL's I/O.
static void des_block(const void *ks, const unsigned char *in, unsigned char *out, int enc)
{
	DES_LONG data[2] = {0, 0};
	for (int i = 0; i < 8; i++)
		data[i / 4] |= (DES_LONG)in[i] << (i % 4 * 8);
	DES_encrypt1(data, (DES_key_schedule *)ks, enc);
	for (int i = 0; i < 8; i++)
		out[i] = (unsigned char)(data[i / 4] >> (i % 4 * 8));
}
static void des_enc_block(const void *ks, const unsigned char *in, unsigned char *out)
{
	des_block(ks, in, out, DES_ENCRYPT);
}
static void des_dec_block(const void *ks, const unsigned char *in, unsigned char *out)
{
	des_block(ks, in, out, DES_DECRYPT);
}
static const struct cipher_desc des_desc = {
	8, sizeof(DES_key_schedule), des_init, des_init, des_enc_block, des_dec_block
};

// 3DES (fixed 24-byte key, EDE3)
struct des3_ks {
	DES_key_schedule k1, k2, k3;
};
static int des3_init(void *ks, size_t key_len, const void *key)
{
	if (key == NULL || key_len != 24)
		return CCERR_PARAMETER;
	const unsigned char *k = (const unsigned char *)key;
	struct des3_ks *d = (struct des3_ks *)ks;
	DES_set_key_unchecked((const_DES_cblock *)k, &d->k1);
	DES_set_key_unchecked((const_DES_cblock *)(k + 8), &d->k2);
	DES_set_key_unchecked((const_DES_cblock *)(k + 16), &d->k3);
	return CCERR_OK;
}
static void des3_enc_block(const void *ks, const unsigned char *in, unsigned char *out)
{
	unsigned char tmp[8];
	struct des3_ks *d = (struct des3_ks *)ks;
	memcpy(tmp, in, 8);
	DES_ecb3_encrypt((const_DES_cblock *)tmp, (DES_cblock *)out,
		&d->k1, &d->k2, &d->k3, DES_ENCRYPT);
}
static void des3_dec_block(const void *ks, const unsigned char *in, unsigned char *out)
{
	unsigned char tmp[8];
	struct des3_ks *d = (struct des3_ks *)ks;
	memcpy(tmp, in, 8);
	DES_ecb3_encrypt((const_DES_cblock *)tmp, (DES_cblock *)out,
		&d->k1, &d->k2, &d->k3, DES_DECRYPT);
}
static const struct cipher_desc des3_desc = {
	8, sizeof(struct des3_ks), des3_init, des3_init, des3_enc_block, des3_dec_block
};

// CAST (5..16 bytes)
static int cast_init(void *ks, size_t key_len, const void *key)
{
	if (key == NULL || key_len < 5 || key_len > 16)
		return CCERR_PARAMETER;
	CAST_set_key(ks, (int)key_len, key);
	return CCERR_OK;
}
static void cast_enc_block(const void *ks, const unsigned char *in, unsigned char *out)
{
	CAST_ecb_encrypt(in, out, ks, CAST_ENCRYPT);
}
static void cast_dec_block(const void *ks, const unsigned char *in, unsigned char *out)
{
	CAST_ecb_encrypt(in, out, ks, CAST_DECRYPT);
}
static const struct cipher_desc cast_desc = {
	8, sizeof(CAST_KEY), cast_init, cast_init, cast_enc_block, cast_dec_block
};

// RC2 (1..128 bytes)
static int rc2_init(void *ks, size_t key_len, const void *key)
{
	if (key == NULL || key_len < 1 || key_len > 128)
		return CCERR_PARAMETER;
	RC2_set_key(ks, (int)key_len, key, (int)(key_len * 8));
	return CCERR_OK;
}
static void rc2_enc_block(const void *ks, const unsigned char *in, unsigned char *out)
{
	RC2_ecb_encrypt(in, out, (RC2_KEY *)ks, RC2_ENCRYPT);
}
static void rc2_dec_block(const void *ks, const unsigned char *in, unsigned char *out)
{
	RC2_ecb_encrypt(in, out, (RC2_KEY *)ks, RC2_DECRYPT);
}
static const struct cipher_desc rc2_desc = {
	8, sizeof(RC2_KEY), rc2_init, rc2_init, rc2_enc_block, rc2_dec_block
};

// Blowfish (8..56 bytes per CommonCryptor.h)
static int bf_init(void *ks, size_t key_len, const void *key)
{
	if (key == NULL || key_len < 8 || key_len > 56)
		return CCERR_PARAMETER;
	BF_set_key(ks, (int)key_len, key);
	return CCERR_OK;
}
static void bf_enc_block(const void *ks, const unsigned char *in, unsigned char *out)
{
	BF_ecb_encrypt(in, out, ks, BF_ENCRYPT);
}
static void bf_dec_block(const void *ks, const unsigned char *in, unsigned char *out)
{
	BF_ecb_encrypt(in, out, ks, BF_DECRYPT);
}
static const struct cipher_desc bf_desc = {
	8, sizeof(BF_KEY), bf_init, bf_init, bf_enc_block, bf_dec_block
};

// Mode descriptor instantiation macro.
#define DEFINE_CIPHER_MODES(prefix, desc, ks_type, bsize) \
	static int prefix##_ecb_enc_init(const struct ccmode_ecb *m, ccecb_ctx *c, size_t kl, const void *k) \
		{ (void)m; return ecb_init(&desc, 0, c, kl, k); } \
	static int prefix##_ecb_dec_init(const struct ccmode_ecb *m, ccecb_ctx *c, size_t kl, const void *k) \
		{ (void)m; return ecb_init(&desc, 1, c, kl, k); } \
	static int prefix##_ecb_enc(const ccecb_ctx *c, size_t n, const void *in, void *out) \
		{ return ecb_crypt(c, 0, n, in, out); } \
	static int prefix##_ecb_dec(const ccecb_ctx *c, size_t n, const void *in, void *out) \
		{ return ecb_crypt(c, 1, n, in, out); } \
	const struct ccmode_ecb *prefix##_ecb_encrypt_mode(void) { \
		static const struct ccmode_ecb m = { sizeof(struct block_ctx) + sizeof(ks_type), bsize, prefix##_ecb_enc_init, prefix##_ecb_enc }; \
		return &m; \
	} \
	const struct ccmode_ecb *prefix##_ecb_decrypt_mode(void) { \
		static const struct ccmode_ecb m = { sizeof(struct block_ctx) + sizeof(ks_type), bsize, prefix##_ecb_dec_init, prefix##_ecb_dec }; \
		return &m; \
	} \
	static int prefix##_cbc_enc_init(const struct ccmode_cbc *m, cccbc_ctx *c, size_t kl, const void *k) \
		{ (void)m; return cbc_init(&desc, 0, c, kl, k); } \
	static int prefix##_cbc_dec_init(const struct ccmode_cbc *m, cccbc_ctx *c, size_t kl, const void *k) \
		{ (void)m; return cbc_init(&desc, 1, c, kl, k); } \
	const struct ccmode_cbc *prefix##_cbc_encrypt_mode(void) { \
		static const struct ccmode_cbc m = { sizeof(struct block_ctx) + sizeof(ks_type), bsize, prefix##_cbc_enc_init, cbc_encrypt }; \
		return &m; \
	} \
	const struct ccmode_cbc *prefix##_cbc_decrypt_mode(void) { \
		static const struct ccmode_cbc m = { sizeof(struct block_ctx) + sizeof(ks_type), bsize, prefix##_cbc_dec_init, cbc_decrypt }; \
		return &m; \
	} \
	static int prefix##_cfb_enc_init(const struct ccmode_cfb *m, cccfb_ctx *c, size_t kl, const void *k, const void *iv) \
		{ (void)m; return stream_init(&desc, 0, (struct stream_ctx *)c, kl, k, iv); } \
	static int prefix##_cfb_dec_init(const struct ccmode_cfb *m, cccfb_ctx *c, size_t kl, const void *k, const void *iv) \
		{ (void)m; return stream_init(&desc, 1, (struct stream_ctx *)c, kl, k, iv); } \
	const struct ccmode_cfb *prefix##_cfb_encrypt_mode(void) { \
		static const struct ccmode_cfb m = { sizeof(struct stream_ctx) + sizeof(ks_type), 1, prefix##_cfb_enc_init, cfb_crypt }; \
		return &m; \
	} \
	const struct ccmode_cfb *prefix##_cfb_decrypt_mode(void) { \
		static const struct ccmode_cfb m = { sizeof(struct stream_ctx) + sizeof(ks_type), 1, prefix##_cfb_dec_init, cfb_crypt }; \
		return &m; \
	} \
	static int prefix##_cfb8_enc_init(const struct ccmode_cfb8 *m, cccfb8_ctx *c, size_t kl, const void *k, const void *iv) \
		{ (void)m; return stream_init(&desc, 0, (struct stream_ctx *)c, kl, k, iv); } \
	static int prefix##_cfb8_dec_init(const struct ccmode_cfb8 *m, cccfb8_ctx *c, size_t kl, const void *k, const void *iv) \
		{ (void)m; return stream_init(&desc, 1, (struct stream_ctx *)c, kl, k, iv); } \
	const struct ccmode_cfb8 *prefix##_cfb8_encrypt_mode(void) { \
		static const struct ccmode_cfb8 m = { sizeof(struct stream_ctx) + sizeof(ks_type), 1, prefix##_cfb8_enc_init, cfb8_crypt }; \
		return &m; \
	} \
	const struct ccmode_cfb8 *prefix##_cfb8_decrypt_mode(void) { \
		static const struct ccmode_cfb8 m = { sizeof(struct stream_ctx) + sizeof(ks_type), 1, prefix##_cfb8_dec_init, cfb8_crypt }; \
		return &m; \
	} \
	static int prefix##_ctr_init(const struct ccmode_ctr *m, ccctr_ctx *c, size_t kl, const void *k, const void *iv) \
		{ (void)m; return stream_init(&desc, 0, (struct stream_ctx *)c, kl, k, iv); } \
	const struct ccmode_ctr *prefix##_ctr_crypt_mode(void) { \
		static const struct ccmode_ctr m = { sizeof(struct stream_ctx) + sizeof(ks_type), 1, bsize, prefix##_ctr_init, ctr_setctr, ctr_crypt }; \
		return &m; \
	} \
	static int prefix##_ofb_init(const struct ccmode_ofb *m, ccofb_ctx *c, size_t kl, const void *k, const void *iv) \
		{ (void)m; return stream_init(&desc, 0, (struct stream_ctx *)c, kl, k, iv); } \
	const struct ccmode_ofb *prefix##_ofb_crypt_mode(void) { \
		static const struct ccmode_ofb m = { sizeof(struct stream_ctx) + sizeof(ks_type), 1, prefix##_ofb_init, ofb_crypt }; \
		return &m; \
	}

DEFINE_CIPHER_MODES(ccaes, aes_desc, AES_KEY, 16)
DEFINE_CIPHER_MODES(ccdes, des_desc, DES_key_schedule, 8)
DEFINE_CIPHER_MODES(ccdes3, des3_desc, struct des3_ks, 8)
DEFINE_CIPHER_MODES(cccast, cast_desc, CAST_KEY, 8)
DEFINE_CIPHER_MODES(ccrc2, rc2_desc, RC2_KEY, 8)
DEFINE_CIPHER_MODES(ccblowfish, bf_desc, BF_KEY, 8)

// DES helpers called by CommonCrypto-600035's lib/CommonCryptorDES.c.
int ccdes_key_is_weak(void *key, size_t length)
{
	if (key == NULL || length != 8)
		return 0;
	return DES_is_weak_key((const_DES_cblock *)key);
}

void ccdes_key_set_odd_parity(void *key, size_t length)
{
	if (key == NULL)
		return;
	unsigned char *bytes = (unsigned char *)key;
	for (size_t i = 0; i + 8 <= length; i += 8)
		DES_set_odd_parity((DES_cblock *)(bytes + i));
}

uint32_t ccdes_cbc_cksum(void *in, void *out, size_t length, void *key, size_t keylen, void *ivec)
{
	if (in == NULL || key == NULL || keylen != 8 || length > (size_t)LONG_MAX)
		return 0;
	DES_key_schedule ks;
	DES_cblock iv = {0};
	DES_cblock last = {0};
	if (ivec != NULL)
		memcpy(iv, ivec, 8);
	DES_set_key_unchecked((const_DES_cblock *)key, &ks);
	DES_LONG res = DES_cbc_cksum((const unsigned char *)in, out != NULL ? (DES_cblock *)out : &last,
		(long)length, &ks, &iv);
	cc_clear(sizeof(ks), &ks);
	return (uint32_t)res;
}

// RC4 stream cipher (called by corecryptoSymmetricBridge.c via ccrc4_eay).
_Static_assert(sizeof(RC4_KEY) <= 2 * sizeof(uint32_t) + 256 * sizeof(uint32_t),
	"RC4_KEY fits in CommonCrypto's eay_RC4_KEY");
static void rc4_init_wrap(ccrc4_ctx *ctx, size_t key_len, const void *key)
{
	if (ctx == NULL || key == NULL || key_len < 1 || key_len > 512)
		return;
	RC4_set_key((RC4_KEY *)ctx, (int)key_len, (const unsigned char *)key);
}

static void rc4_crypt_wrap(ccrc4_ctx *ctx, size_t nbytes, const void *in, void *out)
{
	if (ctx == NULL || (nbytes > 0 && (in == NULL || out == NULL)))
		return;
	RC4((RC4_KEY *)ctx, nbytes, (const unsigned char *)in, (unsigned char *)out);
}

const struct ccrc4_info ccrc4_eay = {
	.size = sizeof(RC4_KEY),
	.init = rc4_init_wrap,
	.crypt = rc4_crypt_wrap,
};

// What OpenSSL's check for weak keys compares with. Hidden, in lib/openssl/openssl/crypto.h.
int CRYPTO_memcmp(const void *in_a, const void *in_b, size_t len)
{
	const unsigned char *a = (const unsigned char *)in_a;
	const unsigned char *b = (const unsigned char *)in_b;
	volatile unsigned char x = 0;
	for (size_t i = 0; i < len; i++)
		x |= a[i] ^ b[i];
	return x;
}
