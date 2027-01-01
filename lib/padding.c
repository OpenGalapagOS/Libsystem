// SPDX-License-Identifier: Apache-2.0
// PKCS#7 and CBC-CTS3 padding routines called by CommonCrypto-600035's
// lib/corecryptoSymmetricBridge.c.
#include <corecrypto/cc.h>
#include <corecrypto/ccpad.h>
#include <stdint.h>
#include <string.h>

#define MAX_PAD_BLOCK 128

// Returns the unpadded length (< nbytes) on valid PKCS#7 padding, or SIZE_MAX on invalid padding
// (including nbytes == 0 or misaligned nbytes). Always reads within [0, bs).
static size_t pkcs7_unpad_len(const unsigned char *last, size_t bs, size_t nbytes)
{
	if (nbytes == 0 || bs == 0 || bs > MAX_PAD_BLOCK || (nbytes % bs) != 0)
		return SIZE_MAX;

	unsigned char pad = last[bs - 1];
	unsigned char bad = 0;

	// pad must satisfy 1 <= pad <= bs.
	bad |= (unsigned char)(pad == 0);
	bad |= (unsigned char)(pad > bs);

	// Inspect the entire last block without branching on pad or reading out of bounds.
	size_t check_pad = pad <= bs ? pad : bs;
	for (size_t i = 0; i < bs; i++) {
		unsigned char in_pad = (unsigned char)(0u - (unsigned)(i >= bs - check_pad));
		bad |= (unsigned char)(in_pad & (last[i] ^ pad));
	}

	if (bad != 0)
		return SIZE_MAX;
	return nbytes - pad;
}

void ccpad_pkcs7_encrypt(const struct ccmode_cbc *cbc, cccbc_ctx *ctx, cccbc_iv *iv,
	size_t nbytes, const void *in, void *out)
{
	size_t bs = cbc->block_size;
	if (bs == 0 || bs > MAX_PAD_BLOCK)
		return;

	size_t full_blocks = nbytes / bs;
	size_t rem = nbytes % bs;
	const unsigned char *src = (const unsigned char *)in;
	unsigned char *dst = (unsigned char *)out;

	if (full_blocks > 0) {
		cbc->cbc(ctx, iv, full_blocks, src, dst);
		src += full_blocks * bs;
		dst += full_blocks * bs;
	}

	unsigned char block[MAX_PAD_BLOCK];
	unsigned char pad = (unsigned char)(bs - rem);
	if (rem > 0)
		memcpy(block, src, rem);
	memset(block + rem, pad, bs - rem);
	cbc->cbc(ctx, iv, 1, block, dst);
	cc_clear(bs, block);
}

size_t ccpad_pkcs7_decrypt(const struct ccmode_cbc *cbc, cccbc_ctx *ctx, cccbc_iv *iv,
	size_t nbytes, const void *in, void *out)
{
	size_t bs = cbc->block_size;
	if (nbytes == 0 || bs == 0 || bs > MAX_PAD_BLOCK || (nbytes % bs) != 0)
		return SIZE_MAX;

	size_t nblocks = nbytes / bs;
	const unsigned char *src = (const unsigned char *)in;
	unsigned char *dst = (unsigned char *)out;

	if (nblocks > 1)
		cbc->cbc(ctx, iv, nblocks - 1, src, dst);

	unsigned char last[MAX_PAD_BLOCK];
	cbc->cbc(ctx, iv, 1, src + (nblocks - 1) * bs, last);

	size_t unpadded = pkcs7_unpad_len(last, bs, nbytes);
	if (unpadded != SIZE_MAX) {
		size_t keep = unpadded - (nblocks - 1) * bs;
		if (keep > 0)
			memcpy(dst + (nblocks - 1) * bs, last, keep);
	}
	cc_clear(bs, last);
	return unpadded;
}

void ccpad_pkcs7_ecb_encrypt(const struct ccmode_ecb *ecb, ccecb_ctx *ctx,
	size_t nbytes, const void *in, void *out)
{
	size_t bs = ecb->block_size;
	if (bs == 0 || bs > MAX_PAD_BLOCK)
		return;

	size_t full_blocks = nbytes / bs;
	size_t rem = nbytes % bs;
	const unsigned char *src = (const unsigned char *)in;
	unsigned char *dst = (unsigned char *)out;

	if (full_blocks > 0) {
		ecb->ecb(ctx, full_blocks, src, dst);
		src += full_blocks * bs;
		dst += full_blocks * bs;
	}

	unsigned char block[MAX_PAD_BLOCK];
	unsigned char pad = (unsigned char)(bs - rem);
	if (rem > 0)
		memcpy(block, src, rem);
	memset(block + rem, pad, bs - rem);
	ecb->ecb(ctx, 1, block, dst);
	cc_clear(bs, block);
}

size_t ccpad_pkcs7_ecb_decrypt(const struct ccmode_ecb *ecb, ccecb_ctx *ctx,
	size_t nbytes, const void *in, void *out)
{
	size_t bs = ecb->block_size;
	if (nbytes == 0 || bs == 0 || bs > MAX_PAD_BLOCK || (nbytes % bs) != 0)
		return SIZE_MAX;

	size_t nblocks = nbytes / bs;
	const unsigned char *src = (const unsigned char *)in;
	unsigned char *dst = (unsigned char *)out;

	if (nblocks > 1)
		ecb->ecb(ctx, nblocks - 1, src, dst);

	unsigned char last[MAX_PAD_BLOCK];
	ecb->ecb(ctx, 1, src + (nblocks - 1) * bs, last);

	size_t unpadded = pkcs7_unpad_len(last, bs, nbytes);
	if (unpadded != SIZE_MAX) {
		size_t keep = unpadded - (nblocks - 1) * bs;
		if (keep > 0)
			memcpy(dst + (nblocks - 1) * bs, last, keep);
	}
	cc_clear(bs, last);
	return unpadded;
}

void ccpad_cts3_encrypt(const struct ccmode_cbc *cbc, cccbc_ctx *ctx, cccbc_iv *iv,
	size_t nbytes, const void *in, void *out)
{
	size_t bs = cbc->block_size;
	if (bs == 0 || bs > MAX_PAD_BLOCK || nbytes < bs)
		return;

	const unsigned char *src = (const unsigned char *)in;
	unsigned char *dst = (unsigned char *)out;

	if (nbytes == bs) {
		cbc->cbc(ctx, iv, 1, src, dst);
		return;
	}

	size_t full_blocks = nbytes / bs;
	size_t rem = nbytes % bs;

	if (rem == 0) {
		// Exact multiple of block size (>= 2 blocks): CBC encrypt, then swap last two blocks.
		cbc->cbc(ctx, iv, full_blocks, src, dst);
		unsigned char tmp[MAX_PAD_BLOCK];
		unsigned char *b1 = dst + (full_blocks - 2) * bs;
		unsigned char *b2 = dst + (full_blocks - 1) * bs;
		memcpy(tmp, b1, bs);
		memcpy(b1, b2, bs);
		memcpy(b2, tmp, bs);
		return;
	}

	// Partial last block (full_blocks >= 1, 1 <= rem < bs).
	if (full_blocks > 1)
		cbc->cbc(ctx, iv, full_blocks - 1, src, dst);

	const unsigned char *pn_1 = src + (full_blocks - 1) * bs;
	const unsigned char *pn = src + full_blocks * bs;
	unsigned char pn_saved[MAX_PAD_BLOCK];
	unsigned char en_1[MAX_PAD_BLOCK];
	unsigned char padded[MAX_PAD_BLOCK];

	memcpy(pn_saved, pn, rem);
	cbc->cbc(ctx, iv, 1, pn_1, en_1);

	memset(padded, 0, bs);
	memcpy(padded, pn_saved, rem);
	// Now iv holds en_1, so encrypting padded with iv produces E(en_1 ^ padded).
	cbc->cbc(ctx, iv, 1, padded, dst + (full_blocks - 1) * bs);
	memcpy(dst + full_blocks * bs, en_1, rem);

	cc_clear(bs, pn_saved);
	cc_clear(bs, en_1);
	cc_clear(bs, padded);
}

void ccpad_cts3_decrypt(const struct ccmode_cbc *cbc, cccbc_ctx *ctx, cccbc_iv *iv,
	size_t nbytes, const void *in, void *out)
{
	size_t bs = cbc->block_size;
	if (bs == 0 || bs > MAX_PAD_BLOCK || nbytes < bs)
		return;

	const unsigned char *src = (const unsigned char *)in;
	unsigned char *dst = (unsigned char *)out;

	if (nbytes == bs) {
		cbc->cbc(ctx, iv, 1, src, dst);
		return;
	}

	size_t full_blocks = nbytes / bs;
	size_t rem = nbytes % bs;

	if (rem == 0) {
		// Exact multiple of block size (>= 2 blocks): swap last two ciphertext blocks, then decrypt.
		unsigned char b1[MAX_PAD_BLOCK], b2[MAX_PAD_BLOCK];
		if (full_blocks > 2)
			cbc->cbc(ctx, iv, full_blocks - 2, src, dst);
		memcpy(b1, src + (full_blocks - 2) * bs, bs);
		memcpy(b2, src + (full_blocks - 1) * bs, bs);
		cbc->cbc(ctx, iv, 1, b2, dst + (full_blocks - 2) * bs);
		cbc->cbc(ctx, iv, 1, b1, dst + (full_blocks - 1) * bs);
		return;
	}

	// Partial last block (full_blocks >= 1, 1 <= rem < bs).
	if (full_blocks > 1)
		cbc->cbc(ctx, iv, full_blocks - 1, src, dst);

	unsigned char cn_1[MAX_PAD_BLOCK];
	unsigned char cn[MAX_PAD_BLOCK];
	unsigned char d[MAX_PAD_BLOCK];
	unsigned char x[MAX_PAD_BLOCK];
	unsigned char zero_iv[MAX_PAD_BLOCK];

	memcpy(cn_1, src + (full_blocks - 1) * bs, bs);
	memcpy(cn, src + full_blocks * bs, rem);
	memset(zero_iv, 0, bs);

	// D = Decrypt(C_{n-1}) using zero IV so D is un-XORed.
	cbc->cbc(ctx, (cccbc_iv *)zero_iv, 1, cn_1, d);

	// P_n = (D ^ C_n)[0..rem-1].
	for (size_t i = 0; i < rem; i++)
		dst[full_blocks * bs + i] = d[i] ^ cn[i];

	// X = C_n || D[rem..bs-1]; P_{n-1} = Decrypt(X) ^ IV.
	memcpy(x, cn, rem);
	memcpy(x + rem, d + rem, bs - rem);
	cbc->cbc(ctx, iv, 1, x, dst + (full_blocks - 1) * bs);

	cc_clear(bs, d);
	cc_clear(bs, x);
}
