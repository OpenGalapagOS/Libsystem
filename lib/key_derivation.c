// SPDX-License-Identifier: Apache-2.0
// Key derivation functions called by CommonCrypto-600035's lib/CommonKeyDerivation.c and
// lib/CommonKeyDerivationSPI.c, built solely over cchmac_* and ccdigest_*.
#include <corecrypto/ccansikdf.h>
#include <corecrypto/cchkdf.h>
#include <corecrypto/ccnistkdf.h>
#include <corecrypto/ccpbkdf2.h>
#include <limits.h>
#include <stdint.h>
#include <string.h>

static void put_be32(unsigned char out[4], uint32_t value)
{
	out[0] = (unsigned char)(value >> 24);
	out[1] = (unsigned char)(value >> 16);
	out[2] = (unsigned char)(value >> 8);
	out[3] = (unsigned char)(value);
}

int ccpbkdf2_hmac(const struct ccdigest_info *di,
	size_t password_len, const void *password,
	size_t salt_len, const void *salt,
	size_t iterations,
	size_t dk_len, void *dk)
{
	if (di == NULL || dk == NULL || dk_len == 0 || iterations == 0)
		return -1;
	if ((password == NULL && password_len > 0) || (salt == NULL && salt_len > 0))
		return -1;
	if ((uint64_t)dk_len > (uint64_t)UINT32_MAX * (uint64_t)di->output_size)
		return -1;

	size_t hlen = di->output_size;
	size_t bsize = di->block_size;
	size_t ssize = ccdigest_di_size(di);
	unsigned char *out = (unsigned char *)dk;
	unsigned char u[hlen];
	unsigned char t[hlen];
	unsigned char count_be[4];
	unsigned char key_block[bsize];
	unsigned char pad[bsize];

	// Precompute the keyed inner and outer digest states once so each iteration copies them
	// and runs two hashes instead of re-keying HMAC from scratch.
	memset(key_block, 0, bsize);
	if (password_len > bsize) {
		ccdigest_di_decl(di, kstate);
		ccdigest_init(di, kstate);
		ccdigest_update(di, kstate, password_len, password);
		ccdigest_final(di, kstate, key_block);
		ccdigest_di_clear(di, kstate);
	} else if (password_len > 0) {
		memcpy(key_block, password, password_len);
	}

	ccdigest_di_decl(di, inner_base);
	for (size_t i = 0; i < bsize; i++)
		pad[i] = key_block[i] ^ 0x36;
	ccdigest_init(di, inner_base);
	ccdigest_update(di, inner_base, bsize, pad);

	ccdigest_di_decl(di, outer_base);
	for (size_t i = 0; i < bsize; i++)
		pad[i] = key_block[i] ^ 0x5c;
	ccdigest_init(di, outer_base);
	ccdigest_update(di, outer_base, bsize, pad);

	cc_clear(bsize, key_block);
	cc_clear(bsize, pad);

	ccdigest_di_decl(di, state);
	uint32_t block = 1;
	size_t offset = 0;
	while (offset < dk_len) {
		put_be32(count_be, block++);

		memcpy(state, inner_base, ssize);
		if (salt_len > 0)
			ccdigest_update(di, state, salt_len, salt);
		ccdigest_update(di, state, 4, count_be);
		ccdigest_final(di, state, u);

		memcpy(state, outer_base, ssize);
		ccdigest_update(di, state, hlen, u);
		ccdigest_final(di, state, u);
		memcpy(t, u, hlen);

		for (size_t iter = 1; iter < iterations; iter++) {
			memcpy(state, inner_base, ssize);
			ccdigest_update(di, state, hlen, u);
			ccdigest_final(di, state, u);

			memcpy(state, outer_base, ssize);
			ccdigest_update(di, state, hlen, u);
			ccdigest_final(di, state, u);

			for (size_t j = 0; j < hlen; j++)
				t[j] ^= u[j];
		}

		size_t take = dk_len - offset < hlen ? dk_len - offset : hlen;
		memcpy(out + offset, t, take);
		offset += take;
	}

	ccdigest_di_clear(di, state);
	ccdigest_di_clear(di, inner_base);
	ccdigest_di_clear(di, outer_base);
	cc_clear(hlen, u);
	cc_clear(hlen, t);
	return 0;
}

int cchkdf_extract(const struct ccdigest_info *di,
	size_t salt_len, const void *salt,
	size_t ikm_len, const void *ikm,
	void *prk)
{
	if (di == NULL || prk == NULL)
		return -1;
	if ((salt == NULL && salt_len > 0) || (ikm == NULL && ikm_len > 0))
		return -1;

	// RFC 5869 section 2.2: empty salt is equivalent to HashLen zero bytes; HMAC pads any
	// shorter key (including length 0) with zeros to block_size.
	cchmac(di, salt_len, salt, ikm_len, ikm, (unsigned char *)prk);
	return 0;
}

int cchkdf_expand(const struct ccdigest_info *di,
	size_t prk_len, const void *prk,
	size_t info_len, const void *info,
	size_t dk_len, void *dk)
{
	if (di == NULL || prk == NULL || dk == NULL || dk_len == 0)
		return -1;
	if (prk_len < di->output_size)
		return -1;
	if (info == NULL && info_len > 0)
		return -1;
	size_t hlen = di->output_size;
	if (dk_len > 255 * hlen)
		return -1;

	unsigned char *out = (unsigned char *)dk;
	unsigned char t[hlen];
	cchmac_ctx_decl(di->state_size, di->block_size, hc);

	size_t offset = 0;
	unsigned char counter = 1;
	while (offset < dk_len) {
		cchmac_init(di, hc, prk_len, prk);
		if (counter > 1)
			cchmac_update(di, hc, hlen, t);
		if (info_len > 0)
			cchmac_update(di, hc, info_len, info);
		cchmac_update(di, hc, 1, &counter);
		cchmac_final(di, hc, t);

		size_t take = dk_len - offset < hlen ? dk_len - offset : hlen;
		memcpy(out + offset, t, take);
		offset += take;
		counter++;
	}

	cc_clear(hlen, t);
	return 0;
}

int cchkdf(const struct ccdigest_info *di,
	size_t ikm_len, const void *ikm,
	size_t salt_len, const void *salt,
	size_t info_len, const void *info,
	size_t dk_len, void *dk)
{
	if (di == NULL || dk == NULL || dk_len == 0)
		return -1;
	if (dk_len > 255 * di->output_size)
		return -1;

	unsigned char prk[di->output_size];
	int rc = cchkdf_extract(di, salt_len, salt, ikm_len, ikm, prk);
	if (rc == 0)
		rc = cchkdf_expand(di, di->output_size, prk, info_len, info, dk_len, dk);
	cc_clear(di->output_size, prk);
	return rc;
}

int ccnistkdf_ctr_hmac(const struct ccdigest_info *di,
	size_t kdk_len, const void *kdk,
	size_t label_len, const void *label,
	size_t context_len, const void *context,
	size_t dk_len, void *dk)
{
	if (di == NULL || kdk == NULL || kdk_len == 0 || dk == NULL || dk_len == 0)
		return -1;
	if ((label == NULL && label_len > 0) || (context == NULL && context_len > 0))
		return -1;
	if (dk_len > (size_t)UINT32_MAX / 8)
		return -1;

	size_t hlen = di->output_size;
	unsigned char *out = (unsigned char *)dk;
	unsigned char buf[hlen];
	unsigned char count_be[4];
	unsigned char len_be[4];
	unsigned char sep = 0x00;
	cchmac_ctx_decl(di->state_size, di->block_size, hc);

	// NIST SP 800-108 section 5.1: PRF(KDK, [i]_32 || Label || 0x00 || Context || [L]_32),
	// where L is the requested output length in bits.
	put_be32(len_be, (uint32_t)(dk_len * 8));

	uint32_t counter = 1;
	size_t offset = 0;
	while (offset < dk_len) {
		put_be32(count_be, counter++);

		cchmac_init(di, hc, kdk_len, kdk);
		cchmac_update(di, hc, 4, count_be);
		if (label_len > 0)
			cchmac_update(di, hc, label_len, label);
		cchmac_update(di, hc, 1, &sep);
		if (context_len > 0)
			cchmac_update(di, hc, context_len, context);
		cchmac_update(di, hc, 4, len_be);
		cchmac_final(di, hc, buf);

		size_t take = dk_len - offset < hlen ? dk_len - offset : hlen;
		memcpy(out + offset, buf, take);
		offset += take;
	}

	cc_clear(hlen, buf);
	return 0;
}

int ccnistkdf_ctr_hmac_fixed(const struct ccdigest_info *di,
	size_t kdk_len, const void *kdk,
	size_t fixed_data_len, const void *fixed_data,
	size_t dk_len, void *dk)
{
	if (di == NULL || kdk == NULL || kdk_len == 0 || dk == NULL || dk_len == 0)
		return -1;
	if (fixed_data == NULL && fixed_data_len > 0)
		return -1;
	if ((uint64_t)dk_len > (uint64_t)UINT32_MAX * (uint64_t)di->output_size)
		return -1;

	size_t hlen = di->output_size;
	unsigned char *out = (unsigned char *)dk;
	unsigned char buf[hlen];
	unsigned char count_be[4];
	cchmac_ctx_decl(di->state_size, di->block_size, hc);

	// NIST SP 800-108 section 5.1 with caller-supplied fixed input:
	// PRF(KDK, [i]_32 || FixedInputData).
	uint32_t counter = 1;
	size_t offset = 0;
	while (offset < dk_len) {
		put_be32(count_be, counter++);

		cchmac_init(di, hc, kdk_len, kdk);
		cchmac_update(di, hc, 4, count_be);
		if (fixed_data_len > 0)
			cchmac_update(di, hc, fixed_data_len, fixed_data);
		cchmac_final(di, hc, buf);

		size_t take = dk_len - offset < hlen ? dk_len - offset : hlen;
		memcpy(out + offset, buf, take);
		offset += take;
	}

	cc_clear(hlen, buf);
	return 0;
}

int ccansikdf_x963(const struct ccdigest_info *di,
	size_t z_len, const void *z,
	size_t sharedinfo_len, const void *sharedinfo,
	size_t keydata_len, void *keydata)
{
	if (di == NULL || z == NULL || z_len == 0 || keydata == NULL || keydata_len == 0)
		return -1;
	if (sharedinfo == NULL && sharedinfo_len > 0)
		return -1;
	if ((uint64_t)keydata_len > (uint64_t)UINT32_MAX * (uint64_t)di->output_size)
		return -1;

	size_t hlen = di->output_size;
	unsigned char *out = (unsigned char *)keydata;
	unsigned char buf[hlen];
	unsigned char count_be[4];
	ccdigest_di_decl(di, state);

	// ANSI X9.63-2001 section 5.6.3 / SEC 1 v2.0 section 3.6.1:
	// K_i = Hash(Z || [i]_32 || SharedInfo).
	uint32_t counter = 1;
	size_t offset = 0;
	while (offset < keydata_len) {
		put_be32(count_be, counter++);

		ccdigest_init(di, state);
		ccdigest_update(di, state, z_len, z);
		ccdigest_update(di, state, 4, count_be);
		if (sharedinfo_len > 0)
			ccdigest_update(di, state, sharedinfo_len, sharedinfo);
		ccdigest_final(di, state, buf);

		size_t take = keydata_len - offset < hlen ? keydata_len - offset : hlen;
		memcpy(out + offset, buf, take);
		offset += take;
	}

	ccdigest_di_clear(di, state);
	cc_clear(hlen, buf);
	return 0;
}
