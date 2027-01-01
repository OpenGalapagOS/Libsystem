// SPDX-License-Identifier: Apache-2.0
// CMAC (RFC 4493 / NIST SP 800-38B) implemented over our ccmode_cbc interface.
#include <corecrypto/cc.h>
#include <corecrypto/cccmac.h>
#include <stdint.h>
#include <string.h>

#define CMAC_MAX_BLOCK 16

struct cmac_state {
	const struct ccmode_cbc *cbc;
	unsigned char k1[CMAC_MAX_BLOCK];
	unsigned char k2[CMAC_MAX_BLOCK];
	unsigned char x[CMAC_MAX_BLOCK];
	unsigned char pending[CMAC_MAX_BLOCK];
	size_t pending_len;
	_Alignas(8) unsigned char cbc_ctx[];
};

static void gf_dbl(const unsigned char in[CMAC_MAX_BLOCK], unsigned char out[CMAC_MAX_BLOCK],
	size_t bs)
{
	unsigned char rb = (bs == 8) ? 0x1bu : 0x87u;
	unsigned char msb = (unsigned char)(in[0] >> 7);
	for (size_t i = 0; i < bs; i++) {
		unsigned char next = (i + 1 < bs) ? (unsigned char)(in[i + 1] >> 7) : 0;
		out[i] = (unsigned char)((in[i] << 1) | next);
	}
	out[bs - 1] ^= (unsigned char)(rb & (0u - (unsigned)msb));
}

int cccmac_init(const struct ccmode_cbc *cbc, cccmac_ctx_t ctx, size_t key_len, const void *key)
{
	if (!cbc || !ctx || !key)
		return CCERR_PARAMETER;
	if (cbc->block_size != 8 && cbc->block_size != 16)
		return CCERR_PARAMETER;

	struct cmac_state *st = (struct cmac_state *)ctx;
	size_t bs = cbc->block_size;
	memset(st, 0, sizeof(*st));
	st->cbc = cbc;

	int rc = cbc->init(cbc, (cccbc_ctx *)st->cbc_ctx, key_len, key);
	if (rc != CCERR_OK)
		return rc;

	unsigned char l[CMAC_MAX_BLOCK] = {0};
	unsigned char zero[CMAC_MAX_BLOCK] = {0};
	unsigned char iv[CMAC_MAX_BLOCK] = {0};
	cbc->cbc((const cccbc_ctx *)st->cbc_ctx, (cccbc_iv *)iv, 1, zero, l);
	gf_dbl(l, st->k1, bs);
	gf_dbl(st->k1, st->k2, bs);
	cc_clear(sizeof(l), l);
	return CCERR_OK;
}

int cccmac_update(cccmac_ctx_t ctx, size_t nbytes, const void *data)
{
	if (!ctx || (nbytes > 0 && !data))
		return CCERR_PARAMETER;
	if (nbytes == 0)
		return CCERR_OK;

	struct cmac_state *st = (struct cmac_state *)ctx;
	size_t bs = st->cbc->block_size;
	const unsigned char *src = (const unsigned char *)data;

	// If pending already holds a full block and more bytes arrive, process it now.
	while (nbytes > 0) {
		if (st->pending_len == bs) {
			unsigned char out[CMAC_MAX_BLOCK];
			st->cbc->cbc((const cccbc_ctx *)st->cbc_ctx, (cccbc_iv *)st->x, 1, st->pending, out);
			st->pending_len = 0;
			cc_clear(sizeof(out), out);
		}
		size_t space = bs - st->pending_len;
		size_t take = nbytes < space ? nbytes : space;
		memcpy(st->pending + st->pending_len, src, take);
		st->pending_len += take;
		src += take;
		nbytes -= take;
	}
	return CCERR_OK;
}

int cccmac_final_generate(cccmac_ctx_t ctx, size_t mac_len, void *mac)
{
	if (!ctx || !mac)
		return CCERR_PARAMETER;

	struct cmac_state *st = (struct cmac_state *)ctx;
	size_t bs = st->cbc->block_size;
	if (mac_len == 0 || mac_len > bs)
		return CCERR_PARAMETER;

	unsigned char last[CMAC_MAX_BLOCK];
	if (st->pending_len == bs) {
		for (size_t i = 0; i < bs; i++)
			last[i] = (unsigned char)(st->pending[i] ^ st->k1[i]);
	} else {
		memcpy(last, st->pending, st->pending_len);
		last[st->pending_len] = 0x80;
		for (size_t i = st->pending_len + 1; i < bs; i++)
			last[i] = 0;
		for (size_t i = 0; i < bs; i++)
			last[i] ^= st->k2[i];
	}

	unsigned char out[CMAC_MAX_BLOCK];
	st->cbc->cbc((const cccbc_ctx *)st->cbc_ctx, (cccbc_iv *)st->x, 1, last, out);
	memcpy(mac, out, mac_len);

	cc_clear(sizeof(last), last);
	cc_clear(sizeof(out), out);
	cc_clear(st->cbc->size, st->cbc_ctx);
	cc_clear(sizeof(st->k1), st->k1);
	cc_clear(sizeof(st->k2), st->k2);
	cc_clear(sizeof(st->x), st->x);
	cc_clear(sizeof(st->pending), st->pending);
	st->pending_len = 0;
	return CCERR_OK;
}

const struct ccmode_cbc *cccmac_cbc(cccmac_ctx_t ctx)
{
	if (!ctx)
		return NULL;
	return ((struct cmac_state *)ctx)->cbc;
}

int cccmac_one_shot_generate(const struct ccmode_cbc *cbc, size_t key_len, const void *key,
	size_t nbytes, const void *data, size_t mac_len, void *mac)
{
	if (!cbc || !key || !mac)
		return CCERR_PARAMETER;
	size_t sz = cccmac_ctx_size(cbc);
	unsigned char buf[sz] __attribute__((aligned(8)));
	cccmac_ctx_t ctx = (cccmac_ctx_t)buf;
	int rc = cccmac_init(cbc, ctx, key_len, key);
	if (rc == CCERR_OK)
		rc = cccmac_update(ctx, nbytes, data);
	if (rc == CCERR_OK)
		rc = cccmac_final_generate(ctx, mac_len, mac);
	cc_clear(sz, buf);
	return rc;
}
