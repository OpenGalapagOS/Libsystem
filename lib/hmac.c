// SPDX-License-Identifier: Apache-2.0
// HMAC (RFC 2104) built solely over our ccdigest_* interface, with no direct OpenSSL calls.
// Layout inside cchmac_ctx: [0, di->state_size) holds the inner ccdigest_ctx (8-byte aligned),
// and [di->state_size, di->state_size + di->block_size) holds the outer key pad (opad).
#include <corecrypto/cchmac.h>
#include <string.h>

void cc_clear(size_t len, void *dst)
{
	if (dst == NULL || len == 0)
		return;
	memset(dst, 0, len);
	// Says that something reads the memory, so the line above stays.
	__asm__ volatile("" : : "r"(dst) : "memory");
}

static ccdigest_ctx_t inner_of(cchmac_ctx_t hc)
{
	return (ccdigest_ctx_t)hc;
}

static unsigned char *opad_of(const struct ccdigest_info *di, cchmac_ctx_t hc)
{
	return (unsigned char *)hc + di->state_size;
}

void cchmac_init(const struct ccdigest_info *di, cchmac_ctx_t hc, size_t key_len, const void *key)
{
	unsigned char block[di->block_size];
	unsigned char ipad[di->block_size];
	unsigned char *opad = opad_of(di, hc);
	ccdigest_ctx_t inner = inner_of(hc);

	memset(block, 0, di->block_size);
	if (key_len > di->block_size) {
		ccdigest_di_decl(di, kstate);
		ccdigest_init(di, kstate);
		ccdigest_update(di, kstate, key_len, key);
		ccdigest_final(di, kstate, block);
		ccdigest_di_clear(di, kstate);
	} else if (key_len > 0) {
		memcpy(block, key, key_len);
	}

	for (size_t i = 0; i < di->block_size; i++) {
		ipad[i] = block[i] ^ 0x36;
		opad[i] = block[i] ^ 0x5c;
	}
	cc_clear(di->block_size, block);

	ccdigest_init(di, inner);
	ccdigest_update(di, inner, di->block_size, ipad);
	cc_clear(di->block_size, ipad);
}

void cchmac_update(const struct ccdigest_info *di, cchmac_ctx_t hc, size_t data_len,
	const void *data)
{
	ccdigest_update(di, inner_of(hc), data_len, data);
}

void cchmac_final(const struct ccdigest_info *di, cchmac_ctx_t hc, unsigned char *mac)
{
	unsigned char inner_digest[di->output_size];
	unsigned char *opad = opad_of(di, hc);
	ccdigest_ctx_t inner = inner_of(hc);

	ccdigest_final(di, inner, inner_digest);
	ccdigest_clear(di, inner);

	ccdigest_di_decl(di, outer);
	ccdigest_init(di, outer);
	ccdigest_update(di, outer, di->block_size, opad);
	cc_clear(di->block_size, opad);
	ccdigest_update(di, outer, di->output_size, inner_digest);
	cc_clear(di->output_size, inner_digest);
	ccdigest_final(di, outer, mac);
	ccdigest_di_clear(di, outer);
}

void cchmac(const struct ccdigest_info *di, size_t key_len, const void *key, size_t data_len,
	const void *data, unsigned char *mac)
{
	cchmac_ctx_decl(di->state_size, di->block_size, hc);
	cchmac_init(di, hc, key_len, key);
	cchmac_update(di, hc, data_len, data);
	cchmac_final(di, hc, mac);
}
