/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/*
 * HMAC over our ccdigest_* interface (RFC 2104). The names and parameter orders were read from the
 * calls in CommonCrypto-600035's lib/CommonHMAC.c and from RFC 2104, not from corecrypto's source
 * or headers.
 */
#include <corecrypto/cc.h>
#include <corecrypto/ccdigest.h>
#include <stddef.h>
#include <stdint.h>

#define cc_ctx_n(type, size) (((size) + sizeof(type) - 1) / sizeof(type))

struct cchmac_ctx {
	uint64_t word;
};
typedef struct cchmac_ctx *cchmac_ctx_t;

/*
 * CommonHMAC.c passes HMAC_MAX_STATE_SIZE (64, SHA-512's digest size) and HMAC_MAX_BLOCK_SIZE (128)
 * inside _NewHmacContext, which must fit in CCHmacContext (384 bytes) alongside an 8-byte pointer.
 * Because our HMAC holds a full ccdigest_ctx (208 bytes for SHA-512: its 64-byte hash state, a
 * 128-byte block and the rest) plus the block-sized outer key pad (128 bytes), state_size +
 * 2 * block_size + 40 yields 360 bytes for SHA-512 (368 bytes with the pointer, under 384) and
 * covers SHA-1/224/256/384/512 alike.
 */
#define cchmac_ctx_size(state_size, block_size) ((state_size) + 2 * (block_size) + 40)

#define cchmac_ctx_decl(state_size, block_size, name) \
	struct cchmac_ctx name[cc_ctx_n(struct cchmac_ctx, \
		cchmac_ctx_size((state_size), (block_size)))]

#ifdef __cplusplus
extern "C" {
#endif
void cchmac_init(const struct ccdigest_info *di, cchmac_ctx_t hc, size_t key_len, const void *key);
void cchmac_update(const struct ccdigest_info *di, cchmac_ctx_t hc, size_t data_len,
	const void *data);
void cchmac_final(const struct ccdigest_info *di, cchmac_ctx_t hc, unsigned char *mac);
void cchmac(const struct ccdigest_info *di, size_t key_len, const void *key, size_t data_len,
	const void *data, unsigned char *mac);
#ifdef __cplusplus
}
#endif
