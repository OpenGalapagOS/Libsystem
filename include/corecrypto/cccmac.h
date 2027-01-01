/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/*
 * AES-CMAC (RFC 4493 / NIST SP 800-38B) interface called by CommonCrypto-600035's
 * lib/CommonCMAC.c.
 */
#include <corecrypto/ccmode.h>
#include <stddef.h>
#include <stdint.h>

typedef struct { uint64_t word; } cccmac_ctx;
typedef cccmac_ctx *cccmac_ctx_t;

/* Holds header pointer + CBC ctx + x, k1, k2, pending (4 * block_size) + metadata. */
#define cccmac_ctx_size(cbc) ((cbc)->size + 4 * (cbc)->block_size + 64)

#ifdef __cplusplus
extern "C" {
#endif
int cccmac_init(const struct ccmode_cbc *cbc, cccmac_ctx_t ctx, size_t key_len, const void *key);
int cccmac_update(cccmac_ctx_t ctx, size_t nbytes, const void *data);
int cccmac_final_generate(cccmac_ctx_t ctx, size_t mac_len, void *mac);
const struct ccmode_cbc *cccmac_cbc(cccmac_ctx_t ctx);
int cccmac_one_shot_generate(const struct ccmode_cbc *cbc, size_t key_len, const void *key,
	size_t nbytes, const void *data, size_t mac_len, void *mac);
#ifdef __cplusplus
}
#endif
