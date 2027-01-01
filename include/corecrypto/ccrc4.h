/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include <stddef.h>
#include <stdint.h>

typedef struct { uint64_t word; } ccrc4_ctx;

struct ccrc4_info {
	size_t size;
	void (*init)(ccrc4_ctx *ctx, size_t key_len, const void *key);
	void (*crypt)(ccrc4_ctx *ctx, size_t nbytes, const void *in, void *out);
};

#ifdef __cplusplus
extern "C" {
#endif
extern const struct ccrc4_info ccrc4_eay;
#ifdef __cplusplus
}
#endif
