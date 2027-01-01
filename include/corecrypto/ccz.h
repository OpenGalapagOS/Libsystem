/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/*
 * The ccz big-integer interface called by CommonCrypto-600035's lib/CommonBigNum.c.
 * Signatures are derived from the caller only; Apple's corecrypto headers and sources
 * were not opened.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <corecrypto/cc.h>
#include <corecrypto/ccrng.h>

struct ccz_class {
	void *ctx;
	void *(*ccz_alloc)(void *ctx, size_t size);
	void *(*ccz_realloc)(void *ctx, size_t oldsize, void *p, size_t newsize);
	void (*ccz_free)(void *ctx, size_t oldsize, void *p);
};

typedef struct ccz ccz;

struct ccz {
	const struct ccz_class *cls;
	uint8_t *bytes;
	size_t len;
	size_t cap;
	int neg;
};

#ifdef __cplusplus
extern "C" {
#endif

size_t ccz_size(const struct ccz_class *cls);
void ccz_init(const struct ccz_class *cls, ccz *r);
void ccz_free(ccz *r);
void ccz_zero(ccz *r);
void ccz_set(ccz *r, const ccz *s);
void ccz_seti(ccz *r, uint64_t v);
void ccz_neg(ccz *r);

size_t ccz_bitlen(const ccz *s);
size_t ccz_trailing_zeros(const ccz *s);

size_t ccz_write_uint_size(const ccz *s);
void ccz_write_uint(const ccz *s, size_t out_size, void *out);
size_t ccz_write_int_size(const ccz *s);
void ccz_read_uint(ccz *r, size_t data_size, const uint8_t *data);

int ccz_read_radix(ccz *r, size_t data_size, const char *data, unsigned radix);
size_t ccz_write_radix_size(const ccz *s, unsigned radix);
int ccz_write_radix(const ccz *s, size_t out_size, void *out, unsigned radix);

int ccz_cmp(const ccz *s, const ccz *t);
int ccz_cmpi(const ccz *s, uint32_t v);

void ccz_random_bits(ccz *r, size_t nbits, struct ccrng_state *rng);

void ccz_add(ccz *r, const ccz *s, const ccz *t);
void ccz_addi(ccz *r, const ccz *s, uint32_t v);
void ccz_sub(ccz *r, const ccz *s, const ccz *t);
void ccz_subi(ccz *r, const ccz *s, uint32_t v);
void ccz_mul(ccz *r, const ccz *s, const ccz *t);
void ccz_muli(ccz *r, const ccz *s, uint32_t v);
void ccz_divmod(ccz *q, ccz *r, const ccz *s, const ccz *t);
void ccz_mod(ccz *r, const ccz *s, const ccz *t);
void ccz_mulmod(ccz *r, const ccz *s, const ccz *t, const ccz *m);
int ccz_expmod(ccz *r, const ccz *s, const ccz *t, const ccz *m);
void ccz_lsl(ccz *r, const ccz *s, size_t k);
void ccz_lsr(ccz *r, const ccz *s, size_t k);

bool ccz_is_prime(const ccz *s, unsigned depth);
bool ccz_is_zero(const ccz *s);
bool ccz_is_negative(const ccz *s);

#ifdef __cplusplus
}
#endif
