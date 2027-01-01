/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include <corecrypto/cc.h>
#include <stddef.h>
#include <stdint.h>

#if defined(__LP64__) || defined(_LP64)
typedef uint64_t cc_unit;
#else
typedef uint32_t cc_unit;
#endif

typedef size_t cc_size;

#define CCN_UNIT_SIZE sizeof(cc_unit)
#define CCN_UNIT_BITS (CCN_UNIT_SIZE * 8)

static inline cc_size ccn_nof(size_t nbits)
{
	return (nbits + CCN_UNIT_BITS - 1) / CCN_UNIT_BITS;
}

static inline size_t ccn_sizeof(size_t nbits)
{
	return ccn_nof(nbits) * CCN_UNIT_SIZE;
}

static inline size_t ccn_sizeof_n(cc_size n)
{
	return n * CCN_UNIT_SIZE;
}

static inline size_t ccn_sizeof_size(size_t nbytes)
{
	return ((nbytes + CCN_UNIT_SIZE - 1) / CCN_UNIT_SIZE) * CCN_UNIT_SIZE;
}

static inline cc_size ccn_nof_size(size_t nbytes)
{
	return (nbytes + CCN_UNIT_SIZE - 1) / CCN_UNIT_SIZE;
}

static inline size_t ccn_bitsof_n(cc_size n)
{
	return n * CCN_UNIT_BITS;
}

static inline size_t ccn_bitsof_size(size_t nbytes)
{
	return nbytes * 8;
}

static inline int cc_cmp_safe(size_t num, const void *lhs, const void *rhs)
{
	const unsigned char *a = (const unsigned char *)lhs;
	const unsigned char *b = (const unsigned char *)rhs;
	unsigned char diff = 0;
	for (size_t i = 0; i < num; i++)
		diff |= (unsigned char)(a[i] ^ b[i]);
	return diff;
}

#ifdef __cplusplus
extern "C" {
#endif
size_t ccn_bitlen(cc_size n, const cc_unit *s);
int ccn_cmpn(cc_size ns, const cc_unit *s, cc_size nt, const cc_unit *t);
int ccn_read_uint(cc_size n, cc_unit *r, size_t data_size, const uint8_t *data);
size_t ccn_write_uint_size(cc_size n, const cc_unit *s);
void ccn_write_uint(cc_size n, const cc_unit *s, size_t out_size, void *out);
void ccn_write_uint_padded(cc_size n, const cc_unit *s, size_t out_size, uint8_t *out);
size_t ccn_write_int_size(cc_size n, const cc_unit *s);
void ccn_write_int(cc_size n, const cc_unit *s, size_t out_size, void *out);
#ifdef __cplusplus
}
#endif
