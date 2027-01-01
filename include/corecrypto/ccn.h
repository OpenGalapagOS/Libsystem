/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/*
 * Multi-precision unsigned integer helper interface called by CommonCrypto-600035's
 * lib/CommonRSACryptor.c. Derived from the caller only; Apple's corecrypto headers
 * and sources were not opened.
 */
#include <stddef.h>
#include <stdint.h>

typedef uint64_t cc_unit;
typedef size_t cc_size;

#define CCN_UNIT_SIZE sizeof(cc_unit)
#define CCN_UNIT_BITS (CCN_UNIT_SIZE * 8)

#define ccn_nof(nbits) (((size_t)(nbits) + CCN_UNIT_BITS - 1) / CCN_UNIT_BITS)
#define ccn_nof_size(nbytes) (((size_t)(nbytes) + CCN_UNIT_SIZE - 1) / CCN_UNIT_SIZE)
#define ccn_sizeof_n(n) ((size_t)(n) * CCN_UNIT_SIZE)
#define ccn_sizeof(nbits) ccn_sizeof_n(ccn_nof(nbits))
#define ccn_bitsof_n(n) ((size_t)(n) * CCN_UNIT_BITS)
#define ccn_bitsof_size(nbytes) ((size_t)(nbytes) * 8)

#ifdef __cplusplus
extern "C" {
#endif

size_t ccn_bitlen(cc_size n, const cc_unit *s);
int ccn_cmpn(cc_size ns, const cc_unit *s, cc_size nt, const cc_unit *t);
int ccn_read_uint(cc_size n, cc_unit *r, size_t data_size, const uint8_t *data);
size_t ccn_write_uint_size(cc_size n, const cc_unit *s);
void ccn_write_uint(cc_size n, const cc_unit *s, size_t out_size, void *out);
void ccn_write_uint_padded(cc_size n, const cc_unit *s, size_t out_size, void *out);
size_t ccn_write_int_size(cc_size n, const cc_unit *s);
void ccn_write_int(cc_size n, const cc_unit *s, size_t out_size, void *out);

#ifdef __cplusplus
}
#endif
