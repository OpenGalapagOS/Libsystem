/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/*
 * Prime/modulus context interface called by CommonCrypto-600035's
 * lib/CommonRSACryptor.c. Derived from the caller only; Apple's corecrypto
 * headers and sources were not opened.
 */
#include <corecrypto/ccn.h>

#ifndef CCRSA_MAX_BYTES
#define CCRSA_MAX_BYTES 1024
#endif
#define CCRSA_MAX_UNITS (CCRSA_MAX_BYTES / sizeof(cc_unit))

struct cczp {
	cc_size n;
	cc_unit prime[CCRSA_MAX_UNITS];
};
typedef struct cczp *cczp_t;
typedef const struct cczp *cczp_const_t;

#define CCZP_N(zp) ((zp)->n)
#define cczp_n(zp) ((zp)->n)
#define cczp_prime(zp) ((zp)->prime)

#ifdef __cplusplus
extern "C" {
#endif

size_t cczp_bitlen(cczp_const_t zp);

#ifdef __cplusplus
}
#endif
