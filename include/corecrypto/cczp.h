/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include <corecrypto/ccn.h>

struct cczp {
	cc_size n;
	cc_unit prime[];
};
typedef struct cczp *cczp_t;
typedef const struct cczp *cczp_const_t;

#define CCZP_N(zp) ((zp)->n)
#define cczp_n(zp) ((zp)->n)
#define cczp_prime(zp) ((zp)->prime)

static inline size_t cczp_bitlen(cczp_const_t zp)
{
	return ccn_bitlen(zp->n, zp->prime);
}
