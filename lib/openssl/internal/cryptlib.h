/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/* Minimal internal/cryptlib.h shim for OpenSSL crypto/bn. */
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/types.h>
#include "internal/nelem.h"

#define OSSL_TRACE_CATEGORY_BN 0

#ifndef ossl_assert
#define ossl_assert(x) ((x) ? 1 : 0)
#endif

static inline int ossl_is_fips_mode(OSSL_LIB_CTX *ctx) { (void)ctx; return 0; }

static inline size_t ossl_to_hex(char *buf, uint8_t v)
{
	static const char hexdigits[] = "0123456789ABCDEF";
	buf[0] = hexdigits[(v >> 4) & 0xf];
	buf[1] = hexdigits[v & 0xf];
	return 2;
}
