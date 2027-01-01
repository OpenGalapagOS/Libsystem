/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/*
 * PBKDF2-HMAC (RFC 8018 / PKCS #5 v2.1 section 5.2). Names, argument order, and return convention
 * (0 on success, non-zero on error) were read from the calls in CommonCrypto-600035's
 * lib/CommonKeyDerivation.c and lib/CommonKeyDerivationSPI.c, not from corecrypto's source or
 * headers.
 */
#include <corecrypto/cchmac.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif
int ccpbkdf2_hmac(const struct ccdigest_info *di,
	size_t password_len, const void *password,
	size_t salt_len, const void *salt,
	size_t iterations,
	size_t dk_len, void *dk);
#ifdef __cplusplus
}
#endif
