/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/*
 * ANSI X9.63 KDF (SEC 1 v2.0 section 3.6.1). Names, argument order, and return convention (0 on
 * success, non-zero on error) were read from the calls in CommonCrypto-600035's
 * lib/CommonKeyDerivationSPI.c, not from corecrypto's source or headers.
 */
#include <corecrypto/cchmac.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif
int ccansikdf_x963(const struct ccdigest_info *di,
	size_t z_len, const void *z,
	size_t sharedinfo_len, const void *sharedinfo,
	size_t keydata_len, void *keydata);
#ifdef __cplusplus
}
#endif
