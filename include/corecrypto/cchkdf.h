/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/*
 * HKDF (RFC 5869). Names, argument order, and return convention (0 on success, non-zero on error)
 * were read from the calls in CommonCrypto-600035's lib/CommonKeyDerivationSPI.c, not from
 * corecrypto's source or headers.
 */
#include <corecrypto/cchmac.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif
int cchkdf(const struct ccdigest_info *di,
	size_t ikm_len, const void *ikm,
	size_t salt_len, const void *salt,
	size_t info_len, const void *info,
	size_t dk_len, void *dk);
int cchkdf_extract(const struct ccdigest_info *di,
	size_t salt_len, const void *salt,
	size_t ikm_len, const void *ikm,
	void *prk);
int cchkdf_expand(const struct ccdigest_info *di,
	size_t prk_len, const void *prk,
	size_t info_len, const void *info,
	size_t dk_len, void *dk);
#ifdef __cplusplus
}
#endif
