/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/*
 * NIST SP 800-108 KDF in Counter Mode with HMAC as PRF. Names, argument order, and return
 * convention (0 on success, non-zero on error) were read from the calls in CommonCrypto-600035's
 * lib/CommonKeyDerivationSPI.c, not from corecrypto's source or headers.
 */
#include <corecrypto/cchmac.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif
int ccnistkdf_ctr_hmac(const struct ccdigest_info *di,
	size_t kdk_len, const void *kdk,
	size_t label_len, const void *label,
	size_t context_len, const void *context,
	size_t dk_len, void *dk);
int ccnistkdf_ctr_hmac_fixed(const struct ccdigest_info *di,
	size_t kdk_len, const void *kdk,
	size_t fixed_data_len, const void *fixed_data,
	size_t dk_len, void *dk);
#ifdef __cplusplus
}
#endif
