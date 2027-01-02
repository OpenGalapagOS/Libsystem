/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/*
 * Hash-to-curve (RFC 9380) interface called by CommonCrypto-600035's
 * lib/CommonECCryptor.c (CCECCryptorH2C).
 */
#include <corecrypto/ccec.h>
#include <corecrypto/ccdigest.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct cch2c_info {
	ccec_const_cp_t (*cp_fn)(void);
	const struct ccdigest_info *(*di_fn)(void);
	size_t L;
	int64_t Z;
	int count; /* 2 for hash_to_curve (RO) */
};

extern const struct cch2c_info cch2c_p256_sha256_sswu_ro_info;
extern const struct cch2c_info cch2c_p384_sha384_sswu_ro_info;
extern const struct cch2c_info cch2c_p384_sha512_sswu_ro_info;
extern const struct cch2c_info cch2c_p521_sha512_sswu_ro_info;

int cch2c(const struct cch2c_info *info,
    size_t dst_nbytes, const void *dst,
    size_t data_nbytes, const void *data,
    ccec_pub_ctx_t out);

#ifdef __cplusplus
}
#endif
