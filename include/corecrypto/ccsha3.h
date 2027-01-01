/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/*
 * The names were read off the calls in CommonCrypto-600035's lib/ccGlobals.c, and not off
 * corecrypto's own source or headers, which were not opened. The size macros follow ccsha2.h.
 * lib/digest_sha3.c gives these, over OpenSSL's Keccak.
 */
#include <corecrypto/ccdigest.h>

#define CCSHA3_224_OUTPUT_SIZE 28
#define CCSHA3_256_OUTPUT_SIZE 32
#define CCSHA3_384_OUTPUT_SIZE 48
#define CCSHA3_512_OUTPUT_SIZE 64

#ifdef __cplusplus
extern "C" {
#endif
const struct ccdigest_info *ccsha3_224_di(void);
const struct ccdigest_info *ccsha3_256_di(void);
const struct ccdigest_info *ccsha3_384_di(void);
const struct ccdigest_info *ccsha3_512_di(void);
#ifdef __cplusplus
}
#endif
