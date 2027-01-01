/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/*
 * The name was read off the calls in CommonCrypto-600035's lib/ccGlobals.c, which takes the
 * address of ccrmd160_di where the other digests are called, and not off corecrypto's own source
 * or headers, which were not opened. The size macro follows ccsha1.h. Calling it as the others
 * are called still works.
 */
#include <corecrypto/ccdigest.h>

#define CCRMD160_OUTPUT_SIZE 20

#ifdef __cplusplus
extern "C" {
#endif
extern const struct ccdigest_info ccrmd160_di;
#ifdef __cplusplus
}
#endif
#define ccrmd160_di() (&ccrmd160_di)
