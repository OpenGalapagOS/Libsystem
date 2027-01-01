/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/*
 * The name was read off the calls in CommonCrypto-600035's lib/ccGlobals.c, which takes the
 * address of ccmd2_di where the other digests are called, and not off corecrypto's own source or
 * headers, which were not opened. The size macro follows ccsha1.h. Calling it as the others are
 * called still works.
 */
#include <corecrypto/ccdigest.h>

#define CCMD2_OUTPUT_SIZE 16

#ifdef __cplusplus
extern "C" {
#endif
extern const struct ccdigest_info ccmd2_di;
#ifdef __cplusplus
}
#endif
#define ccmd2_di() (&ccmd2_di)
