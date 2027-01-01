/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif
/* Zeros memory that held a secret. The compiler may not leave it out. */
void cc_clear(size_t len, void *dst);
#ifdef __cplusplus
}
#endif
