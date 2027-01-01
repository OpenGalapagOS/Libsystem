/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include <stddef.h>
/* Clears memory that is not read again, for which a compiler would leave memset(3) out. */
__attribute__((visibility("hidden"))) void OPENSSL_cleanse(void *memory, size_t size);
__attribute__((visibility("hidden"))) int CRYPTO_memcmp(const void *in_a, const void *in_b, size_t len);
__attribute__((visibility("hidden"))) size_t OPENSSL_strlcpy(char *dst, const char *src, size_t siz);
