/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/* Hidden RAND_* declarations backed by ccrng in lib/bignum.c. */
#include <stddef.h>
#include <openssl/types.h>

__attribute__((visibility("hidden")))
int RAND_bytes(unsigned char *buf, int num);
__attribute__((visibility("hidden")))
int RAND_priv_bytes(unsigned char *buf, int num);
__attribute__((visibility("hidden")))
int RAND_bytes_ex(OSSL_LIB_CTX *ctx, unsigned char *buf, size_t num, unsigned int strength);
__attribute__((visibility("hidden")))
int RAND_priv_bytes_ex(OSSL_LIB_CTX *ctx, unsigned char *buf, size_t num, unsigned int strength);
