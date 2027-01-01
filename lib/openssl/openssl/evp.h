/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/* Named by a function for SSL 3 in sha1dgst.c, which nothing here calls. */
#define EVP_CTRL_SSL3_MASTER_SECRET 0x1d

#include <stddef.h>
#include <openssl/types.h>

/* Minimal declarations so OpenSSL's bn_rand.c compiles without full EVP. */
__attribute__((visibility("hidden"))) EVP_MD_CTX *EVP_MD_CTX_new(void);
__attribute__((visibility("hidden"))) void EVP_MD_CTX_free(EVP_MD_CTX *ctx);
__attribute__((visibility("hidden"))) EVP_MD *EVP_MD_fetch(OSSL_LIB_CTX *ctx, const char *algorithm, const char *properties);
__attribute__((visibility("hidden"))) void EVP_MD_free(EVP_MD *md);
__attribute__((visibility("hidden"))) int EVP_DigestInit_ex(EVP_MD_CTX *ctx, const EVP_MD *type, ENGINE *impl);
__attribute__((visibility("hidden"))) int EVP_DigestUpdate(EVP_MD_CTX *ctx, const void *d, size_t cnt);
__attribute__((visibility("hidden"))) int EVP_DigestFinal_ex(EVP_MD_CTX *ctx, unsigned char *md, unsigned int *s);
