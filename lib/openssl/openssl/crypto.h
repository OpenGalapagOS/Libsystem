/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/* Minimal hidden declarations for OpenSSL's crypto/bn, crypto/ec, and symmetric cipher files. */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include <openssl/opensslv.h>
#include <openssl/types.h>

#define OSSL_HIDDEN __attribute__((visibility("hidden")))

OSSL_HIDDEN void OPENSSL_cleanse(void *memory, size_t size);
OSSL_HIDDEN int CRYPTO_memcmp(const void *in_a, const void *in_b, size_t len);
OSSL_HIDDEN size_t OPENSSL_strlcpy(char *dst, const char *src, size_t size);
OSSL_HIDDEN char *CRYPTO_strdup(const char *str, const char *file, int line);
OSSL_HIDDEN int OPENSSL_hexchar2int(unsigned char c);

OSSL_HIDDEN void *CRYPTO_malloc(size_t num, const char *file, int line);
OSSL_HIDDEN void *CRYPTO_zalloc(size_t num, const char *file, int line);
OSSL_HIDDEN void *CRYPTO_realloc(void *addr, size_t num, const char *file, int line);
OSSL_HIDDEN void *CRYPTO_clear_realloc(void *addr, size_t old_num, size_t num, const char *file, int line);
OSSL_HIDDEN void CRYPTO_free(void *ptr, const char *file, int line);
OSSL_HIDDEN void CRYPTO_clear_free(void *ptr, size_t num, const char *file, int line);

OSSL_HIDDEN void OPENSSL_die(const char *assertion, const char *file, int line);

#define OPENSSL_malloc(num) CRYPTO_malloc((num), __FILE__, __LINE__)
#define OPENSSL_zalloc(num) CRYPTO_zalloc((num), __FILE__, __LINE__)
#define OPENSSL_realloc(addr, num) CRYPTO_realloc((addr), (num), __FILE__, __LINE__)
#define OPENSSL_clear_realloc(addr, old_num, num) \
	CRYPTO_clear_realloc((addr), (old_num), (num), __FILE__, __LINE__)
#define OPENSSL_free(addr) CRYPTO_free((addr), __FILE__, __LINE__)
#define OPENSSL_clear_free(addr, num) CRYPTO_clear_free((addr), (num), __FILE__, __LINE__)
#define OPENSSL_strdup(str) CRYPTO_strdup((str), __FILE__, __LINE__)

#define OPENSSL_malloc_array(num, size) OPENSSL_malloc((num) * (size))
#define OPENSSL_calloc(nmemb, size) OPENSSL_zalloc((nmemb) * (size))
#define OPENSSL_realloc_array(addr, num, size) OPENSSL_realloc((addr), (num) * (size))
#define OPENSSL_clear_realloc_array(addr, old_num, num, size) \
	OPENSSL_clear_realloc((addr), (old_num) * (size), (num) * (size))

#define OPENSSL_assert(e) \
	((e) ? (void)0 : OPENSSL_die("assertion failed: " #e, __FILE__, __LINE__))

#define CRYPTO_secure_malloc(num, file, line) CRYPTO_malloc((num), (file), (line))
#define CRYPTO_secure_zalloc(num, file, line) CRYPTO_zalloc((num), (file), (line))
#define CRYPTO_secure_free(ptr, file, line) CRYPTO_free((ptr), (file), (line))
#define CRYPTO_secure_clear_free(ptr, num, file, line) CRYPTO_clear_free((ptr), (num), (file), (line))
#define CRYPTO_secure_allocated(ptr) (0)

#define OPENSSL_secure_malloc(num) OPENSSL_malloc(num)
#define OPENSSL_secure_zalloc(num) OPENSSL_zalloc(num)
#define OPENSSL_secure_free(addr) OPENSSL_free(addr)
#define OPENSSL_secure_clear_free(addr, num) OPENSSL_clear_free((addr), (num))
#define OPENSSL_secure_allocated(ptr) (0)

typedef void CRYPTO_RWLOCK;
static inline int CRYPTO_THREAD_read_lock(CRYPTO_RWLOCK *lock) { (void)lock; return 1; }
static inline int CRYPTO_THREAD_write_lock(CRYPTO_RWLOCK *lock) { (void)lock; return 1; }
static inline int CRYPTO_THREAD_unlock(CRYPTO_RWLOCK *lock) { (void)lock; return 1; }

#ifndef OPENSSL_FILE
#define OPENSSL_FILE __FILE__
#endif
#ifndef OPENSSL_LINE
#define OPENSSL_LINE __LINE__
#endif
#ifndef OPENSSL_FUNC
#define OPENSSL_FUNC __func__
#endif

#ifndef OPENSSL_MALLOC_FAILURES
#define OPENSSL_MALLOC_FAILURES
#endif

#ifndef CRYPTO_EX_DATA_DEFINED
#define CRYPTO_EX_DATA_DEFINED
typedef struct crypto_ex_data_st {
	void *ctx;
	void *sk;
} CRYPTO_EX_DATA;
#endif

#define CRYPTO_EX_INDEX_EC_KEY 8

static inline int CRYPTO_new_ex_data(int class_index, void *obj, CRYPTO_EX_DATA *ad)
{
	(void)class_index;
	(void)obj;
	if (ad) {
		ad->ctx = NULL;
		ad->sk = NULL;
	}
	return 1;
}

static inline void CRYPTO_free_ex_data(int class_index, void *obj, CRYPTO_EX_DATA *ad)
{
	(void)class_index;
	(void)obj;
	if (ad) {
		ad->ctx = NULL;
		ad->sk = NULL;
	}
}

static inline void *CRYPTO_get_ex_data(const CRYPTO_EX_DATA *ad, int idx)
{
	(void)ad;
	(void)idx;
	return NULL;
}

static inline int CRYPTO_set_ex_data(CRYPTO_EX_DATA *ad, int idx, void *val)
{
	(void)ad;
	(void)idx;
	(void)val;
	return 0;
}

static inline int CRYPTO_dup_ex_data(int class_index, CRYPTO_EX_DATA *to,
    const CRYPTO_EX_DATA *from)
{
	(void)class_index;
	(void)to;
	(void)from;
	return 1;
}
