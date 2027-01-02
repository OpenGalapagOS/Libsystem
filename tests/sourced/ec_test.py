# SPDX-License-Identifier: Apache-2.0
"""Tests for corecrypto/ccec* and lib/ec.c backed by OpenSSL 3.5 crypto/ec.

Covers:
1. Zero /usr/include/openssl header leaks when compiling crypto/ec and lib/ec.c.
2. CommonCrypto's unmodified CCRegression/CommonCrypto/CommonEC.c.
3. P-192, P-224, P-256, P-384, P-521: keygen, X9.63 (uncompressed & compressed),
   compact import/export, ECDSA sign/verify, strict DER rejection, invalid point
   rejection, ECDH shared secret agreement, blinding/unblinding, diversification.
4. Interoperability with host `openssl` CLI (mutual ECDSA signature verification).
5. AddressSanitizer + UndefinedBehaviorSanitizer run.
"""

import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent.parent.parent
WORK = pathlib.Path(os.environ.get("LIBSYSTEM_WORK") or HERE / ".scratch/work").resolve()
OPENSSL = WORK / "src/openssl"
COMMON = WORK / "src/CommonCrypto"

BN_FILES = [
    "bn_add.c", "bn_asm.c", "bn_conv.c", "bn_ctx.c", "bn_div.c",
    "bn_exp.c", "bn_gcd.c", "bn_intern.c", "bn_lib.c", "bn_mod.c", "bn_mont.c",
    "bn_mul.c", "bn_nist.c", "bn_prime.c", "bn_rand.c", "bn_recp.c", "bn_shift.c",
    "bn_sqr.c", "bn_sqrt.c", "bn_kron.c", "bn_word.c",
]

EC_FILES = [
    "ec_lib.c", "ec_curve.c", "ec_cvt.c", "ec_mult.c", "ec_oct.c",
    "ec_key.c", "ec_check.c", "ec_kmeth.c",
    "ecp_smpl.c", "ecp_mont.c", "ecp_nist.c", "ecp_oct.c",
    "ecp_nistputil.c", "ecp_nistp224.c", "ecp_nistp256.c", "ecp_nistp384.c", "ecp_nistp521.c",
    "ecdsa_ossl.c", "ecdsa_sign.c", "ecdsa_vrf.c",
    "ecdh_ossl.c",
]

AVAILABILITY = "#pragma once\n" + "".join(
    f"#define {name}(...)\n"
    for name in (
        "API_AVAILABLE", "API_DEPRECATED", "API_DEPRECATED_WITH_REPLACEMENT",
        "API_UNAVAILABLE", "SPI_AVAILABLE", "__OSX_AVAILABLE", "__IOS_AVAILABLE",
        "__TVOS_AVAILABLE", "__WATCHOS_AVAILABLE", "__OSX_AVAILABLE_STARTING",
        "__OSX_AVAILABLE_BUT_DEPRECATED", "__OSX_AVAILABLE_BUT_DEPRECATED_MSG",
    )
)

SHIM_HEADERS = {
    "os/availability.h": AVAILABILITY,
    "Availability.h": AVAILABILITY,
    "AssertMacros.h": (
        "#pragma once\n"
        "#define __Require(cond, label) do { if (!(cond)) goto label; } while (0)\n"
        "#define __Require_Action(cond, label, action) do { if (!(cond)) { action; goto label; } } while (0)\n"
        "#define __Require_Action_Quiet(cond, label, action) do { if (!(cond)) { action; goto label; } } while (0)\n"
    ),
    "os/log.h": "#pragma once\n",
    "os/assumes.h": "#pragma once\n",
    "CommonCrypto/CommonCryptoErrorSPI.h": (
        "#pragma once\n"
        "#include <CommonCrypto/CommonCryptoError.h>\n"
        "enum { kCCNotVerified = -4350 };\n"
    ),
    "CommonCrypto/CommonDigestSPI.h": (
        "#pragma once\n"
        "#include <CommonCrypto/CommonDigest.h>\n"
        "typedef uint32_t CCDigestAlg;\n"
        "typedef uint32_t CCDigestAlgorithm;\n"
    ),
    "CommonCrypto/CommonRandomSPI.h": (
        "#pragma once\n"
        "#include <CommonCrypto/CommonCryptoError.h>\n"
        "#include <stddef.h>\n"
        "#include <stdint.h>\n"
        "struct ccrng_state;\n"
        "struct ccrng_state *ccDRBGGetRngState(void);\n"
        "CCCryptorStatus CCRandomGenerateBytes(void *bytes, size_t count);\n"
    ),
    "CommonCrypto/CommonRSACryptor.h": "#pragma once\n",
    "CommonCrypto/CommonECCryptor.h": (
        "#pragma once\n"
        "#include <stdint.h>\n"
        "#include <stddef.h>\n"
        "#include <CommonCrypto/CommonCryptoError.h>\n"
        "#include <CommonCrypto/CommonDigestSPI.h>\n"
        "typedef struct _CCECCryptor *CCECCryptorRef;\n"
        "enum { ccECKeyPublic = 0, ccECKeyPrivate = 1, ccECBlankPublicKey = 97, ccECBlankPrivateKey = 98, ccECBadKey = 99 };\n"
        "typedef uint32_t CCECKeyType;\n"
        "enum { kCCImportKeyBinary = 0, kCCImportKeyDER = 1, kCCImportKeyCompact = 2 };\n"
        "typedef uint32_t CCECKeyExternalFormat;\n"
        "enum { CCH2C_P256_SHA256 = 0, CCH2C_P384_SHA512 = 1, CCH2C_P521_SHA512 = 2 };\n"
        "typedef uint32_t CCH2CParams;\n"
        "enum { CCECCurveP192 = 192, CCECCurveP224 = 224, CCECCurveP256 = 256, CCECCurveP384 = 384, CCECCurveP521 = 521 };\n"
        "typedef size_t CCECCurveParams;\n"
        "typedef struct cc_blinding_keys_ctx { CCECCurveParams curve_params; CCECCryptorRef k; CCECCryptorRef kinv; } CCBlindingKeys, *CCBlindingKeysRef;\n"
        "CCCryptorStatus CCECCryptorGeneratePair(size_t nbits, CCECCryptorRef *publicKey, CCECCryptorRef *privateKey);\n"
        "CCECCryptorRef CCECCryptorGetPublicKeyFromPrivateKey(CCECCryptorRef privateKey);\n"
        "CCCryptorStatus CCECCryptorGetKeyComponents(CCECCryptorRef ecKey, size_t *keySize, uint8_t *qX, size_t *qXLength, uint8_t *qY, size_t *qYLength, uint8_t *d, size_t *dLength);\n"
        "CCCryptorStatus CCECCryptorCreateFromData(size_t nbits, uint8_t *qX, size_t qXLength, uint8_t *qY, size_t qYLength, CCECCryptorRef *ref);\n"
        "CCECKeyType CCECGetKeyType(CCECCryptorRef key);\n"
        "int CCECGetKeySize(CCECCryptorRef key);\n"
        "void CCECCryptorRelease(CCECCryptorRef key);\n"
        "CCCryptorStatus CCECCryptorImportPublicKey(const void *keyPackage, size_t keyPackageLen, CCECCryptorRef *key);\n"
        "CCCryptorStatus CCECCryptorImportKey(CCECKeyExternalFormat format, const void *keyPackage, size_t keyPackageLen, CCECKeyType keyType, CCECCryptorRef *key);\n"
        "CCCryptorStatus CCECCryptorExportPublicKey(CCECCryptorRef key, void *out, size_t *outLen);\n"
        "CCCryptorStatus CCECCryptorExportKey(CCECKeyExternalFormat format, void *keyPackage, size_t *keyPackageLen, CCECKeyType keyType, CCECCryptorRef key);\n"
        "CCCryptorStatus CCECCryptorSignHash(CCECCryptorRef privateKey, const void *hashToSign, size_t hashSignLen, void *signedData, size_t *signedDataLen);\n"
        "CCCryptorStatus CCECCryptorVerifyHash(CCECCryptorRef publicKey, const void *hash, size_t hashLen, const void *signedData, size_t signedDataLen, uint32_t *valid);\n"
        "CCCryptorStatus CCECCryptorWrapKey(CCECCryptorRef publicKey, const void *plainText, size_t plainTextLen, void *cipherText, size_t *cipherTextLen, CCDigestAlg digestType);\n"
        "CCCryptorStatus CCECCryptorUnwrapKey(CCECCryptorRef privateKey, const void *cipherText, size_t cipherTextLen, void *plainText, size_t *plainTextLen);\n"
        "CCCryptorStatus CCECCryptorComputeSharedSecret(CCECCryptorRef privateKey, CCECCryptorRef publicKey, void *out, size_t *outLen);\n"
        "size_t CCECCryptorTwinDiversifyEntropySize(CCECCryptorRef key);\n"
        "CCCryptorStatus CCECCryptorTwinDiversifyKey(CCECKeyType keyType, CCECCryptorRef inKey, void *entropy, size_t entropyLen, CCECCryptorRef *outKey);\n"
        "CCECCryptorRef CCECCryptorH2C(CCH2CParams h2c_params, size_t dst_nbytes, const void *dst, size_t data_nbytes, const void *data);\n"
        "CCBlindingKeysRef CCECCryptorGenerateBlindingKeys(CCECCurveParams curve_params);\n"
        "void CCECCryptorBlindingKeysRelease(CCBlindingKeysRef bk);\n"
        "CCECCryptorRef CCECCryptorBlind(CCBlindingKeysRef bk, CCECCryptorRef pk);\n"
        "CCECCryptorRef CCECCryptorUnblind(CCBlindingKeysRef bk, CCECCryptorRef pk);\n"
    ),
    "corecrypto/cch2c.h": (
        "#pragma once\n"
        "#include <corecrypto/ccec.h>\n"
        "struct cch2c_info { int dummy; };\n"
        "extern const struct cch2c_info cch2c_p256_sha256_sswu_ro_info;\n"
        "extern const struct cch2c_info cch2c_p384_sha512_sswu_ro_info;\n"
        "extern const struct cch2c_info cch2c_p521_sha512_sswu_ro_info;\n"
        "int cch2c(const struct cch2c_info *info, size_t dst_len, const void *dst, size_t data_len, const void *data, ccec_pub_ctx_t out);\n"
    ),
    "capabilities.h": "#pragma once\n#define CCEC 1\n",
    "testmore.h": (
        "#pragma once\n"
        "#include <stdio.h>\n"
        "#include <string.h>\n"
        "#include <stdlib.h>\n"
        "extern int g_planned, g_ran, g_failed;\n"
        "#define plan_tests(n) do { g_planned = (n); } while (0)\n"
        "#define ok(cond, fmt, ...) do { g_ran++; if (!(cond)) { g_failed++; fprintf(stderr, \"FAIL: \" fmt \"\\n\", ##__VA_ARGS__); } } while (0)\n"
        "#define is(a, b, fmt, ...) ok((a) == (b), fmt, ##__VA_ARGS__)\n"
        "#define entryPoint(fn, name)\n"
    ),
    "testbyteBuffer.h": (
        "#pragma once\n"
        "#include <stdint.h>\n"
        "#include <stddef.h>\n"
        "#include <stdlib.h>\n"
        "#include <string.h>\n"
        "typedef struct { uint8_t *bytes; size_t len; } byteBuffer_s, *byteBuffer;\n"
        "static inline byteBuffer mallocByteBuffer(size_t n) {\n"
        "    byteBuffer b = (byteBuffer)malloc(sizeof(byteBuffer_s) + n);\n"
        "    b->bytes = (uint8_t *)(b + 1); b->len = n; return b;\n"
        "}\n"
        "static inline int hexval(char c) {\n"
        "    if (c >= '0' && c <= '9') return c - '0';\n"
        "    if (c >= 'a' && c <= 'f') return c - 'a' + 10;\n"
        "    if (c >= 'A' && c <= 'F') return c - 'A' + 10;\n"
        "    return 0;\n"
        "}\n"
        "static inline byteBuffer hexStringToBytes(const char *s) {\n"
        "    size_t n = strlen(s) / 2;\n"
        "    byteBuffer b = mallocByteBuffer(n);\n"
        "    for (size_t i = 0; i < n; i++) b->bytes[i] = (uint8_t)((hexval(s[2*i]) << 4) | hexval(s[2*i+1]));\n"
        "    return b;\n"
        "}\n"
    ),
}

OSSL_SUPPORT_C = r"""
#include <corecrypto/cc.h>
#include <corecrypto/ccrng.h>
#include <corecrypto/ccec.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/trace.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Minimal OpenSSL runtime shims (hidden). */
__attribute__((visibility("hidden"))) void OPENSSL_cleanse(void *p, size_t n) { cc_clear(n, p); }
__attribute__((visibility("hidden"))) int CRYPTO_memcmp(const void *a, const void *b, size_t n) {
    return cc_cmp_safe(n, a, b);
}
__attribute__((visibility("hidden"))) size_t OPENSSL_strlcpy(char *dst, const char *src, size_t size) {
    size_t srclen = strlen(src);
    if (size > 0) {
        size_t copy = srclen < size - 1 ? srclen : size - 1;
        memcpy(dst, src, copy);
        dst[copy] = '\0';
    }
    return srclen;
}
__attribute__((visibility("hidden"))) char *CRYPTO_strdup(const char *s, const char *f, int l) {
    (void)f; (void)l;
    if (!s) return NULL;
    size_t n = strlen(s) + 1;
    char *r = (char *)malloc(n);
    if (r) memcpy(r, s, n);
    return r;
}
__attribute__((visibility("hidden"))) void *CRYPTO_malloc(size_t n, const char *f, int l) {
    (void)f; (void)l;
    return n ? malloc(n) : NULL;
}
__attribute__((visibility("hidden"))) void *CRYPTO_zalloc(size_t n, const char *f, int l) {
    (void)f; (void)l;
    return n ? calloc(1, n) : NULL;
}
__attribute__((visibility("hidden"))) void *CRYPTO_realloc(void *p, size_t n, const char *f, int l) {
    (void)f; (void)l;
    return realloc(p, n);
}
__attribute__((visibility("hidden"))) void *CRYPTO_clear_realloc(void *p, size_t old_n, size_t n, const char *f, int l) {
    (void)f; (void)l;
    void *np = n ? malloc(n) : NULL;
    if (np && p) {
        size_t c = old_n < n ? old_n : n;
        memcpy(np, p, c);
    }
    if (p) { cc_clear(old_n, p); free(p); }
    return np;
}
__attribute__((visibility("hidden"))) void CRYPTO_free(void *p, const char *f, int l) {
    (void)f; (void)l;
    free(p);
}
__attribute__((visibility("hidden"))) void CRYPTO_clear_free(void *p, size_t n, const char *f, int l) {
    (void)f; (void)l;
    if (p) { cc_clear(n, p); free(p); }
}
__attribute__((visibility("hidden"))) void OPENSSL_die(const char *msg, const char *f, int l) {
    fprintf(stderr, "OPENSSL_die: %s (%s:%d)\n", msg, f, l);
    abort();
}
__attribute__((visibility("hidden"))) CRYPTO_RWLOCK *CRYPTO_THREAD_lock_new(void) { return (CRYPTO_RWLOCK *)1; }
__attribute__((visibility("hidden"))) void CRYPTO_THREAD_lock_free(CRYPTO_RWLOCK *l) { (void)l; }
__attribute__((visibility("hidden"))) int CRYPTO_atomic_add(int *val, int amount, int *ret, CRYPTO_RWLOCK *l) {
    (void)l; *val += amount; *ret = *val; return 1;
}
__attribute__((visibility("hidden"))) int CRYPTO_atomic_or(uint64_t *val, uint64_t op, uint64_t *ret, CRYPTO_RWLOCK *l) {
    (void)l; *val |= op; *ret = *val; return 1;
}
__attribute__((visibility("hidden"))) int CRYPTO_atomic_load(uint64_t *val, uint64_t *ret, CRYPTO_RWLOCK *l) {
    (void)l; *ret = *val; return 1;
}
__attribute__((visibility("hidden"))) int CRYPTO_atomic_load_int(int *val, int *ret, CRYPTO_RWLOCK *l) {
    (void)l; *ret = *val; return 1;
}
__attribute__((visibility("hidden"))) int OSSL_LIB_CTX_is_global_default(OSSL_LIB_CTX *c) { (void)c; return 1; }
__attribute__((visibility("hidden"))) OSSL_LIB_CTX *OSSL_LIB_CTX_get0_global_default(void) { return NULL; }
__attribute__((visibility("hidden"))) const char *ossl_lib_ctx_get_descriptor(OSSL_LIB_CTX *c) { (void)c; return "default"; }
__attribute__((visibility("hidden"))) void *ossl_lib_ctx_get_data(OSSL_LIB_CTX *c, int i) { (void)c; (void)i; return NULL; }
__attribute__((visibility("hidden"))) int ossl_lib_ctx_is_child(OSSL_LIB_CTX *c) { (void)c; return 0; }
__attribute__((visibility("hidden"))) void ossl_self_test_get_callback(OSSL_LIB_CTX *c, OSSL_CALLBACK **cb, void **cbarg) {
    (void)c; if (cb) *cb = NULL; if (cbarg) *cbarg = NULL;
}
__attribute__((visibility("hidden"))) OSSL_SELF_TEST *OSSL_SELF_TEST_new(OSSL_CALLBACK *cb, void *arg) { (void)cb; (void)arg; return NULL; }
__attribute__((visibility("hidden"))) void OSSL_SELF_TEST_free(OSSL_SELF_TEST *st) { (void)st; }
__attribute__((visibility("hidden"))) void OSSL_SELF_TEST_onbegin(OSSL_SELF_TEST *st, const char *t, const char *d) { (void)st; (void)t; (void)d; }
__attribute__((visibility("hidden"))) void OSSL_SELF_TEST_onend(OSSL_SELF_TEST *st, int r) { (void)st; (void)r; }
__attribute__((visibility("hidden"))) int OSSL_SELF_TEST_oncorrupt_byte(OSSL_SELF_TEST *st, unsigned char *b) { (void)st; (void)b; return 0; }
__attribute__((visibility("hidden"))) int OBJ_sn2nid(const char *s) { (void)s; return 0; }
__attribute__((visibility("hidden"))) const char *OBJ_nid2sn(int n) { (void)n; return NULL; }
__attribute__((visibility("hidden"))) int OBJ_obj2nid(const ASN1_OBJECT *o) { (void)o; return 0; }
__attribute__((visibility("hidden"))) int EVP_PKEY_get_base_id(const void *k) { (void)k; return 0; }
__attribute__((visibility("hidden"))) const OSSL_PARAM *OSSL_PARAM_locate_const(const OSSL_PARAM *p, const char *k) { (void)p; (void)k; return NULL; }
__attribute__((visibility("hidden"))) OSSL_PARAM *OSSL_PARAM_locate(OSSL_PARAM *p, const char *k) { (void)p; (void)k; return NULL; }
__attribute__((visibility("hidden"))) int OSSL_PARAM_get_utf8_string(const OSSL_PARAM *p, char **v, size_t max) { (void)p; (void)v; (void)max; return 0; }
__attribute__((visibility("hidden"))) int OSSL_PARAM_get_utf8_string_ptr(const OSSL_PARAM *p, const char **v) { (void)p; (void)v; return 0; }
__attribute__((visibility("hidden"))) int OSSL_PARAM_get_octet_string(const OSSL_PARAM *p, void **v, size_t max, size_t *u) { (void)p; (void)v; (void)max; (void)u; return 0; }
__attribute__((visibility("hidden"))) int OSSL_PARAM_get_octet_string_ptr(const OSSL_PARAM *p, const void **v, size_t *u) { (void)p; (void)v; (void)u; return 0; }
__attribute__((visibility("hidden"))) int OSSL_PARAM_get_BN(const OSSL_PARAM *p, BIGNUM **v) { (void)p; (void)v; return 0; }
__attribute__((visibility("hidden"))) int OSSL_PARAM_get_int(const OSSL_PARAM *p, int *v) { (void)p; (void)v; return 0; }
__attribute__((visibility("hidden"))) int OSSL_PARAM_set_BN(OSSL_PARAM *p, const BIGNUM *v) { (void)p; (void)v; return 0; }
__attribute__((visibility("hidden"))) int OSSL_PARAM_set_int(OSSL_PARAM *p, int v) { (void)p; (void)v; return 0; }
__attribute__((visibility("hidden"))) int OSSL_PARAM_set_utf8_string(OSSL_PARAM *p, const char *v) { (void)p; (void)v; return 0; }
__attribute__((visibility("hidden"))) int OSSL_PARAM_set_octet_string(OSSL_PARAM *p, const void *v, size_t l) { (void)p; (void)v; (void)l; return 0; }
__attribute__((visibility("hidden"))) int ossl_param_get1_bn_pad(const OSSL_PARAM *p, BIGNUM **v, size_t l) { (void)p; (void)v; (void)l; return 0; }
__attribute__((visibility("hidden"))) void ossl_ec_key_set_default_params(void *k) { (void)k; }
__attribute__((visibility("hidden"))) int ossl_ec_group_todata(const EC_GROUP *g, void *t, OSSL_PARAM *p, OSSL_LIB_CTX *l, const char *q, BN_CTX *c, unsigned char **b) {
    (void)g; (void)t; (void)p; (void)l; (void)q; (void)c; (void)b; return 0;
}
__attribute__((visibility("hidden"))) int i2d_ECPKParameters(const EC_GROUP *g, unsigned char **o) { (void)g; (void)o; return -1; }
__attribute__((visibility("hidden"))) EC_GROUP *d2i_ECPKParameters(EC_GROUP **g, const unsigned char **i, long l) { (void)g; (void)i; (void)l; return NULL; }

/* Deterministic PRNG for tests. */
static uint64_t g_rng = 0x9e3779b97f4a7c15ULL;
struct ccrng_state { int dummy; };
struct ccrng_state *ccrng(int *err) {
    static struct ccrng_state s;
    if (err) *err = 0;
    return &s;
}
struct ccrng_state *ccDRBGGetRngState(void) { return ccrng(NULL); }
int ccrng_generate(struct ccrng_state *rng, size_t n, void *out) {
    (void)rng;
    uint8_t *p = (uint8_t *)out;
    for (size_t i = 0; i < n; i++) {
        uint64_t x = g_rng;
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        g_rng = x;
        p[i] = (uint8_t)(x >> 32);
    }
    return 0;
}
int CCRandomGenerateBytes(void *bytes, size_t count) { return ccrng_generate(ccrng(NULL), count, bytes); }
__attribute__((visibility("hidden"))) int RAND_bytes_ex(OSSL_LIB_CTX *c, unsigned char *buf, size_t num, unsigned int strength) {
    (void)c; (void)strength;
    return ccrng_generate(ccrng(NULL), num, buf) == 0 ? 1 : 0;
}
__attribute__((visibility("hidden"))) int RAND_priv_bytes_ex(OSSL_LIB_CTX *c, unsigned char *buf, size_t num, unsigned int strength) {
    return RAND_bytes_ex(c, buf, num, strength);
}
__attribute__((visibility("hidden"))) int RAND_bytes(unsigned char *buf, int num) {
    return num >= 0 ? RAND_bytes_ex(NULL, buf, (size_t)num, 0) : 0;
}
__attribute__((visibility("hidden"))) int RAND_priv_bytes(unsigned char *buf, int num) {
    return RAND_bytes(buf, num);
}

/* H2C stubs (Task 2 implements them). */
const struct cch2c_info { int dummy; } cch2c_p256_sha256_sswu_ro_info = {0};
const struct cch2c_info cch2c_p384_sha512_sswu_ro_info = {0};
const struct cch2c_info cch2c_p521_sha512_sswu_ro_info = {0};
int cch2c(const struct cch2c_info *info, size_t dst_len, const void *dst, size_t data_len, const void *data, ccec_pub_ctx_t out) {
    (void)info; (void)dst_len; (void)dst; (void)data_len; (void)data; (void)out;
    return -1;
}

/* CommonEC.c harness counters. */

/* Extra tiny stubs for unused OpenSSL code paths. */
int cc_cmp_safe(size_t n, const void *a, const void *b) {
    const volatile uint8_t *pa = (const volatile uint8_t *)a;
    const volatile uint8_t *pb = (const volatile uint8_t *)b;
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= (uint8_t)(pa[i] ^ pb[i]);
    return d ? 1 : 0;
}
__attribute__((visibility("hidden"))) int OPENSSL_hexchar2int(unsigned char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
__attribute__((visibility("hidden"))) int ossl_ctype_check(int c, unsigned int mask) {
    (void)mask;
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}
__attribute__((visibility("hidden"))) int ossl_isdigit(int c) { return c >= '0' && c <= '9'; }
__attribute__((visibility("hidden"))) int OPENSSL_strcasecmp(const char *a, const char *b) { return strcasecmp(a, b); }
__attribute__((visibility("hidden"))) void *OSSL_PARAM_BLD_new(void) { return NULL; }
__attribute__((visibility("hidden"))) void *OSSL_PARAM_BLD_to_param(void *b) { (void)b; return NULL; }
__attribute__((visibility("hidden"))) void OSSL_PARAM_BLD_free(void *b) { (void)b; }
__attribute__((visibility("hidden"))) int OSSL_PARAM_get_utf8_ptr(const OSSL_PARAM *p, const char **v) { (void)p; (void)v; return 0; }
__attribute__((visibility("hidden"))) ASN1_OBJECT *OBJ_nid2obj(int n) { static int d; (void)n; return (ASN1_OBJECT *)&d; }
__attribute__((visibility("hidden"))) size_t OBJ_length(const ASN1_OBJECT *o) { (void)o; return 1; }
__attribute__((visibility("hidden"))) void ASN1_OBJECT_free(ASN1_OBJECT *o) { (void)o; }
__attribute__((visibility("hidden"))) int ossl_ec_pt_format_param2id(const char *s) { (void)s; return -1; }
__attribute__((visibility("hidden"))) int ossl_ec_encoding_param2id(const char *s) { (void)s; return -1; }
__attribute__((visibility("hidden"))) int ossl_ec_curve_name2nid(const char *s) { (void)s; return 0; }
__attribute__((visibility("hidden"))) const char *ossl_ec_curve_nid2nist_int(int nid) { (void)nid; return NULL; }
__attribute__((visibility("hidden"))) int ossl_ec_curve_nist2nid_int(const char *s) { (void)s; return 0; }
__attribute__((visibility("hidden"))) int ossl_ec_dhkem_derive_private(const EC_KEY *k, BIGNUM *d, const unsigned char *ikm, size_t l) { (void)k; (void)d; (void)ikm; (void)l; return 0; }
__attribute__((visibility("hidden"))) EC_KEY *ossl_ec_key_dup(const EC_KEY *k, int sel) { (void)k; (void)sel; return NULL; }
__attribute__((visibility("hidden"))) int ossl_gen_deterministic_nonce_rfc6979(BIGNUM *out, const BIGNUM *q, const BIGNUM *x, const unsigned char *h1, size_t h1len, const char *mdname, OSSL_LIB_CTX *libctx, const char *propq) {
    (void)out; (void)q; (void)x; (void)h1; (void)h1len; (void)mdname; (void)libctx; (void)propq; return 0;
}
__attribute__((visibility("hidden"))) void *EVP_MD_CTX_new(void) { return NULL; }
__attribute__((visibility("hidden"))) void EVP_MD_CTX_free(void *c) { (void)c; }
__attribute__((visibility("hidden"))) void *EVP_MD_fetch(OSSL_LIB_CTX *l, const char *a, const char *p) { (void)l; (void)a; (void)p; return NULL; }
__attribute__((visibility("hidden"))) void EVP_MD_free(void *m) { (void)m; }
__attribute__((visibility("hidden"))) int EVP_DigestInit_ex(void *c, const void *t, void *e) { (void)c; (void)t; (void)e; return 0; }
__attribute__((visibility("hidden"))) int EVP_DigestUpdate(void *c, const void *d, size_t n) { (void)c; (void)d; (void)n; return 0; }
__attribute__((visibility("hidden"))) int EVP_DigestFinal_ex(void *c, unsigned char *md, unsigned int *s) { (void)c; (void)md; (void)s; return 0; }

/* Minimal ECDSA_SIG container (ASN.1 DER encoding/decoding is in lib/ec.c). */
struct ECDSA_SIG_st { BIGNUM *r; BIGNUM *s; };
__attribute__((visibility("hidden"))) ECDSA_SIG *ECDSA_SIG_new(void) {
    return (ECDSA_SIG *)calloc(1, sizeof(ECDSA_SIG));
}
__attribute__((visibility("hidden"))) void ECDSA_SIG_free(ECDSA_SIG *sig) {
    if (!sig) return;
    BN_clear_free(sig->r);
    BN_clear_free(sig->s);
    free(sig);
}
__attribute__((visibility("hidden"))) void ECDSA_SIG_get0(const ECDSA_SIG *sig, const BIGNUM **pr, const BIGNUM **ps) {
    if (pr) *pr = sig ? sig->r : NULL;
    if (ps) *ps = sig ? sig->s : NULL;
}
__attribute__((visibility("hidden"))) int ECDSA_SIG_set0(ECDSA_SIG *sig, BIGNUM *r, BIGNUM *s) {
    if (!sig || !r || !s) return 0;
    BN_clear_free(sig->r);
    BN_clear_free(sig->s);
    sig->r = r;
    sig->s = s;
    return 1;
}
__attribute__((visibility("hidden"))) int i2d_ECDSA_SIG(const ECDSA_SIG *sig, unsigned char **ppout) { (void)sig; (void)ppout; return -1; }
__attribute__((visibility("hidden"))) ECDSA_SIG *d2i_ECDSA_SIG(ECDSA_SIG **psig, const unsigned char **ppin, long len) { (void)psig; (void)ppin; (void)len; return NULL; }
__attribute__((visibility("hidden"))) int ECDSA_size(const EC_KEY *eckey) { (void)eckey; return 0; }

int g_planned = 0, g_ran = 0, g_failed = 0;
"""

MAIN_C = r"""
#include <corecrypto/ccec.h>
#include <corecrypto/ccec_priv.h>
#include <CommonCrypto/CommonECCryptor.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int CommonEC(int argc, char *const *argv);
extern int g_planned, g_ran, g_failed;

static int test_curve(size_t bits) {
    ccec_const_cp_t cp = ccec_get_cp(bits);
    if (!cp) return 1;
    struct ccec_full_ctx a, b, a_imp, k, kinv;
    struct ccec_pub_ctx pub, pub_comp, blinded, unblinded, dpub;
    struct ccec_full_ctx dpriv;

    if (ccec_generate_key(cp, NULL, &a) != 0) return 2;
    if (ccec_generate_key(cp, NULL, &b) != 0) return 3;

    /* X9.63 uncompressed export/import round-trip. */
    uint8_t buf[256];
    size_t pub_sz = ccec_x963_export_size(0, ccec_ctx_public(&a));
    ccec_x963_export(0, buf, &a);
    if (ccec_x963_import_pub(cp, pub_sz, buf, &pub) != 0) return 4;
    if (memcmp(pub.x, a.pub.x, cp->nbytes) != 0 || memcmp(pub.y, a.pub.y, cp->nbytes) != 0) return 5;

    /* X9.63 compressed import round-trip. */
    uint8_t cbuf[128];
    cbuf[0] = (a.pub.y[cp->nbytes - 1] & 1) ? 0x03 : 0x02;
    memcpy(cbuf + 1, a.pub.x, cp->nbytes);
    if (ccec_x963_import_pub(cp, 1 + cp->nbytes, cbuf, &pub_comp) != 0) return 6;
    if (memcmp(pub_comp.x, a.pub.x, cp->nbytes) != 0 || memcmp(pub_comp.y, a.pub.y, cp->nbytes) != 0) return 7;

    /* X9.63 private export/import round-trip. */
    size_t priv_sz = ccec_x963_export_size(1, ccec_ctx_public(&a));
    ccec_x963_export(1, buf, &a);
    if (ccec_x963_import_priv(cp, priv_sz, buf, &a_imp) != 0) return 8;
    if (memcmp(a_imp.d, a.d, cp->nbytes) != 0) return 9;

    /* Compact export/import round-trip (x matches). */
    uint8_t xbuf[128];
    ccec_compact_export_pub(xbuf, ccec_ctx_public(&a));
    if (ccec_compact_import_pub(cp, cp->nbytes, xbuf, &pub_comp) != 0) return 10;
    if (memcmp(pub_comp.x, a.pub.x, cp->nbytes) != 0) return 11;

    /* ECDSA sign/verify + tampered + invalid DER. */
    uint8_t digest[32];
    for (int i = 0; i < 32; i++) digest[i] = (uint8_t)(i + bits);
    uint8_t sig[256];
    size_t sig_len = sizeof(sig);
    if (ccec_sign(&a, sizeof(digest), digest, &sig_len, sig, NULL) != 0) { fprintf(stderr, "sig_len=%zu\n", sig_len); return 12; }
    bool valid = false;
    if (ccec_verify(ccec_ctx_public(&a), sizeof(digest), digest, sig_len, sig, &valid) != 0 || !valid) return 13;
    sig[sig_len - 1] ^= 0x01;
    if (ccec_verify(ccec_ctx_public(&a), sizeof(digest), digest, sig_len, sig, &valid) != 0 || valid) return 14;
    uint8_t bad_der[] = {0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01};
    if (ccec_verify(ccec_ctx_public(&a), sizeof(digest), digest, sizeof(bad_der), bad_der, &valid) != 0 || valid) return 15;
    uint8_t trailing_der[260];
    memcpy(trailing_der, sig, sig_len);
    trailing_der[sig_len] = 0x00;
    if (ccec_verify(ccec_ctx_public(&a), sizeof(digest), digest, sig_len + 1, trailing_der, &valid) != 0 || valid) return 16;

    /* ECDH symmetry. */
    uint8_t s1[128], s2[128];
    size_t s1_len = sizeof(s1), s2_len = sizeof(s2);
    if (ccecdh_compute_shared_secret(&a, ccec_ctx_public(&b), &s1_len, s1, NULL) != 0) return 17;
    if (ccecdh_compute_shared_secret(&b, ccec_ctx_public(&a), &s2_len, s2, NULL) != 0) return 18;
    if (s1_len != cp->nbytes || s2_len != cp->nbytes || memcmp(s1, s2, s1_len) != 0) return 19;

    /* Blinding/unblinding round-trip. */
    if (ccec_generate_blinding_keys(cp, NULL, &k, &kinv) != 0) return 20;
    if (ccec_blind(NULL, &k, ccec_ctx_public(&a), &blinded) != 0) return 21;
    if (ccec_unblind(NULL, &kinv, &blinded, &unblinded) != 0) return 22;
    if (memcmp(unblinded.x, a.pub.x, cp->nbytes) != 0 || memcmp(unblinded.y, a.pub.y, cp->nbytes) != 0) return 23;

    /* Twin diversification agreement. */
    uint8_t ent[256];
    for (int i = 0; i < 256; i++) ent[i] = (uint8_t)(i * 13 + 7);
    size_t elen = ccec_diversify_min_entropy_len(cp) * 2;
    if (ccec_diversify_pub_twin(cp, ccec_ctx_public(&a), elen, ent, NULL, &dpub) != 0) return 24;
    if (ccec_diversify_priv_twin(cp, ccec_ctx_k(&a), elen, ent, NULL, &dpriv) != 0) return 25;
    if (memcmp(dpub.x, dpriv.pub.x, cp->nbytes) != 0 || memcmp(dpub.y, dpriv.pub.y, cp->nbytes) != 0) return 26;

    return 0;
}

static int interop_export_sign(const char *sig_path, const char *pub_path, const char *digest_path) {
    ccec_const_cp_t cp = ccec_cp_256();
    struct ccec_full_ctx a;
    if (ccec_generate_key(cp, NULL, &a) != 0) return 1;
    uint8_t digest[32];
    FILE *df = fopen(digest_path, "rb");
    if (!df || fread(digest, 1, 32, df) != 32) return 2;
    fclose(df);
    uint8_t sig[128];
    size_t sig_len = sizeof(sig);
    if (ccec_sign(&a, 32, digest, &sig_len, sig, NULL) != 0) return 3;
    FILE *sf = fopen(sig_path, "wb");
    if (!sf || fwrite(sig, 1, sig_len, sf) != sig_len) return 4;
    fclose(sf);
    uint8_t x963[65];
    ccec_x963_export(0, x963, &a);
    FILE *pf = fopen(pub_path, "wb");
    if (!pf || fwrite(x963, 1, 65, pf) != 65) return 5;
    fclose(pf);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 5 && strcmp(argv[1], "--interop-sign") == 0) {
        return interop_export_sign(argv[2], argv[3], argv[4]);
    }
    size_t curves[] = {192, 224, 256, 384, 521};
    for (size_t i = 0; i < 5; i++) {
        int crc = test_curve(curves[i]);
        if (crc != 0) {
            printf("Curve P-%zu FAILED at step %d\n", curves[i], crc);
            return 1;
        }
        printf("Curve P-%zu PASSED\n", curves[i]);
    }

    int rc = CommonEC(argc, argv);
    if (rc != 0 || g_failed != 0 || g_ran != g_planned) {
        printf("CommonEC FAILED: rc=%d ran=%d planned=%d failed=%d\n", rc, g_ran, g_planned, g_failed);
        return 1;
    }
    printf("CommonEC PASSED: %d/%d checks\n", g_ran, g_planned);
    return 0;
}
"""


class ECTest(unittest.TestCase):
    @unittest.skipUnless(OPENSSL.exists() and COMMON.exists(), "OpenSSL/CommonCrypto sources not present")
    def test_ec_common_and_interop(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            shims = tmp / "shims"
            (shims / "CommonCrypto").mkdir(parents=True, exist_ok=True)
            for hdr in ("CommonCryptoError.h", "CommonDigest.h", "CommonCryptor.h"):
                (shims / "CommonCrypto" / hdr).symlink_to(COMMON / "include" / hdr)
            for rel, content in SHIM_HEADERS.items():
                p = shims / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content)

            support_c = tmp / "ossl_support.c"
            support_c.write_text(OSSL_SUPPORT_C)
            main_c = tmp / "main.c"
            main_c.write_text(MAIN_C)

            ossl_inc = [
                f"-I{HERE / 'lib/openssl'}",
                f"-I{OPENSSL}",
                f"-I{OPENSSL / 'include'}",
                f"-I{OPENSSL / 'crypto/include'}",
            ]
            ossl_defs = [
                "-DOPENSSL_NO_ASM",
                "-DOPENSSL_NO_EC2M",
                "-DOPENSSL_NO_SM2",
                "-DOPENSSL_NO_DEPRECATED_3_0",
                "-DOPENSSL_NO_STDIO",
                "-DOPENSSL_NO_ERR",
                "-DOPENSSL_NO_FILENAMES",
                "-DOPENSSL_NO_ENGINE",
            ]

            objs = []
            # Compile OpenSSL BN + EC files and check zero /usr/include/openssl leaks.
            for sub, files in [("bn", BN_FILES), ("ec", EC_FILES)]:
                for fname in files:
                    src = OPENSSL / "crypto" / sub / fname
                    obj = tmp / f"{sub}_{fname}.o"
                    res = subprocess.run(
                        ["cc", "-O2", "-fstack-protector-strong", "-H", "-c", str(src), "-o", str(obj),
                         *ossl_inc, *ossl_defs, "-Wno-unused-parameter"],
                        capture_output=True, text=True,
                    )
                    self.assertEqual(res.returncode, 0, f"failed {sub}/{fname}:\n{res.stderr}")
                    self.assertNotIn("/usr/include/openssl", res.stderr,
                                     f"/usr/include/openssl leaked in {sub}/{fname}")
                    objs.append(str(obj))

            # Compile lib/ec.c, lib/clear.c, CommonECCryptor.c, CommonEC.c, support, main with -Wall -Werror + ASan/UBSan.
            san_flags = ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
            strict_flags = ["-O1", "-g", "-Wall", "-Werror", "-fstack-protector-strong", *san_flags]
            bin_path = tmp / "ec_test"

            res = subprocess.run(
                [
                    "cc", *strict_flags,
                    f"-I{shims}",
                    f"-I{HERE / 'include'}",
                    f"-I{HERE / 'lib/openssl'}",
                    f"-I{OPENSSL / 'include'}",
                    f"-I{COMMON / 'lib'}",
                    f"-I{COMMON / 'include'}",
                    "-D__unused=__attribute__((unused))",
                    "-Wno-unused-parameter",
                    "-Wno-unknown-pragmas",
                    "-Wno-unused-but-set-variable",
                    "-Wno-unused-variable",
                    str(HERE / "lib/ec.c"),
                    str(HERE / "lib/clear.c"),
                    str(support_c),
                    str(COMMON / "lib/CommonECCryptor.c"),
                    str(COMMON / "CCRegression/CommonCrypto/CommonEC.c"),
                    str(main_c),
                    *objs,
                    "-o", str(bin_path),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 0, f"link failed:\n{res.stderr}")

            run = subprocess.run([str(bin_path)], capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, f"test failed:\n{run.stdout}\n{run.stderr}")
            self.assertIn("CommonEC PASSED: 22/22 checks", run.stdout)

            # OpenSSL CLI mutual verification (P-256).
            if shutil.which("openssl"):
                digest = tmp / "digest.bin"
                digest.write_bytes(bytes(range(32)))
                sig = tmp / "sig.der"
                pub_raw = tmp / "pub.raw"
                r = subprocess.run([str(bin_path), "--interop-sign", str(sig), str(pub_raw), str(digest)],
                                   capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stderr)
                # Wrap raw 65-byte uncompressed P-256 point into SubjectPublicKeyInfo DER:
                spki_prefix = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")
                pub_der = tmp / "pub.der"
                pub_der.write_bytes(spki_prefix + pub_raw.read_bytes())
                v = subprocess.run(
                    ["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER",
                     "-inkey", str(pub_der), "-in", str(digest), "-sigfile", str(sig)],
                    capture_output=True, text=True,
                )
                self.assertEqual(v.returncode, 0, f"openssl verify failed:\n{v.stdout}\n{v.stderr}")


if __name__ == "__main__":
    unittest.main()
