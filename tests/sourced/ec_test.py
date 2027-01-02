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

EC_FILES = [f"{name}.c" for name in """ec_lib ec_curve ec_cvt ec_mult ec_oct ecp_smpl ecp_mont ecp_nist ecp_oct
    ecp_nistputil ecp_nistp224 ecp_nistp256 ecp_nistp384 ecp_nistp521""".split()]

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

SUPPORT_C = r"""
#include <corecrypto/ccrng.h>
#include <corecrypto/ccec.h>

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
/* H2C stubs (Task 2 implements them). */
const struct cch2c_info { int dummy; } cch2c_p256_sha256_sswu_ro_info = {0};
const struct cch2c_info cch2c_p384_sha512_sswu_ro_info = {0};
const struct cch2c_info cch2c_p521_sha512_sswu_ro_info = {0};
int cch2c(const struct cch2c_info *info, size_t dst_len, const void *dst, size_t data_len, const void *data, ccec_pub_ctx_t out) {
    (void)info; (void)dst_len; (void)dst; (void)data_len; (void)data; (void)out;
    return -1;
}

/* CommonEC.c harness counters. */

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
    /* Of y and p - y, the smaller: no other key with this x has a smaller one. */
    cbuf[0] = (pub_comp.y[cp->nbytes - 1] & 1) ? 0x02 : 0x03;
    if (ccec_x963_import_pub(cp, 1 + cp->nbytes, cbuf, &pub) != 0) return 27;
    if (memcmp(pub_comp.y, pub.y, cp->nbytes) >= 0) return 28;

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

static size_t read_all(const char *path, uint8_t *to, size_t most) {
    FILE *file = fopen(path, "rb");
    size_t count = file ? fread(to, 1, most, file) : 0;
    if (file) fclose(file);
    return count;
}

/* A signature somebody else made, and the same with one bit changed in the digest. */
static int interop_verify(size_t bits, const char *pub_path, const char *digest_path, const char *sig_path) {
    uint8_t raw[256], digest[64], sig[256];
    struct ccec_pub_ctx pub;
    bool valid = false;
    size_t count = read_all(digest_path, digest, sizeof(digest)), sig_len = read_all(sig_path, sig, sizeof(sig));
    if (ccec_x963_import_pub(ccec_get_cp(bits), read_all(pub_path, raw, sizeof(raw)), raw, &pub) != 0) return 1;
    if (ccec_verify(&pub, count, digest, sig_len, sig, &valid) != 0 || !valid) return 2;
    digest[0] ^= 0x80;
    return ccec_verify(&pub, count, digest, sig_len, sig, &valid) != 0 || valid ? 3 : 0;
}

int main(int argc, char **argv) {
    if (argc == 6 && strcmp(argv[1], "--interop-verify") == 0) {
        return interop_verify((size_t)atoi(argv[2]), argv[3], argv[4], argv[5]);
    }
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

            support_c = tmp / "support.c"
            support_c.write_text(SUPPORT_C)
            main_c = tmp / "main.c"
            main_c.write_text(MAIN_C)

            ossl_inc = [
                f"-I{HERE / 'lib/openssl'}",
                f"-I{OPENSSL}",
                f"-I{OPENSSL / 'include'}",
                f"-I{OPENSSL / 'crypto/include'}",
            ]

            objs = []
            # Compile OpenSSL BN + EC files and check zero /usr/include/openssl leaks.
            for sub, files in [("bn", BN_FILES), ("ec", EC_FILES),
                               ("sha", ["sha1dgst.c", "sha256.c", "sha512.c"])]:
                for fname in files:
                    src = OPENSSL / "crypto" / sub / fname
                    obj = tmp / f"{sub}_{fname}.o"
                    res = subprocess.run(
                        ["cc", "-O2", "-ffunction-sections", "-fdata-sections", "-fstack-protector-strong", "-H", "-c", str(src), "-o", str(obj),
                         *ossl_inc, "-Wno-unused-parameter"],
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
                    f"-I{OPENSSL}",
                    f"-I{OPENSSL / 'crypto/ec'}",
                    f"-I{OPENSSL / 'crypto/bn'}",
                    f"-I{COMMON / 'lib'}",
                    f"-I{COMMON / 'include'}",
                    "-D__unused=__attribute__((unused))",
                    "-Wno-unused-parameter",
                    "-Wno-unknown-pragmas",
                    "-Wno-unused-but-set-variable",
                    "-Wno-unused-variable",
                    str(HERE / "lib/ec.c"),
                    *(str(HERE / f"lib/{name}.c") for name in ("bignum", "rsa", "clear", "digest")),
                    str(support_c),
                    str(COMMON / "lib/CommonECCryptor.c"),
                    str(COMMON / "CCRegression/CommonCrypto/CommonEC.c"),
                    str(main_c),
                    *objs,
                    # Parts of the files that stay call parts of OpenSSL that are not here, and nothing calls them.
                    "-Wl,--gc-sections", "-o", str(bin_path),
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

                # What openssl signs, for digests shorter and longer than the numbers of the curve.
                for bits, curve in {192: "prime192v1", 224: "secp224r1", 256: "prime256v1", 384: "secp384r1",
                                    521: "secp521r1"}.items():
                    key, public = tmp / "key.pem", tmp / "public.der"
                    made = subprocess.run(["openssl", "ecparam", "-name", curve, "-genkey", "-noout", "-out", str(key)],
                                          capture_output=True)
                    if made.returncode:
                        continue
                    subprocess.run(["openssl", "ec", "-in", str(key), "-pubout", "-outform", "DER", "-out", str(public)],
                                   capture_output=True, check=True)
                    pub_raw.write_bytes(public.read_bytes()[-(1 + 2 * ((bits + 7) // 8)):])
                    for count in (20, 32, 48, 64):
                        with self.subTest(curve=curve, digest=count):
                            digest.write_bytes(os.urandom(count))
                            subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", str(key), "-in", str(digest),
                                            "-out", str(sig)], capture_output=True, check=True)
                            done = subprocess.run([str(bin_path), "--interop-verify", str(bits), str(pub_raw),
                                                   str(digest), str(sig)], capture_output=True, text=True)
                            self.assertEqual(done.returncode, 0, done.stderr)


if __name__ == "__main__":
    unittest.main()
