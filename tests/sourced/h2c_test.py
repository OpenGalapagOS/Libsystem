# SPDX-License-Identifier: Apache-2.0
"""Tests for corecrypto/cch2c.h and lib/h2c.c (RFC 9380 hash_to_curve).

Verifies:
1. RFC 9380 Appendix J.1.1 (P256_XMD:SHA-256_SSWU_RO_) test vectors.
2. RFC 9380 Appendix J.2.1 (P384_XMD:SHA-384_SSWU_RO_) test vectors.
3. RFC 9380 Appendix J.3.1 (P521_XMD:SHA-512_SSWU_RO_) test vectors.
4. cch2c_p384_sha512_sswu_ro_info (used by CommonECCryptor.c) determinism and
   on-curve validity.
5. Oversized DST (> 255 bytes) handling and parameter validation.
6. Compiled with -Wall -Werror -fstack-protector-strong -fsanitize=address,undefined.
"""

import os
import re
import pathlib
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent.parent.parent
WORK = pathlib.Path(os.environ.get("LIBSYSTEM_WORK") or HERE / ".scratch/work").resolve()
OPENSSL = WORK / "src/openssl"

sys.path.insert(0, str(HERE / "tests/sourced"))
import ec_test  # noqa: E402

MAIN_C = r"""
#include <corecrypto/ccec.h>
#include <corecrypto/cch2c.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static size_t from_hex(const char *s, uint8_t *out, size_t max) {
    size_t n = strlen(s) / 2;
    if (n > max) abort();
    for (size_t i = 0; i < n; i++) {
        int hi = hexval(s[2 * i]);
        int lo = hexval(s[2 * i + 1]);
        if (hi < 0 || lo < 0) abort();
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return n;
}

static void print_hex(const uint8_t *buf, size_t n) {
    for (size_t i = 0; i < n; i++)
        printf("%02x", buf[i]);
}

static int check_vec(const char *name, const struct cch2c_info *info,
                     const char *dst, const char *msg,
                     const char *exp_x_hex, const char *exp_y_hex) {
    ccec_const_cp_t cp = info->cp_fn();
    size_t nbytes = cp->nbytes;
    uint8_t exp_x[80], exp_y[80];
    size_t lx = from_hex(exp_x_hex, exp_x, sizeof(exp_x));
    size_t ly = from_hex(exp_y_hex, exp_y, sizeof(exp_y));
    if (lx != nbytes || ly != nbytes) {
        fprintf(stderr, "FAIL %s: bad expected len %zu/%zu vs %zu\n", name, lx, ly, nbytes);
        return 1;
    }

    struct ccec_pub_ctx out;
    int rc = cch2c(info, strlen(dst), dst, strlen(msg), msg, &out);
    if (rc != 0) {
        fprintf(stderr, "FAIL %s: cch2c returned %d\n", name, rc);
        return 1;
    }
    size_t nbits = 0, qx_len = nbytes, qy_len = nbytes;
    uint8_t qx[80], qy[80];
    if (ccec_get_pubkey_components(&out, &nbits, qx, &qx_len, qy, &qy_len) != 0) {
        fprintf(stderr, "FAIL %s: get_pubkey_components failed\n", name);
        return 1;
    }
    if (qx_len != nbytes || qy_len != nbytes ||
        memcmp(qx, exp_x, nbytes) != 0 || memcmp(qy, exp_y, nbytes) != 0) {
        fprintf(stderr, "FAIL %s:\n", name);
        fprintf(stderr, "  got x="); print_hex(qx, qx_len); fprintf(stderr, "\n");
        fprintf(stderr, "  exp x=%s\n", exp_x_hex);
        fprintf(stderr, "  got y="); print_hex(qy, qy_len); fprintf(stderr, "\n");
        fprintf(stderr, "  exp y=%s\n", exp_y_hex);
        return 1;
    }
    return 0;
}

int main(void) {
    int fails = 0;
    const char *dst256 = "QUUX-V01-CS02-with-P256_XMD:SHA-256_SSWU_RO_";
    const char *dst384 = "QUUX-V01-CS02-with-P384_XMD:SHA-384_SSWU_RO_";
    const char *dst521 = "QUUX-V01-CS02-with-P521_XMD:SHA-512_SSWU_RO_";

    /* RFC 9380 Appendix J.1.1: P256_XMD:SHA-256_SSWU_RO_ */
    fails += check_vec("J.1.1 empty", &cch2c_p256_sha256_sswu_ro_info, dst256, "",
        "2c15230b26dbc6fc9a37051158c95b79656e17a1a920b11394ca91c44247d3e4",
        "8a7a74985cc5c776cdfe4b1f19884970453912e9d31528c060be9ab5c43e8415");
    fails += check_vec("J.1.1 abc", &cch2c_p256_sha256_sswu_ro_info, dst256, "abc",
        "0bb8b87485551aa43ed54f009230450b492fead5f1cc91658775dac4a3388a0f",
        "5c41b3d0731a27a7b14bc0bf0ccded2d8751f83493404c84a88e71ffd424212e");
    fails += check_vec("J.1.1 abcdef0123456789", &cch2c_p256_sha256_sswu_ro_info, dst256, "abcdef0123456789",
        "65038ac8f2b1def042a5df0b33b1f4eca6bff7cb0f9c6c1526811864e544ed80",
        "cad44d40a656e7aff4002a8de287abc8ae0482b5ae825822bb870d6df9b56ca3");

    /* RFC 9380 Appendix J.2.1: P384_XMD:SHA-384_SSWU_RO_ */
    fails += check_vec("J.2.1 empty", &cch2c_p384_sha384_sswu_ro_info, dst384, "",
        "eb9fe1b4f4e14e7140803c1d99d0a93cd823d2b024040f9c067a8eca1f5a2eeac9ad604973527a356f3fa3aeff0e4d83",
        "0c21708cff382b7f4643c07b105c2eaec2cead93a917d825601e63c8f21f6abd9abc22c93c2bed6f235954b25048bb1a");
    fails += check_vec("J.2.1 abc", &cch2c_p384_sha384_sswu_ro_info, dst384, "abc",
        "e02fc1a5f44a7519419dd314e29863f30df55a514da2d655775a81d413003c4d4e7fd59af0826dfaad4200ac6f60abe1",
        "01f638d04d98677d65bef99aef1a12a70a4cbb9270ec55248c04530d8bc1f8f90f8a6a859a7c1f1ddccedf8f96d675f6");
    fails += check_vec("J.2.1 abcdef0123456789", &cch2c_p384_sha384_sswu_ro_info, dst384, "abcdef0123456789",
        "bdecc1c1d870624965f19505be50459d363c71a699a496ab672f9a5d6b78676400926fbceee6fcd1780fe86e62b2aa89",
        "57cf1f99b5ee00f3c201139b3bfe4dd30a653193778d89a0accc5e0f47e46e4e4b85a0595da29c9494c1814acafe183c");

    /* RFC 9380 Appendix J.3.1: P521_XMD:SHA-512_SSWU_RO_ */
    fails += check_vec("J.3.1 empty", &cch2c_p521_sha512_sswu_ro_info, dst521, "",
        "00fd767cebb2452030358d0e9cf907f525f50920c8f607889a6a35680727f64f4d66b161fafeb2654bea0d35086bec0a10b30b14adef3556ed9f7f1bc23cecc9c088",
        "0169ba78d8d851e930680322596e39c78f4fe31b97e57629ef6460ddd68f8763fd7bd767a4e94a80d3d21a3c2ee98347e024fc73ee1c27166dc3fe5eeef782be411d");
    fails += check_vec("J.3.1 abc", &cch2c_p521_sha512_sswu_ro_info, dst521, "abc",
        "002f89a1677b28054b50d15e1f81ed6669b5a2158211118ebdef8a6efc77f8ccaa528f698214e4340155abc1fa08f8f613ef14a043717503d57e267d57155cf784a4",
        "010e0be5dc8e753da8ce51091908b72396d3deed14ae166f66d8ebf0a4e7059ead169ea4bead0232e9b700dd380b316e9361cfdba55a08c73545563a80966ecbb86d");
    fails += check_vec("J.3.1 abcdef0123456789", &cch2c_p521_sha512_sswu_ro_info, dst521, "abcdef0123456789",
        "006e200e276a4a81760099677814d7f8794a4a5f3658442de63c18d2244dcc957c645e94cb0754f95fcf103b2aeaf94411847c24187b89fb7462ad3679066337cbc4",
        "001dd8dfa9775b60b1614f6f169089d8140d4b3e4012949b52f98db2deff3e1d97bf73a1fa4d437d1dcdf39b6360cc518d8ebcc0f899018206fded7617b654f6b168");

    /* Smoke test cch2c_p384_sha512_sswu_ro_info (determinism + valid curve point roundtrip). */
    ccec_const_cp_t cp384 = ccec_cp_384();
    struct ccec_pub_ctx p1, p2, p3;
    if (cch2c(&cch2c_p384_sha512_sswu_ro_info, 8, "test-dst", 3, "abc", &p1) != 0 ||
        cch2c(&cch2c_p384_sha512_sswu_ro_info, 8, "test-dst", 3, "abc", &p2) != 0) {
        fprintf(stderr, "FAIL p384_sha512 cch2c\n");
        fails++;
    } else {
        size_t l1 = ccec_x963_export_size(0, &p1);
        uint8_t r1[128], r2[128];
        ccec_x963_export(0, r1, (ccec_full_ctx_t)&p1);
        ccec_x963_export(0, r2, (ccec_full_ctx_t)&p2);
        if (l1 != 1 + 2 * cp384->nbytes || memcmp(r1, r2, l1) != 0) {
            fprintf(stderr, "FAIL p384_sha512 determinism\n");
            fails++;
        }
        if (ccec_x963_import_pub(cp384, l1, r1, &p3) != 0) {
            fprintf(stderr, "FAIL p384_sha512 point validation\n");
            fails++;
        }
    }

    /* Oversized DST (> 255 bytes). */
    uint8_t big_dst[300];
    memset(big_dst, 'D', sizeof(big_dst));
    struct ccec_pub_ctx bp;
    if (cch2c(&cch2c_p256_sha256_sswu_ro_info, sizeof(big_dst), big_dst, 3, "msg", &bp) != 0) {
        fprintf(stderr, "FAIL oversized DST\n");
        fails++;
    }

    /* Invalid parameter check. */
    if (cch2c(NULL, 0, NULL, 0, NULL, &bp) == 0) {
        fprintf(stderr, "FAIL null info accepted\n");
        fails++;
    }

    if (fails) {
        printf("H2C FAILED: %d\n", fails);
        return 1;
    }
    printf("H2C PASSED: 9/9 RFC 9380 Appendix J vectors + P384-SHA512 + oversized DST\n");
    return 0;
}
"""


class H2CTest(unittest.TestCase):
    @unittest.skipUnless(OPENSSL.exists(), "OpenSSL sources not present")
    def test_h2c_rfc9380(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            support_c = tmp / "ossl_support.c"
            sup_txt = ec_test.OSSL_SUPPORT_C
            sup_txt = sup_txt.replace("void OPENSSL_cleanse(", "void __unused_OPENSSL_cleanse(")
            sup_txt = "\n".join(ln for ln in sup_txt.splitlines() if "cch2c_p" not in ln)
            sup_txt = re.sub(r"int cch2c\([^)]*\)\s*\{[^}]*\}\n?", "", sup_txt)
            support_c.write_text(sup_txt)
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
            for sub, files in [("bn", ec_test.BN_FILES), ("ec", ec_test.EC_FILES), ("sha", ["sha1dgst.c", "sha256.c", "sha512.c"])]:
                for fname in files:
                    src = OPENSSL / "crypto" / sub / fname
                    obj = tmp / f"{sub}_{fname}.o"
                    res = subprocess.run(
                        ["cc", "-O2", "-fstack-protector-strong", "-H", "-c", str(src), "-o", str(obj),
                         *ossl_inc, *ossl_defs, "-Wno-unused-parameter"],
                        capture_output=True, text=True,
                    )
                    self.assertEqual(res.returncode, 0, f"failed {sub}/{fname}:\n{res.stderr}")
                    self.assertNotIn("/usr/include/openssl", res.stderr)
                    objs.append(str(obj))

            san_flags = ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
            strict_flags = ["-O1", "-g", "-Wall", "-Werror", "-fstack-protector-strong", *san_flags]
            bin_path = tmp / "h2c_test"
            res = subprocess.run(
                [
                    "cc", *strict_flags,
                    f"-I{HERE / 'include'}",
                    f"-I{HERE / 'lib'}",
                    f"-I{HERE / 'lib/openssl'}",
                    f"-I{OPENSSL / 'include'}",
                    "-Wno-unused-parameter",
                    str(HERE / "lib/h2c.c"),
                    str(HERE / "lib/ec.c"),
                    str(HERE / "lib/digest.c"),
                    str(HERE / "lib/clear.c"),
                    str(support_c),
                    str(main_c),
                    *objs,
                    "-o", str(bin_path),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 0, f"compile/link failed:\n{res.stderr}")

            run = subprocess.run([str(bin_path)], capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, f"test failed:\n{run.stdout}\n{run.stderr}")
            self.assertIn("H2C PASSED: 9/9 RFC 9380 Appendix J vectors", run.stdout)


if __name__ == "__main__":
    unittest.main()
