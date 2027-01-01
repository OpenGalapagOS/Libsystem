# SPDX-License-Identifier: Apache-2.0
"""Tests for corecrypto RSA (ccrsa/ccn/cczp) and lib/rsa.c.

Covers:
1. Zero /usr/include/openssl header leaks and only cc* exported symbols.
2. CommonCrypto's CCRegression/CommonCrypto/CommonRSA.c (including key vectors).
3. Interoperability with host `openssl` CLI (PKCS#1 DER key check, v1.5 & PSS sign/verify).
4. Tampered ciphertext/padding/signature rejection tests.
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
    "bn_add.c", "bn_asm.c", "bn_conv.c", "bn_ctx.c", "bn_div.c", "bn_exp.c",
    "bn_gcd.c", "bn_intern.c", "bn_lib.c", "bn_mod.c", "bn_mont.c", "bn_mul.c",
    "bn_prime.c", "bn_rand.c", "bn_recp.c", "bn_shift.c", "bn_sqr.c", "bn_word.c",
]
SHA_FILES = ["sha1dgst.c", "sha256.c", "sha512.c"]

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
    "dispatch/dispatch.h": (
        "#pragma once\n"
        "typedef long dispatch_once_t;\n"
        "typedef void (*dispatch_function_t)(void *);\n"
        "void dispatch_once_f(dispatch_once_t *, void *, dispatch_function_t);\n"
    ),
}

STUB_C = r"""
#include <corecrypto/cc.h>
#include <corecrypto/ccdigest.h>
#include <corecrypto/ccrng.h>
#include <corecrypto/ccsha1.h>
#include <corecrypto/ccsha2.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <unistd.h>

static int dummy_rng = 0;
struct ccrng_state *ccrng(int *err)
{
    if (err) *err = 0;
    return (struct ccrng_state *)&dummy_rng;
}

struct ccrng_state *ccDRBGGetRngState(void)
{
    return ccrng(NULL);
}

int ccrng_generate(struct ccrng_state *rng, size_t n, void *out)
{
    (void)rng;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -1;
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, (uint8_t *)out + got, n - got);
        if (r <= 0) {
            close(fd);
            return -1;
        }
        got += (size_t)r;
    }
    close(fd);
    return 0;
}

void ccrsa_dump_full_key(void *fk) { (void)fk; }

int CCRandomGenerateBytes(void *bytes, size_t count)
{
    return ccrng_generate(NULL, count, bytes) == 0 ? 0 : -1;
}

const struct ccdigest_info *CCDigestGetDigestInfo(int alg)
{
    switch (alg) {
    case 8: return ccsha1_di();    /* kCCDigestSHA1 */
    case 9: return ccsha224_di();  /* kCCDigestSHA224 */
    case 10: return ccsha256_di(); /* kCCDigestSHA256 */
    case 11: return ccsha384_di(); /* kCCDigestSHA384 */
    case 12: return ccsha512_di(); /* kCCDigestSHA512 */
    default: return NULL;
    }
}

size_t CCDigestGetOutputSize(int alg)
{
    const struct ccdigest_info *di = CCDigestGetDigestInfo(alg);
    return di ? di->output_size : 0;
}
"""

CLI_HARNESS = r"""
#include <corecrypto/cc.h>
#include <corecrypto/ccdigest.h>
#include <corecrypto/ccrsa.h>
#include <corecrypto/ccsha2.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int read_file(const char *path, uint8_t **buf, size_t *len)
{
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 0) { fclose(f); return -1; }
    *buf = malloc((size_t)sz ? (size_t)sz : 1);
    if (!*buf) { fclose(f); return -1; }
    if (sz > 0 && fread(*buf, 1, (size_t)sz, f) != (size_t)sz) {
        free(*buf); fclose(f); return -1;
    }
    *len = (size_t)sz;
    fclose(f);
    return 0;
}

static int write_file(const char *path, const uint8_t *buf, size_t len)
{
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    if (len > 0 && fwrite(buf, 1, len, f) != len) { fclose(f); return -1; }
    fclose(f);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) return 1;
    const char *op = argv[1];
    struct ccrsa_full_ctx fk;
    memset(&fk, 0, sizeof(fk));

    if (strcmp(op, "keygen") == 0) {
        uint8_t e[] = {0x01, 0x00, 0x01};
        if (ccrsa_generate_fips186_key(2048, &fk, sizeof(e), e, NULL, NULL) != 0) return 2;
        size_t priv_sz = ccrsa_export_priv_size(&fk);
        size_t pub_sz = ccrsa_export_pub_size(&fk.pub);
        uint8_t *priv_der = malloc(priv_sz);
        uint8_t *pub_der = malloc(pub_sz);
        if (ccrsa_export_priv(&fk, priv_sz, priv_der) != 0) return 3;
        if (ccrsa_export_pub(&fk.pub, pub_sz, pub_der) != 0) return 4;
        if (write_file(argv[2], priv_der, priv_sz) != 0) return 5;
        if (write_file(argv[3], pub_der, pub_sz) != 0) return 6;
        free(priv_der);
        free(pub_der);
        return 0;
    }

    if (strcmp(op, "sign_v15") == 0 || strcmp(op, "sign_pss") == 0) {
        uint8_t *priv_der = NULL, *msg = NULL;
        size_t priv_len = 0, msg_len = 0, sig_len = 512;
        uint8_t digest[32], sig[512];
        const struct ccdigest_info *di = ccsha256_di();
        if (read_file(argv[2], &priv_der, &priv_len) != 0) return 2;
        if (read_file(argv[3], &msg, &msg_len) != 0) return 3;
        if (ccrsa_import_priv(&fk, priv_len, priv_der) != 0) return 4;
        ccdigest(di, msg_len, msg, digest);
        if (strcmp(op, "sign_v15") == 0) {
            if (ccrsa_sign_pkcs1v15(&fk, di->oid, sizeof(digest), digest, &sig_len, sig) != 0) return 5;
        } else {
            if (ccrsa_sign_pss(&fk, di, di, 32, NULL, sizeof(digest), digest, &sig_len, sig) != 0) return 5;
        }
        if (write_file(argv[4], sig, sig_len) != 0) return 6;
        free(priv_der);
        free(msg);
        return 0;
    }

    if (strcmp(op, "verify_v15") == 0 || strcmp(op, "verify_pss") == 0) {
        uint8_t *pub_der = NULL, *msg = NULL, *sig = NULL;
        size_t pub_len = 0, msg_len = 0, sig_len = 0;
        uint8_t digest[32], canary[16];
        const struct ccdigest_info *di = ccsha256_di();
        if (read_file(argv[2], &pub_der, &pub_len) != 0) return 2;
        if (read_file(argv[3], &msg, &msg_len) != 0) return 3;
        if (read_file(argv[4], &sig, &sig_len) != 0) return 4;
        cc_size kn = ccrsa_import_pub_n(pub_len, pub_der);
        if (kn == 0) return 5;
        fk.pub.zm.n = kn;
        if (ccrsa_import_pub(&fk.pub, pub_len, pub_der) != 0) return 6;
        ccdigest(di, msg_len, msg, digest);
        int rc;
        if (strcmp(op, "verify_v15") == 0) {
            rc = ccrsa_verify_pkcs1v15_digest(&fk.pub, di->oid, sizeof(digest), digest, sig_len, sig, canary);
            if (rc == 0 && cc_cmp_safe(16, canary, CCRSA_PKCS1_FAULT_CANARY) != 0) rc = -1;
        } else {
            rc = ccrsa_verify_pss_digest(&fk.pub, di, di, sizeof(digest), digest, sig_len, sig, 32, canary);
            if (rc == 0 && cc_cmp_safe(16, canary, CCRSA_PSS_FAULT_CANARY) != 0) rc = -1;
        }
        free(pub_der);
        free(msg);
        free(sig);
        return rc == 0 ? 0 : 10;
    }

    if (strcmp(op, "tamper_test") == 0) {
        uint8_t e[] = {0x01, 0x00, 0x01};
        if (ccrsa_generate_fips186_key(1024, &fk, sizeof(e), e, NULL, NULL) != 0) return 2;
        const char *msg = "hello rsa tamper test";
        uint8_t ct[256], pt[256];
        size_t ct_len = sizeof(ct), pt_len = sizeof(pt);
        const struct ccdigest_info *di = ccsha256_di();

        /* PKCS#1 v1.5 round-trip + tamper reject */
        if (ccrsa_encrypt_eme_pkcs1v15(&fk.pub, NULL, &ct_len, ct, strlen(msg), (const uint8_t *)msg) != 0) return 3;
        if (ccrsa_decrypt_eme_pkcs1v15(&fk, &pt_len, pt, ct_len, ct) != 0) return 4;
        if (pt_len != strlen(msg) || memcmp(pt, msg, pt_len) != 0) return 5;
        ct[0] ^= 0xff;
        pt_len = sizeof(pt);
        if (ccrsa_decrypt_eme_pkcs1v15(&fk, &pt_len, pt, ct_len, ct) == 0) return 6;

        /* OAEP round-trip + tamper reject + wrong label reject */
        ct_len = sizeof(ct);
        if (ccrsa_encrypt_oaep(&fk.pub, di, NULL, &ct_len, ct, strlen(msg), (const uint8_t *)msg, 3, (const uint8_t *)"tag") != 0) return 7;
        pt_len = sizeof(pt);
        if (ccrsa_decrypt_oaep(&fk, di, &pt_len, pt, ct_len, ct, 3, (const uint8_t *)"tag") != 0) return 8;
        if (pt_len != strlen(msg) || memcmp(pt, msg, pt_len) != 0) return 9;
        pt_len = sizeof(pt);
        if (ccrsa_decrypt_oaep(&fk, di, &pt_len, pt, ct_len, ct, 3, (const uint8_t *)"bad") == 0) return 10;
        ct[ct_len - 1] ^= 0x01;
        pt_len = sizeof(pt);
        if (ccrsa_decrypt_oaep(&fk, di, &pt_len, pt, ct_len, ct, 3, (const uint8_t *)"tag") == 0) return 11;

        /* Signatures, with lengths of the modulus on both sides of a byte: one changed bit, another digest, another salt */
        static const size_t bits[] = {1024, 1025, 1031};
        for (size_t b = 0; b < sizeof(bits) / sizeof(bits[0]); b++) {
            uint8_t digest[32] = {1, 2, 3}, sig[256], canary[CCRSA_CANARY_SIZE];
            size_t sig_len = sizeof(sig);
            if (ccrsa_generate_key(bits[b], &fk, sizeof(e), e, NULL) != 0) return 12;
            if (ccrsa_sign_pss(&fk, di, di, 32, NULL, 32, digest, &sig_len, sig) != 0) return 13;
            if (ccrsa_verify_pss_digest(&fk.pub, di, di, 32, digest, sig_len, sig, 32, canary) != 0) return 14;
            if (ccrsa_verify_pss_digest(&fk.pub, di, di, 32, digest, sig_len, sig, 31, canary) == 0) return 15;
            if (ccrsa_verify_pss_digest(&fk.pub, di, di, 32, digest, sig_len, sig, (size_t)-34, canary) == 0) return 16;
            if (ccrsa_sign_pss(&fk, di, di, (size_t)-34, NULL, 32, digest, &sig_len, sig) == 0) return 17;
            sig[sig_len / 2] ^= 0x10;
            if (ccrsa_verify_pss_digest(&fk.pub, di, di, 32, digest, sig_len, sig, 32, canary) == 0) return 18;
            sig_len = sizeof(sig);
            if (ccrsa_sign_pkcs1v15(&fk, di->oid, 32, digest, &sig_len, sig) != 0) return 19;
            if (ccrsa_verify_pkcs1v15_digest(&fk.pub, di->oid, 32, digest, sig_len, sig, canary) != 0) return 20;
            if (ccrsa_verify_pkcs1v15_digest(&fk.pub, ccsha224_di()->oid, 32, digest, sig_len, sig, canary) == 0) return 21;
            if (ccrsa_verify_pkcs1v15_digest(&fk.pub, NULL, 32, digest, sig_len, sig, canary) == 0) return 22;
            digest[31] ^= 1;
            if (ccrsa_verify_pkcs1v15_digest(&fk.pub, di->oid, 32, digest, sig_len, sig, canary) == 0) return 23;
        }
        return 0;
    }

    return 1;
}
"""


@unittest.skipUnless(OPENSSL.is_dir() and COMMON.is_dir(), "OpenSSL or CommonCrypto source tree missing")
class RSATest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = pathlib.Path(tempfile.mkdtemp(prefix="libsystem_rsa_"))
        inc_shim = cls.tmp / "shim_inc"
        for rel, content in SHIM_HEADERS.items():
            p = inc_shim / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content)

        cc_inc = cls.tmp / "cc_inc"
        (cc_inc / "CommonCrypto").mkdir(parents=True, exist_ok=True)
        for h in (COMMON / "include").glob("*.h"):
            shutil.copy2(h, cc_inc / "CommonCrypto" / h.name)
        for h in (COMMON / "include/Private").glob("*.h"):
            shutil.copy2(h, cc_inc / "CommonCrypto" / h.name)

        cflags_h = [
            "cc", "-O2", "-fPIC", "-fvisibility=hidden",
            f"-I{HERE / 'include'}",
            f"-I{HERE / 'lib/openssl'}",
            f"-I{OPENSSL / 'include'}",
            f"-I{OPENSSL}",
            f"-I{OPENSSL / 'crypto/bn'}",
        ]
        cflags_p = [
            "cc", "-O2", "-fPIC",
            f"-I{HERE / 'include'}",
            f"-I{HERE / 'lib/openssl'}",
            f"-I{OPENSSL / 'include'}",
            f"-I{OPENSSL}",
            f"-I{OPENSSL / 'crypto/bn'}",
        ]

        objs = []
        for fn in BN_FILES:
            out = cls.tmp / (fn + ".o")
            subprocess.run(cflags_h + ["-c", str(OPENSSL / "crypto/bn" / fn), "-o", str(out)], check=True)
            objs.append(str(out))
        for fn in SHA_FILES:
            out = cls.tmp / (fn + ".o")
            subprocess.run(cflags_h + ["-c", str(OPENSSL / "crypto/sha" / fn), "-o", str(out)], check=True)
            objs.append(str(out))
        for name, src, flags in [
            ("rsa.o", HERE / "lib/rsa.c", cflags_p),
            ("bignum.o", HERE / "lib/bignum.c", cflags_p),
            ("clear.o", HERE / "lib/clear.c", cflags_h),
            ("digest.o", HERE / "lib/digest.c", cflags_h),
        ]:
            out = cls.tmp / name
            subprocess.run(flags + ["-c", str(src), "-o", str(out)], check=True)
            objs.append(str(out))

        stub_c = cls.tmp / "stubs.c"
        stub_c.write_text(STUB_C)
        stub_o = cls.tmp / "stubs.o"
        subprocess.run(cflags_h + ["-c", str(stub_c), "-o", str(stub_o)], check=True)
        objs.append(str(stub_o))

        cls.so = cls.tmp / "librsa_test.so"
        subprocess.run(["cc", "-shared", "-o", str(cls.so)] + objs + ["-Wl,--no-undefined"], check=True)

        harness_c = cls.tmp / "harness.c"
        harness_c.write_text(CLI_HARNESS)
        cls.harness = cls.tmp / "harness"
        subprocess.run(
            ["cc", "-O2", f"-I{HERE / 'include'}", str(harness_c)] + objs + ["-o", str(cls.harness)],
            check=True,
        )

        # Build CommonCrypto CommonRSA.c regression test.
        driver = cls.tmp / "cc_rsa_driver.c"
        driver.write_text(
            '#include "testmore.h"\n'
            "int CommonRSA(int argc, char *const *argv);\n"
            "int main(int argc, char *const *argv) { return CommonRSA(argc, argv); }\n"
        )
        cls.cc_test = cls.tmp / "cc_rsa_test"
        cc_flags = [
            "cc", "-O2", "-fstack-protector-strong", "-Wno-deprecated-declarations",
            "-DCCRSA=1", "-DCCBIGNUM=1",
            "-D__printflike(a,b)=",
            "-D__unused=__attribute__((unused))",
            "-DCC_UNUSED=__attribute__((unused))",
            "-D__dead2=__attribute__((noreturn))",
            "-include", "string.h",
            "-include", "stdlib.h",
            "-include", "assert.h",
            f"-I{inc_shim}",
            f"-I{cc_inc}",
            f"-I{HERE / 'include'}",
            f"-I{COMMON / 'include'}",
            f"-I{COMMON / 'lib'}",
            f"-I{COMMON / 'CCRegression/CommonCrypto'}",
            f"-I{COMMON / 'CCRegression/util'}",
            f"-I{COMMON / 'CCRegression/test'}",
        ]
        cc_sources = [
            str(driver),
            str(COMMON / "lib/CommonRSACryptor.c"),
            str(COMMON / "lib/CommonBigNum.c"),
            str(COMMON / "CCRegression/CommonCrypto/CommonRSA.c"),
            str(COMMON / "CCRegression/util/testbyteBuffer.c"),
            str(COMMON / "CCRegression/test/testmore.c"),
        ]
        subprocess.run(cc_flags + cc_sources + objs + ["-o", str(cls.cc_test)], check=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_no_system_openssl_header_leaks_and_only_cc_exports(self):
        for target in [HERE / "lib/rsa.c", HERE / "lib/bignum.c"]:
            res = subprocess.run(
                [
                    "cc", "-H",
                    f"-I{HERE / 'include'}",
                    f"-I{HERE / 'lib/openssl'}",
                    f"-I{OPENSSL / 'include'}",
                    f"-I{OPENSSL}",
                    f"-I{OPENSSL / 'crypto/bn'}",
                    "-fsyntax-only",
                    str(target),
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertNotIn("/usr/include/openssl", res.stderr)

        nm_res = subprocess.run(
            ["nm", "-D", "--defined-only", str(self.so)],
            capture_output=True,
            text=True,
            check=True,
        )
        exports = [line.split()[-1] for line in nm_res.stdout.splitlines() if line.strip()]
        self.assertGreater(len(exports), 0)
        for sym in exports:
            self.assertTrue(sym.startswith("cc"), f"Unexpected exported symbol: {sym}")

    def test_tamper_and_padding_rejection(self):
        res = subprocess.run([str(self.harness), "tamper_test"], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"tamper_test failed (rc={res.returncode}): {res.stderr}")

    def test_openssl_cli_interop(self):
        if shutil.which("openssl") is None:
            self.skipTest("openssl CLI not available")

        priv_der = self.tmp / "priv.der"
        pub_der = self.tmp / "pub.der"
        priv_pem = self.tmp / "priv.pem"
        pub_pem = self.tmp / "pub.pem"
        msg = self.tmp / "msg.bin"
        msg.write_bytes(b"OpenGalapagOS RSA interop message 2027")

        subprocess.run([str(self.harness), "keygen", str(priv_der), str(pub_der)], check=True)

        # Verify PKCS#1 DER private key with OpenSSL.
        subprocess.run(
            ["openssl", "rsa", "-inform", "DER", "-in", str(priv_der), "-check", "-noout"],
            check=True, capture_output=True,
        )
        subprocess.run(
            ["openssl", "rsa", "-inform", "DER", "-in", str(priv_der), "-out", str(priv_pem)],
            check=True, capture_output=True,
        )
        subprocess.run(
            ["openssl", "rsa", "-RSAPublicKey_in", "-inform", "DER", "-in", str(pub_der), "-pubout", "-out", str(pub_pem)],
            check=True, capture_output=True,
        )

        # PKCS#1 v1.5: us -> openssl, openssl -> us
        sig1 = self.tmp / "sig_v15_ours.bin"
        sig2 = self.tmp / "sig_v15_ossl.bin"
        subprocess.run([str(self.harness), "sign_v15", str(priv_der), str(msg), str(sig1)], check=True)
        subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify", str(pub_pem), "-signature", str(sig1), str(msg)],
            check=True, capture_output=True,
        )
        subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", str(priv_pem), "-out", str(sig2), str(msg)],
            check=True, capture_output=True,
        )
        subprocess.run([str(self.harness), "verify_v15", str(pub_der), str(msg), str(sig2)], check=True)

        # PSS: us -> openssl, openssl -> us
        sig3 = self.tmp / "sig_pss_ours.bin"
        sig4 = self.tmp / "sig_pss_ossl.bin"
        subprocess.run([str(self.harness), "sign_pss", str(priv_der), str(msg), str(sig3)], check=True)
        subprocess.run(
            [
                "openssl", "dgst", "-sha256",
                "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:32",
                "-verify", str(pub_pem), "-signature", str(sig3), str(msg),
            ],
            check=True, capture_output=True,
        )
        subprocess.run(
            [
                "openssl", "dgst", "-sha256",
                "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:32",
                "-sign", str(priv_pem), "-out", str(sig4), str(msg),
            ],
            check=True, capture_output=True,
        )
        subprocess.run([str(self.harness), "verify_pss", str(pub_der), str(msg), str(sig4)], check=True)

    def test_ccregression_common_rsa(self):
        res = subprocess.run([str(self.cc_test)], capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, f"CommonRSA failed:\n{res.stdout}\n{res.stderr}")
        self.assertNotIn("not ok", res.stdout)


if __name__ == "__main__":
    unittest.main()
