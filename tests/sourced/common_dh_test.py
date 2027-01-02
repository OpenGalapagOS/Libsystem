# SPDX-License-Identifier: Apache-2.0
"""Build and run unmodified CommonCrypto CommonDH.c + CommonDHtest.c."""

import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent.parent.parent
WORK = pathlib.Path(os.environ.get("LIBSYSTEM_WORK") or HERE / ".scratch/work").resolve()
OPENSSL = WORK / "src/openssl"
COMMON = WORK / "src/CommonCrypto"

sys.path.insert(0, str(HERE / "tests/sourced"))
import bignum_test  # noqa: E402
import ec_test  # noqa: E402

SHIM_HEADERS = {
    "os/availability.h": ec_test.AVAILABILITY,
    "Availability.h": ec_test.AVAILABILITY,
    "os/log.h": "#pragma once\n",
    "os/assumes.h": "#pragma once\n",
    "AssertMacros.h": (
        "#pragma once\n#include <stdlib.h>\n"
        "#define require(cond, label) do { if (!(cond)) goto label; } while (0)\n"
    ),
    "CommonCrypto/CommonDH.h": (
        "#pragma once\n"
        "#include <stddef.h>\n"
        "#include <stdint.h>\n"
        "typedef uint32_t CCDHParameters;\n"
        "enum { kCCDHRFC2409Group2 = 1, kCCDHRFC3526Group5 = 2 };\n"
        "typedef struct _CCDHRef *CCDHRef;\n"
        "CCDHRef CCDHCreate(CCDHParameters dhParameter);\n"
        "void CCDHRelease(CCDHRef ref);\n"
        "int CCDHGenerateKey(CCDHRef ref, void *output, size_t *outputLength);\n"
        "int CCDHComputeKey(unsigned char *sharedKey, size_t *sharedKeyLen, const void *peerPubKey, size_t peerPubKeyLen, CCDHRef ref);\n"
    ),
    "CommonCrypto/CommonCryptorSPI.h": "#pragma once\n#include <CommonCrypto/CommonCryptor.h>\n",
    "CommonCrypto/CommonDigestSPI.h": "#pragma once\n#include <CommonCrypto/CommonDigest.h>\nenum { kCCDigestMax = 16 };\n",
    "CommonCrypto/CommonRandomSPI.h": (
        "#pragma once\n"
        "#include <corecrypto/ccrng.h>\n"
        "struct ccrng_state *ccDRBGGetRngState(void);\n"
    ),
    "dispatch/dispatch.h": "#pragma once\ntypedef long dispatch_once_t;\nstatic inline void dispatch_once_f(dispatch_once_t *p, void *ctx, void (*fn)(void *)) { if (!*p) { *p = 1; fn(ctx); } }\n",
    "ccDispatch.h": "#pragma once\n",
    "ccErrors.h": "#pragma once\n#define CC_NONULLPARM(x) do { if (!(x)) return -1; } while (0)\n",
    "ccGlobals.h": "#pragma once\n",
    "basexx.h": "#pragma once\ntypedef struct { int dummy; } BaseEncoderFrame;\nenum { kCNEncodingBase16 = 1 };\n",
    "crc.h": "#pragma once\ntypedef struct { int dummy; } crcInfo, *crcInfoPtr;\n",
    "CommonNumerics/CommonCRC.h": "#pragma once\ntypedef int CNEncodingDirection;\ntypedef uint32_t CNEncodings;\ntypedef uint32_t CNcrc;\nenum { kCN_CRC_64_ECMA_182 = 1 };\n",
    "os/alloc_once_private.h": "#pragma once\n",

    "ccdebug.h": "#pragma once\n#define CC_DEBUG_LOG(...) ((void)0)\n",
    "capabilities.h": "#pragma once\n#define CCDH 1\n",
    "testmore.h": (
        "#pragma once\n"
        "#include <stdio.h>\n"
        "#include <string.h>\n"
        "extern int g_planned, g_ran, g_failed;\n"
        "#define plan_tests(n) do { g_planned = (n); } while (0)\n"
        "#define ok(cond, fmt, ...) do { g_ran++; if (!(cond)) { g_failed++; fprintf(stderr, \"FAIL: \" fmt \"\\n\", ##__VA_ARGS__); } } while (0)\n"
        "#define is(a, b, fmt, ...) ok((a) == (b), fmt, ##__VA_ARGS__)\n"
        "#define isnt(a, b, fmt, ...) ok((a) != (b), fmt, ##__VA_ARGS__)\n"
        "#define ok_memcmp(a, b, n, fmt, ...) ok(memcmp((a), (b), (n)) == 0, fmt, ##__VA_ARGS__)\n"
        "#define entryPoint(fn, name)\n"
    ),
    "testbyteBuffer.h": "#pragma once\n",
}

MAIN_C = r"""
#include <corecrypto/cc.h>
#include <corecrypto/ccrng.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

int g_planned = 0, g_ran = 0, g_failed = 0;

__attribute__((visibility("hidden"))) void OPENSSL_cleanse(void *p, size_t n) { cc_clear(n, p); }

struct ccdigest_info;
void ccdigest_init(const struct ccdigest_info *di, void *ctx) { (void)di; (void)ctx; }
void ccdigest_update(const struct ccdigest_info *di, void *ctx, size_t n, const void *d) { (void)di; (void)ctx; (void)n; (void)d; }
void ccdigest_final(const struct ccdigest_info *di, void *ctx, unsigned char *out) { (void)di; (void)ctx; (void)out; }
void ccdigest_clear(const struct ccdigest_info *di, void *ctx) { (void)di; (void)ctx; }
void ccdigest(const struct ccdigest_info *di, size_t n, const void *d, unsigned char *out) { (void)di; (void)n; (void)d; (void)out; }

static uint64_t rng_state = 0xdeadbeefcafebabeULL;
struct ccrng_state { int dummy; };
struct ccrng_state *ccrng(int *err) {
    static struct ccrng_state st;
    if (err) *err = 0;
    return &st;
}
struct ccrng_state *ccDRBGGetRngState(void) {
    return ccrng(NULL);
}
int ccrng_generate(struct ccrng_state *rng, size_t n, void *out) {
    (void)rng;
    uint8_t *p = (uint8_t *)out;
    for (size_t i = 0; i < n; i++) {
        uint64_t x = rng_state;
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        rng_state = x;
        p[i] = (uint8_t)(x >> 16);
    }
    return 0;
}

extern int CommonDH(int argc, char *const *argv);

int main(int argc, char *const *argv) {
    int rc = CommonDH(argc, argv);
    if (rc != 0 || g_failed != 0 || g_ran != g_planned) {
        fprintf(stderr, "CommonDH FAILED: rc=%d ran=%d planned=%d failed=%d\n",
                rc, g_ran, g_planned, g_failed);
        return 1;
    }
    printf("CommonDH PASSED: %d/%d checks\n", g_ran, g_planned);
    return 0;
}
"""


class CommonDHTest(unittest.TestCase):
    @unittest.skipUnless(OPENSSL.exists() and COMMON.exists(),
                         "OpenSSL/CommonCrypto sources not present")
    def test_common_dh_regression(self):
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
            main_c = tmp / "main.c"
            main_c.write_text(MAIN_C)

            ossl_inc = [
                f"-I{HERE / 'include'}",
                f"-I{HERE / 'lib/openssl'}",
                f"-I{OPENSSL / 'include'}",
                f"-I{OPENSSL}",
                f"-I{OPENSSL / 'crypto/bn'}",
            ]
            objs = []
            for f in bignum_test.BN_FILES:
                src = OPENSSL / "crypto/bn" / f
                obj = tmp / f"bn_{src.stem}.o"
                subprocess.run(
                    ["cc", "-std=gnu17", "-O2", "-w", "-fPIC", "-fvisibility=hidden",
                     "-fstack-protector-strong", *ossl_inc, "-c", str(src), "-o", str(obj)],
                    check=True,
                )
                objs.append(str(obj))

            bin_path = tmp / "common_dh_test"
            res = subprocess.run(
                [
                    "cc", "-std=gnu17", "-O1", "-g", "-Wall", "-Werror",
                    "-fstack-protector-strong", "-fsanitize=address,undefined",
                    "-fno-omit-frame-pointer",
                    "-D__unused=__attribute__((unused))",
                    "-DNO_DISPATCH=1",
                    "-Wno-unknown-pragmas",
                    f"-I{shims}",
                    *ossl_inc,
                    str(HERE / "lib/bignum.c"),
                    str(HERE / "lib/rsa.c"),
                    str(HERE / "lib/dh.c"),
                    str(HERE / "lib/clear.c"),
                    str(COMMON / "lib/CommonDH.c"),
                    str(COMMON / "CCRegression/CommonCrypto/CommonDHtest.c"),
                    str(main_c),
                    *objs,
                    "-o", str(bin_path),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 0, f"compile/link failed:\n{res.stderr}")

            run = subprocess.run([str(bin_path)], capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, f"test failed:\n{run.stdout}\n{run.stderr}")
            self.assertIn("CommonDH PASSED: 1301/1301 checks", run.stdout)


if __name__ == "__main__":
    unittest.main()
