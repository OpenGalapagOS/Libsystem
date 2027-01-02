# SPDX-License-Identifier: Apache-2.0
"""Tests for corecrypto/ccdh and lib/dh.c backed by OpenSSL crypto/bn."""

import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent.parent.parent
WORK = pathlib.Path(os.environ.get("LIBSYSTEM_WORK") or HERE / ".scratch/work").resolve()
OPENSSL = WORK / "src/openssl"

sys.path.insert(0, str(HERE / "tests/sourced"))
import bignum_test  # noqa: E402

C_PROGRAM = r"""
#include <corecrypto/ccdh.h>
#include <corecrypto/ccdh_gp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

__attribute__((visibility("hidden"))) void OPENSSL_cleanse(void *p, size_t n) { cc_clear(n, p); }

struct ccdigest_info;
void ccdigest_init(const struct ccdigest_info *di, void *ctx) { (void)di; (void)ctx; }
void ccdigest_update(const struct ccdigest_info *di, void *ctx, size_t n, const void *d) { (void)di; (void)ctx; (void)n; (void)d; }
void ccdigest_final(const struct ccdigest_info *di, void *ctx, unsigned char *out) { (void)di; (void)ctx; (void)out; }
void ccdigest_clear(const struct ccdigest_info *di, void *ctx) { (void)di; (void)ctx; }
void ccdigest(const struct ccdigest_info *di, size_t n, const void *d, unsigned char *out) { (void)di; (void)n; (void)d; (void)out; }

static uint64_t rng_state = 0x123456789abcdef0ULL;
struct ccrng_state { int dummy; };
struct ccrng_state *ccrng(int *err) {
    static struct ccrng_state st;
    if (err) *err = 0;
    return &st;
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

int main(void) {
    ccdh_const_gp_t gp = ccdh_gp_rfc3526group05();
    if (ccdh_gp_prime_bitlen(gp) != 1536) return 1;
    struct ccrng_state *rng = ccrng(NULL);

    size_t sz = ccdh_full_ctx_size(ccdh_ccn_size(gp));
    ccdh_full_ctx_t a = calloc(1, sz);
    ccdh_full_ctx_t b = calloc(1, sz);
    ccdh_ctx_init(gp, ccdh_ctx_public(a));
    ccdh_ctx_init(gp, ccdh_ctx_public(b));
    if (ccdh_generate_key(gp, rng, a) != CCERR_OK) return 2;
    if (ccdh_generate_key(gp, rng, b) != CCERR_OK) return 3;

    size_t pub_sz = ccdh_export_pub_size(ccdh_ctx_public(a));
    if (pub_sz != 192) return 4;
    uint8_t a_pub[192], b_pub[192];
    ccdh_export_pub(ccdh_ctx_public(a), a_pub);
    ccdh_export_pub(ccdh_ctx_public(b), b_pub);

    ccdh_pub_ctx_decl_gp(gp, a_imp);
    ccdh_pub_ctx_decl_gp(gp, b_imp);
    if (ccdh_import_pub(gp, pub_sz, a_pub, a_imp) != CCERR_OK) return 5;
    if (ccdh_import_pub(gp, pub_sz, b_pub, b_imp) != CCERR_OK) return 6;

    uint8_t sa[192], sb[192];
    size_t sal = sizeof(sa), sbl = sizeof(sb);
    if (ccdh_compute_shared_secret(a, b_imp, &sal, sa, rng) != CCERR_OK) return 7;
    if (ccdh_compute_shared_secret(b, a_imp, &sbl, sb, rng) != CCERR_OK) return 8;
    if (sal != 192 || sbl != 192 || memcmp(sa, sb, 192) != 0) return 9;

    // Invalid peer public key (0 and 1) must be rejected.
    uint8_t zero[192] = {0};
    uint8_t one[192] = {0}; one[191] = 1;
    if (ccdh_import_pub(gp, 192, zero, a_imp) == CCERR_OK) return 10;
    if (ccdh_import_pub(gp, 192, one, a_imp) == CCERR_OK) return 11;

    free(a); free(b);
    return 0;
}
"""


class DhTest(unittest.TestCase):
    def test_dh_rfc3526_group05_agreement(self):
        if not (OPENSSL / "crypto/bn/bn_lib.c").is_file():
            self.skipTest("OpenSSL crypto/bn not fetched")
        with tempfile.TemporaryDirectory() as d:
            folder = pathlib.Path(d)
            inc = [
                f"-I{HERE / 'include'}",
                f"-I{HERE / 'lib/openssl'}",
                f"-I{OPENSSL / 'include'}",
                f"-I{OPENSSL}",
                f"-I{OPENSSL / 'crypto/bn'}",
            ]
            objs = []
            for f in bignum_test.BN_FILES:
                src = OPENSSL / "crypto/bn" / f
                obj = folder / (src.stem + ".o")
                subprocess.run(["cc", "-std=gnu17", "-O2", "-w", "-fPIC", "-fvisibility=hidden", *inc, "-c", str(src), "-o", str(obj)], check=True)
                objs.append(str(obj))
            for rel in ["lib/bignum.c", "lib/rsa.c", "lib/dh.c", "lib/clear.c"]:
                src = HERE / rel
                obj = folder / (src.stem + ".o")
                subprocess.run(["cc", "-std=gnu17", "-O2", "-fPIC", "-fstack-protector-strong", "-Wall", "-Werror", *inc, "-c", str(src), "-o", str(obj)], check=True)
                objs.append(str(obj))
            src = folder / "test_dh.c"
            src.write_text(C_PROGRAM)
            exe = folder / "test_dh"
            subprocess.run(["cc", "-std=gnu17", "-O2", "-fstack-protector-strong", *inc, str(src), *objs, "-o", str(exe)], check=True)
            res = subprocess.run([str(exe)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.assertEqual(res.returncode, 0, f"dh test failed rc={res.returncode} {res.stderr.decode()}")


if __name__ == "__main__":
    unittest.main()
