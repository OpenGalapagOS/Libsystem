# SPDX-License-Identifier: Apache-2.0
"""Tests for pure C constant-time unsigned __int128 bn_mul_mont (lib/bn_mont.c)."""

import os
import pathlib
import random
import subprocess
import sys
import tempfile
import time
import unittest

HERE = pathlib.Path(__file__).resolve().parent.parent.parent
WORK = pathlib.Path(os.environ.get("LIBSYSTEM_WORK") or HERE / ".scratch/work").resolve()
OPENSSL = WORK / "src/openssl"

sys.path.insert(0, str(HERE / "tests/sourced"))
import ec_test  # noqa: E402

MAIN_C = r"""
#include <openssl/bn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int bn_mul_mont(BN_ULONG *rp, const BN_ULONG *ap, const BN_ULONG *bp,
    const BN_ULONG *np, const BN_ULONG *n0, int num);

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void from_hex_le(const char *s, BN_ULONG *out, int n) {
    memset(out, 0, (size_t)n * sizeof(BN_ULONG));
    size_t len = strlen(s);
    for (size_t i = 0; i < len; i += 2) {
        uint8_t byte = (uint8_t)((hexval(s[len - 2 - i]) << 4) | hexval(s[len - 1 - i]));
        size_t pos = i / 2;
        if (pos / 8 < (size_t)n)
            out[pos / 8] |= ((BN_ULONG)byte) << ((pos % 8) * 8);
    }
}

static void print_hex_be(const BN_ULONG *in, int n) {
    for (int i = n - 1; i >= 0; i--)
        printf("%016lx", (unsigned long)in[i]);
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--bench") == 0) {
        /* Simple 2048-bit (32-limb) throughput smoke check. */
        int n = 32;
        BN_ULONG a[32], b[32], mod[32], n0[2] = {0, 0}, r[32];
        for (int i = 0; i < n; i++) {
            a[i] = 0x123456789abcdef0ULL ^ (BN_ULONG)(i * 0x11111111ULL);
            b[i] = 0xfedcba9876543210ULL ^ (BN_ULONG)(i * 0x01010101ULL);
            mod[i] = 0xffffffffffffffffULL;
        }
        mod[0] = 0xfffffffffffffffbULL;
        /* Compute n0 = -mod[0]^{-1} mod 2^64 via Newton's method. */
        uint64_t inv = 1;
        for (int i = 0; i < 6; i++)
            inv *= (2 - (uint64_t)mod[0] * inv);
        n0[0] = (BN_ULONG)(0 - inv);
        for (int i = 0; i < 50000; i++) {
            if (!bn_mul_mont(r, a, b, mod, n0, n)) return 1;
            a[0] ^= r[0];
        }
        printf("%016lx\n", (unsigned long)r[0]);
        return 0;
    }

    char line[16384];
    int fails = 0, ran = 0;
    while (fgets(line, sizeof(line), stdin)) {
        char *n_s = strtok(line, " \n");
        char *a_s = strtok(NULL, " \n");
        char *b_s = strtok(NULL, " \n");
        char *m_s = strtok(NULL, " \n");
        char *n0_s = strtok(NULL, " \n");
        char *exp_s = strtok(NULL, " \n");
        if (!n_s || !a_s || !b_s || !m_s || !n0_s || !exp_s) continue;
        int n = atoi(n_s);
        BN_ULONG *a = calloc((size_t)n, sizeof(BN_ULONG));
        BN_ULONG *b = calloc((size_t)n, sizeof(BN_ULONG));
        BN_ULONG *m = calloc((size_t)n, sizeof(BN_ULONG));
        BN_ULONG *r = calloc((size_t)n, sizeof(BN_ULONG));
        BN_ULONG *e = calloc((size_t)n, sizeof(BN_ULONG));
        BN_ULONG n0[2] = {0, 0};
        from_hex_le(a_s, a, n);
        from_hex_le(b_s, b, n);
        from_hex_le(m_s, m, n);
        from_hex_le(n0_s, n0, 1);
        from_hex_le(exp_s, e, n);

        /* Non-aliased */
        if (!bn_mul_mont(r, a, b, m, n0, n) || memcmp(r, e, (size_t)n * sizeof(BN_ULONG)) != 0) {
            fprintf(stderr, "FAIL non-aliased n=%d\n  got=", n);
            print_hex_be(r, n);
            fprintf(stderr, "\n  exp=%s\n", exp_s);
            fails++;
        }
        /* Alias rp == ap */
        memcpy(r, a, (size_t)n * sizeof(BN_ULONG));
        if (!bn_mul_mont(r, r, b, m, n0, n) || memcmp(r, e, (size_t)n * sizeof(BN_ULONG)) != 0) {
            fprintf(stderr, "FAIL alias rp==ap n=%d\n", n);
            fails++;
        }
        /* Alias rp == bp */
        memcpy(r, b, (size_t)n * sizeof(BN_ULONG));
        if (!bn_mul_mont(r, a, r, m, n0, n) || memcmp(r, e, (size_t)n * sizeof(BN_ULONG)) != 0) {
            fprintf(stderr, "FAIL alias rp==bp n=%d\n", n);
            fails++;
        }
        free(a); free(b); free(m); free(r); free(e);
        ran++;
    }
    /* Edge: num <= 1 returns 0 cleanly */
    BN_ULONG z[2] = {1, 1};
    if (bn_mul_mont(z, z, z, z, z, 1) != 0) fails++;

    if (fails) {
        fprintf(stderr, "BN_MONT FAILED: %d/%d\n", fails, ran);
        return 1;
    }
    printf("BN_MONT PASSED: %d cases (non-aliased + rp==ap + rp==bp)\n", ran);
    return 0;
}
"""


class BnMontTest(unittest.TestCase):
    @unittest.skipUnless(OPENSSL.exists(), "OpenSSL sources not present")
    def test_bn_mul_mont(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            main_c = tmp / "main.c"
            main_c.write_text(MAIN_C)
            support_c = tmp / "support.c"
            support_c.write_text(
                "#include <stddef.h>\n#include <string.h>\n"
                "void OPENSSL_cleanse(void *p, size_t n) { volatile unsigned char *q = p; while (n--) *q++ = 0; }\n"
            )
            bin_path = tmp / "bn_mont_test"
            res = subprocess.run(
                [
                    "cc", "-O2", "-Wall", "-Werror", "-fstack-protector-strong",
                    "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                    f"-I{HERE / 'lib/openssl'}",
                    f"-I{OPENSSL / 'include'}",
                    str(HERE / "lib/bn_mont.c"),
                    str(support_c),
                    str(main_c),
                    "-o", str(bin_path),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 0, f"compile failed:\n{res.stderr}")

            rng = random.Random(20270102)
            lines = []
            for n in (2, 4, 6, 8, 16, 32, 64, 80):  # 80 tests heap path (> 64 limbs)
                bits = n * 64
                R = 1 << bits
                for trial in range(10):
                    mod = rng.randrange(1 << (bits - 1), 1 << bits) | 1
                    n0 = (-pow(mod & ((1 << 64) - 1), -1, 1 << 64)) & ((1 << 64) - 1)
                    if trial == 0:
                        a, b = 0, rng.randrange(mod)
                    elif trial == 1:
                        a, b = 1, mod - 1
                    elif trial == 2:
                        a, b = mod - 1, mod - 1
                    else:
                        a, b = rng.randrange(mod), rng.randrange(mod)
                    exp = (a * b * pow(R, -1, mod)) % mod
                    w = n * 16
                    lines.append(f"{n} {a:0{w}x} {b:0{w}x} {mod:0{w}x} {n0:016x} {exp:0{w}x}")

            run = subprocess.run([str(bin_path)], input="\n".join(lines) + "\n",
                                 capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, f"failed:\n{run.stdout}\n{run.stderr}")
            self.assertIn("BN_MONT PASSED: 80 cases", run.stdout)

            t0 = time.monotonic()
            b = subprocess.run([str(bin_path), "--bench"], capture_output=True, text=True)
            dt = time.monotonic() - t0
            self.assertEqual(b.returncode, 0, b.stderr)
            print(f"\nbn_mul_mont 50k x 2048-bit (ASan+UBSan): {dt:.3f}s")


if __name__ == "__main__":
    unittest.main()
