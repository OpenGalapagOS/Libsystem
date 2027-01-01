# SPDX-License-Identifier: Apache-2.0
"""Tests for corecrypto/ccz and lib/bignum.c backed by OpenSSL crypto/bn.

Covers:
1. Random arithmetic checks against Python arbitrary-precision integers (add, sub, mul,
   divmod, mod, mulmod, expmod, shifts, cmp, neg, bitlen, trailing_zeros, radix/uint I/O,
   zero and negative values, primality, and balanced ccz_class alloc/realloc/free).
2. CommonCrypto's CCRegression/CommonCrypto/CommonBigNum.c compiled against CommonBigNum.c.
3. No /usr/include/openssl header leaks and only cc* exported symbols.
"""

import os
import pathlib
import random
import shutil
import subprocess
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent.parent.parent
WORK = pathlib.Path(os.environ.get("LIBSYSTEM_WORK") or HERE / ".scratch/work").resolve()
OPENSSL = WORK / "src/openssl"
COMMON = WORK / "src/CommonCrypto"

BN_FILES = [
    "bn_add.c",
    "bn_asm.c",
    "bn_conv.c",
    "bn_ctx.c",
    "bn_div.c",
    "bn_exp.c",
    "bn_gcd.c",
    "bn_intern.c",
    "bn_lib.c",
    "bn_mod.c",
    "bn_mont.c",
    "bn_mul.c",
    "bn_prime.c",
    "bn_rand.c",
    "bn_recp.c",
    "bn_shift.c",
    "bn_sqr.c",
    "bn_word.c",
]

AVAILABILITY = "#pragma once\n" + "".join(
    f"#define {name}(...)\n"
    for name in (
        "API_AVAILABLE",
        "API_DEPRECATED",
        "API_DEPRECATED_WITH_REPLACEMENT",
        "API_UNAVAILABLE",
        "SPI_AVAILABLE",
        "__OSX_AVAILABLE",
        "__IOS_AVAILABLE",
        "__TVOS_AVAILABLE",
        "__WATCHOS_AVAILABLE",
        "__OSX_AVAILABLE_STARTING",
        "__OSX_AVAILABLE_BUT_DEPRECATED",
        "__OSX_AVAILABLE_BUT_DEPRECATED_MSG",
    )
)

SHIM_HEADERS = {
    "os/availability.h": AVAILABILITY,
    "Availability.h": AVAILABILITY,
    "AssertMacros.h": "#pragma once\n",
    "os/log.h": "#pragma once\n",
    "os/assumes.h": "#pragma once\n",
    "corecrypto/ccn.h": "#pragma once\n#include <stdint.h>\ntypedef uint64_t cc_unit;\n",
}

STUB_C = r"""
#include <corecrypto/cc.h>
#include <corecrypto/ccrng.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <unistd.h>

__attribute__((visibility("hidden"))) void OPENSSL_cleanse(void *p, size_t n)
{
    cc_clear(n, p);
}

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
int CCRandomGenerateBytes(void *bytes, size_t count)
{
    return ccrng_generate(NULL, count, bytes) == 0 ? 0 : -1;
}
"""

CLI_HARNESS = r"""
#include <corecrypto/cc.h>
#include <corecrypto/ccz.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static size_t g_live = 0;
static size_t g_allocs = 0;
static size_t g_reallocs = 0;
static size_t g_frees = 0;

static void *t_alloc(void *ctx, size_t size)
{
    (void)ctx;
    g_allocs++;
    g_live += size;
    return malloc(size);
}

static void *t_realloc(void *ctx, size_t oldsize, void *p, size_t newsize)
{
    (void)ctx;
    g_reallocs++;
    void *r = malloc(newsize);
    if (!r) return NULL;
    memcpy(r, p, oldsize);
    cc_clear(oldsize, p);
    free(p);
    g_live = g_live - oldsize + newsize;
    return r;
}

static void t_free(void *ctx, size_t oldsize, void *p)
{
    (void)ctx;
    g_frees++;
    cc_clear(oldsize, p);
    free(p);
    g_live -= oldsize;
}

static struct ccz_class g_cls = {NULL, t_alloc, t_realloc, t_free};

static void print_z(const ccz *z)
{
    size_t n = ccz_write_radix_size(z, 16);
    char *s = malloc(n + 1);
    if (ccz_write_radix(z, n, s, 16) != 0) {
        fprintf(stderr, "write_radix failed\n");
        exit(2);
    }
    s[n] = '\0';
    printf("%s", s);
    free(s);
}

int main(int argc, char **argv)
{
    if (argc < 2) return 1;
    const char *op = argv[1];
    if (strcmp(op, "balance") == 0) {
        ccz a, b, c;
        ccz_init(&g_cls, &a);
        ccz_init(&g_cls, &b);
        ccz_init(&g_cls, &c);
        ccz_read_radix(&a, strlen(argv[2]), argv[2], 16);
        ccz_read_radix(&b, strlen(argv[3]), argv[3], 16);
        ccz_mul(&c, &a, &b);
        print_z(&c);
        printf(" ");
        ccz_free(&a);
        ccz_free(&b);
        ccz_free(&c);
        printf("%zu %zu %zu %zu\n", g_live, g_allocs, g_reallocs, g_frees);
        return g_live == 0 ? 0 : 1;
    }
    if (strcmp(op, "prime") == 0) {
        ccz a;
        ccz_init(&g_cls, &a);
        ccz_read_radix(&a, strlen(argv[2]), argv[2], 10);
        printf("%d\n", ccz_is_prime(&a, 16) ? 1 : 0);
        ccz_free(&a);
        return g_live == 0 ? 0 : 1;
    }
    if (strcmp(op, "batch") == 0) {
        char line[16384];
        while (fgets(line, sizeof(line), stdin)) {
            char cmd[32], sa[4096], sb[4096], sm[4096];
            int n = sscanf(line, "%31s %4095s %4095s %4095s", cmd, sa, sb, sm);
            if (n < 2) continue;
            ccz a, b, m, r, q;
            ccz_init(&g_cls, &a);
            ccz_init(&g_cls, &b);
            ccz_init(&g_cls, &m);
            ccz_init(&g_cls, &r);
            ccz_init(&g_cls, &q);
            if (ccz_read_radix(&a, strlen(sa), sa, 16) != 0) return 3;
            if (n >= 3 && ccz_read_radix(&b, strlen(sb), sb, 16) != 0) return 4;
            if (n >= 4 && ccz_read_radix(&m, strlen(sm), sm, 16) != 0) return 5;
            if (strcmp(cmd, "add") == 0) {
                ccz_add(&r, &a, &b);
                print_z(&r); putchar('\n');
            } else if (strcmp(cmd, "sub") == 0) {
                ccz_sub(&r, &a, &b);
                print_z(&r); putchar('\n');
            } else if (strcmp(cmd, "mul") == 0) {
                ccz_mul(&r, &a, &b);
                print_z(&r); putchar('\n');
            } else if (strcmp(cmd, "divmod") == 0) {
                ccz_divmod(&q, &r, &a, &b);
                print_z(&q); putchar(' '); print_z(&r); putchar('\n');
            } else if (strcmp(cmd, "mod") == 0) {
                ccz_mod(&r, &a, &b);
                print_z(&r); putchar('\n');
            } else if (strcmp(cmd, "mulmod") == 0) {
                ccz_mulmod(&r, &a, &b, &m);
                print_z(&r); putchar('\n');
            } else if (strcmp(cmd, "expmod") == 0) {
                int rc = ccz_expmod(&r, &a, &b, &m);
                printf("%d ", rc); print_z(&r); putchar('\n');
            } else if (strcmp(cmd, "lsl") == 0) {
                size_t k = (size_t)strtoul(sb, NULL, 10);
                ccz_lsl(&r, &a, k);
                print_z(&r); putchar('\n');
            } else if (strcmp(cmd, "lsr") == 0) {
                size_t k = (size_t)strtoul(sb, NULL, 10);
                ccz_lsr(&r, &a, k);
                print_z(&r); putchar('\n');
            } else if (strcmp(cmd, "meta") == 0) {
                printf("%zu %zu %d %d %d\n",
                    ccz_bitlen(&a), ccz_trailing_zeros(&a),
                    ccz_is_zero(&a) ? 1 : 0, ccz_is_negative(&a) ? 1 : 0,
                    ccz_cmp(&a, &b));
            }
            ccz_free(&a);
            ccz_free(&b);
            ccz_free(&m);
            ccz_free(&r);
            ccz_free(&q);
        }
        return g_live == 0 ? 0 : 9;
    }
    return 1;
}
"""


def fmt_hex(n: int) -> str:
    if n < 0:
        return "-" + format(-n, "x")
    return format(n, "x")


def c_trunc_divmod(a: int, b: int) -> tuple[int, int]:
    q = abs(a) // abs(b)
    if (a < 0) ^ (b < 0):
        q = -q
    r = a - q * b
    return q, r


@unittest.skipUnless(OPENSSL.is_dir() and COMMON.is_dir(), "OpenSSL or CommonCrypto source tree missing")
class BigNumTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = pathlib.Path(tempfile.mkdtemp(prefix="libsystem_bn_"))
        inc_shim = cls.tmp / "shim_inc"
        for rel, content in SHIM_HEADERS.items():
            p = inc_shim / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content)

        cflags_hidden = [
            "cc", "-O2", "-fPIC", "-fvisibility=hidden",
            f"-I{HERE / 'include'}",
            f"-I{HERE / 'lib/openssl'}",
            f"-I{OPENSSL / 'include'}",
            f"-I{OPENSSL}",
            f"-I{OPENSSL / 'crypto/bn'}",
        ]
        cflags_pub = [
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
            subprocess.run(cflags_hidden + ["-c", str(OPENSSL / "crypto/bn" / fn), "-o", str(out)], check=True)
            objs.append(str(out))

        for name, src, flags in [
            ("bignum.o", HERE / "lib/bignum.c", cflags_pub),
            ("clear.o", HERE / "lib/clear.c", cflags_hidden),
        ]:
            out = cls.tmp / name
            subprocess.run(flags + ["-c", str(src), "-o", str(out)], check=True)
            objs.append(str(out))

        stub_c = cls.tmp / "stubs.c"
        stub_c.write_text(STUB_C)
        stub_o = cls.tmp / "stubs.o"
        subprocess.run(cflags_hidden + ["-c", str(stub_c), "-o", str(stub_o)], check=True)
        objs.append(str(stub_o))

        cls.so = cls.tmp / "libbn_test.so"
        subprocess.run(["cc", "-shared", "-o", str(cls.so)] + objs + ["-Wl,--no-undefined"], check=True)

        harness_c = cls.tmp / "harness.c"
        harness_c.write_text(CLI_HARNESS)
        cls.harness = cls.tmp / "harness"
        subprocess.run(
            ["cc", "-O2", f"-I{HERE / 'include'}", str(harness_c)] + objs + ["-o", str(cls.harness)],
            check=True,
        )

        # Build CommonCrypto CommonBigNum.c + CCRegression CommonBigNum.c test.
        cc_driver = cls.tmp / "cc_bn_driver.c"
        cc_driver.write_text(
            '#include "testmore.h"\n'
            "#include <stdio.h>\n"
            "int CommonBigNum(int argc, char *const *argv);\n"
            "int main(int argc, char *const *argv) {\n"
            "  return CommonBigNum(argc, argv);\n"
            "}\n"
        )
        cls.cc_test = cls.tmp / "cc_bn_test"
        cc_inc = cls.tmp / "cc_inc"
        (cc_inc / "CommonCrypto").mkdir(parents=True, exist_ok=True)
        for h in (COMMON / "include").glob("*.h"):
            shutil.copy2(h, cc_inc / "CommonCrypto" / h.name)
        for h in (COMMON / "include/Private").glob("*.h"):
            shutil.copy2(h, cc_inc / "CommonCrypto" / h.name)
        cc_flags = [
            "cc", "-O2", "-Wno-deprecated-declarations",
            "-DCCBIGNUM=1", "-D__printflike(a,b)=",
            "-D__unused=__attribute__((unused))",
            "-DCC_UNUSED=__attribute__((unused))",
            "-D__dead2=__attribute__((noreturn))",
            "-include", "string.h",
            "-include", "stdlib.h",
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
            str(cc_driver),
            str(COMMON / "lib/CommonBigNum.c"),
            str(COMMON / "CCRegression/CommonCrypto/CommonBigNum.c"),
            str(COMMON / "CCRegression/util/testbyteBuffer.c"),
            str(COMMON / "CCRegression/test/testmore.c"),
        ]
        subprocess.run(cc_flags + cc_sources + objs + ["-o", str(cls.cc_test)], check=True)
        cls.objs = objs
        cls.inc_shim = inc_shim

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_no_system_openssl_header_leaks_and_only_cc_exports(self):
        for fn in BN_FILES:
            res = subprocess.run(
                [
                    "cc", "-H",
                    f"-I{HERE / 'lib/openssl'}",
                    f"-I{OPENSSL / 'include'}",
                    f"-I{OPENSSL}",
                    f"-I{OPENSSL / 'crypto/bn'}",
                    "-fsyntax-only",
                    str(OPENSSL / "crypto/bn" / fn),
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertNotIn("/usr/include/openssl", res.stderr, f"System OpenSSL header leaked in {fn}")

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

    def test_random_arithmetic_matches_python(self):
        rng = random.Random(20270102)
        cmds = []
        expected = []

        # Edge cases with 0 and negatives.
        pairs = [
            (0, 0),
            (0, 12345),
            (-12345, 0),
            (-1, 1),
            (-99999999999999999999, -88888888888888888888),
        ]
        for _ in range(80):
            bits_a = rng.choice([0, 1, 8, 32, 63, 64, 128, 256, 512])
            bits_b = rng.choice([0, 1, 8, 32, 63, 64, 128, 256, 512])
            a = rng.getrandbits(bits_a) if bits_a else 0
            b = rng.getrandbits(bits_b) if bits_b else 0
            if rng.randrange(2):
                a = -a
            if rng.randrange(2):
                b = -b
            pairs.append((a, b))

        for a, b in pairs:
            cmds.append(f"add {fmt_hex(a)} {fmt_hex(b)}")
            expected.append(fmt_hex(a + b))
            cmds.append(f"sub {fmt_hex(a)} {fmt_hex(b)}")
            expected.append(fmt_hex(a - b))
            cmds.append(f"mul {fmt_hex(a)} {fmt_hex(b)}")
            expected.append(fmt_hex(a * b))
            if b != 0:
                q, r = c_trunc_divmod(a, b)
                cmds.append(f"divmod {fmt_hex(a)} {fmt_hex(b)}")
                expected.append(f"{fmt_hex(q)} {fmt_hex(r)}")
                if b > 0:
                    cmds.append(f"mod {fmt_hex(a)} {fmt_hex(b)}")
                    expected.append(fmt_hex(a % b))
            tz = 0 if a == 0 else (abs(a) & -abs(a)).bit_length() - 1
            cmp_ab = (a > b) - (a < b)
            cmds.append(f"meta {fmt_hex(a)} {fmt_hex(b)}")
            expected.append(f"{abs(a).bit_length()} {tz} {int(a == 0)} {int(a < 0)} {cmp_ab}")

        # mulmod & expmod (odd and even modulus).
        for _ in range(40):
            m = rng.getrandbits(rng.choice([3, 31, 64, 128, 256])) | 1
            if m < 3:
                m = 3
            a = rng.randint(-2 * m, 2 * m)
            b = rng.randint(0, 2 * m)
            cmds.append(f"mulmod {fmt_hex(a)} {fmt_hex(b)} {fmt_hex(m)}")
            expected.append(fmt_hex((a * b) % m))
            cmds.append(f"expmod {fmt_hex(a)} {fmt_hex(b)} {fmt_hex(m)}")
            expected.append(f"0 {fmt_hex(pow(a, b, m))}")
            me = m + 1  # even modulus
            cmds.append(f"expmod {fmt_hex(a)} {fmt_hex(b)} {fmt_hex(me)}")
            expected.append(f"0 {fmt_hex(pow(a, b, me))}")

        # shifts.
        for _ in range(30):
            a = rng.getrandbits(192)
            k = rng.randint(0, 130)
            cmds.append(f"lsl {fmt_hex(a)} {k}")
            expected.append(fmt_hex(a << k))
            cmds.append(f"lsr {fmt_hex(a)} {k}")
            expected.append(fmt_hex(a >> k))

        res = subprocess.run(
            [str(self.harness), "batch"],
            input="\n".join(cmds) + "\n",
            capture_output=True,
            text=True,
            check=True,
        )
        got = res.stdout.splitlines()
        self.assertEqual(len(got), len(expected))
        for i, (g, e) in enumerate(zip(got, expected)):
            self.assertEqual(g, e, f"Mismatch on cmd #{i}: {cmds[i]}")

    def test_memory_callbacks_and_primes(self):
        a = "deadbeef" * 32
        b = "cafebabe" * 32
        res = subprocess.run([str(self.harness), "balance", a, b], capture_output=True, text=True, check=True)
        prod, live, allocs, reallocs, frees = res.stdout.strip().split()
        self.assertEqual(prod, fmt_hex(int(a, 16) * int(b, 16)))
        self.assertEqual(int(live), 0)
        self.assertGreater(int(allocs), 0)
        self.assertEqual(int(allocs), int(frees))

        for val, is_p in [("0", 0), ("1", 0), ("2", 1), ("3", 1), ("9", 0), ("2147483647", 1), ("2147483649", 0)]:
            r = subprocess.run([str(self.harness), "prime", val], capture_output=True, text=True, check=True)
            self.assertEqual(int(r.stdout.strip()), is_p, f"primality failed for {val}")

    def test_ccregression_common_bignum(self):
        res = subprocess.run([str(self.cc_test)], capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, f"CommonBigNum failed:\n{res.stdout}\n{res.stderr}")
        self.assertNotIn("not ok", res.stdout)


if __name__ == "__main__":
    unittest.main()
