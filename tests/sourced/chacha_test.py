# SPDX-License-Identifier: Apache-2.0
"""Tests of ChaCha20 and ChaCha20-Poly1305 (RFC 8439) and CommonCrypto CCRegression tests."""

import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent.parent.parent
WORK = pathlib.Path(os.environ.get("LIBSYSTEM_WORK") or HERE / ".scratch/work").resolve()
COMMON = WORK / "src/CommonCrypto"
PROCESSORS = {
    "x86_64": (["cc"], []),
    "arm64": (["aarch64-linux-gnu-gcc", "-static"], ["qemu-aarch64"]),
}

VECTOR_PROGRAM = r"""
#include <corecrypto/ccchacha20poly1305.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static size_t decode_hex(const char *hex, unsigned char *out)
{
	size_t n = 0;
	for (; hex[0] && hex[1]; hex += 2) {
		char two[3] = {hex[0], hex[1], 0};
		out[n++] = (unsigned char)strtoul(two, NULL, 16);
	}
	return n;
}

int main(void)
{
	// RFC 8439 Section 2.4.2: ChaCha20 encryption vector.
	unsigned char key[32];
	for (int i = 0; i < 32; i++) key[i] = (unsigned char)i;
	const unsigned char nonce[12] = {0,0,0,0, 0,0,0,0x4a, 0,0,0,0};
	const char *pt =
		"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
		"sunscreen would be it.";
	size_t ptlen = strlen(pt);
	const char *exp_hex =
		"6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
		"f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8"
		"07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
		"5af90bbf74a35be6b40b8eedf2785e42874d";
	unsigned char exp[128], ct[128], dec[128];
	size_t explen = decode_hex(exp_hex, exp);
	if (explen != ptlen) return 1;

	if (ccchacha20(key, nonce, 1, ptlen, pt, ct) != CCERR_OK) return 2;
	if (memcmp(ct, exp, ptlen) != 0) return 3;
	// In-place decrypt.
	if (ccchacha20(key, nonce, 1, ptlen, ct, ct) != CCERR_OK) return 4;
	if (memcmp(ct, pt, ptlen) != 0) return 5;

	// RFC 8439 Section 2.8.2: AEAD_CHACHA20_POLY1305.
	unsigned char aead_key[32], aead_nonce[12], aad[12], aead_exp[128], aead_tag_exp[16];
	unsigned char aead_ct[128], aead_tag[16];
	decode_hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f", aead_key);
	decode_hex("070000004041424344454647", aead_nonce);
	decode_hex("50515253c0c1c2c3c4c5c6c7", aad);
	size_t alen = decode_hex(
		"d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
		"3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
		"92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
		"3ff4def08e4b7a9de576d26586cec64b6116", aead_exp);
	decode_hex("1ae10b594f09e26a7e902ecbd0600691", aead_tag_exp);

	if (ccchacha20poly1305_encrypt_oneshot(ccchacha20poly1305_info(), aead_key, aead_nonce,
		12, aad, alen, pt, aead_ct, aead_tag) != CCERR_OK) return 10;
	if (memcmp(aead_ct, aead_exp, alen) != 0) return 11;
	if (memcmp(aead_tag, aead_tag_exp, 16) != 0) return 12;

	if (ccchacha20poly1305_decrypt_oneshot(ccchacha20poly1305_info(), aead_key, aead_nonce,
		12, aad, alen, aead_ct, dec, aead_tag) != CCERR_OK) return 13;
	if (memcmp(dec, pt, alen) != 0) return 14;

	// Corrupted tag must fail with CCMODE_INTEGRITY_FAILURE.
	aead_tag[15] ^= 0x80;
	if (ccchacha20poly1305_decrypt_oneshot(ccchacha20poly1305_info(), aead_key, aead_nonce,
		12, aad, alen, aead_ct, dec, aead_tag) != CCMODE_INTEGRITY_FAILURE) return 15;
	return 0;
}
"""

AVAILABILITY = "#pragma once\n" + "".join(f"#define {name}(...)\n" for name in (
    "API_AVAILABLE", "API_DEPRECATED", "API_DEPRECATED_WITH_REPLACEMENT", "API_UNAVAILABLE", "SPI_AVAILABLE",
    "__OSX_AVAILABLE", "__IOS_AVAILABLE", "__TVOS_AVAILABLE", "__WATCHOS_AVAILABLE", "__OSX_AVAILABLE_STARTING",
    "__OSX_AVAILABLE_BUT_DEPRECATED", "__OSX_AVAILABLE_BUT_DEPRECATED_MSG"))


class ChaCha(unittest.TestCase):
    def test_o_fr7_rfc8439_vectors(self):
        with tempfile.TemporaryDirectory() as d:
            folder = pathlib.Path(d)
            src = folder / "vec.c"
            src.write_text(VECTOR_PROGRAM)
            for name, (compiler, runner) in PROCESSORS.items():
                if not all(shutil.which(t[0]) for t in (compiler, runner) if t):
                    continue
                with self.subTest(name):
                    exe = folder / name
                    subprocess.run(
                        [*compiler, "-std=gnu17", "-O2", "-Wall", "-Werror", "-o", str(exe), str(src),
                         f"-I{HERE / 'include'}", str(HERE / "lib/chacha.c"), str(HERE / "lib/clear.c")],
                        check=True)
                    done = subprocess.run([*runner, str(exe)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    self.assertEqual(done.returncode, 0, done.stderr.decode(errors="replace"))

    def test_o_fr7_ccregression_chacha20_and_poly1305(self):
        regression = COMMON / "CCRegression"
        if not regression.is_dir():
            self.skipTest("CommonCrypto source not available")
        with tempfile.TemporaryDirectory() as d:
            folder = pathlib.Path(d)
            headers = folder / "headers"
            for name, text in {
                "os/availability.h": AVAILABILITY,
                "Availability.h": AVAILABILITY,
                "os/log.h": "#pragma once\n",
                "os/assumes.h": "#pragma once\n",
                "Security/Security.h": "#pragma once\n",
                "dispatch/dispatch.h": "#pragma once\ntypedef long dispatch_once_t;\ntypedef void (*dispatch_function_t)(void *);\nvoid dispatch_once_f(dispatch_once_t *, void *, dispatch_function_t);\n",
                "mach-o/dyld_priv.h": "#pragma once\n#define dyld_program_sdk_at_least(v) 1\n",
                "corecrypto/ccn.h": "#pragma once\n#include <stdint.h>\ntypedef uint64_t cc_unit;\n",
            }.items():
                p = headers / name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(text)
            (headers / "CommonCrypto").mkdir()
            for p in (*(COMMON / "include").glob("*.h"), *(COMMON / "include/Private").glob("*.h")):
                (headers / "CommonCrypto" / p.name).symlink_to(p)

            harness = folder / "main.c"
            harness.write_text(r"""
#include "testmore.h"
#include <stdio.h>
#include <stdlib.h>
int CCRandomGenerateBytes(void *b, size_t n) {
    for (size_t i = 0; i < n; i++) ((unsigned char *)b)[i] = (unsigned char)rand();
    return 0;
}
int CommonCryptoSymChaCha20(int, char *const *);
int CommonCryptoSymChaCha20Poly1305(int, char *const *);
struct one_test_s testlist[] = {
    {"SymChaCha20", CommonCryptoSymChaCha20},
    {"SymChaCha20Poly1305", CommonCryptoSymChaCha20Poly1305},
    {0}
};
int main(int argc, char **argv) {
    for (struct one_test_s *t = testlist; t->name; t++) {
        run_one_test(t, argc, argv);
        printf("== %s %d %d\n", t->name, t->actual_tests, t->failed_tests);
    }
    return 0;
}
""")
            common_flags = [
                "-w", f"-I{headers}", f"-I{HERE / 'include'}", f"-I{COMMON / 'lib'}",
                f"-I{regression / 'test'}", f"-I{regression / 'util'}", f"-I{regression / 'CommonCrypto'}",
                "-include", "string.h", "-include", "stdint.h", "-include", "stdarg.h",
                "-D_GNU_SOURCE", "-D__unused=__attribute__((unused))", "-D__printflike(a,b)=",
                "-DCC_UNUSED=__unused", "-D__BEGIN_DECLS=", "-D__END_DECLS=",
            ]
            srcs = [
                harness,
                COMMON / "lib/CommonCryptorChaCha20.c",
                COMMON / "lib/CommonCryptorChaCha20Poly1305.c",
                regression / "CommonCrypto/CommonCryptoSymChaCha20.c",
                regression / "CommonCrypto/CommonCryptoSymChaCha20Poly1305.c",
                regression / "util/testbyteBuffer.c",
                regression / "test/testmore.c",
                HERE / "lib/chacha.c",
                HERE / "lib/clear.c",
            ]
            for name, (compiler, runner) in PROCESSORS.items():
                if not all(shutil.which(t[0]) for t in (compiler, runner) if t):
                    continue
                with self.subTest(name):
                    exe = folder / name
                    subprocess.run([*compiler, "-std=gnu17", "-O2", *common_flags,
                                    *(str(s) for s in srcs), "-o", str(exe)], check=True)
                    done = subprocess.run([*runner, str(exe)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                    said = done.stdout.decode(errors="replace")
                    self.assertEqual(done.returncode, 0, said[-2000:])
                    results = {n: (int(c), int(f)) for n, c, f in re.findall(r"^== (\w+) (\d+) (\d+)$", said, re.M)}
                    self.assertEqual(set(results.keys()), {"SymChaCha20", "SymChaCha20Poly1305"})
                    for n, (c, f) in results.items():
                        self.assertGreater(c, 0, n)
                        self.assertEqual(f, 0, n)


if __name__ == "__main__":
    unittest.main()
