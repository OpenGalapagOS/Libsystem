# SPDX-License-Identifier: Apache-2.0
"""CommonCrypto's own tests of its ciphers, over ours.

CommonCryptor.c and what it stands on are built unchanged over include/corecrypto and lib/, and the
tests that come with CommonCrypto (CCRegression) run on them. They know the answers of macOS, so they
see what a vector for one mode can't: what a caller is told and where the result lands."""

import concurrent.futures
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
OPENSSL = WORK / "src/openssl"
PROCESSORS = {
    "x86_64": (["cc"], []),
    "x86_64 without the AES instructions": (["cc", "-DAES_SOFTWARE"], []),
    "arm64": (["aarch64-linux-gnu-gcc", "-static"], ["qemu-aarch64"]),
}

# What the files name of macOS and the computer that builds doesn't have.
AVAILABILITY = "#pragma once\n" + "".join(f"#define {name}(...)\n" for name in (
    "API_AVAILABLE", "API_DEPRECATED", "API_DEPRECATED_WITH_REPLACEMENT", "API_UNAVAILABLE", "SPI_AVAILABLE",
    "__OSX_AVAILABLE", "__IOS_AVAILABLE", "__TVOS_AVAILABLE", "__WATCHOS_AVAILABLE", "__OSX_AVAILABLE_STARTING",
    "__OSX_AVAILABLE_BUT_DEPRECATED", "__OSX_AVAILABLE_BUT_DEPRECATED_MSG"))
HEADERS = {
    "os/availability.h": AVAILABILITY,
    "AssertMacros.h": """#pragma once
#define require_action(assertion, label, action) do { if (!(assertion)) { action; goto label; } } while (0)
""",
    "Availability.h": AVAILABILITY,
    "os/log.h": "#pragma once\n",
    "os/assumes.h": "#pragma once\n",
    "mach-o/dyld_priv.h": "#pragma once\n#define dyld_program_sdk_at_least(version) 1\n",
    "dispatch/dispatch.h": """#pragma once
typedef long dispatch_once_t;
typedef void (*dispatch_function_t)(void *);
void dispatch_once_f(dispatch_once_t *, void *, dispatch_function_t);
""",
    "corecrypto/ccdh.h": "#pragma once\n",
    "corecrypto/ccn.h": "#pragma once\n#include <corecrypto/cc.h>\n#include <stdint.h>\ntypedef uint64_t cc_unit;\n",
}

# The file of each test, and the function in it where that has another name.
TESTS = {f"CommonCrypto{name}": f"CommonCrypto{name}" for name in """SymECB SymCBC SymCFB SymOFB SymCTR SymXTS
    SymGCM SymCCM SymRC2 SymRegression SymOffset SymZeroLength OutputLength NoPad CTSPadding Reset Blowfish""".split()}
TESTS |= {"CommonCMac": "CommonCMac", "CommonCryptoSymmetricWrap": "CommonSymmetricWrap"}

PROGRAM = """#include "testmore.h"
#include <stdio.h>
#include <stdlib.h>
#include <CommonCrypto/CommonCryptor.h>
#include <CommonCrypto/CommonCryptorSPI.h>

void dispatch_once_f(long *once, void *context, void (*function)(void *))
{ if (!*once) { *once = 1; function(context); } }
int CCRandomGenerateBytes(void *bytes, size_t count)
{ for (size_t i = 0; i < count; i++) ((unsigned char *)bytes)[i] = (unsigned char)rand(); return 0; }
int CCRandomCopyBytes(const void *random, void *bytes, size_t count)
{ return CCRandomGenerateBytes(bytes, count); }
const void *kCCRandomDefault;
unsigned cc_rand(unsigned max) { return max ? (unsigned)rand() %% max : 0; }
cc_unit cc_rand_unit(void) { return (cc_unit)rand(); }
int timingsafe_bcmp(const void *a, const void *b, size_t count) { return memcmp(a, b, count); }
int fpurge(FILE *file) { return 0; }
size_t strlcpy(char *to, const char *from, size_t size)
{ snprintf(to, size, "%%s", from); return strlen(from); }
size_t strlcat(char *to, const char *from, size_t size)
{ size_t there = strlen(to); return there + strlcpy(to + there, from, size - there); }

// An app that checks the tag itself has to find the one that was computed, not the one it passed.
static int old_gcm(void)
{
	unsigned char key[16] = {1}, iv[12] = {2}, in[20] = {3}, out[20], tag[16], got[16];
	size_t size = sizeof(tag);
	if (CCCryptorGCM(kCCEncrypt, kCCAlgorithmAES, key, 16, iv, 12, NULL, 0, in, 20, out, tag, &size))
		return 1;
	out[0] ^= 1;
	memcpy(got, tag, 16);
	if (CCCryptorGCM(kCCDecrypt, kCCAlgorithmAES, key, 16, iv, 12, NULL, 0, out, 20, in, got, &size))
		return 2;
	return memcmp(got, tag, 16) == 0 ? 3 : 0;
}

// Every length up to 200 bytes of AES, cut in two at many places. Each way of doing AES has to say the same.
static unsigned long long seen = 14695981039346656037ull;
static void see(const unsigned char *bytes, size_t count)
{ for (size_t i = 0; i < count; i++) seen = (seen ^ bytes[i]) * 1099511628211ull; }
static int lengths(void)
{
	static const CCMode modes[] = {kCCModeECB, kCCModeCBC, kCCModeCTR, kCCModeGCM, kCCModeXTS};
	unsigned char key[32], iv[16], in[208], out[208], back[208], tag[16];
	for (int i = 0; i < 208; i++) in[i] = (unsigned char)(i * 7 + 1);
	for (int i = 0; i < 32; i++) key[i] = (unsigned char)(i * 11 + 3);
	memset(iv, 0xff, sizeof(iv)); // the counters carry at once
	for (size_t keys = 16; keys <= 32; keys += 8)
	for (int m = 0; m < 5; m++)
	for (size_t size = 0; size <= 200; size++) {
		CCMode mode = modes[m];
		int whole = mode == kCCModeECB || mode == kCCModeCBC;
		if ((whole && size %% 16) || (mode == kCCModeXTS && size < 16)) continue;
		for (size_t cut = 0; cut <= size; cut += whole ? 16 : 13) {
			for (CCOperation op = kCCEncrypt; op <= kCCDecrypt; op++) {
				CCCryptorRef it;
				size_t moved, size_of_tag = 16;
				const unsigned char *from = op == kCCEncrypt ? in : out;
				unsigned char *to = op == kCCEncrypt ? out : back;
				if (CCCryptorCreateWithMode(op, mode, kCCAlgorithmAES, ccNoPadding, iv, key, keys, key, keys, 0,
				                            kCCModeOptionCTR_BE, &it)) return 1;
				if (mode == kCCModeXTS) {
					if (op == kCCEncrypt ? CCCryptorEncryptDataBlock(it, iv, from, size, to)
					                     : CCCryptorDecryptDataBlock(it, iv, from, size, to)) return 2;
				} else if (mode == kCCModeGCM) {
					if (CCCryptorGCMAddIV(it, iv, 16) || CCCryptorGCMAddAAD(it, in, cut)
					    || CCCryptorGCMEncrypt(it, from, cut, to)
					    || CCCryptorGCMEncrypt(it, from + cut, size - cut, to + cut)
					    || CCCryptorGCMFinal(it, tag, &size_of_tag)) return 3;
					see(tag, 16);
				} else if (CCCryptorUpdate(it, from, cut, to, cut, &moved)
				           || CCCryptorUpdate(it, from + cut, size - cut, to + cut, size - cut, &moved)) return 4;
				CCCryptorRelease(it);
			}
			see(out, size);
			if (memcmp(back, in, size)) return 5;
		}
	}
	printf("lengths %%016llx\\n", seen);
	return 0;
}

%(declarations)s
struct one_test_s testlist[] = { %(entries)s {0} };
int main(int argc, char **argv)
{
	int bad = old_gcm();
	if (bad) printf("old_gcm %%d\\n", bad);
	if (!bad && (bad = lengths())) printf("lengths stopped at %%d\\n", bad);
	for (struct one_test_s *test = testlist; test->name; test++) {
		run_one_test(test, argc, argv);
		printf("== %%s %%d %%d\\n", test->name, test->actual_tests, test->failed_tests);
	}
	return bad;
}
"""


class CommonCryptor(unittest.TestCase):
    def build(self, folder, name, compiler):
        made = folder / name
        made.mkdir()
        regression = COMMON / "CCRegression"
        ours = [f"-I{path}" for path in (folder / "headers", HERE / "include")]
        common = ["-w", *ours, *(f"-I{COMMON / path}" for path in ("lib", "libcn")),
                  *(f"-I{regression / path}" for path in ("test", "util", "CommonCrypto")),
                  *(part for header in ("string", "stdint", "stdarg") for part in ("-include", f"{header}.h")),
                  "-D_GNU_SOURCE", "-D__unused=__attribute__((unused))", "-D__printflike(a,b)=", "-DCC_UNUSED=__unused",
                  "-D__BEGIN_DECLS=", "-D__END_DECLS="]
        lower = ["-Wall", "-Werror", *ours, f"-I{HERE / 'lib/openssl'}", f"-I{OPENSSL / 'include'}"]
        jobs = [(path, common) for path in (
            folder / "program.c",
            *(COMMON / f"lib/{file}.c" for file in (
                "CommonCryptor", "CommonCryptorGCM", "CommonCryptorDES", "CommonCMAC", "CommonSymmetricKeywrap",
                "corecryptoSymmetricBridge")),
            *(regression / f"CommonCrypto/{test}.c" for test in (*TESTS, "CCCryptorTestFuncs")),
            regression / "util/testbyteBuffer.c", regression / "test/testmore.c")]
        jobs += [(HERE / f"lib/{file}.c", lower)
                 for file in ("ciphers", "padding", "aes_modes", "cmac", "wrap", "clear")]
        jobs += [(OPENSSL / f"crypto/{file}.c", ["-w", *lower[2:], f"-I{(OPENSSL / 'crypto' / file).parent}"])
                 for file in """aes/aes_core des/set_key des/ecb3_enc des/des_enc des/cbc_cksm
                 cast/c_skey cast/c_ecb cast/c_enc rc2/rc2_skey rc2/rc2_ecb rc2/rc2_cbc bf/bf_skey bf/bf_ecb
                 bf/bf_enc rc4/rc4_skey rc4/rc4_enc""".split()]

        def compile_one(job):
            source, flags = job
            made_object = made / f"{source.stem}.o"
            subprocess.run([*compiler, "-std=gnu17", "-O1", "-c", *flags, source, "-o", made_object], check=True)
            return made_object
        with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
            objects = list(pool.map(compile_one, jobs))
        subprocess.run([*compiler, *objects, "-o", made / "run"], check=True)
        return made / "run"

    def test_o_fr7_commoncrypto_s_own_tests(self):
        if not (COMMON / "CCRegression").is_dir():
            self.skipTest("CommonCrypto's source is not here")
        ran = set()
        with tempfile.TemporaryDirectory() as folder:
            folder = pathlib.Path(folder)
            for name, text in HEADERS.items():
                path = folder / "headers" / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
            (folder / "headers/CommonCrypto").mkdir()
            (folder / "headers/CommonNumerics").mkdir()
            for path in (*(COMMON / "include").glob("*.h"), *(COMMON / "include/Private").glob("*.h")):
                for place in ("CommonCrypto", "CommonNumerics"):
                    (folder / "headers" / place / path.name).symlink_to(path)
            (folder / "program.c").write_text(PROGRAM % {
                "declarations": "".join(f"int {test}(int, char *const *);\n" for test in TESTS.values()),
                "entries": "".join(f'{{"{name}", {test}}}, ' for name, test in TESTS.items())})
            for processor, (compiler, runner) in PROCESSORS.items():
                if not all(shutil.which(tool[0]) for tool in (compiler, runner) if tool):
                    continue
                with self.subTest(processor):
                    program = self.build(folder, processor, compiler)
                    done = subprocess.run([*runner, program], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                    said = done.stdout.decode(errors="replace")
                    self.assertEqual(done.returncode, 0, said[-2000:])
                    ran.update(re.findall(r"^lengths (\w+)$", said, re.M))
                    results = {name: (int(count), int(failed))
                               for name, count, failed in re.findall(r"^== (\w+) (\d+) (\d+)$", said, re.M)}
                    self.assertEqual(results.keys(), TESTS.keys())
                    for name, (count, failed) in results.items():
                        self.assertGreater(count, 0, name)
                        self.assertEqual(failed, 0, name)
            self.assertEqual(len(ran), 1, "AES says something else each way")


if __name__ == "__main__":
    unittest.main()
