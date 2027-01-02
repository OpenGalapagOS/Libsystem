# SPDX-License-Identifier: Apache-2.0
"""CommonCrypto's own tests of random numbers, CRCs and base encodings, over ours.

CommonRandom.c and libcn's CommonBaseXX.c and CommonCRC.c are built unchanged over
include/corecrypto and lib/, and the tests that come with CommonCrypto (CCRegression) run on
them. They know the answers of macOS, so they see what a vector for one algorithm can't: what a
caller is told and where the result lands.
"""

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
#define __Require_Quiet(assertion, label) do { if (!(assertion)) goto label; } while (0)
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
    "corecrypto/cc_absolute_time.h": """#pragma once
#include <stdint.h>
#include <time.h>
static inline uint64_t cc_absolute_time(void)
{
	struct timespec now;
	clock_gettime(CLOCK_MONOTONIC, &now);
	return (uint64_t)now.tv_sec * 1000000000 + (uint64_t)now.tv_nsec;
}
""",
    "sys/reason.h": "#define OS_REASON_LIBSYSTEM 18\n",
    "mach/mach_time.h": """#pragma once
#include <stdint.h>
#include <time.h>
struct mach_timebase_info { uint32_t numer; uint32_t denom; };
static inline int mach_timebase_info(struct mach_timebase_info *info)
{ info->numer = 1; info->denom = 1; return 0; }
static inline uint64_t mach_absolute_time(void)
{
	struct timespec now;
	clock_gettime(CLOCK_MONOTONIC, &now);
	return (uint64_t)now.tv_sec * 1000000000 + (uint64_t)now.tv_nsec;
}
""",
}

# The file of each test, and the function in it where that has another name.
TESTS = {"CommonRandom": "CommonRandom", "CommonCRCTest": "CommonCRCTest",
         "CommonBaseEncoding": "CommonBaseEncoding"}

PROGRAM = """#include "testmore.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void dispatch_once_f(long *once, void *context, void (*function)(void *))
{ if (!*once) { *once = 1; function(context); } }
unsigned cc_rand(unsigned max) { return max ? (unsigned)rand() %% max : 0; }
cc_unit cc_rand_unit(void) { return (cc_unit)rand(); }
int timingsafe_bcmp(const void *a, const void *b, size_t count) { return memcmp(a, b, count); }
int fpurge(FILE *file) { return 0; }
size_t strlcpy(char *to, const char *from, size_t size)
{ snprintf(to, size, "%%s", from); return strlen(from); }
size_t strlcat(char *to, const char *from, size_t size)
{ size_t there = strlen(to); return there + strlcpy(to + there, from, size - there); }
void abort_with_reason(unsigned space, unsigned long long code, const char *text,
	unsigned long long flags)
{ fprintf(stderr, "%%u: %%s\\n", space, text); _Exit(9); }

%(declarations)s
struct one_test_s testlist[] = { %(entries)s {0} };
int main(int argc, char **argv)
{
	for (struct one_test_s *test = testlist; test->name; test++) {
		run_one_test(test, argc, argv);
		printf("== %%s %%d %%d\\n", test->name, test->actual_tests, test->failed_tests);
	}
	return 0;
}
"""


class CommonRandom(unittest.TestCase):
    def build(self, folder, name, compiler):
        made = folder / name
        made.mkdir()
        regression = COMMON / "CCRegression"
        ours = [f"-I{path}" for path in (folder / "headers", HERE / "include")]
        common = ["-w", *ours, *(f"-I{COMMON / path}" for path in ("lib", "libcn")),
                  *(f"-I{regression / path}" for path in ("test", "util", "CommonCrypto")),
                  *(part for header in ("string", "stdint", "stdarg", "assert") for part in ("-include", f"{header}.h")),
                  "-D_GNU_SOURCE", "-D__unused=__attribute__((unused))", "-D__printflike(a,b)=",
                  "-DCC_UNUSED=__unused", "-D__BEGIN_DECLS=", "-D__END_DECLS="]
        lower = ["-Wall", "-Werror", *ours, f"-I{HERE / 'lib/openssl'}", f"-I{OPENSSL / 'include'}"]
        jobs = [(path, common) for path in (
            folder / "program.c",
            *(COMMON / f"lib/{file}.c" for file in ("CommonRandom", "ccGlobals", "ccDispatch")),
            *(COMMON / "libcn" / path.name for path in sorted((COMMON / "libcn").glob("*.c"))),
            regression / "CommonCrypto/CommonRandom.c",
            *(regression / f"CommonNumerics/{test}.c" for test in ("CommonCRC", "CommonBaseEncoding")),
            regression / "util/testbyteBuffer.c", regression / "util/testutil.c",
            regression / "test/testmore.c")]
        jobs += [(HERE / f"lib/{file}.c", lower)
                 for file in ("digest", "digest_old", "digest_sha3", "random", "clear")]
        jobs += [(OPENSSL / f"crypto/{file}.c", ["-w", *lower[2:], f"-I{(OPENSSL / 'crypto' / file).parent}"])
                 for file in """sha/sha1dgst sha/sha256 sha/sha512 sha/keccak1600 sha/sha3
                 md2/md2_dgst md4/md4_dgst md5/md5_dgst ripemd/rmd_dgst""".split()]

        def compile_one(job):
            source, flags = job
            made_object = made / f"{source.parent.name}-{source.stem}.o"
            subprocess.run([*compiler, "-std=gnu17", "-O1", "-c", *flags, source, "-o", made_object],
                           check=True)
            return made_object
        with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
            objects = list(pool.map(compile_one, jobs))
        subprocess.run([*compiler, *objects, "-o", made / "run"], check=True)
        return made / "run"

    def test_o_fr7_commoncrypto_s_own_tests(self):
        if not (COMMON / "CCRegression").is_dir():
            self.skipTest("CommonCrypto's source is not here")
        ran = False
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
                ran = True
                with self.subTest(processor):
                    program = self.build(folder, processor, compiler)
                    done = subprocess.run([*runner, program], stdout=subprocess.PIPE,
                                          stderr=subprocess.STDOUT)
                    said = done.stdout.decode(errors="replace")
                    self.assertEqual(done.returncode, 0, said[-2000:])
                    results = {name: (int(count), int(failed))
                               for name, count, failed in re.findall(r"^== (\w+) (\d+) (\d+)$", said, re.M)}
                    self.assertEqual(results.keys(), TESTS.keys())
                    for name, (count, failed) in results.items():
                        self.assertGreater(count, 0, name)
                        self.assertEqual(failed, 0, name)
        if not ran:
            self.skipTest("no compiler")


if __name__ == "__main__":
    unittest.main()
