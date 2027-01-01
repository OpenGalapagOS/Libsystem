# SPDX-License-Identifier: Apache-2.0
"""Tests of CommonCrypto's digests (CommonCrypto-600035's lib/CommonDigest.c, as it is, over our
include/corecrypto and lib/digest*.c and OpenSSL's files) on the computer that builds.

CommonDigest.c is not changed. What it includes that this computer does not have (the availability
and log headers, dispatch, and the corecrypto headers of the ciphers, which are another agent's
work) is stubbed in a folder of the test's own, and the table of digests ccGlobals.c fills is
filled here the same way, so what is tried is CommonDigest.c over our digests alone.
"""

import hashlib
import os
import pathlib
import subprocess
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent.parent.parent
WORK = pathlib.Path(os.environ.get("LIBSYSTEM_WORK") or HERE / ".scratch/work").resolve()
COMMON = WORK / "src/CommonCrypto"
OPENSSL = WORK / "src/openssl"

# Headers CommonDigest.c reaches that are not ours and not on this computer. Nothing in them is
# used by the digests: they are what the rest of CommonCrypto would bring.
STUBS = {
    "availability.h": """
#pragma once
#define API_DEPRECATED(...)
#define API_DEPRECATED_WITH_REPLACEMENT(...)
#define API_AVAILABLE(...)
#define API_UNAVAILABLE(...)
#define API_TO_BE_DEPRECATED(...)
#define __API_AVAILABLE(...)
#define __API_DEPRECATED(...)
#define __API_UNAVAILABLE(...)
#define __OSX_AVAILABLE(...)
#define __IOS_AVAILABLE(...)
#define __OSX_AVAILABLE_STARTING(...)
#define __IOS_AVAILABLE_STARTING(...)
""",
    "os/assumes.h": "#pragma once\n#define OS_EXPECT(x, v) (x)\n",
    "os/log.h": """
#pragma once
typedef struct os_log_s *os_log_t;
#define OS_LOG_DEFAULT ((os_log_t)0)
#define OS_LOG_TYPE_DEBUG 2
#define OS_LOG_TYPE_FAULT 17
#define os_log(...)
#define os_log_fault(...)
#define os_crash(...)
""",
    "dispatch/dispatch.h": """
#pragma once
typedef long dispatch_once_t;
typedef void (*dispatch_function_t)(void *);
void dispatch_once_f(dispatch_once_t *, void *, dispatch_function_t);
""",
    # The ciphers are another agent's work. Their contexts are only named in a header
    # CommonDigest.c reaches through ccGlobals.h, so a byte each is enough here.
    "corecrypto/ccmode.h": """
#pragma once
struct _ccmode_ccm_nonce { char unused; };
#define CC_CTX(name) typedef struct { char unused; } name
CC_CTX(cccbc_ctx); CC_CTX(ccccm_ctx); CC_CTX(ccecb_ctx); CC_CTX(cccfb_ctx);
CC_CTX(cccfb8_ctx); CC_CTX(ccctr_ctx); CC_CTX(ccofb_ctx); CC_CTX(ccxts_ctx);
CC_CTX(ccgcm_ctx);
""",
}
for header in ("ccdh", "ccn", "ccmode_impl", "ccmode_factory", "ccaes", "ccdes", "cccast",
               "ccrc2", "ccblowfish", "ccpad"):
    STUBS[f"corecrypto/{header}.h"] = "#pragma once\n"
STUBS["os/availability.h"] = STUBS["availability.h"]

# Reads lines of <mode> <digest> <bytes at once> <data in hexadecimal, or -> and writes each
# digest. The modes are the public one call (CC_MD5 and its kin), the public context an app makes
# in its own place (CC_MD5_Init, Update, Final), and the general CCDigest and CCDigestInit over a
# place of the size CommonDigestPriv.h allows. What is after a context and after a digest must
# stay as it is.
PROGRAM = r"""
#include <CommonCrypto/CommonDigest.h>
#include <CommonCrypto/CommonDigestSPI.h>
#include <corecrypto/ccmd2.h>
#include <corecrypto/ccmd4.h>
#include <corecrypto/ccmd5.h>
#include <corecrypto/ccripemd.h>
#include <corecrypto/ccsha1.h>
#include <corecrypto/ccsha2.h>
#include <corecrypto/ccsha3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ccGlobals.h"

/* The table ccGlobals.c fills, filled the same way: this is the only part of it the digests use. */
struct cc_globals_s cc_globals_storage;
dispatch_once_t cc_globals_init;

void dispatch_once_f(dispatch_once_t *predicate, void *context, dispatch_function_t function)
{
	if (*predicate == 0) {
		*predicate = 1;
		function(context);
	}
}

void init_globals(void *g)
{
	cc_globals_t globals = g;

	memset(globals->digest_info, 0, sizeof(globals->digest_info));
	globals->digest_info[kCCDigestMD2] = &ccmd2_di;
	globals->digest_info[kCCDigestMD4] = &ccmd4_di;
	globals->digest_info[kCCDigestMD5] = ccmd5_di();
	globals->digest_info[kCCDigestRMD160] = &ccrmd160_di;
	globals->digest_info[kCCDigestSHA1] = ccsha1_di();
	globals->digest_info[kCCDigestSHA224] = ccsha224_di();
	globals->digest_info[kCCDigestSHA256] = ccsha256_di();
	globals->digest_info[kCCDigestSHA384] = ccsha384_di();
	globals->digest_info[kCCDigestSHA512] = ccsha512_di();
	globals->digest_info[kCCDigestSHA3_224] = ccsha3_224_di();
	globals->digest_info[kCCDigestSHA3_256] = ccsha3_256_di();
	globals->digest_info[kCCDigestSHA3_384] = ccsha3_384_di();
	globals->digest_info[kCCDigestSHA3_512] = ccsha3_512_di();
}

struct digest {
	const char *name;
	CCDigestAlgorithm algorithm;
	size_t size;
	unsigned char *(*one)(const void *, CC_LONG, unsigned char *);
	int (*init)(void *);
	int (*update)(void *, const void *, CC_LONG);
	int (*final)(unsigned char *, void *);
	size_t context_size;
};

#define DIGEST(name, algorithm, size, one, context, held) \
	{ name, algorithm, size, one, (int (*)(void *))CC_##context##_Init, \
		(int (*)(void *, const void *, CC_LONG))CC_##context##_Update, \
		(int (*)(unsigned char *, void *))CC_##context##_Final, sizeof(CC_##held##_CTX) }
#define GENERAL(name, algorithm, size) { name, algorithm, size, NULL, NULL, NULL, NULL, 0 }

static const struct digest digests[] = {
	DIGEST("md2", kCCDigestMD2, 16, CC_MD2, MD2, MD2),
	DIGEST("md4", kCCDigestMD4, 16, CC_MD4, MD4, MD4),
	DIGEST("md5", kCCDigestMD5, 16, CC_MD5, MD5, MD5),
	GENERAL("rmd160", kCCDigestRMD160, 20),
	DIGEST("sha1", kCCDigestSHA1, 20, CC_SHA1, SHA1, SHA1),
	DIGEST("sha224", kCCDigestSHA224, 28, CC_SHA224, SHA224, SHA256),
	DIGEST("sha256", kCCDigestSHA256, 32, CC_SHA256, SHA256, SHA256),
	DIGEST("sha384", kCCDigestSHA384, 48, CC_SHA384, SHA384, SHA512),
	DIGEST("sha512", kCCDigestSHA512, 64, CC_SHA512, SHA512, SHA512),
	GENERAL("sha3_224", kCCDigestSHA3_224, 28),
	GENERAL("sha3_256", kCCDigestSHA3_256, 32),
	GENERAL("sha3_384", kCCDigestSHA3_384, 48),
	GENERAL("sha3_512", kCCDigestSHA3_512, 64),
};

/* What is after the place given must stay as it is. */
static int guarded(const unsigned char *place, size_t size)
{
	for (size_t at = size; at < size + 64; at++)
		if (place[at] != 0xEE)
			return 0;
	return 1;
}

int main(void)
{
	static char line[4 << 20], mode[16], name[16], hex[4 << 20];
	static unsigned char data[2 << 20];
	size_t at_once;

	while (fgets(line, sizeof(line), stdin) != NULL) {
		if (sscanf(line, "%15s %15s %zu %s", mode, name, &at_once, hex) != 4)
			return 2;
		const struct digest *digest = NULL;
		for (size_t at = 0; at < sizeof(digests) / sizeof(digests[0]); at++)
			if (!strcmp(name, digests[at].name))
				digest = &digests[at];
		if (digest == NULL)
			return 2;
		size_t size = 0;
		for (const char *digit = hex; digit[0] != '-' && digit[0] && digit[1]; digit += 2) {
			char two[3] = { digit[0], digit[1], 0 };
			data[size++] = (unsigned char)strtoul(two, NULL, 16);
		}
		unsigned char out[128];
		memset(out, 0xEE, sizeof(out));
		if (!strcmp(mode, "one")) {
			if (digest->one == NULL || digest->one(data, (CC_LONG)size, out) != out)
				return 3;
		} else if (!strcmp(mode, "stream")) {
			unsigned char context[512 + 64];
			memset(context, 0xEE, sizeof(context));
			if (digest->init == NULL || digest->init(context) != 1)
				return 4;
			for (size_t at = 0; at < size; at += at_once) {
				size_t chunk = size - at < at_once ? size - at : at_once;
				if (digest->update(context, data + at, (CC_LONG)chunk) != 1)
					return 5;
				if (!guarded(context, digest->context_size))
					return 6;
			}
			if (digest->final(out, context) != 1)
				return 7;
			if (!guarded(context, digest->context_size))
				return 6;
		} else if (!strcmp(mode, "general")) {
			if (CCDigest(digest->algorithm, data, size, out) != 0)
				return 8;
		} else if (!strcmp(mode, "general-stream")) {
			/* The place a static context client gives, and what is after it. */
			unsigned char context[1032 + 64];
			memset(context, 0xEE, sizeof(context));
			if (CCDigestInit(digest->algorithm, (CCDigestRef)context) != 0)
				return 9;
			for (size_t at = 0; at < size; at += at_once) {
				size_t chunk = size - at < at_once ? size - at : at_once;
				if (CCDigestUpdate((CCDigestRef)context, data + at, chunk) != 0)
					return 10;
				if (!guarded(context, 1032))
					return 11;
			}
			if (CCDigestFinal((CCDigestRef)context, out) != 0)
				return 12;
			if (!guarded(context, 1032))
				return 11;
			if (CCDigestGetOutputSize(digest->algorithm) != digest->size)
				return 13;
		} else {
			return 2;
		}
		if (!guarded(out, digest->size))
			return 14;
		for (size_t at = 0; at < digest->size; at++)
			printf("%02x", out[at]);
		printf("\n");
	}
	return 0;
}
"""

# What hashlib can check, and the published examples for MD2 and MD4, which it cannot.
HASHLIB = {
    "md5": "md5", "rmd160": "ripemd160", "sha1": "sha1", "sha224": "sha224",
    "sha256": "sha256", "sha384": "sha384", "sha512": "sha512", "sha3_224": "sha3_224",
    "sha3_256": "sha3_256", "sha3_384": "sha3_384", "sha3_512": "sha3_512",
}
PUBLIC = ["md2", "md4", "md5", "sha1", "sha224", "sha256", "sha384", "sha512"]
GENERAL = PUBLIC + ["rmd160", "sha3_224", "sha3_256", "sha3_384", "sha3_512"]
INPUTS = [b"", b"a", b"abc", b"message digest", b"abcdefghijklmnopqrstuvwxyz",
          b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", b"1234567890" * 8]
PUBLISHED = {
    "md2": ["8350e5a3e24c153df2275c9f80692773", "32ec01ec4a6dac72c0ab96fb34c0b5d1",
            "da853b0d3f88d99b30283a69e6ded6bb", "ab4f496bfb2a530b219ff33031fe06b0",
            "4e8ddff3650292ab5a4108c3aa47940b", "da33def2a42df13975352846c30338cd",
            "d5976f79d83d3a0dc9806c3c66f3efd8"],
    "md4": ["31d6cfe0d16ae931b73c59d7e0c089c0", "bde52cb31de33e46245e05fbdbd6fb24",
            "a448017aaf21d8525fc10ae87aa6729d", "d9130a8164549fe818874806e1c7014b",
            "d79e1c308aa5bbcdeea8ed63df412da9", "043f8582f241db351ce627e153e7f0e4",
            "e33b4ddc9c38f2199c3e7b164fcc0536"],
}


class CommonDigest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not (COMMON / "lib").is_dir():
            raise unittest.SkipTest("CommonCrypto's source is not here")
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        root = pathlib.Path(folder.name)
        for path, text in STUBS.items():
            stub = root / "stub" / path
            stub.parent.mkdir(parents=True, exist_ok=True)
            stub.write_text(text)
        # CommonCrypto's headers under the name they are included by.
        for folder_name in ("CommonCrypto", "CommonNumerics"):
            (root / "stub" / folder_name).mkdir(exist_ok=True)
            for header in (COMMON / "include").glob("*.h"):
                (root / "stub" / folder_name / header.name).symlink_to(header)
            for header in (COMMON / "include/Private").glob("*.h"):
                (root / "stub" / folder_name / header.name).symlink_to(header)
        source = root / "program.c"
        source.write_text(PROGRAM)
        cls.program = root / "program"
        subprocess.run(
            ["cc", "-std=gnu17", "-O2", "-Wall", "-Wno-deprecated-declarations",
             "-o", str(cls.program), str(source), str(COMMON / "lib/CommonDigest.c"),
             *(f"-I{path}" for path in (root / "stub", HERE / "include", COMMON / "lib",
                                        COMMON / "libcn", HERE / "lib/openssl",
                                        OPENSSL / "include")),
             *(str(HERE / f"lib/{name}.c")
               for name in ("digest", "digest_old", "digest_sha3", "clear")),
             *(str(OPENSSL / f"crypto/sha/{name}.c")
               for name in ("sha1dgst", "sha256", "sha512", "keccak1600", "sha3")),
             str(OPENSSL / "crypto/md2/md2_dgst.c"), str(OPENSSL / "crypto/md4/md4_dgst.c"),
             str(OPENSSL / "crypto/md5/md5_dgst.c"),
             str(OPENSSL / "crypto/ripemd/rmd_dgst.c")],
            check=True)

    def digests(self, cases):
        """The digest of each (mode, name, bytes at once, data)."""
        text = "".join(f"{mode} {name} {at_once} {data.hex() or '-'}\n"
                       for mode, name, at_once, data in cases)
        done = subprocess.run([str(self.program)], input=text, text=True,
                              stdout=subprocess.PIPE)
        self.assertEqual(done.returncode, 0)
        return done.stdout.splitlines()

    def wanted(self, name, data):
        if name in HASHLIB:
            return hashlib.new(HASHLIB[name], data).hexdigest()
        return PUBLISHED[name][INPUTS.index(data)]

    def test_o_fr7_the_published_examples_come_out_every_way(self):
        cases = [(mode, name, 1000, data) for name in GENERAL for data in INPUTS
                 for mode in ("general", "general-stream")]
        cases += [(mode, name, 1000, data) for name in PUBLIC for data in INPUTS
                  for mode in ("one", "stream")]
        wanted = [self.wanted(name, data) for mode, name, at_once, data in cases]
        self.assertEqual(self.digests(cases), wanted)

    def test_o_fr7_every_length_and_every_cut_gives_the_same(self):
        data = bytes((7 * at + at // 256) % 256 for at in range(300))
        cases = []
        for name in GENERAL:
            cases += [("general-stream", name, 1000, data[:size]) for size in range(301)]
            cases += [("general-stream", name, at_once, data)
                      for at_once in (1, 7, 15, 16, 17, 63, 64, 65, 127, 128, 129)]
        for name in PUBLIC:
            cases += [("stream", name, 1000, data[:size]) for size in range(301)]
            cases += [("stream", name, at_once, data)
                      for at_once in (1, 7, 15, 16, 17, 63, 64, 65, 127, 128, 129)]
        got = self.digests(cases)
        for (mode, name, at_once, given), digest in zip(cases, got):
            if name in HASHLIB:
                self.assertEqual(digest, hashlib.new(HASHLIB[name], given).hexdigest(),
                                 f"{mode} {name} {at_once} {len(given)}")
        # MD2 and MD4 are checked against themselves given the data at once, which the published
        # examples above pin down.
        whole = {}
        for (mode, name, at_once, given), digest in zip(cases, got):
            if name in PUBLISHED and at_once == 1000 and len(given) == 300:
                whole.setdefault(name, digest)
                self.assertEqual(digest, whole[name])


if __name__ == "__main__":
    unittest.main()
