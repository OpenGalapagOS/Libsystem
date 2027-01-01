# SPDX-License-Identifier: Apache-2.0
"""Tests of HMAC (lib/hmac.c over lib/digest.c) on the computer that builds."""

import _sha1
try:
    import _sha2
    SHA2 = {f"sha{size}": getattr(_sha2, f"sha{size}") for size in (224, 256, 384, 512)}
except ModuleNotFoundError:
    import _sha256
    import _sha512
    SHA2 = {
        "sha224": _sha256.sha224, "sha256": _sha256.sha256,
        "sha384": _sha512.sha384, "sha512": _sha512.sha512,
    }
import hmac
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent.parent.parent
WORK = pathlib.Path(os.environ.get("LIBSYSTEM_WORK") or HERE / ".scratch/work").resolve()
PROCESSORS = {
    "x86_64": (["cc"], []),
    "arm64": (["aarch64-linux-gnu-gcc", "-static"], ["qemu-aarch64"]),
}
# Python's own, from HACL*. hashlib would take OpenSSL's too.
OTHER = {"sha1": _sha1.sha1, **SHA2}

# Reads lines of <mode: oneshot|stream> <digest> <bytes at once> <key hex or -> <data hex or ->
# and writes each MAC in hex.
PROGRAM = """
#include <corecrypto/cchmac.h>
#include <corecrypto/ccsha1.h>
#include <corecrypto/ccsha2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static size_t decode_hex(const char *hex, unsigned char *out)
{
	size_t size = 0;
	for (const char *digit = hex; digit[0] != '-' && digit[0] && digit[1]; digit += 2) {
		char two[3] = {digit[0], digit[1], 0};
		out[size++] = (unsigned char)strtoul(two, NULL, 16);
	}
	return size;
}

int main(void)
{
	static char line[4 << 20], mode[16], name[16], key_hex[4096], data_hex[4 << 20];
	static unsigned char key[2048], data[2 << 20];
	size_t at_once;

	// _NewHmacContext in CommonCrypto's lib/CommonHMAC.c places a pointer before ctx inside
	// CCHmacContext (384 bytes).
	if (sizeof(const struct ccdigest_info *) + cchmac_ctx_size(64, 128) >= 384)
		return 5;

	// Verify cchmac_ctx_size(state, block) covers state + block for hashes where state is large
	// relative to block (e.g. MD2: block 16, state ~150) as well as SHA-1/SHA-2 sizes.
	static const size_t size_cases[][2] = {
		{0, 0}, {16, 16}, {150, 16}, {112, 64}, {216, 128}, {512, 16},
	};
	for (size_t i = 0; i < sizeof(size_cases) / sizeof(size_cases[0]); i++) {
		size_t st = size_cases[i][0], blk = size_cases[i][1];
		if (cchmac_ctx_size(st, blk) < st + blk)
			return 7;
	}

	while (fgets(line, sizeof(line), stdin) != NULL) {
		if (sscanf(line, "%15s %15s %zu %4095s %s", mode, name, &at_once, key_hex, data_hex) != 5)
			return 2;
		const struct ccdigest_info *info =
			!strcmp(name, "sha1") ? ccsha1_di() : !strcmp(name, "sha224") ? ccsha224_di() :
			!strcmp(name, "sha256") ? ccsha256_di() : !strcmp(name, "sha384") ? ccsha384_di() :
			ccsha512_di();
		size_t key_len = decode_hex(key_hex, key);
		size_t data_len = decode_hex(data_hex, data);
		unsigned char mac[80];
		memset(mac, 0xEE, sizeof(mac));

		if (!strcmp(mode, "oneshot")) {
			cchmac(info, key_len, key_len ? key : NULL, data_len, data_len ? data : NULL, mac);
		} else {
			cchmac_ctx_decl(64, 128, hc_buf);
			// Guard bytes immediately after the declared HMAC context.
			unsigned char guarded[sizeof(hc_buf) + 16];
			memset(guarded, 0xEE, sizeof(guarded));
			cchmac_ctx_t hc = (cchmac_ctx_t)guarded;
			cchmac_init(info, hc, key_len, key_len ? key : NULL);
			for (size_t at = 0; at < data_len; at += at_once)
				cchmac_update(info, hc, data_len - at < at_once ? data_len - at : at_once, data + at);
			cchmac_update(info, hc, 0, NULL);
			cchmac_final(info, hc, mac);
			for (size_t at = 0; at < info->state_size + info->block_size; at++)
				if (guarded[at] != 0) return 4;
			for (size_t at = sizeof(hc_buf); at < sizeof(guarded); at++)
				if (guarded[at] != 0xEE) return 6;
		}

		for (size_t at = 0; at < info->output_size; at++)
			printf("%02x", mac[at]);
		for (size_t at = info->output_size; at < sizeof(mac); at++)
			if (mac[at] != 0xEE) return 3;
		printf("\\n");
	}
	return 0;
}
"""

# RFC 2202 section 3: HMAC-SHA-1 test cases.
RFC2202 = [
    (bytes([0x0b] * 20), b"Hi There", "b617318655057264e28bc0b6fb378c8ef146be00"),
    (b"Jefe", b"what do ya want for nothing?", "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"),
    (bytes([0xaa] * 20), bytes([0xdd] * 50), "125d7342b9ac11cd91a39af48aa17b4f63f175d3"),
    (bytes(range(0x01, 0x1a)), bytes([0xcd] * 50), "4c9007f4026250c6bc8414f9bf50c86c2d7235da"),
    (bytes([0x0c] * 20), b"Test With Truncation", "4c1a03424b55e07fe7f27be1d58bb9324a9a5a04"),
    (bytes([0xaa] * 80), b"Test Using Larger Than Block-Size Key - Hash Key First",
     "aa4ae5e15272d00e95705637ce8a3b55ed402112"),
    (bytes([0xaa] * 80),
     b"Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data",
     "e8e99d0f45237d786d6bbaa7965c7808bbff1a91"),
]

# RFC 4231 section 4: HMAC-SHA-224/256/384/512 test cases.
RFC4231_CASES = [
    (bytes([0x0b] * 20), b"Hi There"),
    (b"Jefe", b"what do ya want for nothing?"),
    (bytes([0xaa] * 20), bytes([0xdd] * 50)),
    (bytes(range(0x01, 0x1a)), bytes([0xcd] * 50)),
    (bytes([0x0c] * 20), b"Test With Truncation"),
    (bytes([0xaa] * 131), b"Test Using Larger Than Block-Size Key - Hash Key First"),
    (bytes([0xaa] * 131),
     b"This is a test using a larger than block-size key and a larger than block-size data. "
     b"The key needs to be hashed before being used by the HMAC algorithm."),
]
RFC4231 = {
    "sha224": [
        "896fb1128abbdf196832107cd49df33f47b4b1169912ba4f53684b22",
        "a30e01098bc6dbbf45690f3a7e9e6d0f8bbea2a39e6148008fd05e44",
        "7fb3cb3588c6c1f6ffa9694d7d6ad2649365b0c1f65d69d1ec8333ea",
        "6c11506874013cac6a2abc1bb382627cec6a90d86efc012de7afec5a",
        "0e2aea68a90c8d37c988bcdb9fca6fa8",
        "95e9a0db962095adaebe9b2d6f0dbce2d499f112f2d2b7273fa6870e",
        "3a854166ac5d9f023f54d517d0b39dbd946770db9c2b95c9f6f565d1",
    ],
    "sha256": [
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
        "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
        "a3b6167473100ee06e0c796c2955552b",
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
        "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
    ],
    "sha384": [
        "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6",
        "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649",
        "88062608d3e6ad8a0aa2ace014c8a86f0aa635d947ac9febe83ef4e55966144b2a5ab39dc13814b94e3ab6e101a34f27",
        "3e8a69b7783c25851933ab6290af6ca77a9981480850009cc5577c6e1f573b4e6801dd23c4a7d679ccf8a386c674cffb",
        "3abf34c3503b2a23a46efc619baef897",
        "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c60c2ef6ab4030fe8296248df163f44952",
        "6617178e941f020d351e2f254e8fd32c602420feb0b8fb9adccebb82461e99c5a678cc31e799176d3860e6110c46523e",
    ],
    "sha512": [
        "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
        "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
        "fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb",
        "b0ba465637458c6990e5a8c5f61d4af7e576d97ff94b872de76f8050361ee3dba91ca5c11aa25eb4d679275cc5788063a5f19741120c4f2de2adebeb10a298dd",
        "415fad6271580a531d4179bc891d87a6",
        "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
        "e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944b6022cac3c4982b10d5eeb55c3e4de15134676fb6de0446065c97440fa8c6a58",
    ],
}


class Hmac(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        source = pathlib.Path(folder.name) / "program.c"
        source.write_text(PROGRAM)
        openssl = WORK / "src/openssl"
        cls.programs = {}
        for name, (compiler, runner) in PROCESSORS.items():
            if not shutil.which(compiler[0]) or (runner and not shutil.which(runner[0])):
                continue
            program = pathlib.Path(folder.name) / name
            subprocess.run(
                [*compiler, "-std=gnu17", "-O2", "-Wall", "-Werror", "-o", str(program), str(source),
                 *(f"-I{path}" for path in (HERE / "include", HERE / "lib/openssl", openssl / "include")),
                 str(HERE / "lib/digest.c"), str(HERE / "lib/hmac.c"), str(HERE / "lib/clear.c"),
                 *(str(openssl / f"crypto/sha/{file}.c") for file in ("sha1dgst", "sha256", "sha512"))],
                check=True)
            cls.programs[name] = [*runner, str(program)]
        if not cls.programs:
            raise unittest.SkipTest("no compiler/runner available")

    def run_cases(self, processor, cases):
        text = "".join(
            f"{mode} {name} {at_once} {key.hex() or '-'} {data.hex() or '-'}\n"
            for mode, name, at_once, key, data in cases
        )
        done = subprocess.run(self.programs[processor], input=text, text=True, stdout=subprocess.PIPE)
        self.assertEqual(done.returncode, 0)
        return done.stdout.splitlines()

    def test_o_fr7_rfc2202_and_rfc4231(self):
        cases = []
        wanted = []
        for key, data, expected in RFC2202:
            cases.append(("oneshot", "sha1", 1 << 20, key, data))
            wanted.append(expected)
            cases.append(("stream", "sha1", 7, key, data))
            wanted.append(expected)
        for name, expected_list in RFC4231.items():
            for (key, data), expected in zip(RFC4231_CASES, expected_list):
                cases.append(("oneshot", name, 1 << 20, key, data))
                wanted.append(expected)
                cases.append(("stream", name, 13, key, data))
                wanted.append(expected)
        for processor in self.programs:
            with self.subTest(processor):
                got = self.run_cases(processor, cases)
                for index, (actual, expected) in enumerate(zip(got, wanted)):
                    self.assertTrue(actual.startswith(expected),
                                    f"case {index}: {actual} does not start with {expected}")

    def test_o_fr7_matches_python_hmac_across_key_and_chunk_sizes(self):
        data = bytes((11 * i + i // 256) % 256 for i in range(300))
        cases = []
        wanted = []
        for name, ctor in OTHER.items():
            block_size = ctor().block_size
            keys = [
                b"",
                b"\x42",
                bytes((i * 3) % 256 for i in range(block_size)),
                bytes((i * 5 + 1) % 256 for i in range(block_size + 1)),
            ]
            for key in keys:
                expected = hmac.new(key, data, ctor).hexdigest()
                cases.append(("oneshot", name, 1 << 20, key, data))
                wanted.append(expected)
                for chunk in (1, 7, block_size - 1, block_size, block_size + 1):
                    cases.append(("stream", name, chunk, key, data))
                    wanted.append(expected)
                empty_expected = hmac.new(key, b"", ctor).hexdigest()
                cases.append(("oneshot", name, 1 << 20, key, b""))
                wanted.append(empty_expected)
                cases.append(("stream", name, 1, key, b""))
                wanted.append(empty_expected)
        for processor in self.programs:
            with self.subTest(processor):
                self.assertEqual(self.run_cases(processor, cases), wanted)


if __name__ == "__main__":
    unittest.main()
