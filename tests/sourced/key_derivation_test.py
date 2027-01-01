# SPDX-License-Identifier: Apache-2.0
"""Tests of key derivation (lib/key_derivation.c over lib/hmac.c and lib/digest.c)."""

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
import hashlib
import hmac
import os
import pathlib
import shutil
import struct
import subprocess
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent.parent.parent
WORK = pathlib.Path(os.environ.get("LIBSYSTEM_WORK") or HERE / ".scratch/work").resolve()
PROCESSORS = {
    "x86_64": (["cc"], []),
    "arm64": (["aarch64-linux-gnu-gcc", "-static"], ["qemu-aarch64"]),
}
OTHER = {"sha1": _sha1.sha1, **SHA2}

PROGRAM = """
#include <corecrypto/ccansikdf.h>
#include <corecrypto/cchkdf.h>
#include <corecrypto/ccnistkdf.h>
#include <corecrypto/ccpbkdf2.h>
#include <corecrypto/ccsha1.h>
#include <corecrypto/ccsha2.h>
#include <stdint.h>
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

static const struct ccdigest_info *pick_digest(const char *name)
{
	if (!strcmp(name, "sha1")) return ccsha1_di();
	if (!strcmp(name, "sha224")) return ccsha224_di();
	if (!strcmp(name, "sha256")) return ccsha256_di();
	if (!strcmp(name, "sha384")) return ccsha384_di();
	return ccsha512_di();
}

static int check_invalid_lengths(void)
{
	const struct ccdigest_info *sha256 = ccsha256_di();
	const unsigned char key[32] = {1};
	unsigned char out[64];

	if (ccpbkdf2_hmac(sha256, 1, key, 1, key, 0, 32, out) == 0) return 10;
	if (ccpbkdf2_hmac(sha256, 1, key, 1, key, 1, 0, out) == 0) return 11;
	if (ccpbkdf2_hmac(sha256, 1, NULL, 1, key, 1, 32, out) == 0) return 12;
	if (ccpbkdf2_hmac(NULL, 1, key, 1, key, 1, 32, out) == 0) return 13;

	if (cchkdf_expand(sha256, 31, key, 0, NULL, 32, out) == 0) return 20;
	if (cchkdf_expand(sha256, 32, key, 0, NULL, 0, out) == 0) return 21;
	if (cchkdf_expand(sha256, 32, key, 0, NULL, 255 * 32 + 1, out) == 0) return 22;
	if (cchkdf(sha256, 1, key, 0, NULL, 0, NULL, 0, out) == 0) return 23;
	if (cchkdf(sha256, 1, key, 0, NULL, 0, NULL, 255 * 32 + 1, out) == 0) return 24;
	if (cchkdf_extract(sha256, 1, NULL, 1, key, out) == 0) return 25;

	if (ccnistkdf_ctr_hmac(sha256, 0, key, 0, NULL, 0, NULL, 32, out) == 0) return 30;
	if (ccnistkdf_ctr_hmac(sha256, 1, key, 0, NULL, 0, NULL, 0, out) == 0) return 31;
	if (ccnistkdf_ctr_hmac(sha256, 1, key, 0, NULL, 0, NULL, (size_t)UINT32_MAX / 8 + 1, out) == 0) return 32;
	if (ccnistkdf_ctr_hmac_fixed(sha256, 0, key, 0, NULL, 32, out) == 0) return 33;
	if (ccnistkdf_ctr_hmac_fixed(sha256, 1, key, 0, NULL, 0, out) == 0) return 34;

	if (ccansikdf_x963(sha256, 0, key, 0, NULL, 32, out) == 0) return 40;
	if (ccansikdf_x963(sha256, 1, key, 0, NULL, 0, out) == 0) return 41;
	if (ccansikdf_x963(sha256, 1, key, 1, NULL, 32, out) == 0) return 42;
	return 0;
}

int main(void)
{
	int err = check_invalid_lengths();
	if (err) return err;

	static char line[65536], kind[24], digest[16], a_hex[16384], b_hex[16384], c_hex[16384];
	static unsigned char a[8192], b[8192], c[8192], out[1024];
	size_t param, dk_len;

	while (fgets(line, sizeof(line), stdin) != NULL) {
		if (sscanf(line, "%23s %15s %zu %zu %16383s %16383s %16383s",
				kind, digest, &param, &dk_len, a_hex, b_hex, c_hex) != 7)
			return 2;
		const struct ccdigest_info *di = pick_digest(digest);
		size_t a_len = decode_hex(a_hex, a);
		size_t b_len = decode_hex(b_hex, b);
		size_t c_len = decode_hex(c_hex, c);
		if (dk_len + 16 > sizeof(out)) return 3;
		memset(out, 0xEE, sizeof(out));

		int rc = -1;
		if (!strcmp(kind, "pbkdf2")) {
			rc = ccpbkdf2_hmac(di, a_len, a_len ? a : NULL, b_len, b_len ? b : NULL,
				param, dk_len, out);
		} else if (!strcmp(kind, "hkdf")) {
			rc = cchkdf(di, a_len, a_len ? a : NULL, b_len, b_len ? b : NULL,
				c_len, c_len ? c : NULL, dk_len, out);
		} else if (!strcmp(kind, "hkdf_extract")) {
			rc = cchkdf_extract(di, b_len, b_len ? b : NULL, a_len, a_len ? a : NULL, out);
		} else if (!strcmp(kind, "hkdf_expand")) {
			rc = cchkdf_expand(di, a_len, a_len ? a : NULL, c_len, c_len ? c : NULL, dk_len, out);
		} else if (!strcmp(kind, "nist_ctr")) {
			rc = ccnistkdf_ctr_hmac(di, a_len, a, b_len, b_len ? b : NULL,
				c_len, c_len ? c : NULL, dk_len, out);
		} else if (!strcmp(kind, "nist_ctr_fixed")) {
			rc = ccnistkdf_ctr_hmac_fixed(di, a_len, a, b_len, b_len ? b : NULL, dk_len, out);
		} else if (!strcmp(kind, "x963")) {
			rc = ccansikdf_x963(di, a_len, a, b_len, b_len ? b : NULL, dk_len, out);
		}
		if (rc != 0) return 4;

		for (size_t i = 0; i < dk_len; i++) printf("%02x", out[i]);
		for (size_t i = dk_len; i < sizeof(out); i++)
			if (out[i] != 0xEE) return 5;
		printf("\\n");
	}
	return 0;
}
"""

# RFC 6070 section 2: PBKDF2-HMAC-SHA1 test vectors (case 5 with 16,777,216 iterations omitted).
RFC6070 = [
    (b"password", b"salt", 1, 20, "0c60c80f961f0e71f3a9b524af6012062fe037a6"),
    (b"password", b"salt", 2, 20, "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"),
    (b"password", b"salt", 4096, 20, "4b007901b765489abead49d926f721d065a429c1"),
    (b"passwordPASSWORDpassword", b"saltSALTsaltSALTsaltSALTsaltSALTsalt", 4096, 25,
     "3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038"),
    (b"pass\x00word", b"sa\x00lt", 4096, 16, "56fa6aa75548099dcc37d7f03425e0c3"),
]

# RFC 5869 Appendix A.1 - A.7: HKDF test vectors.
RFC5869 = [
    # A.1 SHA-256 basic
    ("sha256", bytes([0x0b] * 22), bytes(range(0x00, 0x0d)), bytes(range(0xf0, 0xfa)), 42,
     "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
     "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"),
    # A.2 SHA-256 longer inputs/outputs
    ("sha256", bytes(range(0x00, 0x50)), bytes(range(0x60, 0xb0)), bytes(range(0xb0, 0x100)), 82,
     "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
     "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
     "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71"
     "cc30c58179ec3e87c14c01d5c1f3434f1d87"),
    # A.3 SHA-256 zero-length salt/info
    ("sha256", bytes([0x0b] * 22), b"", b"", 42,
     "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
     "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"),
    # A.4 SHA-1 basic
    ("sha1", bytes([0x0b] * 11), bytes(range(0x00, 0x0d)), bytes(range(0xf0, 0xfa)), 42,
     "9b6c18c432a7bf8f0e71c8eb88f4b30baa2ba243",
     "085a01ea1b10f36933068b56efa5ad81a4f14b822f5b091568a9cdd4f155fda2c22e422478d305f3f896"),
    # A.5 SHA-1 longer inputs/outputs
    ("sha1", bytes(range(0x00, 0x50)), bytes(range(0x60, 0xb0)), bytes(range(0xb0, 0x100)), 82,
     "8adae09a2a307059478d309b26c4115a224cfaf6",
     "0bd770a74d1160f7c9f12cd5912a06ebff6adcae899d92191fe4305673ba2ffe"
     "8fa3f1a4e5ad79f3f334b3b202b2173c486ea37ce3d397ed034c7f9dfeb15c5e"
     "927336d0441f4c4300e2cff0d0900b52d3b4"),
    # A.6 SHA-1 zero-length salt/info
    ("sha1", bytes([0x0b] * 22), b"", b"", 42,
     "da8c8a73c7fa77288ec6f5e7c297786aa0d32d01",
     "0ac1af7002b3d761d1e55298da9d0506b9ae52057220a306e07b6b87e8df21d0ea00033de03984d34918"),
    # A.7 SHA-1 salt not provided (equivalent to zero-length salt)
    ("sha1", bytes([0x0c] * 22), b"", b"", 42,
     "2adccada18779e7c2077ad2eb19d3f3e731385dd",
     "2c91117204d745f3500d636a62f64f0ab3bae548aa53d423b0d1f27ebba6f5e5673a081d70cce7acfc48"),
]


def py_nist_ctr_hmac(ctor, kdk, label, context, dk_len):
    out = bytearray()
    len_be = struct.pack(">I", dk_len * 8)
    counter = 1
    while len(out) < dk_len:
        msg = struct.pack(">I", counter) + label + b"\x00" + context + len_be
        out.extend(hmac.new(kdk, msg, ctor).digest())
        counter += 1
    return bytes(out[:dk_len]).hex()


def py_nist_ctr_hmac_fixed(ctor, kdk, fixed, dk_len):
    out = bytearray()
    counter = 1
    while len(out) < dk_len:
        msg = struct.pack(">I", counter) + fixed
        out.extend(hmac.new(kdk, msg, ctor).digest())
        counter += 1
    return bytes(out[:dk_len]).hex()


def py_ansikdf_x963(ctor, z, sharedinfo, keydata_len):
    out = bytearray()
    counter = 1
    while len(out) < keydata_len:
        out.extend(ctor(z + struct.pack(">I", counter) + sharedinfo).digest())
        counter += 1
    return bytes(out[:keydata_len]).hex()


class KeyDerivation(unittest.TestCase):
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
                 str(HERE / "lib/key_derivation.c"),
                 *(str(openssl / f"crypto/sha/{file}.c") for file in ("sha1dgst", "sha256", "sha512"))],
                check=True)
            cls.programs[name] = [*runner, str(program)]
        if not cls.programs:
            raise unittest.SkipTest("no compiler/runner available")

    def run_cases(self, processor, cases):
        text = "".join(
            f"{kind} {digest} {param} {dk_len} {a.hex() or '-'} {b.hex() or '-'} {c.hex() or '-'}\n"
            for kind, digest, param, dk_len, a, b, c in cases
        )
        done = subprocess.run(self.programs[processor], input=text, text=True, stdout=subprocess.PIPE)
        self.assertEqual(done.returncode, 0)
        return done.stdout.splitlines()

    def test_o_fr7_rfc6070_pbkdf2(self):
        cases = [("pbkdf2", "sha1", rounds, dk_len, pw, salt, b"")
                 for pw, salt, rounds, dk_len, _ in RFC6070]
        wanted = [expected for *_, expected in RFC6070]
        for processor in self.programs:
            with self.subTest(processor):
                self.assertEqual(self.run_cases(processor, cases), wanted)

    def test_o_fr7_pbkdf2_long_password_matches_hashlib(self):
        cases = []
        wanted = []
        salt = b"long-password-salt"
        for digest, ctor in OTHER.items():
            block_size = ctor().block_size
            for pw_len in (block_size + 1, block_size + 37):
                pw = bytes((i * 7 + 3) % 256 for i in range(pw_len))
                for rounds, dk_len in ((1, 32), (17, ctor().digest_size + 13)):
                    cases.append(("pbkdf2", digest, rounds, dk_len, pw, salt, b""))
                    wanted.append(hashlib.pbkdf2_hmac(digest, pw, salt, rounds, dk_len).hex())
        for processor in self.programs:
            with self.subTest(processor):
                self.assertEqual(self.run_cases(processor, cases), wanted)

    def test_o_fr7_rfc5869_hkdf(self):
        cases = []
        wanted = []
        for digest, ikm, salt, info, length, prk_hex, okm_hex in RFC5869:
            prk = bytes.fromhex(prk_hex)
            cases.append(("hkdf_extract", digest, 0, len(prk), ikm, salt, b""))
            wanted.append(prk_hex)
            cases.append(("hkdf_expand", digest, 0, length, prk, b"", info))
            wanted.append(okm_hex)
            cases.append(("hkdf", digest, 0, length, ikm, salt, info))
            wanted.append(okm_hex)
        for processor in self.programs:
            with self.subTest(processor):
                self.assertEqual(self.run_cases(processor, cases), wanted)

    def test_o_fr7_nist_sp800_108_ctr_hmac_and_ansi_x963_against_python_formulas(self):
        # Independent Python reference implementations of the formulas in NIST SP 800-108
        # section 5.1 (r=32 counter) and ANSI X9.63-2001 section 5.6.3 / SEC 1 v2.0 section 3.6.1.
        cases = []
        wanted = []
        for digest, ctor in OTHER.items():
            kdk = bytes(range(1, 25))
            label = b"example label"
            context = b"example context"
            fixed = label + b"\x00" + context + struct.pack(">I", 48 * 8)
            for dk_len in (1, 16, 48, 80):
                cases.append(("nist_ctr", digest, 0, dk_len, kdk, label, context))
                wanted.append(py_nist_ctr_hmac(ctor, kdk, label, context, dk_len))
                cases.append(("nist_ctr_fixed", digest, 0, dk_len, kdk, fixed, b""))
                wanted.append(py_nist_ctr_hmac_fixed(ctor, kdk, fixed, dk_len))
                cases.append(("x963", digest, 0, dk_len, kdk, context, b""))
                wanted.append(py_ansikdf_x963(ctor, kdk, context, dk_len))
            # Empty label/context/sharedinfo cases.
            cases.append(("nist_ctr", digest, 0, 32, kdk, b"", b""))
            wanted.append(py_nist_ctr_hmac(ctor, kdk, b"", b"", 32))
            cases.append(("x963", digest, 0, 32, kdk, b"", b""))
            wanted.append(py_ansikdf_x963(ctor, kdk, b"", 32))
        for processor in self.programs:
            with self.subTest(processor):
                self.assertEqual(self.run_cases(processor, cases), wanted)


if __name__ == "__main__":
    unittest.main()
