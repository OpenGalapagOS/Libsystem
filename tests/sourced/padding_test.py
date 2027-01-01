# SPDX-License-Identifier: Apache-2.0
"""Tests of PKCS#7 and CBC-CTS3 padding (lib/padding.c over lib/ciphers.c)."""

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

PROGRAM = r"""
#include <corecrypto/ccaes.h>
#include <corecrypto/ccpad.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int test_pkcs7(void)
{
	const unsigned char key[16] = {
		0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
		0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c
	};
	const unsigned char iv0[16] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};
	const struct ccmode_cbc *enc = ccaes_cbc_encrypt_mode();
	const struct ccmode_cbc *dec = ccaes_cbc_decrypt_mode();
	const struct ccmode_ecb *e_enc = ccaes_ecb_encrypt_mode();
	const struct ccmode_ecb *e_dec = ccaes_ecb_decrypt_mode();
	cccbc_ctx ectx[cc_ctx_n(cccbc_ctx, enc->size)];
	cccbc_ctx dctx[cc_ctx_n(cccbc_ctx, dec->size)];
	ccecb_ctx eectx[cc_ctx_n(ccecb_ctx, e_enc->size)];
	ccecb_ctx dectx[cc_ctx_n(ccecb_ctx, e_dec->size)];
	enc->init(enc, ectx, 16, key);
	dec->init(dec, dctx, 16, key);
	e_enc->init(e_enc, eectx, 16, key);
	e_dec->init(e_dec, dectx, 16, key);

	unsigned char pt[64], ct[80], out[80];
	for (size_t i = 0; i < sizeof(pt); i++) pt[i] = (unsigned char)(i * 7 + 3);

	for (size_t len = 0; len <= 40; len++) {
		unsigned char iv[16];
		size_t ct_len = ((len / 16) + 1) * 16;

		memcpy(iv, iv0, 16);
		ccpad_pkcs7_encrypt(enc, ectx, (cccbc_iv *)iv, len, pt, ct);
		memcpy(iv, iv0, 16);
		size_t got = ccpad_pkcs7_decrypt(dec, dctx, (cccbc_iv *)iv, ct_len, ct, out);
		if (got != len) return 10;
		if (len > 0 && memcmp(out, pt, len) != 0) return 11;

		// ECB PKCS7 round-trip
		ccpad_pkcs7_ecb_encrypt(e_enc, eectx, len, pt, ct);
		got = ccpad_pkcs7_ecb_decrypt(e_dec, dectx, ct_len, ct, out);
		if (got != len) return 12;
		if (len > 0 && memcmp(out, pt, len) != 0) return 13;
	}

	// Corrupted PKCS7 cases must return SIZE_MAX without OOB read.
	unsigned char bad_plain[16];
	unsigned char bad_ct[16];
	unsigned char bad_cases[][16] = {
		{0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0},       // pad = 0
		{0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,17},      // pad = bs + 1
		{0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,255},     // pad = 255
		{0,0,0,0,0,0,0,0,0,0,0,0,0,0,2,3},       // mismatch inside pad
		{0,0,0,0,0,0,0,0,0,0,0,0,0,4,4,4},       // short pad
	};
	for (size_t i = 0; i < sizeof(bad_cases) / sizeof(bad_cases[0]); i++) {
		unsigned char iv[16];
		memcpy(iv, iv0, 16);
		enc->cbc(ectx, (cccbc_iv *)iv, 1, bad_cases[i], bad_ct);
		memcpy(iv, iv0, 16);
		if (ccpad_pkcs7_decrypt(dec, dctx, (cccbc_iv *)iv, 16, bad_ct, bad_plain) != SIZE_MAX)
			return 20 + (int)i;
		e_enc->ecb(eectx, 1, bad_cases[i], bad_ct);
		if (ccpad_pkcs7_ecb_decrypt(e_dec, dectx, 16, bad_ct, bad_plain) != SIZE_MAX)
			return 30 + (int)i;
	}
	unsigned char iv[16];
	memcpy(iv, iv0, 16);
	if (ccpad_pkcs7_decrypt(dec, dctx, (cccbc_iv *)iv, 0, bad_ct, bad_plain) != SIZE_MAX) return 40;
	if (ccpad_pkcs7_decrypt(dec, dctx, (cccbc_iv *)iv, 15, bad_ct, bad_plain) != SIZE_MAX) return 41;
	return 0;
}

static int test_cts3(void)
{
	const unsigned char key[16] = {
		0x63, 0x68, 0x69, 0x63, 0x6b, 0x65, 0x6e, 0x20,
		0x74, 0x65, 0x72, 0x69, 0x79, 0x61, 0x6b, 0x69
	};
	const struct ccmode_cbc *enc = ccaes_cbc_encrypt_mode();
	const struct ccmode_cbc *dec = ccaes_cbc_decrypt_mode();
	cccbc_ctx ectx[cc_ctx_n(cccbc_ctx, enc->size)];
	cccbc_ctx dctx[cc_ctx_n(cccbc_ctx, dec->size)];
	enc->init(enc, ectx, 16, key);
	dec->init(dec, dctx, 16, key);

	unsigned char pt[64], ct[64], out[64], inplace[64];
	for (size_t i = 0; i < sizeof(pt); i++) pt[i] = (unsigned char)(i * 11 + 5);

	size_t lens[] = {16, 17, 25, 31, 32, 33, 47, 48, 49, 64};
	for (size_t k = 0; k < sizeof(lens)/sizeof(lens[0]); k++) {
		size_t len = lens[k];
		unsigned char iv[16];
		memset(iv, 0, 16);
		ccpad_cts3_encrypt(enc, ectx, (cccbc_iv *)iv, len, pt, ct);

		memset(iv, 0, 16);
		ccpad_cts3_decrypt(dec, dctx, (cccbc_iv *)iv, len, ct, out);
		if (memcmp(out, pt, len) != 0) return 50 + (int)k;

		// In-place round-trip.
		memcpy(inplace, pt, len);
		memset(iv, 0, 16);
		ccpad_cts3_encrypt(enc, ectx, (cccbc_iv *)iv, len, inplace, inplace);
		if (memcmp(inplace, ct, len) != 0) return 70 + (int)k;
		memset(iv, 0, 16);
		ccpad_cts3_decrypt(dec, dctx, (cccbc_iv *)iv, len, inplace, inplace);
		if (memcmp(inplace, pt, len) != 0) return 90 + (int)k;
	}
	return 0;
}

int main(void)
{
	int rc = test_pkcs7();
	if (rc) return rc;
	rc = test_cts3();
	if (rc) return rc;
	return 0;
}
"""


class Padding(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        source = pathlib.Path(folder.name) / "program.c"
        source.write_text(PROGRAM)
        openssl = WORK / "src/openssl"
        c_srcs = [
            HERE / "lib/ciphers.c",
            HERE / "lib/padding.c",
            openssl / "crypto/aes/aes_core.c",
            openssl / "crypto/des/set_key.c",
            openssl / "crypto/des/ecb_enc.c",
            openssl / "crypto/des/ecb3_enc.c",
            openssl / "crypto/des/des_enc.c",
            openssl / "crypto/des/cbc_cksm.c",
            openssl / "crypto/cast/c_skey.c",
            openssl / "crypto/cast/c_ecb.c",
            openssl / "crypto/cast/c_enc.c",
            openssl / "crypto/rc2/rc2_skey.c",
            openssl / "crypto/rc2/rc2_ecb.c",
            openssl / "crypto/rc2/rc2_cbc.c",
            openssl / "crypto/bf/bf_skey.c",
            openssl / "crypto/bf/bf_ecb.c",
            openssl / "crypto/bf/bf_enc.c",
            openssl / "crypto/rc4/rc4_skey.c",
            openssl / "crypto/rc4/rc4_enc.c",
        ]
        inc_dirs = [
            HERE / "include",
            HERE / "lib/openssl",
            openssl / "include",
            openssl / "crypto/aes",
            openssl / "crypto/des",
            openssl / "crypto/cast",
            openssl / "crypto/rc2",
            openssl / "crypto/rc4",
            openssl / "crypto/bf",
        ]
        cls.programs = {}
        for name, (compiler, runner) in PROCESSORS.items():
            if not shutil.which(compiler[0]) or (runner and not shutil.which(runner[0])):
                continue
            program = pathlib.Path(folder.name) / name
            subprocess.run(
                [*compiler, "-std=gnu17", "-O2", "-Wall", "-o", str(program), str(source),
                 *(f"-I{p}" for p in inc_dirs), *(str(s) for s in c_srcs)],
                check=True)
            cls.programs[name] = [*runner, str(program)]
        if not cls.programs:
            raise unittest.SkipTest("no compiler/runner available")

    def test_o_fr7_pkcs7_and_cts3(self):
        for processor, cmd in self.programs.items():
            with self.subTest(processor):
                done = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                self.assertEqual(done.returncode, 0, done.stderr.decode(errors="replace"))


if __name__ == "__main__":
    unittest.main()
