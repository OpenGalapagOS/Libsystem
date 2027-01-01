# SPDX-License-Identifier: Apache-2.0
"""Tests of CMAC (RFC 4493 / NIST SP 800-38B), AES Key Wrap (RFC 3394), and CCRegression."""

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

VECTOR_PROGRAM = r"""
#include <corecrypto/ccaes.h>
#include <corecrypto/cccmac.h>
#include <corecrypto/ccwrap.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static size_t decode_hex(const char *hex, unsigned char *out)
{
	size_t n = 0;
	if (hex[0] == '-') return 0;
	for (; hex[0] && hex[1]; hex += 2) {
		char two[3] = {hex[0], hex[1], 0};
		out[n++] = (unsigned char)strtoul(two, NULL, 16);
	}
	return n;
}

static int check_cmac(const char *k_hex, const char *m_hex, const char *exp_hex)
{
	unsigned char k[32], m[128], exp[16], mac[16];
	size_t klen = decode_hex(k_hex, k);
	size_t mlen = decode_hex(m_hex, m);
	decode_hex(exp_hex, exp);
	const struct ccmode_cbc *cbc = ccaes_cbc_encrypt_mode();

	if (cccmac_one_shot_generate(cbc, klen, k, mlen, m, 16, mac) != CCERR_OK) return 1;
	if (memcmp(mac, exp, 16) != 0) return 2;

	// Streaming check (chunk size 7).
	unsigned char ctx_buf[cccmac_ctx_size(cbc)] __attribute__((aligned(8)));
	cccmac_ctx_t ctx = (cccmac_ctx_t)ctx_buf;
	if (cccmac_init(cbc, ctx, klen, k) != CCERR_OK) return 3;
	for (size_t at = 0; at < mlen; at += 7) {
		size_t take = mlen - at < 7 ? mlen - at : 7;
		if (cccmac_update(ctx, take, m + at) != CCERR_OK) return 4;
	}
	if (cccmac_final_generate(ctx, 16, mac) != CCERR_OK) return 5;
	if (memcmp(mac, exp, 16) != 0) return 6;
	return 0;
}

static int check_wrap(const char *kek_hex, const char *raw_hex, const char *exp_hex)
{
	unsigned char kek[32], raw[64], exp[72], wrapped[72], unwrapped[64];
	unsigned char iv[8] = {0xa6,0xa6,0xa6,0xa6,0xa6,0xa6,0xa6,0xa6};
	size_t keklen = decode_hex(kek_hex, kek);
	size_t rawlen = decode_hex(raw_hex, raw);
	size_t explen = decode_hex(exp_hex, exp);

	const struct ccmode_ecb *enc = ccaes_ecb_encrypt_mode();
	const struct ccmode_ecb *dec = ccaes_ecb_decrypt_mode();
	ccecb_ctx_decl(enc->size, ectx);
	ccecb_ctx_decl(dec->size, dctx);
	if (enc->init(enc, ectx, keklen, kek) != CCERR_OK) return 1;
	if (dec->init(dec, dctx, keklen, kek) != CCERR_OK) return 2;

	size_t wlen = sizeof(wrapped);
	if (ccwrap_auth_encrypt_withiv(enc, ectx, rawlen, raw, &wlen, wrapped, iv) != CCERR_OK) return 3;
	if (wlen != explen || memcmp(wrapped, exp, explen) != 0) return 4;

	size_t ulen = sizeof(unwrapped);
	if (ccwrap_auth_decrypt_withiv(dec, dctx, wlen, wrapped, &ulen, unwrapped, iv) != CCERR_OK) return 5;
	if (ulen != rawlen || memcmp(unwrapped, raw, rawlen) != 0) return 6;

	// Flipping one bit must return CCMODE_INTEGRITY_FAILURE.
	wrapped[0] ^= 0x01;
	ulen = sizeof(unwrapped);
	if (ccwrap_auth_decrypt_withiv(dec, dctx, wlen, wrapped, &ulen, unwrapped, iv) != CCMODE_INTEGRITY_FAILURE)
		return 7;
	return 0;
}

int main(void)
{
	// RFC 4493 section 4: AES-128 CMAC vectors (0, 16, 40, 64 bytes).
	const char *k128 = "2b7e151628aed2a6abf7158809cf4f3c";
	const char *msg64 =
		"6bc1bee22e409f96e93d7e117393172a"
		"ae2d8a571e03ac9c9eb76fac45af8e51"
		"30c81c46a35ce411e5fbc1191a0a52ef"
		"f69f2445df4f9b17ad2b417be66c3710";
	char msg16[33], msg40[81];
	memcpy(msg16, msg64, 32); msg16[32] = 0;
	memcpy(msg40, msg64, 80); msg40[80] = 0;

	if (check_cmac(k128, "-", "bb1d6929e95937287fa37d129b756746")) return 10;
	if (check_cmac(k128, msg16, "070a16b46b4d4144f79bdd9dd04a287c")) return 11;
	if (check_cmac(k128, msg40, "dfa66747de9ae63030ca32611497c827")) return 12;
	if (check_cmac(k128, msg64, "51f0bebf7e3b9d92fc49741779363cfe")) return 13;

	// RFC 3394 section 4.1: 128-bit KEK, 128-bit key data.
	if (check_wrap(
		"000102030405060708090a0b0c0d0e0f",
		"00112233445566778899aabbccddeeff",
		"1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5")) return 20;

	// RFC 3394 section 4.6: 256-bit KEK, 256-bit key data.
	if (check_wrap(
		"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
		"00112233445566778899aabbccddeeff000102030405060708090a0b0c0d0e0f",
		"28c9f404c4b810f4cbccb35cfb87f8263f5786e2d80ed326cbc7f0e71a99f43bfb988b9b7a02dd21")) return 21;

	return 0;
}
"""


class CmacWrap(unittest.TestCase):
    def test_o_fr7_rfc4493_and_rfc3394_vectors(self):
        with tempfile.TemporaryDirectory() as d:
            folder = pathlib.Path(d)
            src = folder / "vec.c"
            src.write_text(VECTOR_PROGRAM)
            c_srcs = [
                HERE / "lib/cmac.c",
                HERE / "lib/wrap.c",
                HERE / "lib/ciphers.c",
                HERE / "lib/clear.c",
                OPENSSL / "crypto/aes/aes_core.c",
                OPENSSL / "crypto/des/set_key.c",
                OPENSSL / "crypto/des/ecb3_enc.c",
                OPENSSL / "crypto/des/des_enc.c",
                OPENSSL / "crypto/des/cbc_cksm.c",
                OPENSSL / "crypto/cast/c_skey.c",
                OPENSSL / "crypto/cast/c_ecb.c",
                OPENSSL / "crypto/cast/c_enc.c",
                OPENSSL / "crypto/rc2/rc2_skey.c",
                OPENSSL / "crypto/rc2/rc2_ecb.c",
                OPENSSL / "crypto/rc2/rc2_cbc.c",
                OPENSSL / "crypto/bf/bf_skey.c",
                OPENSSL / "crypto/bf/bf_ecb.c",
                OPENSSL / "crypto/bf/bf_enc.c",
                OPENSSL / "crypto/rc4/rc4_skey.c",
                OPENSSL / "crypto/rc4/rc4_enc.c",
            ]
            incs = [
                HERE / "include",
                HERE / "lib/openssl",
                OPENSSL / "include",
                OPENSSL / "crypto/aes",
                OPENSSL / "crypto/des",
                OPENSSL / "crypto/cast",
                OPENSSL / "crypto/rc2",
                OPENSSL / "crypto/rc4",
                OPENSSL / "crypto/bf",
            ]
            for name, (compiler, runner) in PROCESSORS.items():
                if not all(shutil.which(t[0]) for t in (compiler, runner) if t):
                    continue
                with self.subTest(name):
                    exe = folder / name
                    subprocess.run(
                        [*compiler, "-std=gnu17", "-O2", "-Wall", "-o", str(exe), str(src),
                         *(f"-I{p}" for p in incs), *(str(s) for s in c_srcs)],
                        check=True)
                    done = subprocess.run([*runner, str(exe)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    self.assertEqual(done.returncode, 0, done.stderr.decode(errors="replace"))


if __name__ == "__main__":
    unittest.main()
