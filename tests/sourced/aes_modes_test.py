# SPDX-License-Identifier: Apache-2.0
"""Tests of AES-XTS, AES-GCM, and AES-CCM (lib/aes_modes.c) and CommonCrypto bridge syntax check."""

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

static int test_xts(void)
{
	// IEEE 1619 XTS-AES-128 Test Vector 1 (all-zero keys, tweak = 0, 32-byte zero plaintext).
	unsigned char k1[16] = {0}, k2[16] = {0}, iv[16] = {0};
	unsigned char pt[32] = {0}, ct[32] = {0}, out[32] = {0};
	const char *exp_hex = "917cf69ebd68b2ec9b9fe9a3eadda692cd43d2f59598ed858c02c2652fbf922e";
	unsigned char exp[32];
	decode_hex(exp_hex, exp);

	const struct ccmode_xts *enc = ccaes_xts_encrypt_mode();
	const struct ccmode_xts *dec = ccaes_xts_decrypt_mode();
	ccxts_ctx ectx[cc_ctx_n(ccxts_ctx, enc->size)];
	ccxts_ctx dctx[cc_ctx_n(ccxts_ctx, dec->size)];
	ccxts_tweak_decl(ccxts_context_size(enc), tweak);

	if (enc->init(enc, ectx, 16, k1, k2) != CCERR_OK) return 10;
	if (dec->init(dec, dctx, 16, k1, k2) != CCERR_OK) return 11;
	enc->set_tweak(ectx, tweak, iv);
	ccpad_xts_encrypt(enc, ectx, tweak, 32, pt, ct);
	if (memcmp(ct, exp, 32) != 0) return 12;
	dec->set_tweak(dctx, tweak, iv);
	ccpad_xts_decrypt(dec, dctx, tweak, 32, ct, out);
	if (memcmp(out, pt, 32) != 0) return 13;

	// Partial-block ciphertext stealing round-trips.
	unsigned char pbuf[64], cbuf[64], dbuf[64];
	for (size_t i = 0; i < sizeof(pbuf); i++) pbuf[i] = (unsigned char)(i * 13 + 1);
	size_t lens[] = {16, 17, 23, 31, 32, 33, 47, 50};
	for (size_t i = 0; i < sizeof(lens)/sizeof(lens[0]); i++) {
		size_t n = lens[i];
		enc->set_tweak(ectx, tweak, iv);
		ccpad_xts_encrypt(enc, ectx, tweak, n, pbuf, cbuf);
		dec->set_tweak(dctx, tweak, iv);
		ccpad_xts_decrypt(dec, dctx, tweak, n, cbuf, dbuf);
		if (memcmp(dbuf, pbuf, n) != 0) return 20 + (int)i;
	}
	return 0;
}

static int test_gcm_case(const char *k_hex, const char *iv_hex, const char *aad_hex,
	const char *pt_hex, const char *ct_hex, const char *tag_hex)
{
	unsigned char key[32], iv[64], aad[64], pt[128], exp_ct[128], exp_tag[16];
	unsigned char ct[128], dec_pt[128], tag[16];
	size_t klen = decode_hex(k_hex, key);
	size_t ivlen = decode_hex(iv_hex, iv);
	size_t aadlen = decode_hex(aad_hex, aad);
	size_t ptlen = decode_hex(pt_hex, pt);
	size_t ctlen = decode_hex(ct_hex, exp_ct);
	size_t taglen = decode_hex(tag_hex, exp_tag);
	if (ptlen != ctlen) return 1;

	int rc = ccgcm_one_shot(ccaes_gcm_encrypt_mode(), klen, key, ivlen, iv,
		aadlen, aad, ptlen, pt, ct, taglen, tag);
	if (rc != CCERR_OK) return 2;
	if (ptlen > 0 && memcmp(ct, exp_ct, ptlen) != 0) return 3;
	if (memcmp(tag, exp_tag, taglen) != 0) return 4;

	rc = ccgcm_one_shot(ccaes_gcm_decrypt_mode(), klen, key, ivlen, iv,
		aadlen, aad, ctlen, ct, dec_pt, taglen, tag);
	if (rc != CCERR_OK) return 5;
	if (ptlen > 0 && memcmp(dec_pt, pt, ptlen) != 0) return 6;

	// Flipping one tag bit must fail with CCMODE_INTEGRITY_FAILURE.
	tag[0] ^= 0x01;
	rc = ccgcm_one_shot(ccaes_gcm_decrypt_mode(), klen, key, ivlen, iv,
		aadlen, aad, ctlen, ct, dec_pt, taglen, tag);
	if (rc != CCMODE_INTEGRITY_FAILURE) return 7;
	return 0;
}

static int test_ccm_case(const char *k_hex, const char *n_hex, const char *aad_hex,
	const char *pt_hex, const char *ct_hex, const char *tag_hex)
{
	unsigned char key[32], nonce[16], aad[64], pt[64], exp_ct[64], exp_tag[16];
	unsigned char ct[64], dec_pt[64], tag[16], dtag[16];
	size_t klen = decode_hex(k_hex, key);
	size_t nlen = decode_hex(n_hex, nonce);
	size_t aadlen = decode_hex(aad_hex, aad);
	size_t ptlen = decode_hex(pt_hex, pt);
	decode_hex(ct_hex, exp_ct);
	size_t taglen = decode_hex(tag_hex, exp_tag);

	const struct ccmode_ccm *enc = ccaes_ccm_encrypt_mode();
	const struct ccmode_ccm *dec = ccaes_ccm_decrypt_mode();
	ccccm_ctx ectx[cc_ctx_n(ccccm_ctx, enc->size)];
	ccccm_ctx dctx[cc_ctx_n(ccccm_ctx, dec->size)];
	struct _ccmode_ccm_nonce enonce, dnonce;

	if (enc->init(enc, ectx, klen, key) != CCERR_OK) return 1;
	if (ccccm_set_iv(enc, ectx, (ccccm_nonce *)&enonce, nlen, nonce, taglen, aadlen, ptlen) != CCERR_OK) return 2;
	if (ccccm_cbcmac(enc, ectx, (ccccm_nonce *)&enonce, aadlen, aad) != CCERR_OK) return 3;
	if (enc->ccm(ectx, (ccccm_nonce *)&enonce, ptlen, pt, ct) != CCERR_OK) return 4;
	if (enc->finalize(ectx, (ccccm_nonce *)&enonce, tag) != CCERR_OK) return 5;
	if (memcmp(ct, exp_ct, ptlen) != 0) return 6;
	if (memcmp(tag, exp_tag, taglen) != 0) return 7;

	if (dec->init(dec, dctx, klen, key) != CCERR_OK) return 8;
	if (ccccm_set_iv(dec, dctx, (ccccm_nonce *)&dnonce, nlen, nonce, taglen, aadlen, ptlen) != CCERR_OK) return 9;
	if (ccccm_cbcmac(dec, dctx, (ccccm_nonce *)&dnonce, aadlen, aad) != CCERR_OK) return 10;
	if (dec->ccm(dctx, (ccccm_nonce *)&dnonce, ptlen, ct, dec_pt) != CCERR_OK) return 11;
	if (dec->finalize(dctx, (ccccm_nonce *)&dnonce, dtag) != CCERR_OK) return 12;
	if (memcmp(dec_pt, pt, ptlen) != 0) return 13;
	if (memcmp(dtag, exp_tag, taglen) != 0) return 14;
	return 0;
}

int main(void)
{
	int rc = test_xts();
	if (rc) { fprintf(stderr, "xts rc=%d\n", rc); return 100 + rc; }

	// NIST SP 800-38D / McGrew-Viega Test Cases 1, 2, 3, 4 (AES-128).
	rc = test_gcm_case(
		"00000000000000000000000000000000",
		"000000000000000000000000",
		"-", "-", "-",
		"58e2fccefa7e3061367f1d57a4e7455a");
	if (rc) { fprintf(stderr, "gcm1 rc=%d\n", rc); return 10 + rc; }

	rc = test_gcm_case(
		"00000000000000000000000000000000",
		"000000000000000000000000",
		"-",
		"00000000000000000000000000000000",
		"0388dace60b6a392f328c2b971b2fe78",
		"ab6e47d42cec13bdf53a67b21257bddf");
	if (rc) { fprintf(stderr, "gcm2 rc=%d\n", rc); return 20 + rc; }

	rc = test_gcm_case(
		"feffe9928665731c6d6a8f9467308308",
		"cafebabefacedbaddecaf888",
		"-",
		"d9313225f88406e5a55909c5aff5269a"
		"86a7a9531534f7da2e4c303d8a318a72"
		"1c3c0c95956809532fcf0e2449a6b525"
		"b16aedf5aa0de657ba637b391aafd255",
		"42831ec2217774244b7221b784d0d49c"
		"e3aa212f2c02a4e035c17e2329aca12e"
		"21d514b25466931c7d8f6a5aac84aa05"
		"1ba30b396a0aac973d58e091473f5985",
		"4d5c2af327cd64a62cf35abd2ba6fab4");
	if (rc) { fprintf(stderr, "gcm3 rc=%d\n", rc); return 30 + rc; }

	rc = test_gcm_case(
		"feffe9928665731c6d6a8f9467308308",
		"cafebabefacedbaddecaf888",
		"feedfacedeadbeeffeedfacedeadbeefabaddad2",
		"d9313225f88406e5a55909c5aff5269a"
		"86a7a9531534f7da2e4c303d8a318a72"
		"1c3c0c95956809532fcf0e2449a6b525"
		"b16aedf5aa0de657ba637b39",
		"42831ec2217774244b7221b784d0d49c"
		"e3aa212f2c02a4e035c17e2329aca12e"
		"21d514b25466931c7d8f6a5aac84aa05"
		"1ba30b396a0aac973d58e091",
		"5bc94fbc3221a5db94fae95ae7121a47");
	if (rc) { fprintf(stderr, "gcm4 rc=%d\n", rc); return 40 + rc; }

	// NIST SP 800-38C Appendix C.1 (Tlen=4, Nlen=7, Alen=8, Plen=4).
	rc = test_ccm_case(
		"404142434445464748494a4b4c4d4e4f",
		"10111213141516",
		"0001020304050607",
		"20212223",
		"7162015b",
		"4dac255d");
	if (rc) { fprintf(stderr, "ccm1 rc=%d\n", rc); return 50 + rc; }

	// NIST SP 800-38C Appendix C.2 (Tlen=6, Nlen=8, Alen=16, Plen=16).
	rc = test_ccm_case(
		"404142434445464748494a4b4c4d4e4f",
		"1011121314151617",
		"000102030405060708090a0b0c0d0e0f",
		"202122232425262728292a2b2c2d2e2f",
		"d2a1f0e051ea5f62081a7792073d593d",
		"1fc64fbfaccd");
	if (rc) { fprintf(stderr, "ccm2 rc=%d\n", rc); return 60 + rc; }

	return 0;
}
"""


class AesModes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        source = pathlib.Path(folder.name) / "program.c"
        source.write_text(PROGRAM)
        openssl = WORK / "src/openssl"
        c_srcs = [
            HERE / "lib/aes_modes.c",
            HERE / "lib/clear.c",
            openssl / "crypto/aes/aes_core.c",
        ]
        inc_dirs = [
            HERE / "include",
            HERE / "lib/openssl",
            openssl / "include",
            openssl / "crypto/aes",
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

    def test_o_fr7_xts_gcm_ccm_vectors(self):
        for processor, cmd in self.programs.items():
            with self.subTest(processor):
                done = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                self.assertEqual(done.returncode, 0, done.stderr.decode(errors="replace"))

    def test_o_fr7_commoncrypto_bridge_syntax_only(self):
        bridge = WORK / "src/CommonCrypto/lib/corecryptoSymmetricBridge.c"
        if not bridge.exists() or not shutil.which("cc"):
            self.skipTest("CommonCrypto source or cc not available")
        with tempfile.TemporaryDirectory() as d:
            stubs = pathlib.Path(d)
            (stubs / "corecrypto").mkdir()
            (stubs / "corecrypto/ccn.h").write_text("#pragma once\n")
            (stubs / "ccdebug.h").write_text("#pragma once\n#include <string.h>\n#ifndef __unused\n#define __unused __attribute__((unused))\n#endif\n")
            res = subprocess.run(
                ["cc", "-std=gnu17", "-fsyntax-only", "-include", "string.h", "-D__unused=__attribute__((unused))",
                 f"-I{stubs}", f"-I{HERE / 'include'}", f"-I{bridge.parent}", str(bridge)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)


if __name__ == "__main__":
    unittest.main()
