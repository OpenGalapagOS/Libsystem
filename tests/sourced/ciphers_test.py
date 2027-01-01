# SPDX-License-Identifier: Apache-2.0
"""Tests of block ciphers, RC4, and six modes (lib/ciphers.c)."""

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
#include <corecrypto/ccblowfish.h>
#include <corecrypto/cccast.h>
#include <corecrypto/ccdes.h>
#include <corecrypto/ccrc2.h>
#include <corecrypto/ccrc4.h>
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

static int check_des_helpers(void)
{
	unsigned char weak[8] = {0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01};
	unsigned char good[8] = {0x13, 0x34, 0x57, 0x79, 0x9b, 0xbc, 0xdf, 0xf1};
	if (!ccdes_key_is_weak(weak, 8)) return 10;
	if (ccdes_key_is_weak(good, 8)) return 11;
	if (ccdes_key_is_weak(weak, 7)) return 12;

	unsigned char parity[8] = {0x00, 0x02, 0x04, 0xfe, 0xaa, 0x55, 0x12, 0x34};
	ccdes_key_set_odd_parity(parity, 8);
	for (size_t i = 0; i < 8; i++) {
		int bits = 0;
		for (int b = 0; b < 8; b++) bits += (parity[i] >> b) & 1;
		if ((bits & 1) == 0) return 13;
	}

	unsigned char msg[16] = "0123456789abcdef";
	unsigned char out1[8] = {0}, out2[8] = {0};
	unsigned char iv[8] = {0};
	uint32_t c1 = ccdes_cbc_cksum(msg, out1, 16, good, 8, iv);
	// Cross-check last block with CBC encrypt.
	const struct ccmode_cbc *cbc = ccdes_cbc_encrypt_mode();
	cccbc_ctx ctx[cc_ctx_n(cccbc_ctx, cbc->size)];
	unsigned char iv2[8] = {0};
	if (cbc->init(cbc, ctx, 8, good) != 0) return 14;
	unsigned char ct[16];
	cbc->cbc(ctx, (cccbc_iv *)iv2, 2, msg, ct);
	memcpy(out2, ct + 8, 8);
	if (memcmp(out1, out2, 8) != 0) return 15;
	if (c1 == 0 && memcmp(out1 + 4, "\0\0\0\0", 4) != 0) return 16;
	return 0;
}

static int check_invalid_keys(void)
{
	unsigned char buf[64] = {0};
	unsigned char ctx_buf[8192];
	const struct ccmode_ecb *ecb;
	size_t bad_aes[] = {0, 8, 15, 17, 23, 25, 31, 33};
	ecb = ccaes_ecb_encrypt_mode();
	for (size_t i = 0; i < sizeof(bad_aes)/sizeof(bad_aes[0]); i++)
		if (ecb->init(ecb, (ccecb_ctx *)ctx_buf, bad_aes[i], buf) == 0) return 20;
	ecb = ccdes_ecb_encrypt_mode();
	if (ecb->init(ecb, (ccecb_ctx *)ctx_buf, 7, buf) == 0) return 21;
	if (ecb->init(ecb, (ccecb_ctx *)ctx_buf, 9, buf) == 0) return 22;
	ecb = ccdes3_ecb_encrypt_mode();
	if (ecb->init(ecb, (ccecb_ctx *)ctx_buf, 8, buf) == 0) return 23;
	if (ecb->init(ecb, (ccecb_ctx *)ctx_buf, 16, buf) == 0) return 24;
	if (ecb->init(ecb, (ccecb_ctx *)ctx_buf, 23, buf) == 0) return 25;
	ecb = cccast_ecb_encrypt_mode();
	if (ecb->init(ecb, (ccecb_ctx *)ctx_buf, 4, buf) == 0) return 26;
	if (ecb->init(ecb, (ccecb_ctx *)ctx_buf, 17, buf) == 0) return 27;
	ecb = ccrc2_ecb_encrypt_mode();
	if (ecb->init(ecb, (ccecb_ctx *)ctx_buf, 0, buf) == 0) return 28;
	if (ecb->init(ecb, (ccecb_ctx *)ctx_buf, 129, buf) == 0) return 29;
	ecb = ccblowfish_ecb_encrypt_mode();
	if (ecb->init(ecb, (ccecb_ctx *)ctx_buf, 7, buf) == 0) return 30;
	if (ecb->init(ecb, (ccecb_ctx *)ctx_buf, 57, buf) == 0) return 31;
	return 0;
}

static int run_cipher(const char *alg, const char *mode, int enc, size_t chunk,
	const unsigned char *key, size_t klen, const unsigned char *iv, size_t ivlen,
	const unsigned char *in, size_t len, unsigned char *out)
{
	(void)ivlen;
	unsigned char ctx_buf[8192];
	unsigned char iv_buf[16];
	memset(iv_buf, 0, sizeof(iv_buf));
	if (iv) memcpy(iv_buf, iv, ivlen < 16 ? ivlen : 16);

	if (!strcmp(alg, "rc4")) {
		ccrc4_eay.init((ccrc4_ctx *)ctx_buf, klen, key);
		for (size_t at = 0; at < len; at += chunk) {
			size_t take = len - at < chunk ? len - at : chunk;
			ccrc4_eay.crypt((ccrc4_ctx *)ctx_buf, take, in + at, out + at);
		}
		return 0;
	}

	if (!strcmp(mode, "ecb")) {
		const struct ccmode_ecb *m =
			!strcmp(alg, "aes") ? (enc ? ccaes_ecb_encrypt_mode() : ccaes_ecb_decrypt_mode()) :
			!strcmp(alg, "des") ? (enc ? ccdes_ecb_encrypt_mode() : ccdes_ecb_decrypt_mode()) :
			!strcmp(alg, "des3") ? (enc ? ccdes3_ecb_encrypt_mode() : ccdes3_ecb_decrypt_mode()) :
			!strcmp(alg, "cast") ? (enc ? cccast_ecb_encrypt_mode() : cccast_ecb_decrypt_mode()) :
			!strcmp(alg, "rc2") ? (enc ? ccrc2_ecb_encrypt_mode() : ccrc2_ecb_decrypt_mode()) :
			(enc ? ccblowfish_ecb_encrypt_mode() : ccblowfish_ecb_decrypt_mode());
		if (m->size > sizeof(ctx_buf)) return -2;
		if (m->init(m, (ccecb_ctx *)ctx_buf, klen, key) != 0) return -3;
		m->ecb((ccecb_ctx *)ctx_buf, len / m->block_size, in, out);
		return 0;
	}
	if (!strcmp(mode, "cbc")) {
		const struct ccmode_cbc *m =
			!strcmp(alg, "aes") ? (enc ? ccaes_cbc_encrypt_mode() : ccaes_cbc_decrypt_mode()) :
			!strcmp(alg, "des") ? (enc ? ccdes_cbc_encrypt_mode() : ccdes_cbc_decrypt_mode()) :
			!strcmp(alg, "des3") ? (enc ? ccdes3_cbc_encrypt_mode() : ccdes3_cbc_decrypt_mode()) :
			!strcmp(alg, "cast") ? (enc ? cccast_cbc_encrypt_mode() : cccast_cbc_decrypt_mode()) :
			!strcmp(alg, "rc2") ? (enc ? ccrc2_cbc_encrypt_mode() : ccrc2_cbc_decrypt_mode()) :
			(enc ? ccblowfish_cbc_encrypt_mode() : ccblowfish_cbc_decrypt_mode());
		if (m->size > sizeof(ctx_buf)) return -2;
		if (m->init(m, (cccbc_ctx *)ctx_buf, klen, key) != 0) return -3;
		m->cbc((cccbc_ctx *)ctx_buf, (cccbc_iv *)iv_buf, len / m->block_size, in, out);
		return 0;
	}
	if (!strcmp(mode, "cfb")) {
		const struct ccmode_cfb *m =
			!strcmp(alg, "aes") ? (enc ? ccaes_cfb_encrypt_mode() : ccaes_cfb_decrypt_mode()) :
			!strcmp(alg, "des") ? (enc ? ccdes_cfb_encrypt_mode() : ccdes_cfb_decrypt_mode()) :
			!strcmp(alg, "des3") ? (enc ? ccdes3_cfb_encrypt_mode() : ccdes3_cfb_decrypt_mode()) :
			!strcmp(alg, "cast") ? (enc ? cccast_cfb_encrypt_mode() : cccast_cfb_decrypt_mode()) :
			!strcmp(alg, "rc2") ? (enc ? ccrc2_cfb_encrypt_mode() : ccrc2_cfb_decrypt_mode()) :
			(enc ? ccblowfish_cfb_encrypt_mode() : ccblowfish_cfb_decrypt_mode());
		if (m->size > sizeof(ctx_buf)) return -2;
		if (m->init(m, (cccfb_ctx *)ctx_buf, klen, key, iv_buf) != 0) return -3;
		for (size_t at = 0; at < len; at += chunk) {
			size_t take = len - at < chunk ? len - at : chunk;
			m->cfb((cccfb_ctx *)ctx_buf, take, in + at, out + at);
		}
		return 0;
	}
	if (!strcmp(mode, "cfb8")) {
		const struct ccmode_cfb8 *m =
			!strcmp(alg, "aes") ? (enc ? ccaes_cfb8_encrypt_mode() : ccaes_cfb8_decrypt_mode()) :
			!strcmp(alg, "des") ? (enc ? ccdes_cfb8_encrypt_mode() : ccdes_cfb8_decrypt_mode()) :
			!strcmp(alg, "des3") ? (enc ? ccdes3_cfb8_encrypt_mode() : ccdes3_cfb8_decrypt_mode()) :
			!strcmp(alg, "cast") ? (enc ? cccast_cfb8_encrypt_mode() : cccast_cfb8_decrypt_mode()) :
			!strcmp(alg, "rc2") ? (enc ? ccrc2_cfb8_encrypt_mode() : ccrc2_cfb8_decrypt_mode()) :
			(enc ? ccblowfish_cfb8_encrypt_mode() : ccblowfish_cfb8_decrypt_mode());
		if (m->size > sizeof(ctx_buf)) return -2;
		if (m->init(m, (cccfb8_ctx *)ctx_buf, klen, key, iv_buf) != 0) return -3;
		for (size_t at = 0; at < len; at += chunk) {
			size_t take = len - at < chunk ? len - at : chunk;
			m->cfb8((cccfb8_ctx *)ctx_buf, take, in + at, out + at);
		}
		return 0;
	}
	if (!strcmp(mode, "ctr")) {
		const struct ccmode_ctr *m =
			!strcmp(alg, "aes") ? ccaes_ctr_crypt_mode() :
			!strcmp(alg, "des") ? ccdes_ctr_crypt_mode() :
			!strcmp(alg, "des3") ? ccdes3_ctr_crypt_mode() :
			!strcmp(alg, "cast") ? cccast_ctr_crypt_mode() :
			!strcmp(alg, "rc2") ? ccrc2_ctr_crypt_mode() :
			ccblowfish_ctr_crypt_mode();
		if (m->size > sizeof(ctx_buf)) return -2;
		if (m->init(m, (ccctr_ctx *)ctx_buf, klen, key, iv_buf) != 0) return -3;
		for (size_t at = 0; at < len; at += chunk) {
			size_t take = len - at < chunk ? len - at : chunk;
			m->ctr((ccctr_ctx *)ctx_buf, take, in + at, out + at);
		}
		return 0;
	}
	if (!strcmp(mode, "ofb")) {
		const struct ccmode_ofb *m =
			!strcmp(alg, "aes") ? ccaes_ofb_crypt_mode() :
			!strcmp(alg, "des") ? ccdes_ofb_crypt_mode() :
			!strcmp(alg, "des3") ? ccdes3_ofb_crypt_mode() :
			!strcmp(alg, "cast") ? cccast_ofb_crypt_mode() :
			!strcmp(alg, "rc2") ? ccrc2_ofb_crypt_mode() :
			ccblowfish_ofb_crypt_mode();
		if (m->size > sizeof(ctx_buf)) return -2;
		if (m->init(m, (ccofb_ctx *)ctx_buf, klen, key, iv_buf) != 0) return -3;
		for (size_t at = 0; at < len; at += chunk) {
			size_t take = len - at < chunk ? len - at : chunk;
			m->ofb((ccofb_ctx *)ctx_buf, take, in + at, out + at);
		}
		return 0;
	}
	return -1;
}

int main(void)
{
	int err = check_des_helpers();
	if (err) return err;
	err = check_invalid_keys();
	if (err) return err;

	static char line[65536], alg[16], mode[16], key_hex[1024], iv_hex[256], in_hex[16384];
	static unsigned char key[512], iv[128], in[8192], out[8192], inplace[8192];
	int enc;
	size_t chunk;
	while (fgets(line, sizeof(line), stdin) != NULL) {
		if (sscanf(line, "%15s %15s %d %zu %1023s %255s %16383s",
				alg, mode, &enc, &chunk, key_hex, iv_hex, in_hex) != 7)
			return 2;
		size_t klen = decode_hex(key_hex, key);
		size_t ivlen = decode_hex(iv_hex, iv);
		size_t len = decode_hex(in_hex, in);
		if (run_cipher(alg, mode, enc, chunk, key, klen, ivlen ? iv : NULL, ivlen, in, len, out) != 0)
			return 3;
		// Verify in-place gives identical output.
		memcpy(inplace, in, len);
		if (run_cipher(alg, mode, enc, chunk, key, klen, ivlen ? iv : NULL, ivlen, inplace, len, inplace) != 0)
			return 4;
		if (memcmp(out, inplace, len) != 0) return 5;
		for (size_t i = 0; i < len; i++) printf("%02x", out[i]);
		printf("\n");
	}
	return 0;
}
"""

# NIST SP 800-38A F.1-F.5 vectors (AES-128, AES-192, AES-256).
SP800_38A_PT = (
    "6bc1bee22e409f96e93d7e117393172a"
    "ae2d8a571e03ac9c9eb76fac45af8e51"
    "30c81c46a35ce411e5fbc1191a0a52ef"
    "f69f2445df4f9b17ad2b417be66c3710"
)
SP800_38A_IV = "000102030405060708090a0b0c0d0e0f"
SP800_38A_CTR = "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"

SP800_38A_ECB = {
    "2b7e151628aed2a6abf7158809cf4f3c": (
        "3ad77bb40d7a3660a89ecaf32466ef97"
        "f5d3d58503b9699de785895a96fdbaaf"
        "43b1cd7f598ece23881b00e3ed030688"
        "7b0c785e27e8ad3f8223207104725dd4"
    ),
    "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b": (
        "bd334f1d6e45f25ff712a214571fa5cc"
        "974104846d0ad3ad7734ecb3ecee4eef"
        "ef7afd2270e2e60adce0ba2face6444e"
        "9a4b41ba738d6c72fb16691603c18e0e"
    ),
    "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4": (
        "f3eed1bdb5d2a03c064b5a7e3db181f8"
        "591ccb10d410ed26dc5ba74a31362870"
        "b6ed21b99ca6f4f9f153e7b1beafed1d"
        "23304b7a39f9f3ff067d8d8f9e24ecc7"
    ),
}
SP800_38A_CBC = {
    "2b7e151628aed2a6abf7158809cf4f3c": (
        "7649abac8119b246cee98e9b12e9197d"
        "5086cb9b507219ee95db113a917678b2"
        "73bed6b8e3c1743b7116e69e22229516"
        "3ff1caa1681fac09120eca307586e1a7"
    ),
    "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b": (
        "4f021db243bc633d7178183a9fa071e8"
        "b4d9ada9ad7dedf4e5e738763f69145a"
        "571b242012fb7ae07fa9baac3df102e0"
        "08b0e27988598881d920a9e64f5615cd"
    ),
    "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4": (
        "f58c4c04d6e5f1ba779eabfb5f7bfbd6"
        "9cfc4e967edb808d679f777bc6702c7d"
        "39f23369a9d9bacfa530e26304231461"
        "b2eb05e2c39be9fcda6c19078c6a9d1b"
    ),
}
SP800_38A_OFB = {
    "2b7e151628aed2a6abf7158809cf4f3c": (
        "3b3fd92eb72dad20333449f8e83cfb4a"
        "7789508d16918f03f53c52dac54ed825"
        "9740051e9c5fecf64344f7a82260edcc"
        "304c6528f659c77866a510d9c1d6ae5e"
    ),
}
SP800_38A_CFB128 = {
    "2b7e151628aed2a6abf7158809cf4f3c": (
        "3b3fd92eb72dad20333449f8e83cfb4a"
        "c8a64537a0b3a93fcde3cdad9f1ce58b"
        "26751f67a3cbb140b1808cf187a4f4df"
        "c04b05357c5d1c0eeac4c66f9ff7f2e6"
    ),
}
SP800_38A_CFB8 = {
    "2b7e151628aed2a6abf7158809cf4f3c": "3b79424c9c0dd436bace9e0ed4586a4f",
}
SP800_38A_CTR_CT = {
    "2b7e151628aed2a6abf7158809cf4f3c": (
        "874d6191b620e3261bef6864990db6ce"
        "9806f66b7970fdff8617187bb9fffdff"
        "5ae4df3edbd5d35e5b4f09020db03eab"
        "1e031dda2fbe03d1792170a0f3009cee"
    ),
    "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b": (
        "1abc932417521ca24f2b0459fe7e6e0b"
        "090339ec0aa6faefd5ccc2c6f4ce8e94"
        "1e36b26bd1ebc670d1bd1d665620abf7"
        "4f78a7f6d29809585a97daec58c6b050"
    ),
    "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4": (
        "601ec313775789a5b7a7f504bbf3d228"
        "f443e3ca4d62b59aca84e990cacaf5c5"
        "2b0930daa23de94ce87017ba2d84988d"
        "dfc9c58db67aada613c2dd08457941a6"
    ),
}

# Published single-block ECB vectors.
PUBLISHED_ECB = [
    # DES (FIPS 46-3 / classic vector)
    ("des", "133457799bbcdff1", "0123456789abcdef", "85e813540f0ab405"),
    # CAST-128 (RFC 2144 Appendix B.1)
    ("cast", "0123456712345678234567893456789a", "0123456789abcdef", "238b4fe5847e44b2"),
    ("cast", "01234567123456782345", "0123456789abcdef", "eb6a711a2c02271b"),
    ("cast", "0123456712", "0123456789abcdef", "7ac816d16e9b302e"),
    # RC2 (RFC 2268 section 6)
    ("rc2", "0000000000000000", "0000000000000000", "ebb773f993278eff"),
    ("rc2", "ffffffffffffffff", "ffffffffffffffff", "278b27e42e2f0d49"),
    ("rc2", "88bca90e90875a7f0f79c384627bafb2", "0000000000000000", "2269552ab0f85ca6"),
    # Blowfish (Schneier published vectors)
    ("blowfish", "0000000000000000", "0000000000000000", "4ef997456198dd78"),
    ("blowfish", "ffffffffffffffff", "ffffffffffffffff", "51866fd5b85ecb8a"),
    ("blowfish", "3000000000000000", "1000000000000001", "7d856f9a613063f2"),
    # RC4 (classic Wikipedia vectors)
    ("rc4", "4b6579", "506c61696e74657874", "bbf316e8d940af0ad3"),
    ("rc4", "57696b69", "7065646961", "1021bf0420"),
]


class Ciphers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        source = pathlib.Path(folder.name) / "program.c"
        source.write_text(PROGRAM)
        openssl = WORK / "src/openssl"
        c_srcs = [
            HERE / "lib/ciphers.c",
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

    def run_cases(self, processor, cases):
        text = "".join(
            f"{alg} {mode} {enc} {chunk} {key} {iv} {data}\n"
            for alg, mode, enc, chunk, key, iv, data in cases
        )
        done = subprocess.run(self.programs[processor], input=text, text=True, stdout=subprocess.PIPE)
        self.assertEqual(done.returncode, 0)
        return done.stdout.splitlines()

    def test_o_fr7_nist_sp800_38a_aes_modes(self):
        cases, wanted = [], []
        for key, ct in SP800_38A_ECB.items():
            cases.append(("aes", "ecb", 1, 1024, key, "-", SP800_38A_PT))
            wanted.append(ct)
            cases.append(("aes", "ecb", 0, 1024, key, "-", ct))
            wanted.append(SP800_38A_PT)
        for key, ct in SP800_38A_CBC.items():
            cases.append(("aes", "cbc", 1, 1024, key, SP800_38A_IV, SP800_38A_PT))
            wanted.append(ct)
            cases.append(("aes", "cbc", 0, 1024, key, SP800_38A_IV, ct))
            wanted.append(SP800_38A_PT)
        for key, ct in SP800_38A_CFB128.items():
            for chunk in (1, 7, 15, 16, 1024):
                cases.append(("aes", "cfb", 1, chunk, key, SP800_38A_IV, SP800_38A_PT))
                wanted.append(ct)
                cases.append(("aes", "cfb", 0, chunk, key, SP800_38A_IV, ct))
                wanted.append(SP800_38A_PT)
        for key, ct in SP800_38A_CFB8.items():
            pt_short = SP800_38A_PT[:len(ct)]
            for chunk in (1, 3, 1024):
                cases.append(("aes", "cfb8", 1, chunk, key, SP800_38A_IV, pt_short))
                wanted.append(ct)
                cases.append(("aes", "cfb8", 0, chunk, key, SP800_38A_IV, ct))
                wanted.append(pt_short)
        for key, ct in SP800_38A_OFB.items():
            for chunk in (1, 7, 16, 1024):
                cases.append(("aes", "ofb", 1, chunk, key, SP800_38A_IV, SP800_38A_PT))
                wanted.append(ct)
                cases.append(("aes", "ofb", 0, chunk, key, SP800_38A_IV, ct))
                wanted.append(SP800_38A_PT)
        for key, ct in SP800_38A_CTR_CT.items():
            for chunk in (1, 5, 16, 1024):
                cases.append(("aes", "ctr", 1, chunk, key, SP800_38A_CTR, SP800_38A_PT))
                wanted.append(ct)
                cases.append(("aes", "ctr", 0, chunk, key, SP800_38A_CTR, ct))
                wanted.append(SP800_38A_PT)
        for processor in self.programs:
            with self.subTest(processor):
                self.assertEqual(self.run_cases(processor, cases), wanted)

    def test_o_fr7_published_des_cast_rc2_blowfish_rc4(self):
        cases, wanted = [], []
        for alg, key, pt, ct in PUBLISHED_ECB:
            mode = "rc4" if alg == "rc4" else "ecb"
            cases.append((alg, mode, 1, 1024 if alg != "rc4" else 3, key, "-", pt))
            wanted.append(ct)
            cases.append((alg, mode, 0, 1024 if alg != "rc4" else 2, key, "-", ct))
            wanted.append(pt)
        for processor in self.programs:
            with self.subTest(processor):
                self.assertEqual(self.run_cases(processor, cases), wanted)

    def test_o_fr7_des3_and_openssl_cli_crosscheck(self):
        if not shutil.which("openssl"):
            self.skipTest("openssl CLI not available")
        key3 = "0123456789abcdeffedcba98765432100011223344556677"
        iv8 = "0102030405060708"
        pt = "00112233445566778899aabbccddeeff"
        cases, wanted = [], []
        for mode in ("ecb", "cbc", "cfb", "cfb8", "ofb"):
            cmd = ["openssl", "enc", f"-des-ede3-{mode}", "-nopad", "-K", key3]
            if mode != "ecb":
                cmd.extend(["-iv", iv8])
            res = subprocess.run(cmd, input=bytes.fromhex(pt), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            if res.returncode != 0:
                continue
            ct = res.stdout.hex()
            cases.append(("des3", mode, 1, 5, key3, iv8 if mode != "ecb" else "-", pt))
            wanted.append(ct)
            cases.append(("des3", mode, 0, 3, key3, iv8 if mode != "ecb" else "-", ct))
            wanted.append(pt)
        if not cases:
            self.skipTest("openssl CLI does not support des-ede3 without legacy provider")
        for processor in self.programs:
            with self.subTest(processor):
                self.assertEqual(self.run_cases(processor, cases), wanted)


if __name__ == "__main__":
    unittest.main()
