# SPDX-License-Identifier: Apache-2.0
"""Tests of the digests (lib/digest.c over OpenSSL's files) on the computer that builds: as a program
for each processor, of which the other one's runs in QEMU."""

import _sha1
import _sha2
import os
import pathlib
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
OTHER = {"sha1": _sha1.sha1, **{f"sha{size}": getattr(_sha2, f"sha{size}") for size in (224, 256, 384, 512)}}

# Reads lines of <digest> <bytes given at once> <data in hexadecimal, or -> and writes each digest.
PROGRAM = """
#include <corecrypto/ccsha1.h>
#include <corecrypto/ccsha2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void)
{
	static char line[4 << 20], name[16], hex[4 << 20];
	static unsigned char data[2 << 20];
	size_t at_once;

	while (fgets(line, sizeof(line), stdin) != NULL) {
		if (sscanf(line, "%15s %zu %s", name, &at_once, hex) != 3) return 2;
		const struct ccdigest_info *info =
			!strcmp(name, "sha1") ? ccsha1_di() : !strcmp(name, "sha224") ? ccsha224_di() :
			!strcmp(name, "sha256") ? ccsha256_di() : !strcmp(name, "sha384") ? ccsha384_di() :
			ccsha512_di();
		size_t size = 0;
		for (const char *digit = hex; digit[0] != '-' && digit[0] && digit[1]; digit += 2) {
			char two[3] = {digit[0], digit[1], 0};
			data[size++] = strtoul(two, NULL, 16);
		}
		// What is after the state and the digest must stay as it is.
		ccdigest_di_decl(info, state);
		unsigned char digest[80];
		memset(state, 0xEE, sizeof(state));
		memset(digest, 0xEE, sizeof(digest));
		ccdigest_init(info, state);
		for (size_t at = 0; at < size; at += at_once)
			ccdigest_update(info, state, size - at < at_once ? size - at : at_once, data + at);
		ccdigest_update(info, state, 0, NULL);
		ccdigest_final(info, state, digest);
		for (size_t at = 0; at < info->output_size; at++) printf("%02x", digest[at]);
		for (size_t at = info->output_size; at < sizeof(digest); at++)
			if (digest[at] != 0xEE) return 3;
		ccdigest_di_clear(info, state);
		for (size_t at = 0; at < info->state_size; at++)
			if (((unsigned char *)state)[at]) return 4;
		printf(" %zu %zu\\n", info->output_size, info->block_size);
	}
	return 0;
}
"""

# The examples NIST publishes with FIPS 180-4.
LONG = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
PUBLISHED = [
    ("sha1", b"abc", "a9993e364706816aba3e25717850c26c9cd0d89d"),
    ("sha1", b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
     "84983e441c3bd26ebaae4aa1f95129e5e54670f1"),
    ("sha224", b"abc", "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"),
    ("sha256", b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    ("sha256", b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
     "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
    ("sha384", b"abc", "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed"
                       "8086072ba1e7cc2358baeca134c825a7"),
    ("sha384", LONG, "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712"
                     "fcc7c71a557e2db966c3e9fa91746039"),
    ("sha512", b"abc", "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                       "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"),
    ("sha512", LONG, "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018"
                     "501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"),
]


class Digests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        source = pathlib.Path(folder.name) / "program.c"
        source.write_text(PROGRAM)
        openssl = WORK / "src/openssl"
        cls.programs = {}
        for name, (compiler, runner) in PROCESSORS.items():
            program = pathlib.Path(folder.name) / name
            subprocess.run(
                [*compiler, "-std=gnu17", "-O2", "-Wall", "-Werror", "-o", str(program), str(source),
                 *(f"-I{path}" for path in (HERE / "include", HERE / "lib/openssl", openssl / "include")),
                 str(HERE / "lib/digest.c"),
                 *(str(openssl / f"crypto/sha/{file}.c") for file in ("sha1dgst", "sha256", "sha512"))],
                check=True)
            cls.programs[name] = [*runner, str(program)]

    def digests(self, processor, cases):
        """(digest, output size, block size) of each (name, bytes at once, data)."""
        text = "".join(f"{name} {at_once} {data.hex() or '-'}\n" for name, at_once, data in cases)
        done = subprocess.run(self.programs[processor], input=text, text=True, stdout=subprocess.PIPE)
        self.assertEqual(done.returncode, 0)
        return [(digest, int(size), int(block)) for digest, size, block in
                (line.split() for line in done.stdout.splitlines())]

    def test_o_fr7_the_published_examples_come_out(self):
        cases = [(name, 1 << 20, data) for name, data, _ in PUBLISHED]
        cases.append(("sha1", 1 << 20, b"a" * 1_000_000))
        cases.append(("sha256", 1 << 20, b"a" * 1_000_000))
        wanted = [digest for _, _, digest in PUBLISHED] + [
            "34aa973cd4c4daa4f61eeb2bdbad27316534016f",
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"]
        for processor in PROCESSORS:
            with self.subTest(processor):
                self.assertEqual([digest for digest, _, _ in self.digests(processor, cases)], wanted)

    def test_o_fr7_every_length_and_every_cut_gives_the_same_as_another_implementation(self):
        data = bytes((7 * at + at // 256) % 256 for at in range(300))
        cases = [(name, 1000, data[:size]) for name in OTHER for size in range(300)]
        cases += [(name, at_once, data) for name in OTHER for at_once in (1, 7, 63, 64, 65, 127, 128, 129)]
        wanted = []
        for name, _, given in cases:
            other = OTHER[name](given)
            wanted.append((other.hexdigest(), other.digest_size, other.block_size))
        for processor in PROCESSORS:
            with self.subTest(processor):
                self.assertEqual(self.digests(processor, cases), wanted)


if __name__ == "__main__":
    unittest.main()
