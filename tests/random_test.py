# SPDX-License-Identifier: Apache-2.0
"""Tests of lib/random.c on the computer that builds, with a getentropy(2) made here."""

import ctypes
import pathlib
import subprocess
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent.parent

# Stand-ins for the two headers of macOS, and for what the kernel and libSystem answer.
HEADERS = {
    "sys/random.h": "#include <stddef.h>\nint getentropy(void *to, size_t size);\n",
    "sys/reason.h": "#define OS_REASON_LIBSYSTEM 18\n",
}
KERNEL = """
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
unsigned char answers[4096];
size_t given, calls, largest;
int refuses;
__attribute__((visibility("hidden"))) int getentropy(void *to, size_t size)
{
	calls++;
	largest = size > largest ? size : largest;
	if (refuses || size > 256) return -1;
	memcpy(to, answers + given, size);
	given += size;
	return 0;
}
void abort_with_reason(uint32_t space, uint64_t code, const char *text, uint64_t flags)
{
	fprintf(stderr, "%u: %s\\n", space, text);
	_Exit(9);
}
void refused(void)
{
	char byte;
	extern int ccrng_generate(void *, size_t, void *);
	refuses = 1;
	ccrng_generate(0, 1, &byte);
}
"""


class Random(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.folder = pathlib.Path(folder.name)
        for name, text in {**HEADERS, "kernel.c": KERNEL}.items():
            (cls.folder / name).parent.mkdir(exist_ok=True)
            (cls.folder / name).write_text(text)
        subprocess.run(["cc", "-std=gnu17", "-Wall", "-Werror", "-Wno-builtin-declaration-mismatch",
                        "-shared", "-fPIC", "-I", str(cls.folder), "-I", str(HERE / "include"),
                        "-o", str(cls.folder / "random.so"), str(cls.folder / "kernel.c"),
                        str(HERE / "lib/random.c")], check=True)

    def setUp(self):
        self.lib = ctypes.CDLL(str(self.folder / "random.so"))
        self.lib.ccrng.restype = ctypes.c_void_p
        for name in ("given", "calls", "largest"):
            ctypes.c_size_t.in_dll(self.lib, name).value = 0

    def number(self, name):
        return ctypes.c_size_t.in_dll(self.lib, name).value

    def answers(self, data):
        ctypes.memmove(ctypes.addressof(ctypes.c_char.in_dll(self.lib, "answers")), data, len(data))

    def uniform(self, bound, *numbers):
        """What comes of a bound when the kernel gives these numbers."""
        self.setUp()
        self.answers(b"".join(number.to_bytes(8, "little") for number in numbers))
        out = ctypes.c_uint64(77)
        self.assertEqual(self.lib.ccrng_uniform(None, ctypes.c_uint64(bound), ctypes.byref(out)), 0)
        return out.value, self.number("calls")

    def test_o_fr7_the_generator_is_there_and_says_so(self):
        error = ctypes.c_int(5)
        self.assertTrue(self.lib.ccrng(ctypes.byref(error)))
        self.assertEqual(error.value, 0)
        self.assertTrue(self.lib.ccrng(None))

    def test_o_fr7_every_byte_is_the_kernel_s_and_no_other_is_touched(self):
        data = bytes((7 * at + at // 256) % 256 for at in range(700))
        for size in (0, 1, 255, 256, 257, 700):
            self.setUp()
            self.answers(data)
            into = ctypes.create_string_buffer(b"\xee" * 720, 720)
            self.assertEqual(self.lib.ccrng_generate(None, ctypes.c_size_t(size), into), 0)
            self.assertEqual(into.raw[:size], data[:size])
            self.assertEqual(into.raw[size:], b"\xee" * (720 - size))
            self.assertLessEqual(self.number("largest"), 256)

    def test_o_fr7_a_number_below_a_bound_is_as_likely_as_any_other(self):
        # 2^64 % 10 is 6: with 0 to 5 the numbers 0 to 5 would come once more than 6 to 9.
        self.assertEqual(self.uniform(10, 5, 0, 6), (6, 3))
        self.assertEqual(self.uniform(10, 2**64 - 1), (5, 1))
        self.assertEqual(self.uniform(2**32, 3 << 32 | 9), (9, 1))
        self.assertEqual(self.uniform(2**64 - 1, 0, 2**64 - 1), (0, 2))
        self.assertEqual(self.uniform(1), (0, 0))
        # A bound of 0 is refused, as CommonCrypto's own test asks, and gives 0.
        self.setUp()
        out = ctypes.c_uint64(77)
        self.assertNotEqual(self.lib.ccrng_uniform(None, ctypes.c_uint64(0), ctypes.byref(out)), 0)
        self.assertEqual((out.value, self.number("calls")), (0, 0))

    def test_o_fr7_no_number_is_made_up_when_the_kernel_has_none(self):
        done = subprocess.run(["python3", "-c", "import ctypes, sys\nctypes.CDLL(sys.argv[1]).refused()",
                               str(self.folder / "random.so")], capture_output=True, text=True)
        self.assertEqual(done.returncode, 9)
        self.assertIn("18: the kernel has no random numbers", done.stderr)


if __name__ == "__main__":
    unittest.main()
