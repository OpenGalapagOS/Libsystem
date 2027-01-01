# SPDX-License-Identifier: Apache-2.0
"""Tests of tools/builder.py with sh commands made here."""

import pathlib
import sys
import tempfile
import types
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tools"))

import builder  # noqa: E402


class Builder(unittest.TestCase):
    def make(self, folder):
        folder = pathlib.Path(folder)
        src = folder / "src"
        src.mkdir()
        processor = types.SimpleNamespace(name="x86_64", flags=[])
        return builder.Builder(folder, src, folder / "build", processor,
                               "15.0", "/llvm", 1)

    def test_o_fr6_a_failure_is_recorded_and_the_build_goes_on(self):
        with tempfile.TemporaryDirectory() as name:
            made = self.make(name)
            self.assertFalse(made.run("libfoo", "compile foo.c",
                                      ["sh", "-c", "echo 'foo.c: error: bad'; exit 1"]))
            self.assertTrue(made.run("libfoo", "compile bar.c",
                                     ["sh", "-c", "echo done"]))
            self.assertEqual(len(made.failures), 1)
            self.assertEqual(made.failures[0].library, "libfoo")
            self.assertEqual(made.failures[0].what, "compile foo.c")

    def test_o_fr6_a_success_leaves_no_failure(self):
        with tempfile.TemporaryDirectory() as name:
            made = self.make(name)
            self.assertTrue(made.run("libfoo", "compile foo.c",
                                     ["sh", "-c", "echo done"]))
            self.assertEqual(made.failures, [])

    def test_o_fr6_the_first_error_line_is_the_one_kept(self):
        with tempfile.TemporaryDirectory() as name:
            made = self.make(name)
            made.run("libfoo", "compile foo.c",
                     ["sh", "-c",
                      "echo noise; echo 'foo.c: error: first bad'; "
                      "echo 'foo.c: error: second bad'; exit 1"])
            self.assertEqual(made.failures[0].first, "foo.c: error: first bad")

    def test_o_fr6_without_an_error_line_the_last_line_is_kept(self):
        with tempfile.TemporaryDirectory() as name:
            made = self.make(name)
            made.run("libfoo", "link libfoo",
                     ["sh", "-c", "echo first; echo last words; exit 1"])
            self.assertEqual(made.failures[0].first, "last words")

    def test_o_fr6_without_output_no_message_is_kept(self):
        with tempfile.TemporaryDirectory() as name:
            made = self.make(name)
            made.run("libfoo", "link libfoo", ["sh", "-c", "exit 3"])
            self.assertEqual(made.failures[0].first, "no message")

    def test_o_fr6_the_source_folder_is_left_out_and_the_line_is_short(self):
        with tempfile.TemporaryDirectory() as name:
            made = self.make(name)
            line = f"{made.src}/foo.c: error: " + "x" * 500
            made.run("libfoo", "compile foo.c",
                     ["sh", "-c", f"echo '{line}'; exit 1"])
            first = made.failures[0].first
            self.assertNotIn(str(made.src), first)
            self.assertTrue(first.startswith("foo.c: error: "))
            self.assertLessEqual(len(first), 400)

    def test_o_fr6_the_output_and_the_command_are_in_the_library_log(self):
        with tempfile.TemporaryDirectory() as name:
            made = self.make(name)
            made.run("libfoo", "compile foo.c",
                     ["sh", "-c", "echo hello from foo"])
            made.run("libfoo", "compile bar.c",
                     ["sh", "-c", "echo 'bar.c: error: bad'; exit 1"])
            log = (made.log_folder / "libfoo.log").read_text(encoding="utf-8")
            self.assertIn("hello from foo", log)
            self.assertIn("echo hello from foo", log)
            self.assertIn("bar.c: error: bad", log)
            self.assertIn("compile bar.c (1)", log)


if __name__ == "__main__":
    unittest.main()
