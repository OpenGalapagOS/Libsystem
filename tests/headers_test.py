# SPDX-License-Identifier: Apache-2.0
"""Tests of tools/headers.py with a mig made here."""

import os
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tools"))

import headers  # noqa: E402


class Mig(unittest.TestCase):
    def test_o_nfr1_nothing_it_writes_unasked_is_left_where_the_build_was_started(self):
        with tempfile.TemporaryDirectory() as name:
            folder = pathlib.Path(name)
            started, host = folder / "started", folder / "host"
            started.mkdir()
            (host / "bin").mkdir(parents=True)
            (host / "bin/mig").write_text("#!/bin/sh\ntouch taskUser.c\n")
            (host / "bin/mig").chmod(0o755)
            before = os.getcwd()
            os.chdir(started)
            try:
                headers.mig(host, folder / "sdk", ["task.defs"], "/llvm",
                            "i386")
            finally:
                os.chdir(before)
            self.assertEqual(list(started.iterdir()), [])
            self.assertTrue((host / "unasked/taskUser.c").is_file())


class Probes(unittest.TestCase):
    def made(self, folder, text):
        source = folder / "sample.d"
        target = folder / "made/sample.h"
        source.write_text(text)
        headers.probes(source, target)
        return target.read_text()

    def test_o_nfr1_each_probe_is_a_macro_that_does_nothing_and_is_not_watched(self):
        with tempfile.TemporaryDirectory() as name:
            text = self.made(pathlib.Path(name), """provider sample {
    probe start();
    probe stop(void);
    probe read__done(int fd, char *buffer, int flags);
    /* probe hidden(int value); */
    // probe also_hidden();
};
""")
            self.assertIn("#define SAMPLE_START() do { } while (0)", text)
            self.assertIn("#define SAMPLE_START_ENABLED() (0)", text)
            self.assertIn("#define SAMPLE_STOP() do { } while (0)", text)
            self.assertIn("#define SAMPLE_STOP_ENABLED() (0)", text)
            self.assertIn("#define SAMPLE_READ_DONE(arg0, arg1, arg2) "
                          "do { (void)(arg0); (void)(arg1); (void)(arg2); } while (0)", text)
            self.assertIn("#define SAMPLE_READ_DONE_ENABLED() (0)", text)
            self.assertNotIn("HIDDEN", text)
            self.assertNotIn("READ__DONE", text)

    def test_o_nfr1_a_description_without_a_probe_is_an_error(self):
        with tempfile.TemporaryDirectory() as name:
            folder = pathlib.Path(name)
            source = folder / "empty.d"
            target = folder / "made/empty.h"
            source.write_text("provider empty {\n    /* probe hidden(); */\n};\n")
            with self.assertRaises(ValueError):
                headers.probes(source, target)
            self.assertFalse(target.exists())


class Replace(unittest.TestCase):
    def headers_in(self, folder, text):
        made = object.__new__(headers.Headers)
        made.include = folder
        (folder / "sample.h").write_text(text)
        return made

    def test_o_nfr1_what_is_there_once_is_replaced(self):
        with tempfile.TemporaryDirectory() as name:
            folder = pathlib.Path(name)
            self.headers_in(folder, "before old after\n").replace("sample.h", "old", "new")
            self.assertEqual((folder / "sample.h").read_text(), "before new after\n")

    def test_o_nfr1_what_is_missing_or_there_twice_is_an_error_and_changes_nothing(self):
        with tempfile.TemporaryDirectory() as name:
            folder = pathlib.Path(name)
            for text in ("nothing here\n", "old and old again\n"):
                with self.subTest(text=text):
                    made = self.headers_in(folder, text)
                    with self.assertRaises(RuntimeError):
                        made.replace("sample.h", "old", "new")
                    self.assertEqual((folder / "sample.h").read_text(), text)


if __name__ == "__main__":
    unittest.main()
