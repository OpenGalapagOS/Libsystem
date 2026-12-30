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


if __name__ == "__main__":
    unittest.main()
