# SPDX-License-Identifier: Apache-2.0
"""Tests of tools/licences.py with small sources made here."""

import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tools"))

import licences  # noqa: E402

BSD = """/*-
 * Copyright (c) 1990 The Regents of the University of California.
 *
 * Redistribution and use in source and binary forms are permitted.
 */
int one;
"""


class Licences(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.src = pathlib.Path(folder.name) / "src"
        self.into = pathlib.Path(folder.name) / "licences"

    def file(self, name, text):
        path = self.src / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def test_o_nfr1_each_source_has_its_text_and_the_notices_of_its_files(self):
        self.file("Libc/APPLE_LICENSE", "Apple Public Source License")
        self.file("Libc/a.c", BSD)
        self.file("Libc/deep/b.c", BSD)
        self.file("Libc/c.c", "/* @APPLE_LICENSE_HEADER_START@ Copyright, see the License */\n")
        self.assertEqual(licences.write(self.src, {"Libc_url": "u", "Libc_revision": "r"}, self.into), [])
        text = (self.into / "Libc.txt").read_text(encoding="utf-8")
        self.assertIn("Libc: u at commit r", text)
        self.assertIn("Apple Public Source License", text)
        self.assertEqual(text.count("The Regents of the University"), 1)
        self.assertIn("In a.c, deep/b.c:", text)
        self.assertNotIn("HEADER_START", text)

    def test_o_nfr1_a_source_whose_files_alone_name_a_licence_is_written(self):
        self.file("libutil/x.c", "// Copyright (c) Ann\n// Permission is granted.\nint x;\n")
        self.assertEqual(licences.write(self.src, {}, self.into), [])
        self.assertIn("Copyright (c) Ann\nPermission is granted.",
                      (self.into / "libutil.txt").read_text(encoding="utf-8"))

    def test_o_nfr1_a_source_without_apple_s_text_is_given_it(self):
        self.file("xnu/APPLE_LICENSE", "APPLE PUBLIC SOURCE LICENSE Version 2.0")
        self.file("CarbonHeaders/x.h", "/* @APPLE_LICENSE_HEADER_START@ see the License */\n")
        self.assertEqual(licences.write(self.src, {}, self.into), [])
        self.assertIn("APPLE PUBLIC SOURCE LICENSE",
                      (self.into / "CarbonHeaders.txt").read_text(encoding="utf-8"))

    def test_o_nfr1_an_empty_place_for_a_licence_is_none(self):
        for name in ("libclosure", "other"):
            self.file(f"{name}/x.c", "/* Copyright (c) Apple\n * @APPLE_LLVM_LICENSE_HEADER@\n */\n")
        self.assertEqual(licences.write(self.src, {}, self.into), ["other"])
        self.assertIn("not to be handed on",
                      (self.into / "libclosure.txt").read_text(encoding="utf-8"))

    def test_o_nfr1_a_source_that_names_no_licence_is_told(self):
        self.file("nothing/x.c", "int x; /* a comment */\n")
        self.assertEqual(licences.write(self.src, {}, self.into), ["nothing"])


if __name__ == "__main__":
    unittest.main()
