# SPDX-License-Identifier: Apache-2.0
"""Tests of tools/licences.py with small sources made here."""

import pathlib
import sys
import tempfile
import unittest
import unittest.mock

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
        for name in ("known", "other"):
            self.file(f"{name}/x.c", "/* Copyright (c) Apple\n * @APPLE_LLVM_LICENSE_HEADER@\n */\n")
        with unittest.mock.patch.dict(licences.OPEN, {"known": "This is not to be handed on.\n"}):
            self.assertEqual(licences.write(self.src, {}, self.into), ["other"])
        self.assertIn("not to be handed on",
                      (self.into / "known.txt").read_text(encoding="utf-8"))

    def test_o_nfr1_a_source_that_names_no_licence_is_told(self):
        self.file("nothing/x.c", "int x; /* a comment */\n")
        self.assertEqual(licences.write(self.src, {}, self.into), ["nothing"])

    def test_o_nfr1_a_notice_in_many_files_names_three_and_counts_the_rest(self):
        for name in ("a.c", "b.c", "c.c", "d.c", "e.c"):
            self.file(f"Libc/{name}", BSD)
        self.assertEqual(licences.write(self.src, {}, self.into), [])
        text = (self.into / "Libc.txt").read_text(encoding="utf-8")
        self.assertIn("In a.c, b.c, c.c and 2 more:", text)
        self.assertEqual(text.count("The Regents of the University"), 1)

    def test_o_nfr1_what_is_in_git_or_behind_a_link_is_not_read(self):
        self.file("Libc/a.c", BSD)
        other = "/* Copyright (c) Someone Else\n * Permission is granted.\n */\n"
        self.file("Libc/.git/b.c", other)
        outside = self.src.parent / "outside.c"
        outside.write_text(other, encoding="utf-8")
        (self.src / "Libc/link.c").symlink_to(outside)
        self.assertEqual(licences.write(self.src, {}, self.into), [])
        text = (self.into / "Libc.txt").read_text(encoding="utf-8")
        self.assertIn("In a.c:", text)
        self.assertNotIn("Someone Else", text)

    def test_o_nfr1_a_file_with_crlf_line_ends_gives_the_same_notice(self):
        path = self.src / "libutil/x.c"
        path.parent.mkdir(parents=True)
        path.write_bytes(b"// Copyright (c) Ann\r\n// Permission is granted.\r\nint x;\r\n")
        self.assertEqual(licences.write(self.src, {}, self.into), [])
        text = (self.into / "libutil.txt").read_text(encoding="utf-8")
        self.assertIn("Copyright (c) Ann\nPermission is granted.", text)
        self.assertNotIn("\r", text)

    def test_o_nfr1_what_is_not_a_notice_in_code_is_left_out(self):
        self.file("thing/notes.txt", "/* Copyright (c) Txt\n * Permission is granted.\n */\n")
        self.file("thing/a.c", "/* Copyright (c) Reserved. All rights reserved. */\nint a;\n")
        self.file("thing/Makefile", "/* Copyright (c) Make\n * Permission is granted.\n */\n")
        self.assertEqual(licences.write(self.src, {}, self.into), [])
        text = (self.into / "thing.txt").read_text(encoding="utf-8")
        self.assertIn("In Makefile:", text)
        self.assertIn("Copyright (c) Make", text)
        self.assertNotIn("Txt", text)
        self.assertNotIn("Reserved", text)

    def test_o_nfr1_a_reference_to_apple_s_text_without_the_text_names_no_licence(self):
        self.file("CarbonHeaders/x.h", "/* @APPLE_LICENSE_HEADER_START@ see the License */\n")
        self.assertEqual(licences.write(self.src, {}, self.into), ["CarbonHeaders"])
        self.assertFalse((self.into / "CarbonHeaders.txt").exists())

    def test_o_nfr1_the_texts_a_repository_keeps_by_name_are_all_written(self):
        self.file("thing/COPYING", "The copying text.")
        self.file("thing/NOTICE", "The notice text.")
        self.file("thing/x.c", BSD)
        self.assertEqual(licences.write(self.src, {}, self.into), [])
        text = (self.into / "thing.txt").read_text(encoding="utf-8")
        self.assertIn("The copying text.", text)
        self.assertIn("The notice text.", text)


if __name__ == "__main__":
    unittest.main()
