# SPDX-License-Identifier: Apache-2.0
"""Tests of tools/libraries.py that need no compiler."""

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tools"))

import libraries  # noqa: E402


class LayoutVersion(unittest.TestCase):
    def record(self, folder, size=8):
        return f"0 | struct (unnamed at {folder}/dyld/Loader.h:10:3)\n  | [sizeof={size}]"

    def test_o_fr6_the_number_does_not_depend_on_the_folder(self):
        self.assertEqual(libraries.layout_version([self.record("/a/src")], ["/a/src"]),
                         libraries.layout_version([self.record("/other/b")], ["/other/b"]))

    def test_o_fr6_another_layout_has_another_number(self):
        self.assertNotEqual(libraries.layout_version([self.record("/a")], ["/a"]),
                            libraries.layout_version([self.record("/a", 16)], ["/a"]))


if __name__ == "__main__":
    unittest.main()
