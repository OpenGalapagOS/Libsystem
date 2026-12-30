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


class Doubles(unittest.TestCase):
    def test_o_fr6_each_long_double_function_is_the_double_one_under_another_name(self):
        names = {"sin", "sinf", "sinl", "ldexp", "ldexpl", "scalbn", "lgamma_r", "lgammal_r", "nexttoward",
                 "nextafter", "ceil", "ceill"}
        self.assertEqual(dict((other, name) for name, other in libraries.doubles(names)), {
            "sinl": "sin", "ldexp": "scalbn", "ldexpl": "scalbn", "lgammal_r": "lgamma_r",
            "nexttoward": "nextafter", "ceill": "ceil"})

    def test_o_fr6_what_only_ends_in_an_l_is_left_alone(self):
        # openlibm has the last two itself.
        names = {"ceil", "__fpclassifyl", "__fpclassify", "fdim", "fdiml", "scalbln", "scalblnl"}
        self.assertEqual(list(libraries.doubles(names)), [])


if __name__ == "__main__":
    unittest.main()
