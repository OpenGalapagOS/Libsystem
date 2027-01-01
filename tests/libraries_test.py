# SPDX-License-Identifier: Apache-2.0
"""Tests of tools/libraries.py that need no compiler."""

import pathlib
import sys
import tempfile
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


class Aliases(unittest.TestCase):
    def test_o_fr6_only_lines_of_two_words_with_the_prefix_are_aliases(self):
        with tempfile.TemporaryDirectory() as name:
            path = pathlib.Path(name) / "aliases"
            path.write_text("""# a comment

_libc_foo _foo
_libc_bar _bar # what it is
other_name _other
oneword
three words here
""")
            self.assertEqual(libraries.aliases(path, "_libc_"), [
                "-Wl,-alias,_libc_foo,_foo",
                "-Wl,-alias,_libc_bar,_bar",
            ])
            self.assertEqual(libraries.aliases(path), [
                "-Wl,-alias,_libc_foo,_foo",
                "-Wl,-alias,_libc_bar,_bar",
                "-Wl,-alias,other_name,_other",
            ])


class Declared(unittest.TestCase):
    def test_o_fr6_every_header_is_read_and_comments_declare_nothing(self):
        with tempfile.TemporaryDirectory() as name:
            include = pathlib.Path(name) / "usr/include"
            include.mkdir(parents=True)
            (include / "math.h").write_text("""extern double sin(double);
extern double
    cos(double);
/*
extern double hidden(double);
*/
// extern double also_hidden(double);
double not_extern(double);
""")
            (include / "fenv.h").write_text("extern int fegetround(void);\n")
            (include / "complex.h").write_text("extern double complex cexp(double complex);\n")
            self.assertEqual(libraries.declared(pathlib.Path(name)),
                             {"sin", "cos", "fegetround", "cexp"})


class CmakeList(unittest.TestCase):
    def test_o_fr6_the_first_list_of_that_name_is_read_without_its_comments(self):
        with tempfile.TemporaryDirectory() as name:
            path = pathlib.Path(name) / "CMakeLists.txt"
            path.write_text("""# set(SOURCES commented.c)
set(SOURCES_EXTRA extra.c)
set(SOURCES
    a.c
    b.c # the second
    # c.c
)
set(SOURCES later.c)
set(OTHER other.c)
""")
            self.assertEqual(libraries.cmake_list(path, "SOURCES"), ["a.c", "b.c"])
            self.assertEqual(libraries.cmake_list(path, "OTHER"), ["other.c"])


if __name__ == "__main__":
    unittest.main()
