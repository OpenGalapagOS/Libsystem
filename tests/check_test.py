# SPDX-License-Identifier: Apache-2.0
"""Tests of tools/check.py using fake Mach-O objects and a stub llvm-nm script."""

import pathlib
import stat
import struct
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tools"))

import check  # noqa: E402
import macho  # noqa: E402


def make_nm_script(folder, script_body):
    path = folder / "fake-nm"
    path.write_text("#!/bin/sh\n" + script_body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


class FakeFile:
    def __init__(self, *, processor=macho.X86_64, kind=macho.MH_DYLIB, install="/usr/lib/system/liba.dylib",
                 rpaths=(), build_platform=1, deps=(), reexports=(), fixups=(), initializers=()):
        self.processor = processor
        self.type = kind
        self._install = install
        self._rpaths = list(rpaths)
        self._build_platform = build_platform
        self._deps = list(deps)
        self._reexports = list(reexports)
        self._fixups = list(fixups)
        self._initializers = list(initializers)

    def named(self, *kinds):
        out = []
        if macho.LC_ID_DYLIB in kinds:
            out.append(self._install)
        if macho.LC_RPATH in kinds:
            out.extend(self._rpaths)
        if macho.LC_REEXPORT_DYLIB in kinds:
            out.extend(self._reexports)
        if macho.LC_LOAD_DYLIB in kinds:
            out.extend(self._deps)
        return out

    def one(self, kind):
        if kind == macho.LC_BUILD_VERSION and self._build_platform is not None:
            return struct.pack("<3I", macho.LC_BUILD_VERSION, 24, self._build_platform)
        return None

    def fixups(self):
        return iter(self._fixups)

    def initializers(self):
        return list(self._initializers)


class FakeBuilder:
    def __init__(self, root, nm_path, *, proc_name="x86_64", before_10_5=False):
        self.root = root
        self._nm = str(nm_path)
        self.processor = types.SimpleNamespace(name=proc_name, before_10_5=before_10_5)

    def tool(self, name):
        assert name == "llvm-nm"
        return self._nm


class CheckTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name) / "root"
        self.root.mkdir()
        self.scripts = pathlib.Path(tmp.name) / "bin"
        self.scripts.mkdir()
        self.nm_default = make_nm_script(
            self.scripts,
            'echo "0000000000001000 T _sym_a"\n',
        )

    def make_checker(self, *, nm=None, members=None, before_10_5=False):
        builder = FakeBuilder(self.root, nm or self.nm_default, before_10_5=before_10_5)
        return check.Check(builder, members or {})

    def test_o_fr6_common_accepts_clean_file_and_may_start_initializer(self):
        c = self.make_checker()
        init = types.SimpleNamespace(name="__mod_init_func")
        dep = "/usr/lib/system/libdep.dylib"
        c.files[dep] = FakeFile(install=dep)
        c.exported[dep] = {"_dep_fn"}
        clean = FakeFile(
            install=check.LIBSYSTEM,
            deps=[dep],
            fixups=[macho.Fixup(0x1000, 0, "_dep_fn", 1, False)],
            initializers=[init],
        )
        with mock.patch.object(macho, "signed", return_value=True):
            c.common(check.LIBSYSTEM, clean, b"")
        self.assertEqual(c.wrong, [])

    def test_o_fr6_common_reports_processor_signature_rpath_platform_dep_ordinal_and_init(self):
        c = self.make_checker()
        dep = "/usr/lib/system/libdep.dylib"
        c.files[dep] = FakeFile(install=dep)
        c.exported[dep] = {"_present"}
        init = types.SimpleNamespace(name="__init_offsets")
        bad = FakeFile(
            processor=macho.ARM64,
            rpaths=["/tmp/build"],
            build_platform=2,
            deps=[dep, "/usr/lib/system/libmissing.dylib"],
            fixups=[
                macho.Fixup(0x1000, 0, "_wrong_ord", 1, False),
                macho.Fixup(0x1008, 0, "_too_high", 5, False),
                macho.Fixup(0x1010, 0, "_weak_missing", 1, True),
            ],
            initializers=[init],
        )
        with mock.patch.object(macho, "signed", return_value=False):
            c.common("/usr/lib/system/libbad.dylib", bad, b"")
        joined = "\n".join(c.wrong)
        self.assertIn("is not for x86_64", joined)
        self.assertIn("its signature is not of its pages", joined)
        self.assertIn("has a search path of the computer that built it", joined)
        self.assertIn("is not for macOS", joined)
        self.assertIn("needs /usr/lib/system/libmissing.dylib, which was not built", joined)
        self.assertIn("looks in the wrong library for _too_high _wrong_ord", joined)
        self.assertNotIn("_weak_missing", joined)
        self.assertIn("runs something of its own when it is loaded (__init_offsets)", joined)

    def test_o_fr6_library_checks_type_install_name_needed_and_inode64(self):
        libc = f"{check.SYSTEM}/libsystem_c.dylib"
        base_needed = set(check.NEEDED[libc].split())

        c_modern = self.make_checker(before_10_5=False)
        c_modern.exported[libc] = set(base_needed)
        c_modern.library(libc, FakeFile(install=libc))
        self.assertEqual(c_modern.wrong, [])

        c_old = self.make_checker(before_10_5=True)
        c_old.exported[libc] = set(base_needed)
        c_old.library(libc, FakeFile(install=libc))
        self.assertEqual(len(c_old.wrong), 1)
        self.assertIn("_opendir$INODE64", c_old.wrong[0])

        c_bad = self.make_checker()
        c_bad.exported[libc] = base_needed - {"_printf"}
        c_bad.library(libc, FakeFile(kind=macho.MH_EXECUTE, install="/other/lib.dylib"))
        joined = "\n".join(c_bad.wrong)
        self.assertIn("not a library", joined)
        self.assertIn("is called ['/other/lib.dylib']", joined)
        self.assertIn("does not have _printf", joined)

    def test_o_fr6_exports_and_undefined_follow_reexports(self):
        reexp = f"{check.SYSTEM}/libreexp.dylib"
        main = f"{check.SYSTEM}/libmain.dylib"
        nm = make_nm_script(
            self.scripts,
            'opts="$1"\n'
            'file="$2"\n'
            'if [ "$opts" = "-gUj" ]; then\n'
            '  case "$file" in\n'
            '    *libreexp.dylib) echo "0001 T _from_reexp" ;;\n'
            '    *libmain.dylib) echo "0002 T _from_main" ;;\n'
            '  esac\n'
            'else\n'
            '  echo "_from_reexp"\n'
            '  echo "_missing_sym"\n'
            'fi\n',
        )
        c = self.make_checker(nm=nm)
        c.files[reexp] = FakeFile(install=reexp)
        c.files[main] = FakeFile(install=main, reexports=[reexp])
        self.assertEqual(c.exports(main), {"_from_main", "_from_reexp"})
        app = FakeFile(deps=[main])
        self.assertEqual(c.undefined("app", app, self.root / "app"), ["_missing_sym"])

    def test_o_fr6_names_skips_no_symbols_and_records_failures(self):
        nm_empty = make_nm_script(
            self.scripts,
            'echo "foo.dylib: no symbols"\n'
            'echo "no symbols"\n'
            'echo "00001000 T _kept"\n',
        )
        c = self.make_checker(nm=nm_empty)
        self.assertEqual(c.names(self.root / "foo.dylib", "-gUj"), ["_kept"])
        self.assertEqual(c.wrong, [])

        nm_fail = make_nm_script(
            self.scripts,
            'echo "boom: bad mach-o"\n'
            'exit 2\n',
        )
        c_fail = self.make_checker(nm=nm_fail)
        self.assertEqual(c_fail.names(self.root / "bad.dylib", "-gUj"), [])
        self.assertEqual(c_fail.wrong, ["bad.dylib: boom: bad mach-o"])

    def test_o_fr6_openssl_and_second_names(self):
        cc = f"{check.SYSTEM}/libcorecrypto.dylib"
        alias_lib = f"{check.SYSTEM}/libalias.dylib"
        c = self.make_checker(members={
            "alias": ([], ["-Wl,-alias,_orig,_second", "-Wl,-alias,_a,_present"], []),
        })
        c.exported[cc] = {"_ccsha256_di", "_SHA256_Init"}
        c.exported[alias_lib] = {"_present"}
        c.openssl()
        c.second_names()
        self.assertEqual(c.wrong, [
            "libcorecrypto: passes on _SHA256_Init",
            "libalias: keeps to itself _second",
        ])


if __name__ == "__main__":
    unittest.main()
