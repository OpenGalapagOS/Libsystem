# SPDX-License-Identifier: Apache-2.0
"""Tests of tools/pbxproj.py that need no Xcode project."""

import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tools"))

import pbxproj  # noqa: E402


def write_project(root, text):
    folder = root / "Demo.xcodeproj"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "project.pbxproj"
    path.write_text(text, encoding="utf-8")
    return path


class Parse(unittest.TestCase):
    def test_o_fr6_parse_reads_escapes_comments_and_trailing_comma(self):
        text = """
        // Leading line comment
        {
            /* Block comment before key */
            quoted = "line1\\n\\t\\"quote\\"\\\\end";
            items = (
                one,
                "two", /* trailing comma follows */
            );
        }
        """
        self.assertEqual(pbxproj.parse(text), {
            "quoted": 'line1\n\t"quote"\\end',
            "items": ["one", "two"],
        })

    def test_o_fr6_parse_rejects_unclosed_quote(self):
        with self.assertRaises(ValueError):
            pbxproj.parse('{ name = "unclosed; }')


class Sources(unittest.TestCase):
    def test_o_fr6_sources_joins_groups_uses_source_root_and_sorts_by_path(self):
        text = """
        {
            rootObject = ROOT;
            objects = {
                ROOT = { isa = PBXProject; mainGroup = MAIN; };
                MAIN = { isa = PBXGroup; children = ( SRC, ); };
                SRC = { isa = PBXGroup; path = src; children = ( CORE, BETA, ); };
                CORE = { isa = PBXGroup; path = core; children = ( ZETA, ALPHA, ); };
                ZETA = { isa = PBXFileReference; path = zeta.c; };
                ALPHA = { isa = PBXFileReference; sourceTree = SOURCE_ROOT; path = alpha.c; };
                BETA = { isa = PBXFileReference; path = beta.c; };
                BF_Z = { isa = PBXBuildFile; fileRef = ZETA; };
                BF_A = { isa = PBXBuildFile; fileRef = ALPHA; };
                BF_B = { isa = PBXBuildFile; fileRef = BETA; };
                PH = { isa = PBXSourcesBuildPhase; files = ( BF_Z, BF_B, BF_A, ); };
                TGT = { isa = PBXNativeTarget; name = Demo; buildPhases = ( PH, ); };
            };
        }
        """
        with tempfile.TemporaryDirectory() as tmp:
            project = pbxproj.Project(write_project(pathlib.Path(tmp), text))
            self.assertEqual(project.sources("Demo"), [
                ("alpha.c", ""),
                ("src/beta.c", ""),
                ("src/core/zeta.c", ""),
            ])

    def test_o_fr6_sources_reads_string_and_list_flags_and_skips_other_phases(self):
        text = """
        {
            rootObject = ROOT;
            objects = {
                ROOT = { isa = PBXProject; mainGroup = MAIN; };
                MAIN = { isa = PBXGroup; children = ( F_STR, F_LIST, F_HDR, ); };
                F_STR = { isa = PBXFileReference; path = a.c; };
                F_LIST = { isa = PBXFileReference; path = b.c; };
                F_HDR = { isa = PBXFileReference; path = c.h; };
                BF_STR = {
                    isa = PBXBuildFile;
                    fileRef = F_STR;
                    settings = { COMPILER_FLAGS = "-Wall -O2"; };
                };
                BF_LIST = {
                    isa = PBXBuildFile;
                    fileRef = F_LIST;
                    settings = { COMPILER_FLAGS = ( "-DFOO=1", "-std=c11", ); };
                };
                BF_HDR = {
                    isa = PBXBuildFile;
                    fileRef = F_HDR;
                    settings = { COMPILER_FLAGS = "-DIGNORED"; };
                };
                PH_SRC = { isa = PBXSourcesBuildPhase; files = ( BF_STR, BF_LIST, ); };
                PH_HDR = { isa = PBXHeadersBuildPhase; files = ( BF_HDR, ); };
                TGT = { isa = PBXNativeTarget; name = Demo; buildPhases = ( PH_SRC, PH_HDR, ); };
            };
        }
        """
        with tempfile.TemporaryDirectory() as tmp:
            project = pbxproj.Project(write_project(pathlib.Path(tmp), text))
            self.assertEqual(project.sources("Demo"), [
                ("a.c", "-Wall -O2"),
                ("b.c", "-DFOO=1 -std=c11"),
            ])

    def test_o_fr6_sources_follows_synchronized_folders_and_applies_exceptions(self):
        text = """
        {
            rootObject = ROOT;
            objects = {
                ROOT = { isa = PBXProject; mainGroup = MAIN; };
                MAIN = { isa = PBXGroup; children = ( SYNC, ); };
                SYNC = {
                    isa = PBXFileSystemSynchronizedRootGroup;
                    path = synced;
                    exceptions = ( EXC_OUT, EXC_IN, );
                };
                EXC_OUT = {
                    isa = PBXFileSystemSynchronizedBuildFileExceptionSet;
                    target = T_WITH;
                    membershipExceptions = ( skip.c, "nested/header.h", );
                };
                EXC_IN = {
                    isa = PBXFileSystemSynchronizedBuildFileExceptionSet;
                    target = T_WITHOUT;
                    membershipExceptions = ( skip.c, "nested/header.h", );
                };
                T_WITH = {
                    isa = PBXNativeTarget;
                    name = WithGroup;
                    buildPhases = ( );
                    fileSystemSynchronizedGroups = ( SYNC, );
                };
                T_WITHOUT = {
                    isa = PBXNativeTarget;
                    name = WithoutGroup;
                    buildPhases = ( );
                };
            };
        }
        """
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "synced" / "nested").mkdir(parents=True)
            for rel in ("keep.c", "skip.c", "nested/add.c", "nested/header.h", "nested/other.h"):
                (root / "synced" / rel).write_text("", encoding="utf-8")
            project = pbxproj.Project(write_project(root, text))
            self.assertEqual(project.sources("WithGroup"), [
                ("synced/keep.c", ""),
                ("synced/nested/add.c", ""),
            ])
            self.assertEqual(project.sources("WithoutGroup"), [
                ("synced/skip.c", ""),
            ])

    def test_o_fr6_sources_keeps_target_exceptions_separate(self):
        text = """
        {
            rootObject = ROOT;
            objects = {
                ROOT = { isa = PBXProject; mainGroup = MAIN; };
                MAIN = { isa = PBXGroup; children = ( SYNC, ); };
                SYNC = {
                    isa = PBXFileSystemSynchronizedRootGroup;
                    path = synced;
                    exceptions = ( EXC_A, EXC_B, );
                };
                EXC_A = {
                    isa = PBXFileSystemSynchronizedBuildFileExceptionSet;
                    target = T_A;
                    membershipExceptions = ( only_b.c, );
                };
                EXC_B = {
                    isa = PBXFileSystemSynchronizedBuildFileExceptionSet;
                    target = T_B;
                    membershipExceptions = ( only_a.c, );
                };
                T_A = {
                    isa = PBXNativeTarget;
                    name = TargetA;
                    buildPhases = ( );
                    fileSystemSynchronizedGroups = ( SYNC, );
                };
                T_B = {
                    isa = PBXNativeTarget;
                    name = TargetB;
                    buildPhases = ( );
                    fileSystemSynchronizedGroups = ( SYNC, );
                };
            };
        }
        """
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "synced").mkdir()
            for rel in ("common.c", "only_a.c", "only_b.c"):
                (root / "synced" / rel).write_text("", encoding="utf-8")
            project = pbxproj.Project(write_project(root, text))
            self.assertEqual(project.sources("TargetA"), [
                ("synced/common.c", ""),
                ("synced/only_a.c", ""),
            ])
            self.assertEqual(project.sources("TargetB"), [
                ("synced/common.c", ""),
                ("synced/only_b.c", ""),
            ])

    def test_o_fr6_sources_prefixes_project_dir_path_except_source_root(self):
        text = """
        {
            rootObject = ROOT;
            objects = {
                ROOT = {
                    isa = PBXProject;
                    mainGroup = MAIN;
                    projectDirPath = "sub/dir";
                };
                MAIN = { isa = PBXGroup; children = ( SRC, ); };
                SRC = { isa = PBXGroup; path = src; children = ( IN_GRP, AT_ROOT, ); };
                IN_GRP = { isa = PBXFileReference; path = in_group.c; };
                AT_ROOT = { isa = PBXFileReference; sourceTree = SOURCE_ROOT; path = at_root.c; };
                BF_GRP = { isa = PBXBuildFile; fileRef = IN_GRP; };
                BF_ROOT = { isa = PBXBuildFile; fileRef = AT_ROOT; };
                PH = { isa = PBXSourcesBuildPhase; files = ( BF_GRP, BF_ROOT, ); };
                TGT = { isa = PBXNativeTarget; name = Demo; buildPhases = ( PH, ); };
            };
        }
        """
        with tempfile.TemporaryDirectory() as tmp:
            project = pbxproj.Project(write_project(pathlib.Path(tmp), text))
            self.assertEqual(project.sources("Demo"), [
                ("at_root.c", ""),
                ("sub/dir/src/in_group.c", ""),
            ])

    def test_o_fr6_sources_skips_missing_file_refs_and_entries_without_ref(self):
        text = """
        {
            rootObject = ROOT;
            objects = {
                ROOT = { isa = PBXProject; mainGroup = MAIN; };
                MAIN = { isa = PBXGroup; children = ( GOOD, ); };
                GOOD = { isa = PBXFileReference; path = good.c; };
                ORPHAN = { isa = PBXFileReference; path = orphan.c; };
                BF_GOOD = { isa = PBXBuildFile; fileRef = GOOD; };
                BF_ORPHAN = { isa = PBXBuildFile; fileRef = ORPHAN; };
                BF_NOREF = { isa = PBXBuildFile; };
                PH = { isa = PBXSourcesBuildPhase; files = ( BF_GOOD, BF_ORPHAN, BF_NOREF, ); };
                TGT = { isa = PBXNativeTarget; name = Demo; buildPhases = ( PH, ); };
            };
        }
        """
        with tempfile.TemporaryDirectory() as tmp:
            project = pbxproj.Project(write_project(pathlib.Path(tmp), text))
            self.assertEqual(project.sources("Demo"), [
                ("good.c", ""),
            ])


if __name__ == "__main__":
    unittest.main()
