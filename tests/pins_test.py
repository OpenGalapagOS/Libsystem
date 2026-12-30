# SPDX-License-Identifier: Apache-2.0
"""Tests of tools/pins.py with a small GalapagOS made here."""

import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tools"))

import pins  # noqa: E402

SOURCE = '[[source]]\nname = "{}"\nurl = "https://example.invalid/{}"\ntag = "{}"\ncommit = "{}"\n'


def versions(**tags):
    return '[target]\nmacos = "26.5"\n' + "".join(
        SOURCE.format(name, name, tag, "a" * 40) for name, tag in tags.items())


class Pins(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = pathlib.Path(folder.name)

    def load(self, names, **tags):
        (self.folder / "systems").mkdir(exist_ok=True)
        (self.folder / "systems/versions.toml").write_text(versions(**tags))
        with mock.patch.object(pins, "SOURCES", names.split()):
            return pins.load(self.folder)

    def test_o_fr3_the_versions_are_those_of_galapagos(self):
        found = self.load("Libc llvm openlibm mig", Libc="Libc-1752.120.2", llvm="llvmorg-20.1.8",
                          openlibm="v0.8.7", mig="cross_platform/bootstrap_cmds-138", other="x")
        self.assertEqual(found["macos_version"], "26.5")
        self.assertEqual([found[f"{name}_version"] for name in ("Libc", "llvm", "openlibm", "mig")],
                         ["1752.120.2", "20.1.8", "0.8.7", "138"])
        self.assertEqual(found["Libc_revision"], "a" * 40)
        self.assertEqual(found["Libc_url"], "https://example.invalid/Libc")

    def test_o_fr3_a_source_that_is_not_pinned_stops_the_build(self):
        with self.assertRaisesRegex(ValueError, "does not pin dyld"):
            self.load("dyld", Libc="Libc-1")

    def test_o_fr3_a_tag_without_a_version_stops_the_build(self):
        with self.assertRaisesRegex(ValueError, "has no version"):
            self.load("dyld", dyld="latest")

    def test_o_fr3_the_commit_named_in_revision_is_taken(self):
        def git(*arguments):
            return subprocess.run(
                ["git", "-C", str(up), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                 *arguments], check=True, text=True, stdout=subprocess.PIPE).stdout.strip()

        up = self.folder / "up"
        up.mkdir()
        git("init", "-q")
        git("config", "uploadpack.allowAnySHA1InWant", "true")
        commits = []
        for text in ("one", "two"):
            (up / "file").write_text(text)
            git("add", "file")
            git("commit", "-q", "-m", text)
            commits.append(git("rev-parse", "HEAD"))
        revision = self.folder / "revision"
        for commit, text in zip((*commits, commits[0]), ("one", "two", "one")):
            revision.write_text(f"# a comment\ngalapagos_url={up}\ngalapagos_revision={commit}\n")
            into = pins.checkout(revision, self.folder / "work")
            self.assertEqual((into / "file").read_text(), text)

        # Another repository named there is taken by its own commit.
        revision.write_text(f"galapagos_revision={commits[0]}\nlaunchd_url={up}\nlaunchd_revision={commits[1]}\n")
        self.assertEqual((pins.checkout(revision, self.folder / "launchd", "launchd") / "file").read_text(), "two")


if __name__ == "__main__":
    unittest.main()
