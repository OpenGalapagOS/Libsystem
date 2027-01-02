# SPDX-License-Identifier: Apache-2.0
"""The pinned sources, which are GalapagOS's (systems/versions.toml there)."""

import pathlib
import re
import subprocess
import tomllib

# The sources of this repository's libraries, by their names in versions.toml. The two at the end
# are for the build alone.
SOURCES = """xnu dyld Libc libpthread libmalloc Libsystem CommonCrypto objc4 swift-corelibs-libdispatch
    libdispatch libplatform Libinfo Libnotify copyfile removefile libutil architecture Librpcsvc libresolv
    cctools Libm CarbonHeaders llvm openlibm openssl mig AvailabilityVersions""".split()


def settings(path):
    result = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#"):
            name, value = line.split("=", 1)
            result[name] = value
    return result


def checkout(revision, folder, name="galapagos"):
    """The repository `name` at its commit in `revision`, and nothing else in its folder."""
    wanted = settings(revision)

    def git(*arguments):
        return subprocess.run(["git", "-C", str(folder), *arguments], check=True, text=True,
                              stdout=subprocess.PIPE).stdout.strip()

    if not (folder / ".git").is_dir():
        folder.mkdir(parents=True, exist_ok=True)
        git("init", "-q")
    known = subprocess.run(["git", "-C", str(folder), "rev-parse", "-q", "--verify", "HEAD"],
                           text=True, stdout=subprocess.PIPE).stdout.strip()
    if known != wanted[f"{name}_revision"]:
        git("fetch", "-q", "--depth", "1", wanted[f"{name}_url"], wanted[f"{name}_revision"])
        git("checkout", "-q", "-f", "--detach", wanted[f"{name}_revision"])
    return folder


def load(galapagos):
    """What the build is told of each source: <name>_url, <name>_revision and <name>_version."""
    data = tomllib.loads((pathlib.Path(galapagos) / "systems/versions.toml").read_text(encoding="utf-8"))
    pins = {"macos_version": data["target"]["macos"]}
    known = {source["name"]: source for source in data["source"]}
    for name in SOURCES:
        if name not in known:
            raise ValueError(f"GalapagOS does not pin {name}")
        source = known[name]
        # Libc-1752.120.2, llvmorg-20.1.8, v0.8.7, swift-6.4.4-RELEASE
        number = re.search(r"(?:^v|-)(\d+(?:\.\d+)*)(?:-RELEASE)?$", source["tag"])
        if not number:
            raise ValueError(f"the tag of {name} has no version: {source['tag']}")
        pins |= {f"{name}_url": source["url"], f"{name}_revision": source["commit"],
                 f"{name}_version": number[1]}
    return pins
