# SPDX-License-Identifier: Apache-2.0
"""Builds the base of GalapagOS from published sources, on Linux without a Mac:

    build.py fetch      the sources GalapagOS pins, with this repository's patches
    build.py headers    also the build's own tools and the headers everything is compiled with
    build.py build      also dyld, libSystem and its members, libc++, libobjc and the first program
    build.py check      also what is checked of the files (tools/check.py), the tests that need the
                        sources (tests/sourced/), and those that call the files (tests/built/)

It needs an x86_64 Linux with the programs in NEEDED and CHECKING below and clang, lld and LLVM 20. Each
processor has a folder of its own, <work>/x86_64 and <work>/arm64: the files are in root/, and what
failed is in out/summary.txt. The licences that go wherever the files go are in <work>/licences. A
library that fails does not stop the others.

LIBSYSTEM_WORK        the folder for everything that is fetched and built, by default .scratch/work
LIBSYSTEM_PROCESSORS  the processors to build for, by default all: "x86_64 arm64"
LIBSYSTEM_JOBS        compilers at once, by default one for each processor
LIBSYSTEM_LLVM        the folder of clang and LLVM's programs, by default clang-20's
LIBSYSTEM_GALAPAGOS   a checkout of GalapagOS to take the sources of, by default the commit in
                      `revision`, which is fetched
LIBSYSTEM_LAUNCHD     a checkout of launchd to take libxpc of, as it stands there, by default the commit in
                      `revision`
"""

import hashlib
import os
import pathlib
import platform
import shutil
import subprocess
import sys
import traceback

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "tools"))

from builder import Builder  # noqa: E402
from check import Check  # noqa: E402
from headers import Headers  # noqa: E402
import host  # noqa: E402
import licences  # noqa: E402
from libraries import Libraries  # noqa: E402
import pins  # noqa: E402
from processors import PROCESSORS  # noqa: E402

STAGES = ("fetch", "headers", "build", "check")
NEEDED = "cc awk bison flex m4 patch perl rpcgen unifdef".split()
CHECKING = "aarch64-linux-gnu-gcc qemu-aarch64".split()
LLVM = "clang clang++ ld64.lld llvm-ar llvm-nm".split()


def fetch(work, galapagos):
    """GalapagOS's own script gets the sources, leaves out what may not be handed on, and applies
    the patches. It runs again only when a pin, a patch or the list of sources changed."""
    patches = sorted((HERE / "patches").glob("*/*.patch"))
    state = hashlib.sha256("\n".join(pins.SOURCES).encode())
    for path in (galapagos / "systems/versions.toml", galapagos / "scripts/sources.py", *patches):
        state.update(path.read_bytes())
    mark = work / "fetched"
    if mark.exists() and mark.read_text() == state.hexdigest():
        return
    mark.unlink(missing_ok=True)
    shutil.rmtree(work / "src", ignore_errors=True)
    script = [sys.executable, str(galapagos / "scripts/sources.py")]
    kept = ["--sources", str(work / "sources")]
    subprocess.run([*script, "fetch", *pins.SOURCES, *kept], check=True)
    subprocess.run([*script, "prepare", *pins.SOURCES, *kept, "--into", str(work / "src"),
                    "--patches", str(HERE / "patches")], check=True)
    mark.write_text(state.hexdigest())


def ours(work):
    """libxpc is of this project's own launchd. Its folder in src/ is as those of the sources are."""
    own = os.environ.get("LIBSYSTEM_LAUNCHD")
    source = (pathlib.Path(own).resolve() if own else
              pins.checkout(HERE / "revision", work / "launchd", "launchd"))
    into = work / "src/launchd"
    shutil.rmtree(into, ignore_errors=True)
    shutil.copytree(source, into, ignore=shutil.ignore_patterns(".git", ".scratch"))
    return {name: value for name, value in pins.settings(HERE / "revision").items() if name.startswith("launchd_")}


def llvm_folder():
    if folder := os.environ.get("LIBSYSTEM_LLVM"):
        return pathlib.Path(folder)
    if not shutil.which("clang-20"):
        return None
    return pathlib.Path(subprocess.run(
        ["clang-20", "-print-prog-name=clang"], check=True, text=True,
        stdout=subprocess.PIPE).stdout.strip()).parent


def tested(work, folder):
    """What fails of the tests in a folder of tests/ that need what the build has."""
    wrong = []
    for test in sorted((HERE / "tests" / folder).glob("*_test.py")):
        done = subprocess.run([sys.executable, str(test)], text=True, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, env={**os.environ, "LIBSYSTEM_WORK": str(work)})
        print(done.stdout, end="", flush=True)
        if done.returncode:
            wrong.append(f"{test.relative_to(HERE)} failed")
    return wrong


def build(processor, work, pinned, llvm, jobs, stage):
    """Everything for one processor. Whether nothing failed, and what is wrong with the files."""
    folder = work / processor.name
    for name in ("out", "obj"):
        shutil.rmtree(folder / name, ignore_errors=True)
        (folder / name).mkdir(parents=True)
    builder = Builder(HERE, work / "src", folder, processor, pinned["macos_version"], llvm, jobs)
    headers = Headers(HERE, builder.src, builder.sdk, work / "host", processor, llvm, jobs)
    for step, what in headers.make():
        builder.log("headers", f"### {step}\n{what}\n")
        builder.fail("headers", step, what)
    wrong = []
    text = builder.summary()
    if stage != "headers":
        libraries = Libraries(builder, pinned, work / "host")
        libraries.make()
        text = builder.summary()
    if stage == "check":
        try:
            wrong = Check(builder, libraries.members).make()
        except Exception:  # noqa: BLE001: the summary of the build is still written
            wrong = [traceback.format_exc()]
        text += "\n" + told(wrong, "the files")
    (builder.out / "summary.txt").write_text(text)
    print(f"{processor.name}\n\n{text}", flush=True)
    return not builder.failures and not wrong


def told(wrong, what):
    if not wrong:
        return f"{what} are as they should be\n"
    return f"{len(wrong)} things are wrong with {what}:\n" + "".join(f"  {line}\n" for line in wrong)


def main():
    stage = sys.argv[1] if len(sys.argv) == 2 else ""
    if stage not in STAGES:
        print(__doc__, file=sys.stderr)
        return 2
    if (platform.system(), platform.machine()) != ("Linux", "x86_64"):
        print("this is built on Linux on x86_64", file=sys.stderr)
        return 2
    wanted = (os.environ.get("LIBSYSTEM_PROCESSORS") or " ".join(PROCESSORS)).split()
    if unknown := [name for name in wanted if name not in PROCESSORS]:
        print("not a processor this is built for:", *unknown, file=sys.stderr)
        return 2
    work = pathlib.Path(os.environ.get("LIBSYSTEM_WORK") or HERE / ".scratch/work").resolve()
    work.mkdir(parents=True, exist_ok=True)
    jobs = int(os.environ.get("LIBSYSTEM_JOBS") or os.cpu_count())

    own = os.environ.get("LIBSYSTEM_GALAPAGOS")
    galapagos = (pathlib.Path(own).resolve() if own else
                 pins.checkout(HERE / "revision", work / "GalapagOS"))
    pinned = pins.load(galapagos)
    fetch(work, galapagos)
    pinned |= ours(work)
    if stage == "fetch":
        return 0

    llvm = llvm_folder()
    missing = [name for name in NEEDED + (CHECKING if stage == "check" else [])
               if not shutil.which(name)]
    missing += [name for name in LLVM if not (llvm and (llvm / name).exists())]
    if missing:
        print("not found:", *missing, file=sys.stderr)
        return 2
    host.make(work / "src", work / "host", pinned)
    # Every one is built, also after one that failed.
    good = [build(PROCESSORS[name], work, pinned, llvm, jobs, stage) for name in wanted]
    wrong = []
    if stage != "headers":
        # Whoever is given the files is given these.
        shutil.rmtree(work / "licences", ignore_errors=True)
        wrong = [f"{name}: neither the source nor a file of it names a licence"
                 for name in licences.write(work / "src", pinned, work / "licences")]
        print(told(wrong, "the licences"), end="")
    if stage == "check":
        for folder, what in (("sourced", "the tests with the sources"), ("built", "the tests with the files")):
            failed = tested(work, folder)
            print(told(failed, what), end="")
            wrong += failed
    return 0 if all(good) and not wrong else 1


if __name__ == "__main__":
    sys.exit(main())
