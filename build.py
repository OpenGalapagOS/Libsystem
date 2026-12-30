# SPDX-License-Identifier: Apache-2.0
"""Builds the base of GalapagOS from published sources, on Linux without a Mac:

    build.py fetch      the sources GalapagOS pins, with this repository's patches
    build.py headers    also the build's own tools and the headers everything is compiled with
    build.py build      also dyld, libSystem and its members, libc++, libobjc and the first program
    build.py check      also what is checked of the files (tools/check.py), and the tests that need the
                        sources (tests/sourced/)

It needs an x86_64 Linux with the programs in NEEDED and CHECKING below and clang, lld and LLVM 20. The files are
in <work>/root, the licences that go wherever they go in <work>/out/licences, and what failed in
<work>/out/summary.txt. A library that fails does not stop the others.

LIBSYSTEM_WORK        the folder for everything that is fetched and built, by default .scratch/work
LIBSYSTEM_JOBS        compilers at once, by default one for each processor
LIBSYSTEM_LLVM        the folder of clang and LLVM's programs, by default clang-20's
LIBSYSTEM_GALAPAGOS   a checkout of GalapagOS to take the sources of, by default the commit in
                      `revision`, which is fetched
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


def llvm_folder():
    if folder := os.environ.get("LIBSYSTEM_LLVM"):
        return pathlib.Path(folder)
    if not shutil.which("clang-20"):
        return None
    return pathlib.Path(subprocess.run(
        ["clang-20", "-print-prog-name=clang"], check=True, text=True,
        stdout=subprocess.PIPE).stdout.strip()).parent


def sourced(work):
    """What fails of the tests that compile files of the sources for this computer."""
    wrong = []
    for test in sorted((HERE / "tests/sourced").glob("*_test.py")):
        done = subprocess.run([sys.executable, str(test)], text=True, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, env={**os.environ, "LIBSYSTEM_WORK": str(work)})
        print(done.stdout, end="", flush=True)
        if done.returncode:
            wrong.append(f"{test.relative_to(HERE)} failed")
    return wrong


def finish(builder, wrong):
    text = builder.summary()
    if wrong is not None:
        text += "\n" + ("the files are as they should be\n" if not wrong else
                        f"{len(wrong)} things are wrong with the files:\n"
                        + "".join(f"  {line}\n" for line in wrong))
    (builder.out / "summary.txt").write_text(text)
    print(text)
    return 1 if builder.failures or wrong else 0


def main():
    stage = sys.argv[1] if len(sys.argv) == 2 else ""
    if stage not in STAGES:
        print(__doc__, file=sys.stderr)
        return 2
    if (platform.system(), platform.machine()) != ("Linux", "x86_64"):
        print("this is built on Linux on x86_64", file=sys.stderr)
        return 2
    work = pathlib.Path(os.environ.get("LIBSYSTEM_WORK") or HERE / ".scratch/work").resolve()
    work.mkdir(parents=True, exist_ok=True)
    jobs = int(os.environ.get("LIBSYSTEM_JOBS") or os.cpu_count())

    own = os.environ.get("LIBSYSTEM_GALAPAGOS")
    galapagos = (pathlib.Path(own).resolve() if own else
                 pins.checkout(HERE / "revision", work / "GalapagOS"))
    pinned = pins.load(galapagos)
    fetch(work, galapagos)
    if stage == "fetch":
        return 0

    llvm = llvm_folder()
    missing = [name for name in NEEDED + (CHECKING if stage == "check" else [])
               if not shutil.which(name)]
    missing += [name for name in LLVM if not (llvm and (llvm / name).exists())]
    if missing:
        print("not found:", *missing, file=sys.stderr)
        return 2
    shutil.rmtree(work / "out", ignore_errors=True)
    shutil.rmtree(work / "obj", ignore_errors=True)
    (work / "obj").mkdir()
    host.make(work / "src", work / "host", pinned)
    builder = Builder(HERE, work, pinned["macos_version"], llvm, jobs)
    for step, what in Headers(HERE, work / "src", work / "sdk", work / "host", llvm, jobs).make():
        builder.log("headers", f"### {step}\n{what}\n")
        builder.fail("headers", step, what)
    if stage == "headers":
        return finish(builder, None)

    libraries = Libraries(builder, pinned, work / "host")
    libraries.make()
    # Whoever is given the files is given these.
    for name in licences.write(work / "src", pinned, builder.out / "licences"):
        builder.fail("licences", name, "error: neither the source nor a file of it names a licence")
    wrong = None
    if stage == "check":
        try:
            wrong = Check(builder, libraries.members).make()
        except Exception:  # noqa: BLE001: the summary of the build is still written
            wrong = [traceback.format_exc()]
        wrong += sourced(work)
    return finish(builder, wrong)


if __name__ == "__main__":
    sys.exit(main())
