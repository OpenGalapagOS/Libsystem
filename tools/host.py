# SPDX-License-Identifier: Apache-2.0
"""What Apple's own build takes from its computer and Linux does not have, made from the pinned
sources alone:

    <folder>/bin/mig, migcom        the generator of the kernel's message interfaces
    <folder>/sdk/usr/include        the headers that say since which release a name is there
    <folder>/sdk/usr/local/libexec/availability.pl
                                    the script that adds the releases to other headers

The kernel itself is not configured and not built: nothing of user space needs that.
"""

import pathlib
import shutil
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
# What each template is called where it is installed, if not by its own name.
INSTALLED = {"os_availability.h": "os/availability.h"}


def run(command, **options):
    done = subprocess.run([str(part) for part in command], text=True, errors="replace",
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, **options)
    if done.returncode:
        raise RuntimeError(f"{pathlib.PurePath(str(command[0])).name}: error: {done.stdout.strip()[-600:]}")


def mig(src, folder, version):
    source = src / "mig/migcom.tproj"
    made, bin = folder / "mig", folder / "bin"
    made.mkdir(parents=True, exist_ok=True)
    bin.mkdir(parents=True, exist_ok=True)
    # The two are written where nothing else is, so the sources stay as they were prepared.
    run(["bison", "-y", "-d", "-o", made / "parser.c", source / "parser.y"])
    run(["flex", "-o", made / "lexxer.c", source / "lexxer.l"])
    names = "error global header mig routine server statement string type user utils".split()
    run(["cc", "-O1", "-w", "-std=gnu17", f'-DMIG_VERSION="bootstrap_cmds-{version}"',
         "-I", made, "-I", source, "-I", src / "mig/compat/non_apple", "-o", bin / "migcom",
         made / "parser.c", made / "lexxer.c", *(source / f"{name}.c" for name in names)])
    shutil.copyfile(source / "mig.sh", bin / "mig")
    (bin / "mig").chmod(0o755)


def availability(src, folder, version):
    source = src / "AvailabilityVersions"
    include, libexec = folder / "sdk/usr/include", folder / "sdk/usr/local/libexec"
    (include / "os").mkdir(parents=True, exist_ok=True)
    libexec.mkdir(parents=True, exist_ok=True)
    script = libexec / "availability.pl"
    run([sys.executable, source / "availability", "--av_version", version, "--preprocess",
         source / "availability", script])
    script.chmod(0o755)
    for template in sorted((source / "templates").glob("*.h")):
        run([sys.executable, script, "--preprocess", template,
             include / INSTALLED.get(template.name, template.name)])
    shutil.copyfile(HERE / "sdk/TargetConditionals.h", include / "TargetConditionals.h")


def make(src, folder, pins):
    shutil.rmtree(folder, ignore_errors=True)
    mig(src, folder, pins["mig_version"])
    availability(src, folder, pins["AvailabilityVersions_version"])
