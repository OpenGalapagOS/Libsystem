# SPDX-License-Identifier: Apache-2.0
"""Calls functions of the files that were built, in one process of the computer that builds.

A test is a library for macOS (programs/). It and every library it needs are laid out in memory here, as
dyld would, and host.c, a program for Linux, maps that and calls it. For the other processor that is done in
QEMU. The code that runs is the built one, down to the instruction that asks the kernel. That
instruction is replaced by one that stops: host.c then gives the answer the tests need, and an ask it
does not know ends the test with its number. dyld itself is not there. dyld.c has the few answers of
its library that are asked for, and any other name of it ends the test as well.

This is for tests alone. Nothing of it is handed out, and it is no way to run a program: there is no
other process, and the only files are in a folder of the test's own.
"""

import dataclasses
import os
import pathlib
import re
import shutil
import struct
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
TOP = HERE.parent.parent
sys.path.insert(0, str(TOP / "tools"))

import macho  # noqa: E402
from processors import PROCESSORS  # noqa: E402

WORK = pathlib.Path(os.environ.get("LIBSYSTEM_WORK") or TOP / ".scratch/work").resolve()
# Where the base was built, with its sources. Another repository that tests its own files with this bench has them in
# its WORK, and names the base's here.
BASE = pathlib.Path(os.environ.get("LIBSYSTEM_BASE") or WORK).resolve()
BUILT = [name for name in PROCESSORS if (WORK / name / "root/usr/lib/libSystem.B.dylib").exists()]
HOST = {
    "x86_64": (["cc", "-static"], []),
    "arm64": (["aarch64-linux-gnu-gcc", "-static"], ["qemu-aarch64"]),
}
LANGUAGES = {".c": "c", ".m": "objective-c", ".cpp": "c++"}
DYLD = "/usr/lib/system/libdyld.dylib"
FIRST = 0x10_0000_0000
ALIGNED = 0x4000
S_THREAD_VARIABLES = 0x13
# The page the kernel shares with every program: {where: (how it is written, what)}.
SHARED = {
    "x86_64": (0x7FFF_FFE0_0000, 0x1000, {
        # MMX to SSE4.2, 64-byte lines.
        0x10: ("Q", 0x72F), 0x1E: ("H", 14), 0x20: ("I", 0x72F), 0x22: ("B", 1), 0x26: ("H", 64),
        0x34: ("3B", 1, 1, 1), 0x38: ("Q", 1 << 33), 0x4D: ("2B", 12, 12), 0x58: ("I", 1 << 31), 0x68: ("I", 1)}),
    "arm64": (0xF_FFFF_4000, 0xC000, {
        0x25: ("B", 14), 0x37: ("B", 14),
        0x8022: ("B", 1), 0x8025: ("B", 14), 0x8026: ("H", 64), 0x802F: ("B", 1), 0x8034: ("4B", 1, 1, 1, 14),
        0x8038: ("Q", 1 << 33)}),
}


def rounded(value, to=ALIGNED):
    return (value + to - 1) // to * to


@dataclasses.dataclass
class Image:
    install: str
    file: macho.File
    base: int
    memory: bytearray

    def __post_init__(self):
        self.symbols = self.file.symbols()
        self.exports = {symbol.name: symbol.address + self.base for symbol in self.symbols if symbol.exported}
        self.needs = self.file.named(*macho.DEPENDENCIES)
        self.passes_on = self.file.named(macho.LC_REEXPORT_DYLIB)

    def write(self, address, *what):
        struct.pack_into(*what[:1], self.memory, address - self.base, *what[1:])


def link_or_copy(source, target):
    try:
        os.link(source, target)
    except OSError:  # on another disk
        shutil.copy(source, target)


class Bench:
    """One test's library and all it needs, for one processor."""

    def __init__(self, processor, program, folder):
        self.processor = processor
        self.folder = pathlib.Path(folder)
        self.root = WORK / processor / "root"
        self.images = {}
        self.order = []
        self.next = FIRST
        self.missing = []
        self.variables = []
        self.test = self.load("/test.dylib", program)
        # libobjc opens it by its name.
        self.load("/usr/lib/libobjc-trampolines.dylib")
        # What stops, one for each name nobody has.
        self.stops = self.next
        self.fix()

    def load(self, install, path=None):
        if install in self.images or install == DYLD:
            return self.images.get(install)
        file = macho.File((path or self.root / install[1:]).read_bytes())
        end = max(segment.address + segment.size for segment in file.segments)
        image = self.images[install] = Image(install, file, self.next, bytearray(rounded(end)))
        self.next += rounded(end) + ALIGNED
        for segment in file.segments:
            image.memory[segment.address:segment.address + segment.file_size] = (
                file.data[segment.offset:segment.offset + segment.file_size])
        for other in image.needs:
            self.load(other)
        self.order.append(image)
        return image

    def find(self, install, name, seen=()):
        """The address of a name in a library or in those it passes on."""
        if install == DYLD:
            return self.test.exports.get(name)
        image = self.images[install]
        if name in image.exports:
            return image.exports[name]
        for other in image.passes_on:
            if other not in seen and (found := self.find(other, name, (*seen, install))):
                return found
        return None

    def address(self, image, fixup):
        if fixup.library >= 0:
            library = image.needs[fixup.library - 1] if fixup.library else image.install
            found = self.find(library, fixup.name)
        else:
            # The first that has it.
            found = next((one.exports[fixup.name] for one in self.order if fixup.name in one.exports), None)
        if found is None and not fixup.weak:
            if fixup.name not in self.missing:
                self.missing.append(fixup.name)
            return self.stops + 4 * self.missing.index(fixup.name) + fixup.target
        return found + fixup.target if found else 0

    def fix(self):
        for image in self.order:
            for fixup in image.file.fixups():
                value = self.address(image, fixup) if fixup.name else fixup.target + image.base
                image.write(fixup.address + image.base, "<Q", value)
            for section in image.file.sections:
                begin, end = section.address, section.address + section.size
                if section.kind == S_THREAD_VARIABLES:
                    # Each thread gets its own of what the file has, from host.c. Their place is among those of
                    # the thread that the system keeps for itself and no part uses here.
                    parts = [other for other in image.file.sections if other.kind in (0x11, 0x12)]
                    data = min(other.address for other in parts)
                    key = 233 + len(self.variables)
                    self.variables.append(f"variables {key:x} {image.base + data:x}"
                                          f" {max(other.address + other.size for other in parts) - data:x}")
                    for at in range(begin, end, 24):
                        image.write(image.base + at, "<2Q", self.test.exports["__tlv_bootstrap"], key)
                if section.name == "__text":
                    self.stop_asking(image, begin, end)
        listed = self.test.exports.get("_bench_images")
        assert len(self.order) < 96, "dyld.c has no room for so many libraries"
        for number, image in enumerate(self.order):
            objc = any(section.name == "__objc_imageinfo" for section in image.file.sections)
            self.test.write(listed + 128 * number, "<3Q104s", image.base, len(image.memory), objc,
                            image.install.encode()[:103])

    def stop_asking(self, image, begin, end):
        """The instructions for the kernel become ones that stop. Only libsystem_kernel has them, and
        one function of libsystem_platform."""
        memory = image.memory
        if self.processor == "x86_64":
            if image.install.endswith(("/libsystem_kernel.dylib", "/libsystem_platform.dylib")):
                while (begin := memory.find(b"\x0f\x05", begin, end)) >= 0:
                    memory[begin:begin + 2] = b"\x0f\x0b"
            return
        words = memoryview(memory)[begin:end].cast("I")
        for at, word in enumerate(words):
            if word == 0xD4001001:  # svc #0x80
                words[at] = 0
            elif word & 0xFFFFFFE0 == 0xD53BD060:
                # Linux gives a program no TPIDRRO_EL0 to set, and host.c changes the other one.
                words[at] = word & 0x1F | 0xD53BD040
            elif word & 0xFFFFFFE0 == 0xD53BD040:
                # Which, as macOS has it, holds the number of the processor: 0.
                words[at] = word & 0x1F | 0xD2800000
        words.release()

    def host(self):
        compiler, runner = HOST[self.processor]
        program = WORK / self.processor / "obj/bench"
        source = HERE / "host.c"
        newest = max(path.stat().st_mtime for path in (source, HERE / "kernel.h"))
        if not program.exists() or program.stat().st_mtime < newest:
            program.parent.mkdir(parents=True, exist_ok=True)
            # Made beside it and then put there in one step, because other tests may run it now.
            made = program.with_name(f"bench.{pathlib.Path(self.folder).name}")
            subprocess.run([*compiler, "-O1", "-g", "-Wall", "-Werror", "-pthread", "-fno-stack-protector", "-o", made, source],
                           check=True)
            made.replace(program)
        return [*runner, str(program)]

    def files(self):
        """The folder that is `/` to the test: empty but for the times of the world, where macOS has them, and for
        the fonts, where a repository that builds on this one has put some into the system."""
        folder = self.folder / "files"
        zones = folder / "private/var/db/timezone"
        if not folder.exists():
            zones.mkdir(parents=True)
            (zones / "zoneinfo").symlink_to("/usr/share/zoneinfo")
            (folder / "private/tmp").mkdir()
            for name in ("tmp", "var"):
                (folder / name).symlink_to(f"private/{name}")
            fonts = "System/Library/Fonts"
            if (self.root / fonts).is_dir():
                # The same files, and no link to the folder: a program sees where a link leads.
                shutil.copytree(self.root / fonts, folder / fonts, copy_function=link_or_copy)
        return folder

    def run(self):
        """(what the program ended with, what it wrote)."""
        data = bytearray()
        plan = []
        for image in self.order:
            plan.append(f"map {image.base:x} {len(image.memory):x} {len(data):x}")
            data += image.memory
        count = rounded(4 * len(self.missing) + 1)
        plan.append(f"map {self.stops:x} {count:x} {len(data):x}")
        data += (b"\x0f\x0b\x0f\x0b" if self.processor == "x86_64" else bytes(4)) * (count // 4)
        where, size, fields = SHARED[self.processor]
        page = bytearray(size)
        for at, (form, *values) in fields.items():
            struct.pack_into(f"<{form}", page, at, *values)
        plan.append(f"map {where:x} {size:x} {len(data):x}")
        data += page
        # The test is the program, too: it is asked for what a program has in its file.
        plan.append(f"time {where:x}")
        plan.append(f"program {self.test.base:x}")
        plan += self.variables
        plan += [f"says {symbol.address + image.base:x}" for image in self.order for symbol in image.symbols
                 if symbol.name == "_gCRAnnotations"]
        # libSystem starts first, as dyld does it, and with it its members and libobjc.
        system = "/usr/lib/libSystem.B.dylib"
        for image in sorted(self.order, key=lambda one: one.install != system):
            for section in image.file.initializers():
                form, wide = ("<I", 4) if section.kind == macho.S_INIT_FUNC_OFFSETS else ("<Q", 8)
                for at in range(section.address, section.address + section.size, wide):
                    value = struct.unpack_from(form, image.memory, at)[0]
                    plan.append(f"start {value + (image.base if wide == 4 else 0):x}")
            if image.install == system:
                plan.append(f"start {self.test.exports['_bench_begin']:x}")
        plan.append(f"main {self.test.exports['_bench_start']:x}")
        (self.folder / "memory").write_bytes(data)
        (self.folder / "plan").write_text("\n".join(plan) + "\n")
        done = subprocess.run([*self.host(), self.folder / "plan", self.folder / "memory"], text=True,
                              env={**os.environ, "BENCH_FILES": str(self.files())},
                              errors="replace", stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=300)
        return done.returncode, re.sub(r"<([0-9a-f]+)>", lambda found: self.name(int(found[1], 16)), done.stdout)

    def name(self, address):
        if 0 <= address - self.stops < 4 * len(self.missing):
            return f"{self.missing[(address - self.stops) // 4]}, which nobody has here"
        for image in self.order:
            if 0 <= address - image.base < len(image.memory):
                before = [symbol for symbol in image.symbols if symbol.address + image.base <= address]
                if before:
                    nearest = max(before, key=lambda symbol: symbol.address)
                    away = address - image.base - nearest.address
                    return f"{nearest.name}+{away:#x} in {pathlib.PurePath(image.install).name}"
        return f"{address:#x}"


# The tests that have one of the system's services in them: its objects, its first file, and where its headers are.
NOTIFYD = ("notifyd", "notifyd_notifyd.c", "src/Libnotify", "src/Libnotify/notifyd")
SERVICES = {"notifications.c": NOTIFYD, "broadcasts.c": NOTIFYD, "settings.c": NOTIFYD, "pasteboard.c": NOTIFYD, "log.c": NOTIFYD}
# The tests that take a source of the system, and what they ask of the compiler for each processor.
WITH_SOURCES = {"signed_blocks.c": {"arm64": ("-mcpu=apple-a12", "-Xclang", "-fptrauth-intrinsics"), "x86_64": ()}}


def compiled(processor, source, folder, *flags):
    """A test's library, of its source and dyld.c, against the headers and libraries that were built."""
    own = PROCESSORS[processor]
    sdk, root = WORK / processor / "sdk", WORK / processor / "root"
    llvm = subprocess.run([os.environ.get("LIBSYSTEM_LLVM", "") and
                           os.path.join(os.environ["LIBSYSTEM_LLVM"], "clang") or "clang-20",
                           "-print-prog-name=clang"], check=True, text=True, stdout=subprocess.PIPE).stdout.strip()
    target = pathlib.Path(folder) / f"{processor}.dylib"
    libraries = []
    if source.name in SERVICES:
        # The service's first file is in the test, which begins it. The others are as they were built.
        made, (name, first, *places) = BASE / processor / "obj", SERVICES[source.name]
        libraries = [*(item for item in sorted((made / name).glob("*.o")) if first not in item.name),
                     made / "libcrash_info.a"]
        flags = (*flags, "-I", BASE, f"--embed-dir={BASE}", "-I", made / "made/notify",
                 *(flag for place in places for flag in ("-I", BASE / place)))
    if source.name in WITH_SOURCES:
        flags = (*flags, "-I", BASE, *WITH_SOURCES[source.name][processor])
    if source.suffix == ".cpp":
        flags = (*flags, "-stdlib++-isystem", sdk / "usr/include/c++/v1")
        libraries.append(root / "usr/lib/libc++.1.dylib")
    if source.suffix == ".m":
        # The services are C, which keeps its blocks itself.
        flags = (*flags, "-fno-objc-arc" if source.name in SERVICES else "-fobjc-arc", "-fobjc-exceptions")
    subprocess.run([
        llvm, f"--target={processor}-apple-macos26.5", *own.flags, "-isysroot", sdk, "-O1", "-g0", "-w",
        "-fno-builtin", "-fno-stack-protector", "-I", HERE, "-x", "c", HERE / "dyld.c",
        "-x", LANGUAGES[source.suffix], *flags, source, "-x", "none",
        "-fuse-ld=lld", "-nostdlib", "-dynamiclib", "-Wl,-w", "-Wl,-fixup_chains",
        "-Wl,-install_name,/test.dylib",
        f"-Wl,-syslibroot,{root}", root / "usr/lib/libSystem.B.dylib", root / "usr/lib/libobjc.A.dylib",
        *libraries, "-o", target], check=True)
    return target
