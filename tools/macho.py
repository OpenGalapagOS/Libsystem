# SPDX-License-Identifier: Apache-2.0
"""Reads Mach-O files for x86_64 and arm64, and makes the dynamic linker's file of a linked program.

Apple's linker writes a file of dyld's kind (MH_DYLINKER), and lld does not. The two differ in the
file's type and in how the start is said: the kernel starts dyld from a thread's registers, and a
program at an offset (LC_MAIN) that dyld reads. Everything else a linked program has already.
"""

import dataclasses
import hashlib
import struct

MAGIC_64 = 0xFEEDFACF
X86_64, ARM64 = 0x01000007, 0x0100000C
MH_EXECUTE, MH_DYLIB, MH_DYLINKER = 2, 6, 7
MH_PIE = 0x200000

LC_SYMTAB, LC_UNIXTHREAD, LC_LOAD_DYLIB, LC_ID_DYLIB = 0x2, 0x5, 0xC, 0xD
LC_LOAD_DYLINKER, LC_ID_DYLINKER, LC_SEGMENT_64, LC_CODE_SIGNATURE = 0xE, 0xF, 0x19, 0x1D
LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LOAD_UPWARD_DYLIB = 0x80000018, 0x8000001F, 0x80000023
LC_RPATH, LC_MAIN, LC_BUILD_VERSION = 0x8000001C, 0x80000028, 0x32
LC_DYLD_CHAINED_FIXUPS = 0x80000034
DEPENDENCIES = (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LOAD_UPWARD_DYLIB)

S_MOD_INIT_FUNC_POINTERS, S_INIT_FUNC_OFFSETS = 0x9, 0x16

HEADER = struct.Struct("<8I")
SEGMENT = struct.Struct("<2I16s4Q4I")
SECTION = struct.Struct("<16s16s2Q8I")
# The registers a thread starts with: their kind, how many of 8 bytes there are, and which one says
# where it starts. x86_THREAD_STATE64 has it in rip. ARM_THREAD_STATE64 has it in pc, after x0 to x28,
# fp, lr and sp, and before cpsr and its padding.
THREADS = {X86_64: (4, 21, 16), ARM64: (6, 34, 32)}

SIGNATURE, CODE_DIRECTORY = 0xFADE0CC0, 0xFADE0C02


@dataclasses.dataclass
class Symbol:
    name: str
    address: int
    section: int
    exported: bool


@dataclasses.dataclass
class Fixup:
    """An address in the file that is written when it is loaded: that of another place in the file
    (`target`), or of a name in the library with this number in the file's list."""

    address: int
    target: int
    name: str = None
    library: int = 0
    weak: bool = False


@dataclasses.dataclass
class Section:
    segment: str
    name: str
    address: int
    size: int
    offset: int
    kind: int


@dataclasses.dataclass
class Segment:
    name: str
    address: int
    size: int
    offset: int
    file_size: int


def text(raw):
    return raw.split(b"\0")[0].decode()


class File:
    def __init__(self, data):
        self.data = data
        magic, self.processor, self.subtype, self.type, count, size, self.flags, _ = (
            HEADER.unpack_from(data))
        if magic != MAGIC_64 or self.processor not in THREADS:
            raise ValueError("not a Mach-O file for x86_64 or arm64")
        self.commands = []
        self.segments = []
        self.sections = []
        offset = HEADER.size
        for _ in range(count):
            command, length = struct.unpack_from("<2I", data, offset)
            if length < 8 or offset + length > HEADER.size + size:
                raise ValueError(f"a load command at {offset:#x} does not fit")
            self.commands.append((command, data[offset:offset + length]))
            if command == LC_SEGMENT_64:
                self._segment(data, offset)
            offset += length
        self.commands_end = offset

    def _segment(self, data, offset):
        _, _, name, address, size, start, file_size, _, _, sections, _ = SEGMENT.unpack_from(
            data, offset)
        self.segments.append(Segment(text(name), address, size, start, file_size))
        for number in range(sections):
            section, segment, where, length, begin, _, _, _, flags, _, _, _ = SECTION.unpack_from(
                data, offset + SEGMENT.size + number * SECTION.size)
            self.sections.append(
                Section(text(segment), text(section), where, length, begin, flags & 0xFF))

    def named(self, *kinds):
        """The path in each command of these kinds (a library's or the dynamic linker's)."""
        return [text(raw[struct.unpack_from("<I", raw, 8)[0]:])
                for command, raw in self.commands if command in kinds]

    def one(self, kind):
        found = [raw for command, raw in self.commands if command == kind]
        return found[0] if len(found) == 1 else None

    def symbols(self):
        """Every name the file has itself."""
        raw = self.one(LC_SYMTAB)
        if raw is None:
            return []
        table, count, strings, _ = struct.unpack_from("<4I", raw, 8)
        found = []
        for number in range(count):
            name, kind, section, _, value = struct.unpack_from("<I2BHQ", self.data, table + 16 * number)
            # Not one for a debugger, and in a section or a number of its own.
            if kind & 0xE0 or kind & 0x0E not in (0x0E, 0x02):
                continue
            begin = strings + name
            found.append(Symbol(self.data[begin:self.data.index(b"\0", begin)].decode(), value, section,
                                bool(kind & 1) and not kind & 0x10))
        return found

    def fixups(self):
        """What is written into the file when it is loaded (LC_DYLD_CHAINED_FIXUPS)."""
        raw = self.one(LC_DYLD_CHAINED_FIXUPS)
        if raw is None:
            return
        data, start = self.data, struct.unpack_from("<I", raw, 8)[0]
        _, starts, imports, names, count, form, _ = struct.unpack_from("<7I", data, start)
        listed = []
        for number in range(count):
            if form == 3:
                word, more = struct.unpack_from("<2Q", data, start + imports + 16 * number)
                library, weak, name = word & 0xFFFF, word >> 16 & 1, word >> 32
                library -= 0x10000 if library > 0xFFF0 else 0
            else:
                size = {1: 4, 2: 8}[form]
                word = struct.unpack_from("<I", data, start + imports + size * number)[0]
                more = struct.unpack_from("<i", data, start + imports + size * number + 4)[0] if form == 2 else 0
                library, weak, name = word & 0xFF, word >> 8 & 1, word >> 9
                library -= 0x100 if library > 0xF0 else 0
            begin = start + names + name
            listed.append((data[begin:data.index(b"\0", begin)].decode(), library, bool(weak), more))
        starts += start
        base = next(segment.address for segment in self.segments if segment.name == "__TEXT")
        for number in range(struct.unpack_from("<I", data, starts)[0]):
            offset = struct.unpack_from("<I", data, starts + 4 + 4 * number)[0]
            if not offset:
                continue
            _, page, form, _, _, pages = struct.unpack_from("<I2HQIH", data, starts + offset)
            if form not in (2, 6):
                raise ValueError(f"chained fixups of the kind {form}")
            segment = self.segments[number]
            for index in range(pages):
                at = struct.unpack_from("<H", data, starts + offset + 22 + 2 * index)[0]
                while at != 0xFFFF:
                    place = index * page + at
                    word = struct.unpack_from("<Q", data, segment.offset + place)[0]
                    if word >> 63:
                        name, library, weak, more = listed[word & 0xFFFFFF]
                        yield Fixup(segment.address + place, more + (word >> 24 & 0xFF), name, library, weak)
                    else:
                        target = (word & 0xFFFFFFFFF) + (base if form == 6 else 0)
                        yield Fixup(segment.address + place, target | (word >> 36 & 0xFF) << 56)
                    step = word >> 51 & 0xFFF
                    at = at + 4 * step if step else 0xFFFF

    def initializers(self):
        return [section for section in self.sections if section.size and section.kind in (
            S_MOD_INIT_FUNC_POINTERS, S_INIT_FUNC_OFFSETS)]

    def entry(self):
        """The address the kernel starts the file at, if a thread's registers say it."""
        raw = self.one(LC_UNIXTHREAD)
        if raw is None:
            return None
        return struct.unpack_from("<Q", raw, 16 + 8 * THREADS[self.processor][2])[0]


def signature(data):
    """Where the code directory of a file's signature is, or None without a signature."""
    raw = File(data).one(LC_CODE_SIGNATURE)
    if raw is None:
        return None
    start = struct.unpack_from("<I", raw, 8)[0]
    magic, _, count = struct.unpack_from(">3I", data, start)
    for number in range(count):
        _, offset = struct.unpack_from(">2I", data, start + 12 + 8 * number)
        if magic == SIGNATURE and struct.unpack_from(">I", data, start + offset)[0] == CODE_DIRECTORY:
            return start + offset
    raise ValueError("the signature has no code directory")


def page_hashes(data, directory):
    """(where a page's hash is, what it should be) for each page the signature covers."""
    first = struct.unpack_from(">I", data, directory + 16)[0]
    count, limit = struct.unpack_from(">2I", data, directory + 28)
    size, kind, _, page = struct.unpack_from("4B", data, directory + 36)
    if (size, kind) != (32, 2):
        raise ValueError("the signature's hashes are not SHA-256")
    for number in range(count):
        begin = number << page
        content = bytes(data[begin:min(begin + (1 << page), limit)])
        yield directory + first + number * size, hashlib.sha256(content).digest()


def signed(data):
    """Whether every page of the file has the hash its signature says."""
    directory = signature(data)
    return directory is not None and all(
        data[where:where + len(digest)] == digest for where, digest in page_hashes(data, directory))


def rewritten(data, commands, kind, flags):
    """The file with other load commands, and with a signature that is of it again."""
    file = File(data)
    room = min(section.offset for section in file.sections if section.offset)
    written = b"".join(commands)
    if HEADER.size + len(written) > room:
        raise ValueError("no room for the load commands: link with a larger -headerpad")
    result = bytearray(data)
    HEADER.pack_into(result, 0, MAGIC_64, file.processor, file.subtype, kind, len(commands), len(written),
                     flags, 0)
    result[HEADER.size:room] = written.ljust(room - HEADER.size, b"\0")
    directory = signature(result)
    if directory is None:
        raise ValueError("the file is not signed")
    # The linker says of a program that it is the main one.
    if kind != MH_EXECUTE and struct.unpack_from(">I", result, directory + 8)[0] >= 0x20400:
        struct.pack_into(">Q", result, directory + 80, 0)
    for where, digest in list(page_hashes(result, directory)):
        result[where:where + len(digest)] = digest
    return bytes(result)


def once(data):
    """The file with each library in its list one time. For a library that is passed on lld writes that the
    file needs it and that it passes it on. dyld counts both, and lld counted one: each name of a later
    library would be looked for in another."""
    file = File(data)
    passed_on = set(file.named(LC_REEXPORT_DYLIB))
    commands = [raw for command, raw in file.commands if not (
        command == LC_LOAD_DYLIB and text(raw[struct.unpack_from("<I", raw, 8)[0]:]) in passed_on)]
    if len(commands) == len(file.commands):
        return data
    return rewritten(data, commands, file.type, file.flags)


def as_dylinker(data):
    """The dynamic linker's file of a program that lld linked."""
    program = File(data)
    if program.type != MH_EXECUTE:
        raise ValueError("not a program")
    if program.named(*DEPENDENCIES):
        raise ValueError("the dynamic linker cannot need a library")
    start = next(segment for segment in program.segments if segment.name == "__TEXT")
    commands = []
    entry = None
    for command, raw in program.commands:
        if command == LC_LOAD_DYLINKER:
            raw = struct.pack("<I", LC_ID_DYLINKER) + raw[4:]
        elif command == LC_MAIN:
            entry = start.address + struct.unpack_from("<Q", raw, 8)[0]
            flavor, many, where = THREADS[program.processor]
            registers = [0] * many
            registers[where] = entry
            state = struct.pack(f"<2I{many}Q", flavor, many * 2, *registers)
            raw = struct.pack("<2I", LC_UNIXTHREAD, 8 + len(state)) + state
        commands.append(raw)
    if entry is None:
        raise ValueError("the program has no start")
    return rewritten(data, commands, MH_DYLINKER, program.flags & ~MH_PIE)


def to_dylinker(program, target):
    data = as_dylinker(program.read_bytes())
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    target.chmod(0o755)
