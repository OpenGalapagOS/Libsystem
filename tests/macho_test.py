# SPDX-License-Identifier: Apache-2.0
"""Tests of tools/macho.py with a small program made here."""

import pathlib
import struct
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tools"))

import macho  # noqa: E402

PAGE = 4096


def command(kind, body):
    body += b"\0" * (-len(body) % 8)
    return struct.pack("<2I", kind, 8 + len(body)) + body


def program(library=None, room=PAGE, processor=macho.X86_64, again=None):
    """A program as lld writes it: two pages, of which the second holds the code, and a signature."""
    code = b"\xf4" * 16
    limit = PAGE * 2
    section = macho.SECTION.pack(b"__text", b"__TEXT", PAGE, len(code), room, 0, 0, 0, 0, 0, 0, 0)
    segment = struct.pack("<16s4Q4I", b"__TEXT", 0, limit, 0, limit, 5, 5, 1, 0)
    commands = [
        command(macho.LC_SEGMENT_64, segment + section),
        command(macho.LC_LOAD_DYLINKER, struct.pack("<I", 12) + b"/usr/lib/dyld\0"),
        command(macho.LC_MAIN, struct.pack("<2Q", PAGE + 4, 0)),
        command(macho.LC_CODE_SIGNATURE, struct.pack("<2I", limit, 512)),
    ]
    if library:
        commands.append(command(macho.LC_LOAD_DYLIB, struct.pack("<4I", 24, 0, 0, 0) + library))
        if again:
            commands.append(command(again, struct.pack("<4I", 24, 0, 0, 0) + library))
    written = b"".join(commands)
    header = macho.HEADER.pack(macho.MAGIC_64, processor, 3, macho.MH_EXECUTE, len(commands),
                               len(written), 0x85 | macho.MH_PIE, 0)
    data = bytearray((header + written).ljust(PAGE, b"\0") + code.ljust(PAGE, b"\0"))
    directory = struct.pack(">9I4B4I4Q", macho.CODE_DIRECTORY, 88 + 64, 0x20400, 0x20002, 88, 88, 0,
                            2, limit, 32, 2, 0, 12, 0, 0, 0, 0, 0, 0, limit, 1)
    data += struct.pack(">5I", macho.SIGNATURE, 20 + len(directory) + 64, 1, 0, 20)
    data += directory + bytes(64)
    where = macho.signature(data)
    for place, digest in list(macho.page_hashes(data, where)):
        data[place:place + 32] = digest
    return bytes(data)


def make_macho(commands, *, kind=macho.MH_EXECUTE, tail=b""):
    written = b"".join(commands)
    header = macho.HEADER.pack(macho.MAGIC_64, macho.X86_64, 3, kind, len(commands), len(written), 0, 0)
    return header + written + tail


class Dylinker(unittest.TestCase):
    def test_the_program_made_here_is_signed(self):
        self.assertTrue(macho.signed(program()))

    def test_a_program_becomes_the_dynamic_linker(self):
        made = macho.File(macho.as_dylinker(program()))
        self.assertEqual(made.type, macho.MH_DYLINKER)
        self.assertEqual(made.named(macho.LC_ID_DYLINKER), ["/usr/lib/dyld"])
        self.assertEqual(made.named(macho.LC_LOAD_DYLINKER), [])
        self.assertIsNone(made.one(macho.LC_MAIN))
        self.assertEqual(made.entry(), PAGE + 4)
        self.assertFalse(made.flags & macho.MH_PIE)

    def test_the_start_is_in_the_registers_of_the_processor(self):
        # The flavor, the count of 4 byte words, and the byte of the program counter in them.
        for processor, flavor, words, counter in ((macho.X86_64, 4, 42, 128), (macho.ARM64, 6, 68, 256)):
            made = macho.File(macho.as_dylinker(program(processor=processor)))
            thread = made.one(macho.LC_UNIXTHREAD)
            self.assertEqual(struct.unpack_from("<4I", thread),
                             (macho.LC_UNIXTHREAD, 16 + 4 * words, flavor, words))
            self.assertEqual(len(thread), 16 + 4 * words)
            self.assertEqual(struct.unpack_from("<Q", thread, 16 + counter)[0], PAGE + 4)
            self.assertEqual(sum(thread[16:]), sum(struct.pack("<Q", PAGE + 4)))
            self.assertEqual(made.entry(), PAGE + 4)

    def test_only_its_commands_and_its_signature_change(self):
        before, after = program(), macho.as_dylinker(program())
        self.assertEqual(len(before), len(after))
        self.assertEqual(before[PAGE:PAGE * 2], after[PAGE:PAGE * 2])

    def test_a_library_that_is_passed_on_is_in_the_list_one_time(self):
        name = b"/usr/lib/a.dylib\0"
        made = macho.once(program(library=name, again=macho.LC_REEXPORT_DYLIB))
        self.assertEqual(macho.File(made).named(*macho.DEPENDENCIES), ["/usr/lib/a.dylib"])
        self.assertEqual(macho.File(made).named(macho.LC_REEXPORT_DYLIB), ["/usr/lib/a.dylib"])
        self.assertTrue(macho.signed(made))
        # Of one that is only needed nothing changes.
        self.assertEqual(macho.once(program(library=name)), program(library=name))

    def test_the_signature_is_of_the_new_file(self):
        self.assertTrue(macho.signed(macho.as_dylinker(program())))

    def test_a_changed_page_is_seen(self):
        data = bytearray(macho.as_dylinker(program()))
        data[PAGE] ^= 1
        self.assertFalse(macho.signed(data))

    def test_a_program_that_needs_a_library_is_refused(self):
        with self.assertRaisesRegex(ValueError, "cannot need a library"):
            macho.as_dylinker(program(library=b"/usr/lib/libSystem.B.dylib\0"))

    def test_no_room_for_the_commands_is_said(self):
        with self.assertRaisesRegex(ValueError, "headerpad"):
            macho.as_dylinker(program(room=400))


class Readers(unittest.TestCase):
    def test_invalid_magic_and_load_command_bounds_are_rejected(self):
        bad_magic = bytearray(program())
        bad_magic[0:4] = struct.pack("<I", 0xCAFEBABE)
        with self.assertRaisesRegex(ValueError, "not a Mach-O"):
            macho.File(bytes(bad_magic))

        overflow = struct.pack("<8I2I", macho.MAGIC_64, macho.X86_64, 3, macho.MH_EXECUTE,
                               1, 8, 0, 0, macho.LC_MAIN, 32)
        with self.assertRaisesRegex(ValueError, "does not fit"):
            macho.File(overflow)

    def test_symbols_without_symtab_is_empty(self):
        self.assertEqual(macho.File(program()).symbols(), [])

    def test_symbols_skips_debug_and_filters_private_external(self):
        strings = b"\0_pub\0_priv\0_abs\0_dbg\0_undef\0"
        symtab_off = PAGE
        strtab_off = PAGE + 16 * 5
        entries = b"".join([
            struct.pack("<I2BHQ", 1, 0x0F, 1, 0, 0x1000),
            struct.pack("<I2BHQ", 6, 0x1F, 1, 0, 0x1004),
            struct.pack("<I2BHQ", 12, 0x02, 0, 0, 0x42),
            struct.pack("<I2BHQ", 17, 0x2E, 1, 0, 0x2000),
            struct.pack("<I2BHQ", 22, 0x01, 0, 0, 0),
        ])
        cmd = command(macho.LC_SYMTAB, struct.pack("<4I", symtab_off, 5, strtab_off, len(strings)))
        data = bytearray(make_macho([cmd]).ljust(PAGE, b"\0"))
        data += entries + strings
        self.assertEqual(macho.File(bytes(data)).symbols(), [
            macho.Symbol("_pub", 0x1000, 1, True),
            macho.Symbol("_priv", 0x1004, 1, False),
            macho.Symbol("_abs", 0x42, 0, False),
        ])

    def test_fixups_without_command_is_empty(self):
        self.assertEqual(list(macho.File(program()).fixups()), [])

    def test_fixups_reads_chained_bind_and_rebase_entries(self):
        base = 0x100000000
        seg = struct.pack("<16s4Q4I", b"__TEXT", base, PAGE * 2, 0, PAGE * 2, 5, 5, 0, 0)
        fixup_off = PAGE
        data_off = PAGE + 256
        # Format 1 import: library=1, weak=1, name_offset=1 ("_weak_sym")
        imp_word = 1 | (1 << 8) | (1 << 9)
        header = struct.pack("<7I", 0, 28, 64, 68, 1, 1, 0)
        starts_in_image = struct.pack("<2I", 1, 8)
        starts_in_seg = struct.pack("<I2HQIH", 24, PAGE, 6, 0, 0, 1) + struct.pack("<H", 0)
        names = b"\0_weak_sym\0"
        blob = header + starts_in_image + starts_in_seg
        blob = blob.ljust(64, b"\0") + struct.pack("<I", imp_word) + names
        # First slot (bind, step=2 -> +8 bytes), second slot (rebase target=0x200, step=0)
        bind_word = (1 << 63) | (2 << 51) | 0
        rebase_word = 0x200
        slots = struct.pack("<2Q", bind_word, rebase_word)
        cmds = [
            command(macho.LC_SEGMENT_64, seg),
            command(macho.LC_DYLD_CHAINED_FIXUPS, struct.pack("<2I", fixup_off, len(blob))),
        ]
        raw = bytearray(make_macho(cmds).ljust(PAGE * 2, b"\0"))
        # Move the segment's page offset to data_off for the two fixup slots.
        raw[fixup_off:fixup_off + len(blob)] = blob
        raw[data_off:data_off + len(slots)] = slots
        struct.pack_into("<I", raw, fixup_off + 28 + 8 + 22, 0)
        # Re-point __TEXT segment fileoff to data_off so fixups read slots from data_off.
        struct.pack_into("<Q", raw, macho.HEADER.size + 8 + 32, data_off)
        self.assertEqual(list(macho.File(bytes(raw)).fixups()), [
            macho.Fixup(base + 0, 0, "_weak_sym", 1, True),
            macho.Fixup(base + 8, base + 0x200, None, 0, False),
        ])

    def test_fixups_rejects_unknown_pointer_format(self):
        seg = struct.pack("<16s4Q4I", b"__TEXT", 0x1000, PAGE * 2, 0, PAGE * 2, 5, 5, 0, 0)
        header = struct.pack("<7I", 0, 28, 64, 64, 0, 1, 0)
        starts_in_image = struct.pack("<2I", 1, 8)
        starts_in_seg = struct.pack("<I2HQIH", 24, PAGE, 99, 0, 0, 1) + struct.pack("<H", 0xFFFF)
        blob = header + starts_in_image + starts_in_seg
        cmds = [
            command(macho.LC_SEGMENT_64, seg),
            command(macho.LC_DYLD_CHAINED_FIXUPS, struct.pack("<2I", PAGE, len(blob))),
        ]
        raw = bytearray(make_macho(cmds).ljust(PAGE * 2, b"\0"))
        raw[PAGE:PAGE + len(blob)] = blob
        with self.assertRaisesRegex(ValueError, "kind 99"):
            list(macho.File(bytes(raw)).fixups())

    def test_initializers_finds_nonzero_init_sections_only(self):
        secs = b"".join([
            macho.SECTION.pack(b"__text", b"__TEXT", 0x1000, 16, 0, 0, 0, 0, 0, 0, 0, 0),
            macho.SECTION.pack(b"__mod_init_func", b"__DATA", 0x2000, 8, 0, 0, 0, 0,
                               macho.S_MOD_INIT_FUNC_POINTERS, 0, 0, 0),
            macho.SECTION.pack(b"__init_offsets", b"__TEXT", 0x2008, 4, 0, 0, 0, 0,
                               macho.S_INIT_FUNC_OFFSETS, 0, 0, 0),
            macho.SECTION.pack(b"__empty_init", b"__DATA", 0x2010, 0, 0, 0, 0, 0,
                               macho.S_MOD_INIT_FUNC_POINTERS, 0, 0, 0),
        ])
        seg = struct.pack("<16s4Q4I", b"__TEXT", 0x1000, PAGE, 0, PAGE, 5, 5, 4, 0)
        data = make_macho([command(macho.LC_SEGMENT_64, seg + secs)])
        self.assertEqual([s.name for s in macho.File(data).initializers()],
                         ["__mod_init_func", "__init_offsets"])

    def test_entry_without_unixthread_is_none_and_non_program_refused(self):
        self.assertIsNone(macho.File(program()).entry())
        dylib = make_macho([], kind=macho.MH_DYLIB)
        with self.assertRaisesRegex(ValueError, "not a program"):
            macho.as_dylinker(dylib)


if __name__ == "__main__":
    unittest.main()
