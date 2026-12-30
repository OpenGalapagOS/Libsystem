# SPDX-License-Identifier: Apache-2.0
"""The processors the libraries are built for, and what of the sources is for one of them alone."""

import dataclasses


@dataclasses.dataclass(frozen=True)
class Processor:
    # As Apple's compiler and its projects' settings call it.
    name: str
    # Flags for every file, beside the target.
    flags: tuple
    # The folder of the kernel's headers for its family, and the one for itself alone.
    family: str
    own: str
    # Its kin of 32 bits, for which Apple makes the headers of the kernel's messages.
    narrow: str
    # The folders of openlibm that come before the ones for every processor.
    openlibm: str
    # A long double is a type of its own, and not a double.
    long_double: bool
    # Programs for macOS before 10.5 were made for it: those call a few functions by the names and with
    # the behaviour, or with the 32-bit number of a file, of then.
    before_10_5: bool


# An instruction the sources ask for by name is for a processor that was asked about first. What the
# compiler puts in by itself has to be there everywhere: on ARM, the instructions of ARMv8.2 that every
# computer these run on has, and not the later ones of Apple's own processors.
PROCESSORS = {processor.name: processor for processor in (
    Processor("x86_64", (), "i386", "x86_64", "i386", "amd64 ld80", True, True),
    Processor("arm64", ("-mcpu=apple-a11",), "arm", "arm64", "armv7", "", False, False),
)}
