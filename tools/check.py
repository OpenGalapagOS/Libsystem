# SPDX-License-Identifier: Apache-2.0
"""Checks the files that were built, on any computer: nothing is started.

What is looked at is what macOS's kernel and dyld read of a file: its type, its name, the libraries
it needs and where each of its undefined names comes from, what runs before main(), and the
signature.
"""

import pathlib
import re
import subprocess

import macho
from libraries import NOT_MADE, PROGRAMS, SYSTEM, declared

LIBSYSTEM = "/usr/lib/libSystem.B.dylib"
ABOVE = ["/usr/lib/libc++.1.dylib", "/usr/lib/libc++abi.dylib", "/usr/lib/libobjc.A.dylib",
         "/usr/lib/libobjc-trampolines.dylib"]
PROCESSOR = {"x86_64": macho.X86_64, "arm64": macho.ARM64}
# Only these run something of their own when they are loaded. libSystem's members are started by
# libSystem, in its order. libobjc is started by libdispatch, and ends the program when it finds
# that a compiler gave it a static initializer.
MAY_START = {LIBSYSTEM, "/usr/lib/libc++.1.dylib", "/usr/lib/libc++abi.dylib"}
# What each start or program of this layer stands on.
NEEDED = {
    f"{SYSTEM}/libsystem_kernel.dylib": 
        "_write _mmap _mach_msg2_trap _task_self_trap ___error _open$NOCANCEL _task_info "
        "__kernelrpc_mach_vm_map",
    f"{SYSTEM}/libsystem_platform.dylib": "_memmove _strlen __simple_vdprintf _setjmp",
    f"{SYSTEM}/libsystem_pthread.dylib": "_pthread_create _pthread_mutex_lock ___pthread_init",
    f"{SYSTEM}/libsystem_malloc.dylib": "_malloc _free _malloc_zone_malloc ___malloc_init",
    f"{SYSTEM}/libsystem_c.dylib":
        "_printf _fopen _nanosleep$NOCANCEL _opendir _regcomp "
        "__libc_initializer _realpath$DARWIN_EXTSN",
    f"{SYSTEM}/libdyld.dylib": "_dlopen _dlsym _dladdr __dyld_initializer __tlv_bootstrap",
    f"{SYSTEM}/libdispatch.dylib": "_dispatch_async _dispatch_main _libdispatch_init",
    f"{SYSTEM}/libcorecrypto.dylib":
        "_ccsha1_di _ccsha256_di _ccsha384_di _ccdigest_init _ccrng_generate "
        "_ccmd5_di _ccrmd160_di _ccsha3_256_di _cchmac _cchmac_init _ccpbkdf2_hmac _cchkdf "
        "_ccaes_cbc_encrypt_mode _ccaes_gcm_decrypt_mode _ccrc4_eay _ccpad_pkcs7_decrypt "
        "_cccmac_init _ccwrap_auth_decrypt_withiv _ccchacha20 _ccz_expmod _ccrsa_sign_pss _ccdh_generate_key "
        "_ccec_sign _ccecdh_compute_shared_secret",
    f"{SYSTEM}/libcommonCrypto.dylib": "_CC_SHA256 _CCHmac _CCCrypt _CCKeyDerivationPBKDF _CCRandomGenerateBytes",
    f"{SYSTEM}/libsystem_info.dylib": "_getaddrinfo _getpwnam",
    f"{SYSTEM}/libsystem_blocks.dylib": "__Block_copy __NSConcreteStackBlock",
    f"{SYSTEM}/libunwind.dylib": "__Unwind_RaiseException _unw_step",
    "/usr/lib/libobjc.A.dylib":
        "_objc_msgSend _objc_retain _objc_release __objc_init _OBJC_CLASS_$_NSObject",
    "/usr/lib/libc++abi.dylib": "___cxa_throw __Znwm",
}
# Where a program for macOS before 10.5 finds the older function under the plain name, today's has another.
BESIDE_10_5 = {f"{SYSTEM}/libsystem_c.dylib": "_opendir$INODE64"}


class Check:
    def __init__(self, builder, members):
        self.b = builder
        self.root = builder.root
        self.members = members
        self.wrong = []
        self.exported = {}
        self.files = {}

    def say(self, file, what):
        self.wrong.append(f"{file}: {what}")

    def names(self, path, *options):
        done = subprocess.run([self.b.tool("llvm-nm"), *options, str(path)], text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if done.returncode:
            self.say(path.name, done.stdout.strip()[:300])
            return []
        return [line.split()[-1] for line in done.stdout.splitlines()
                if line.strip() and not line.endswith(": no symbols") and line != "no symbols"]

    def exports(self, install):
        """Every name a program gets from a library, with those it passes on of others."""
        if install not in self.exported:
            self.exported[install] = set()
            file = self.files.get(install)
            if file is not None:
                found = set(self.names(self.root / install[1:], "-gUj"))
                for other in file.named(macho.LC_REEXPORT_DYLIB):
                    found |= self.exports(other)
                self.exported[install] = found
        return self.exported[install]

    def common(self, name, file, data):
        if file.processor != PROCESSOR[self.b.processor.name]:
            self.say(name, f"is not for {self.b.processor.name}")
        if not macho.signed(data):
            self.say(name, "its signature is not of its pages")
        if file.named(macho.LC_RPATH):
            self.say(name, "has a search path of the computer that built it")
        build = file.one(macho.LC_BUILD_VERSION)
        if build is None or int.from_bytes(build[8:12], "little") != 1:
            self.say(name, "is not for macOS")
        libraries = file.named(*macho.DEPENDENCIES)
        for library in libraries:
            if library not in self.files:
                self.say(name, f"needs {library}, which was not built")
        # dyld looks for a name in the library whose number stands beside it.
        elsewhere = sorted({fixup.name for fixup in file.fixups() if fixup.library > 0 and not fixup.weak and (
            fixup.library > len(libraries) or fixup.name not in self.exports(libraries[fixup.library - 1]))})
        if elsewhere:
            self.say(name, f"looks in the wrong library for {' '.join(elsewhere)}")
        starts = [section.name for section in file.initializers()]
        if starts and name not in MAY_START:
            self.say(name, f"runs something of its own when it is loaded ({', '.join(starts)})")

    def undefined(self, name, file, path):
        """Each name a file needs is in a library it names."""
        have = set()
        for library in file.named(*macho.DEPENDENCIES):
            have |= self.exports(library)
        return sorted(set(self.names(path, "-uj")) - have)

    def library(self, install, file):
        if file.type != macho.MH_DYLIB:
            self.say(install, f"is of type {file.type}, not a library")
        if file.named(macho.LC_ID_DYLIB) != [install]:
            self.say(install, f"is called {file.named(macho.LC_ID_DYLIB)}")
        needed = set(NEEDED.get(install, "").split())
        if self.b.processor.before_10_5:
            needed |= set(BESIDE_10_5.get(install, "").split())
        missing = needed - self.exports(install)
        if missing:
            self.say(install, f"does not have {' '.join(sorted(missing))}")

    def libsystem(self):
        file = self.files.get(LIBSYSTEM)
        if file is None:
            return
        passed_on = set(file.named(macho.LC_REEXPORT_DYLIB))
        wanted = {f"{SYSTEM}/lib{name}.dylib" for name in self.members}
        if passed_on != wanted:
            self.say(LIBSYSTEM, f"passes on another list than its members: {passed_on ^ wanted}")
        if not file.initializers():
            self.say(LIBSYSTEM, "does not start its members")
        for name in ("requiredlibs", "optionallibs"):
            for line in (self.b.src / "Libsystem" / name).read_text().splitlines():
                if line.split() and not set(line.split()) & (set(self.members) | set(NOT_MADE)):
                    self.say(LIBSYSTEM, f"{line} of Apple's list is neither made nor explained")

    def second_names(self):
        """A second name that a library was linked with is there for programs, as Apple's linker makes it.
        lld leaves it inside when the first name is hidden."""
        for name, (_, arguments, _) in self.members.items():
            wanted = {part.split(",")[3] for part in arguments if part.startswith("-Wl,-alias,")}
            if missing := wanted - self.exports(f"{SYSTEM}/lib{name}.dylib"):
                self.say(f"lib{name}", f"keeps to itself {' '.join(sorted(missing))}")

    def openssl(self):
        """The names of the OpenSSL that is inside are nobody else's: a program that brings its own must
        get that one."""
        inside = sorted(name for name in self.exports(f"{SYSTEM}/libcorecrypto.dylib")
                        if not name.startswith("_cc"))
        if inside:
            self.say("libcorecrypto", f"passes on {' '.join(inside)}")

    def math(self):
        """Every function the headers of <math.h> declare for a program is in libSystem."""
        names = {f"_{name}" for name in declared(self.b.sdk)}
        missing = names - self.exports(f"{SYSTEM}/libsystem_m.dylib") - self.exports(LIBSYSTEM)
        if missing:
            self.say("libsystem_m", f"does not have {' '.join(sorted(missing))}")
        if len(names) < 200:
            self.say("libsystem_m", f"only {len(names)} functions were found in the headers")

    def trampolines(self):
        """libobjc copies the library's code whole, and looks for the trampolines one page into it."""
        file = self.files.get("/usr/lib/libobjc-trampolines.dylib")
        if file is not None:
            places = {symbol.name: symbol.address for symbol in file.symbols()}
            if places.get("__objc_blockTrampolineImpl") != 0x4000:
                self.say("libobjc-trampolines", f"has no trampolines one page into it: {places}")

    def dyld(self):
        path = self.root / "usr/lib/dyld"
        if not path.exists():
            self.say("dyld", "was not built")
            return
        data = path.read_bytes()
        file = macho.File(data)
        self.common("dyld", file, data)
        if file.type != macho.MH_DYLINKER:
            self.say("dyld", f"is of type {file.type}, not the dynamic linker")
        if file.named(macho.LC_ID_DYLINKER) != ["/usr/lib/dyld"]:
            self.say("dyld", "does not say that it is /usr/lib/dyld")
        if file.named(*macho.DEPENDENCIES):
            self.say("dyld", "needs a library")
        code = next(section for section in file.sections if section.name == "__text")
        if not code.address <= (file.entry() or 0) < code.address + code.size:
            self.say("dyld", "starts outside of its code")
        if file.one(macho.LC_DYLD_CHAINED_FIXUPS) is None:
            self.say("dyld", "has no chained fixups, with which it moves itself")
        undefined = self.names(path, "-uj")
        if undefined:
            self.say("dyld", f"has undefined names: {' '.join(undefined)}")

    def program(self, name, path):
        if not path.exists():
            self.say(name, "was not built")
            return
        data = path.read_bytes()
        file = macho.File(data)
        self.common(name, file, data)
        if file.type != macho.MH_EXECUTE or file.one(macho.LC_MAIN) is None:
            self.say(name, "is not a program with a main()")
        if file.named(macho.LC_LOAD_DYLINKER) != ["/usr/lib/dyld"]:
            self.say(name, "does not ask for /usr/lib/dyld")
        if file.named(*macho.DEPENDENCIES) != [LIBSYSTEM]:
            self.say(name, f"needs {file.named(*macho.DEPENDENCIES)}, not libSystem alone")
        left = self.undefined(name, file, path)
        if left:
            self.say(name, f"needs names nobody has: {' '.join(left)}")

    def make(self):
        """Checks everything, and writes what each file has and needs to out/lists."""
        lists = self.b.out / "lists"
        lists.mkdir(parents=True, exist_ok=True)
        wanted = [f"{SYSTEM}/lib{name}.dylib" for name in self.members] + [LIBSYSTEM, *ABOVE]
        contents = {}
        for install in wanted:
            path = self.root / install[1:]
            if path.exists():
                contents[install] = path.read_bytes()
                self.files[install] = macho.File(contents[install])
            else:
                self.say(install, "was not built")
        for install, file in self.files.items():
            self.common(install, file, contents[install])
            self.library(install, file)
            left = self.undefined(install, file, self.root / install[1:])
            if left:
                self.say(install, f"needs names nobody has: {' '.join(left)}")
            lines = ["needs:", *(f"  {name}" for name in file.named(*macho.DEPENDENCIES)),
                     "has:", *(f"  {name}" for name in sorted(self.exports(install)))]
            if install != LIBSYSTEM:
                (lists / f"{pathlib.PurePath(install).stem}.txt").write_text("\n".join(lines) + "\n")
        self.libsystem()
        self.second_names()
        self.openssl()
        self.math()
        self.trampolines()
        self.dyld()
        self.program("hello", self.root / "hello")
        for name, path in PROGRAMS.items():
            self.program(name, self.root / path[1:])
        return self.wrong
