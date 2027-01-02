# Libsystem

**The base of GalapagOS: `dyld`, `libSystem`, `libobjc` and `libc++`, built from published sources.**

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**English** · [한국어](docs/locales/README_ko.md)

> Libsystem is part of GalapagOS, an independent implementation. It is not affiliated with, endorsed
> by or sponsored by Apple Inc. See [Trademarks](#trademarks).

## What it is

This repository builds, on Linux and from published sources alone, what every program for macOS
stands on: the dynamic linker, the C library and the other members of `libSystem`, the Objective-C
runtime, the C++ library, and a first program that writes one line. No Mac, no Xcode and no SDK takes
part.

Apple's sources are not in this repository. They are fetched at the versions that
[GalapagOS](https://github.com/OpenGalapagOS/GalapagOS) pins, and the few changes to them are in
`patches/`. What Apple does not publish is written here, in `include/` and `lib/`.

## Status

The build is for x86_64 and arm64 and finishes for both: every library is made, no name is missing, and what
`tools/check.py` looks at is as it should be (2026-12-30, Ubuntu 24.04, LLVM 20.1.2). In a bench on
Linux libSystem starts, and functions for text, memory, sorting, mathematics, digests, Objective-C and C++
give the right answers on both processors (`tests/built/`). No program has been started. That waits for
the kernel of
[DSX](https://github.com/thisisthepy/desktop-subsystem-for-everything), where this code comes from, to
run programs.

## Building

```sh
uv run --no-project python build.py check    # LIBSYSTEM_PROCESSORS=arm64 builds for that one alone
bash scripts/test.sh                        # the tests, without a network
```

It needs an x86_64 Linux with [uv](https://docs.astral.sh/uv/), git, clang, lld and LLVM 20, a C
compiler for Linux, bison, flex, m4, unifdef, perl, awk, patch and rpcgen. `check` also needs a C
compiler for Linux on ARM (`gcc-aarch64-linux-gnu`) and `qemu-aarch64` (`qemu-user`). The first lines of
`build.py` say what each stage does and where the files go. A library that fails does not stop the
others: `out/summary.txt` in each processor's folder names every file that did not compile and every name that is missing.

| Path | What it is |
|---|---|
| `build.py` | fetches, builds and checks |
| `revision` | the commit of GalapagOS whose pins are used, and the commit of launchd that `libxpc`, `launchd` and `launchctl` are from |
| `patches/` | the changes to Apple's sources, one folder for each source |
| `include/`, `lib/` | our own headers and small libraries, for what Apple does not publish |
| `tools/host.py` | makes mig and the availability headers, which Apple's build takes from its computer |
| `tools/headers.py` | makes the headers programs are compiled against, as the projects' own scripts do |
| `tools/processors.py` | the processors, and what of the sources is for one of them alone |
| `tools/libraries.py` | the files and the settings of each library. The files are read from each project's own Xcode project, so a new version brings its own |
| `tools/macho.py` | makes dyld's kind of file of a linked program, which lld cannot |
| `tools/check.py` | checks the finished files without starting them |
| `tests/built/` | calls functions of the finished files, those of launchd's `tests/programs/` for `libxpc` too, in a process of Linux. The kernel's and dyld's answers are the tests' own, so this is no way to run a program |
| `tools/licences.py` | writes the licences of every source into `licences/`. They go wherever the files go |
| `undefined.txt` | the names a library is linked with although nothing defines them |
| `hello/` | the first program |

## Which source each library is from

| Library | Source |
|---|---|
| `dyld`, `libdyld` | dyld |
| `libsystem_kernel` | `libsyscall` of XNU, with the calls' stubs made from the kernel's own list |
| `libsystem_platform`, `libsystem_pthread`, `libsystem_malloc` | the projects of the same name |
| `libsystem_c`, `libsystem_darwin`, `libsystem_collections` | Libc |
| `libsystem_info`, `libcopyfile`, `libremovefile`, `libmacho`, `libdispatch` | Libinfo, copyfile, removefile, cctools, libdispatch |
| `libsystem_blocks` | the runtime of blocks of swift-corelibs-libdispatch, with the signing of pointers that arm64e needs added |
| `libobjc` | objc4 |
| `libc++`, `libc++abi`, `libunwind`, `libcompiler_rt` | LLVM |
| `libsystem_m` | openlibm, with macOS's own forms of `fenv.h` and the classification functions from `lib/`. Of Apple's Libm only four headers are used: most of its files for Intel name no licence |
| `libcorecrypto` | `lib/random.c`, and `lib/digest.c` over the digests of OpenSSL |
| `libsystem_notify`, `notifyd` | Libnotify |
| `libxpc`, `launchd`, `launchctl`, `cfprefsd`, `distnoted`, `logd`, `pboard` | GalapagOS's own [launchd](https://github.com/OpenGalapagOS/launchd) |
| `libsystem_coreservices` | `lib/`: the places of `sysdir(3)` |
| `libsystem_trace`, `libsystem_asl` | `lib/`: the log, which `logd` writes. An old message of asl(3) cannot be asked for, and signposts are not kept |
| `libsystem_sandbox`, `libsystem_configuration`, `libsystem_sanitizers` | `lib/`: they start, and answer that the service is not there |

`libSystem` on macOS has further members. `NOT_MADE` in `tools/libraries.py` lists them, each with the
reason.

## What differs from macOS

- **ARM:** the files are arm64, and macOS's own are arm64e, whose pointers are signed. They ask for ARMv8.2,
  so that they also run on ARM processors that are not Apple's. The type `fenv_t` is the one LLVM's
  libc uses on macOS: Apple's published Libm has none for 64-bit ARM.
- **Cryptography:** `libcommonCrypto` is Apple's published code. Apple's library under it may not be handed
  on, so `libcorecrypto` is written here over OpenSSL's code in C, with the processor's own instructions
  for AES alone. The keys two devices make together (`CCCKG…`) are refused with an error: what the two send
  each other is not published.
- **Random numbers:** `arc4random(3)` asks the kernel each time, where macOS keeps a generator in the
  process.
- **Services:** the base is built with `launchd` and with `notifyd`, which carries the notifications of
  `notify(3)`, `distnoted`, which carries those with something in them, `cfprefsd`, which keeps the settings of programs, `logd`, which writes what `os_log(3)` and
  `syslog(3)` say, and `pboard`, which keeps what was copied. They have run in the bench, and not in a
  system yet. There are no rules of a sandbox, no entitlements, and no services that begin because of a
  notification (`LaunchEvents`).
- **Host names** are looked up in `/etc/hosts` alone.
- **dyld's environment** (`DYLD_INSERT_LIBRARIES` and the rest): on macOS a kernel extension that is not
  published decides what it may change. `lib/dyld_policy.c` decides it from the kernel's code signing
  state: a program that changed its user, or that its signature restricts, gets nothing. That this is
  what macOS does in every case is a guess.

## Contributing

Work happens on the `develop` branch, and `main` gets it through a pull request. Open a pull request
against `develop`, with one logical change per commit and a test for every behaviour change.

## License

[Apache-2.0](LICENSE) for what is written here. Each patch has the licence of the file it changes,
which is the [Apple Public Source License 2.0](patches/APPLE_LICENSE) for all but those of the runtime of blocks,
which have the Apache License 2.0 with the Runtime Library Exception. The fetched sources keep their own.

## Trademarks

Apple and macOS are trademarks of Apple Inc., registered in the U.S. and other countries. They are
used here only to say what Libsystem is compatible with.
