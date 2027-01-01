# Patches

Changes to the sources this repository builds from. Each folder has the name of its source in
GalapagOS's `systems/versions.toml`, with the patches and a `README.md` that names the upstream
revision and holds the text with which the change can be offered upstream. The sources themselves are
not here: `build.py fetch` gets them at the pinned revision, and applies the patches.

| Folder | Source |
|---|---|
| `dyld/` | Apple's dyld |
| `libdispatch/` | Apple's Grand Central Dispatch |
| `Libinfo/` | Apple's Libinfo |
| `Libnotify/` | Apple's Libnotify |
| `swift-corelibs-libdispatch/` | the runtime of blocks of swift-corelibs-libdispatch |
| `libmalloc/` | Apple's memory allocation |
| `objc4/` | Apple's Objective-C runtime |
| `xnu/` | `libsyscall` of Apple's XNU, which is the library `libsystem_kernel` |

The patches to XNU's kernel are in DSX, in `dsx/kernel/xnu/patches/`, which builds the kernel.

A patch to a file under the Apple Public Source License 2.0 is under that licence, as the file is,
and says so in its first lines. Its text is in `APPLE_LICENSE`. This repository's own files are under the Apache License 2.0.

## What was read in Apple's published sources

Two things have to be known by whoever changes this repository.

**The headers of corecrypto must not be used.** XNU's repository has 89 files of Apple's library
corecrypto: 42 in `EXTERNAL_HEADERS/corecrypto`, 44 in `osfmk/corecrypto` and 3 in
`osfmk/arm64/corecrypto`. All 89 carry Apple's
"Internal Use License": use inside one organization, only to check that Apple's software is secure
and works, and no handing on. In 40 of
them the Apple Public Source License stands beside it, and 49 have only the internal one. So neither
their code nor their headers are built with here, and nothing that was built with them is handed out.
GalapagOS's `sources.py prepare` leaves out every file that carries that licence.

**Some interfaces were worked out and not published.** Apple's sources call a few of Apple's
libraries that were never published: libxpc, the log service, the sandbox, AMFI and corecrypto. The
headers in `include/` were written from how the published sources call them, first for DSX, from which
they were taken over. Where a call's meaning is known only by what macOS does, the file says so.
Nothing in them was copied from an SDK, a KDK, Xcode or another project. The project
[minidarwin](https://github.com/microlift/minidarwin) solves some of the same problems, and part of
what it knows was worked out from the files macOS ships. It was read to learn which settings and
which files a library needs. None of its headers and none of its code for user space is used.
