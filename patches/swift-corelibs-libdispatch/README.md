# swift-corelibs-libdispatch

Applies to `swift-6.4.4-RELEASE`, commit `024805abec6daa9cdda569fd736b9c7686dfd735` of
<https://github.com/swiftlang/swift-corelibs-libdispatch>, of which only the runtime of blocks in
`src/BlocksRuntime` is used. The patches are under the Apache License 2.0 with the Runtime Library Exception. They
are written from Clang's documents and source, and not from Apple's libclosure, whose files name no licence.

## 0001-sign-the-pointers-of-a-block-again-when-it-is-copied.patch

On arm64e the pointers in a block are signed for the place they are at, so that a copy of the bytes is not enough.
With this patch the runtime signs them again for the copy, and checks the functions it calls. `Block_signing.h` has
the list. Without pointer authentication the code is as it was. The system is built for arm64, and this is the part
that a build for arm64e will need. `tests/built/programs/signed_blocks.c` runs it with signatures on.

Text for upstream:

> **Support pointer authentication in the blocks runtime**
>
> Clang signs `isa`, `invoke`, the copy and dispose helpers, those of `__block` variables and, with
> `-fptrauth-block-descriptor-pointers`, the descriptor, each with address diversity. `_Block_copy` moves them by
> `memmove`, and the copy's pointers then do not authenticate.

## 0002-know-the-blocks-whose-descriptor-or-layout-has-another-form.patch

Apple has two more flags, 21 and 22, for a layout and a descriptor of a form that is not published. Clang never sets
them. Read as the known form, such a descriptor gives a wrong size, and the copy breaks something else later. With
this patch a copy of such a block stops the program and says why. Questions that may be left unanswered get NULL.
GalapagOS's RESEARCH R12 says what is known of them.

Text for upstream:

> **Do not misread blocks with an unknown descriptor form**
>
> Bits 21 and 22 are used by another runtime. This one should refuse to copy such a block instead of using a size
> read from the wrong place.
