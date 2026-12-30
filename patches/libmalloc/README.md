# libmalloc

Applies to libmalloc 812.100.31, commit `c49dafa25f1efe8607701ae6014a663ad2ee437f` of
<https://github.com/apple-oss-distributions/libmalloc>. The patch is under the Apple Public Source
License 2.0.

## 0001-name-the-address-fields-of-the-nano-zone-on-arm64.patch

`nano_zone.h` still describes the addresses of the first nano zone, whose code is gone, and was published
with the numbers for x86_64 alone. No file uses them: the zone of today has its own in `nanov2_zone.h`,
for both processors. The header is included everywhere, so on arm64 it ended every file with an error.

Text for upstream:

> **Let `nano_zone.h` be compiled for arm64**
>
> The published header has the field widths of `nano_blk_addr_s` for x86_64 only and `#error`s
> elsewhere. The structure is not used any more. On macOS its signature has the same width on both
> processors, so the same fields fill an address.
