# libdispatch

Applies to libdispatch-1542.100.32, commit `701f4d1a24ae9c6863901bbbb22624b7d1b87321` of
<https://github.com/apple-oss-distributions/libdispatch>. The patch is under the Apache License 2.0.

## 0001-export-the-table-behind-dispatch-queue-concurrent.patch

`DISPATCH_QUEUE_CONCURRENT` is `_dispatch_queue_attr_concurrent`, a second name of the table
`_dispatch_queue_attrs` that is given to the linker (`libdispatch.aliases`). The table itself is hidden. Apple's
linker shows a program the second name all the same, and lld keeps it inside, so no program that makes a
concurrent queue could be linked. With the patch the table is shown too, which it is not on macOS.

This is about lld and is not to be offered upstream.
