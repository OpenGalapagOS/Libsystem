# Libnotify

Applies to the commit of <https://github.com/apple-oss-distributions/Libnotify> that GalapagOS pins. The patch is
under the Apple Public Source License 2.0.

## 0001-do-without-launchds-old-interface.patch

`notifyd.h` includes `launch.h`, the interface of the launchd before macOS 10.10, and nothing in `notifyd` calls it.
GalapagOS's launchd does not have it.

Text for upstream:

> **Do not include launch.h**
>
> `notifyd` gets its port with `bootstrap_check_in` and uses nothing of `launch.h` any more.
