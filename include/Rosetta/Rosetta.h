/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/* Rosetta runs x86_64 programs on Apple silicon. Here a program runs on the
 * processor it was built for. */
#include <stdbool.h>

static inline bool rosetta_is_current_process_translated(void) { return false; }
