/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* The text of a message, which the caller frees: its format with the values that
 * __builtin_os_log_format put into `bytes`. What the program called private is not in it. `error` is
 * errno as it was when the program logged, for "%m". The bytes are as the program made them. */
#pragma GCC visibility push(hidden)
char *_trace_text(const char *format, const uint8_t *bytes, size_t size, int error);
/* Writes what an object says of itself. */
void _trace_describe(const void *object, FILE *to);
#pragma GCC visibility pop
