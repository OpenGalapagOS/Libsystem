/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/* How much of what this program logs is kept. Nothing keeps any of it (os/log.h). */
#include <stdint.h>
#include <sys/cdefs.h>

#define OS_TRACE_MODE_DISABLE 0x0100

__BEGIN_DECLS
void os_trace_set_mode(uint32_t mode);
__END_DECLS
