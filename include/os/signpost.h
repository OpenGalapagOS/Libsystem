/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/* Signposts: moments of a program's work for a tool that measures it. There is no such tool here, so that none is
 * wanted, and a program that asks first loses no time. */
#include <os/log.h>

__BEGIN_DECLS

typedef uint64_t os_signpost_id_t;
#define OS_SIGNPOST_ID_NULL ((os_signpost_id_t)0)
#define OS_SIGNPOST_ID_INVALID ((os_signpost_id_t)~0)

OS_ENUM(os_signpost_type, uint8_t,
	OS_SIGNPOST_EVENT = 0x00,
	OS_SIGNPOST_INTERVAL_BEGIN = 0x01,
	OS_SIGNPOST_INTERVAL_END = 0x02);

OS_EXPORT bool os_signpost_enabled(os_log_t log);
/* A new number, and always the same one for the same pointer. */
OS_EXPORT os_signpost_id_t os_signpost_id_generate(os_log_t log);
OS_EXPORT os_signpost_id_t os_signpost_id_make_with_pointer(os_log_t log, const void *pointer);
OS_EXPORT void _os_signpost_emit_with_name_impl(void *library, os_log_t log, os_signpost_type_t type,
	os_signpost_id_t number, const char *name, const char *format, uint8_t *bytes, uint32_t size);

__END_DECLS
