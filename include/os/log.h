/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/*
 * The interface of the log. The compiler puts the values of a message into bytes, in a form that
 * lib/trace_text.c reads, and the service logd writes what comes out. This file stands before the
 * kernel's header of the same name, which describes the kernel's own log.
 */
#include <os/base.h>
#include <os/object.h>
#include <stdbool.h>
#include <stdint.h>

__BEGIN_DECLS

OS_OBJECT_DECL_CLASS(os_log);

OS_EXPORT struct os_log_s _os_log_default;
#define OS_LOG_DEFAULT OS_OBJECT_GLOBAL_OBJECT(os_log_t, _os_log_default)
#define OS_LOG_DISABLED ((os_log_t)0)
#define OS_LOG_CATEGORY_POINTS_OF_INTEREST "PointsOfInterest"

OS_ENUM(os_log_type, uint8_t,
	OS_LOG_TYPE_DEFAULT = 0x00,
	OS_LOG_TYPE_INFO = 0x01,
	OS_LOG_TYPE_DEBUG = 0x02,
	OS_LOG_TYPE_ERROR = 0x10,
	OS_LOG_TYPE_FAULT = 0x11);

/* The same log for the same two names. It stays for as long as the program runs. */
OS_EXPORT OS_OBJECT_RETURNS_RETAINED os_log_t os_log_create(const char *subsystem, const char *category);
OS_EXPORT bool os_log_type_enabled(os_log_t log, os_log_type_t type);
/* `library` is the image that logs, and `bytes` what __builtin_os_log_format wrote. */
OS_EXPORT void _os_log_impl(void *library, os_log_t log, os_log_type_t type, const char *format,
	uint8_t *bytes, uint32_t size);

extern struct mach_header __dso_handle;

#define os_log_info_enabled(log) os_log_type_enabled(log, OS_LOG_TYPE_INFO)
#define os_log_debug_enabled(log) os_log_type_enabled(log, OS_LOG_TYPE_DEBUG)

/* Nothing of a message is worked out if it is not wanted. */
#define os_log_with_type(log, type, format, ...) __extension__({ \
	os_log_t _its_log = (log); \
	os_log_type_t _its_type = (type); \
	if (os_log_type_enabled(_its_log, _its_type)) { \
		static const char _its_format[] \
			__attribute__((section("__TEXT,__oslogstring,cstring_literals"))) = format; \
		__attribute__((aligned(16))) \
		uint8_t _its_bytes[__builtin_os_log_format_buffer_size(format, ##__VA_ARGS__)]; \
		_os_log_impl(&__dso_handle, _its_log, _its_type, _its_format, \
			(uint8_t *)__builtin_os_log_format(_its_bytes, format, ##__VA_ARGS__), \
			(uint32_t)sizeof(_its_bytes)); \
	} \
})
#define os_log(log, format, ...) os_log_with_type(log, OS_LOG_TYPE_DEFAULT, format, ##__VA_ARGS__)
#define os_log_info(log, format, ...) os_log_with_type(log, OS_LOG_TYPE_INFO, format, ##__VA_ARGS__)
#define os_log_debug(log, format, ...) \
	os_log_with_type(log, OS_LOG_TYPE_DEBUG, format, ##__VA_ARGS__)
#define os_log_error(log, format, ...) \
	os_log_with_type(log, OS_LOG_TYPE_ERROR, format, ##__VA_ARGS__)
#define os_log_fault(log, format, ...) \
	os_log_with_type(log, OS_LOG_TYPE_FAULT, format, ##__VA_ARGS__)

__END_DECLS
