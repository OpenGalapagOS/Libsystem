/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/*
 * Activities: work that a program does for one reason, which may go through several threads. Each has
 * a number. The log does not say yet which activity a message is of.
 */
#include <os/base.h>
#include <os/object.h>
#include <stdint.h>

__BEGIN_DECLS

OS_OBJECT_DECL_CLASS(os_activity);
typedef uint64_t os_activity_id_t;
typedef struct os_activity_scope_state_s {
	uint64_t opaque[2];
} *os_activity_scope_state_t;
OS_ENUM(os_activity_flag, uint32_t,
	OS_ACTIVITY_FLAG_DEFAULT = 0,
	OS_ACTIVITY_FLAG_DETACHED = 0x1,
	OS_ACTIVITY_FLAG_IF_NONE_PRESENT = 0x2);

OS_EXPORT struct os_activity_s _os_activity_none, _os_activity_current;
#define OS_ACTIVITY_NONE OS_OBJECT_GLOBAL_OBJECT(os_activity_t, _os_activity_none)
#define OS_ACTIVITY_CURRENT OS_OBJECT_GLOBAL_OBJECT(os_activity_t, _os_activity_current)

extern struct mach_header __dso_handle;

#define os_activity_create(name, parent, flags) _os_activity_create(&__dso_handle, name, parent, flags)
OS_EXPORT OS_OBJECT_RETURNS_RETAINED os_activity_t _os_activity_create(void *library, const char *name,
	os_activity_t parent, os_activity_flag_t flags);
OS_EXPORT void os_activity_apply_f(os_activity_t activity, void *context, void (*function)(void *));
#define os_activity_initiate_f(name, flags, context, function) \
	_os_activity_initiate_f(&__dso_handle, name, flags, context, function)
OS_EXPORT void _os_activity_initiate_f(void *library, const char *name, os_activity_flag_t flags,
	void *context, void (*function)(void *));
#ifdef __BLOCKS__
OS_EXPORT void os_activity_apply(os_activity_t activity, __attribute__((noescape)) void (^block)(void));
#define os_activity_initiate(name, flags, block) _os_activity_initiate(&__dso_handle, name, flags, block)
OS_EXPORT void _os_activity_initiate(void *library, const char *name, os_activity_flag_t flags,
	__attribute__((noescape)) void (^block)(void));
#endif
/* The activity of this thread, until the state is given back. */
OS_EXPORT void os_activity_scope_enter(os_activity_t activity, os_activity_scope_state_t state);
OS_EXPORT void os_activity_scope_leave(os_activity_scope_state_t state);
/* The same for the rest of the block that it stands in. */
#define os_activity_scope(activity) \
	__attribute__((cleanup(os_activity_scope_leave), unused)) \
	struct os_activity_scope_state_s OS_CONCAT(_its_scope, __LINE__); \
	os_activity_scope_enter(activity, &OS_CONCAT(_its_scope, __LINE__))
/* 0 for no activity. */
OS_EXPORT os_activity_id_t os_activity_get_identifier(os_activity_t activity, os_activity_id_t *parent);
#define os_activity_label_useraction(name) _os_activity_label_useraction(&__dso_handle, name)
OS_EXPORT void _os_activity_label_useraction(void *library, const char *name);

__END_DECLS
