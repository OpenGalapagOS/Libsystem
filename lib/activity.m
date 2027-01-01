// SPDX-License-Identifier: Apache-2.0
// Activities and signposts (include/os/activity.h, include/os/signpost.h).
#include <os/activity.h>
#include <os/object_private.h>
#include <os/signpost.h>
#include <stdatomic.h>
#include <stdlib.h>

@interface OS_os_activity : OS_OBJECT_CLASS(object)
@end
@implementation OS_os_activity
@end
extern const void *const activity_class __asm__("_OBJC_CLASS_$_OS_os_activity");

struct os_activity_s {
	_OS_OBJECT_HEADER(const void *isa, references, outside_references);
	os_activity_id_t number, parent;
};
#define ALWAYS .isa = &activity_class, .references = _OS_OBJECT_GLOBAL_REFCNT, \
	.outside_references = _OS_OBJECT_GLOBAL_REFCNT
struct os_activity_s _os_activity_none = {ALWAYS}, _os_activity_current = {ALWAYS};

// The activity of a thread, by its numbers. The object may be gone before its scope is.
static _Thread_local struct { os_activity_id_t number, parent; } now;

static os_activity_id_t new_number(void)
{
	static _Atomic os_activity_id_t last;

	return atomic_fetch_add(&last, 1) + 1;
}

os_activity_id_t os_activity_get_identifier(os_activity_t activity, os_activity_id_t *parent)
{
	struct os_activity_s *its = (struct os_activity_s *)activity;
	bool is_now = its == &_os_activity_current;

	if (parent != NULL) {
		*parent = its == NULL ? 0 : is_now ? now.parent : its->parent;
	}
	return its == NULL ? 0 : is_now ? now.number : its->number;
}

os_activity_t _os_activity_create(void *library, const char *name, os_activity_t parent, os_activity_flag_t flags)
{
	if (flags & OS_ACTIVITY_FLAG_IF_NONE_PRESENT && now.number != 0) {
		return OS_ACTIVITY_CURRENT;
	}
	struct os_activity_s *its = (struct os_activity_s *)_os_object_alloc_realized(&activity_class, sizeof(*its));
	its->number = new_number();
	its->parent = flags & OS_ACTIVITY_FLAG_DETACHED ? 0 : os_activity_get_identifier(parent, NULL);
	return (os_activity_t)its;
}

void os_activity_scope_enter(os_activity_t activity, os_activity_scope_state_t state)
{
	os_activity_id_t parent, number = os_activity_get_identifier(activity, &parent);

	state->opaque[0] = now.number;
	state->opaque[1] = now.parent;
	now.number = number;
	now.parent = parent;
}

void os_activity_scope_leave(os_activity_scope_state_t state)
{
	now.number = state->opaque[0];
	now.parent = state->opaque[1];
}

void os_activity_apply_f(os_activity_t activity, void *context, void (*function)(void *))
{
	struct os_activity_scope_state_s state;

	os_activity_scope_enter(activity, &state);
	function(context);
	os_activity_scope_leave(&state);
}

static void call_block(void *block) { ((void (^)(void))block)(); }

void os_activity_apply(os_activity_t activity, void (^block)(void))
{
	os_activity_apply_f(activity, (void *)block, call_block);
}

void _os_activity_initiate_f(void *library, const char *name, os_activity_flag_t flags, void *context,
	void (*function)(void *))
{
	os_activity_t activity = _os_activity_create(library, name, OS_ACTIVITY_CURRENT, flags);

	os_activity_apply_f(activity, context, function);
	_os_object_release((_os_object_t)activity);
}

void _os_activity_initiate(void *library, const char *name, os_activity_flag_t flags, void (^block)(void))
{
	_os_activity_initiate_f(library, name, flags, (void *)block, call_block);
}

void _os_activity_label_useraction(void *library, const char *name) {}

bool os_signpost_enabled(os_log_t log) { return false; }

os_signpost_id_t os_signpost_id_generate(os_log_t log)
{
	return log == OS_LOG_DISABLED ? OS_SIGNPOST_ID_NULL : new_number();
}

os_signpost_id_t os_signpost_id_make_with_pointer(os_log_t log, const void *pointer)
{
	return log == OS_LOG_DISABLED ? OS_SIGNPOST_ID_NULL : (os_signpost_id_t)(uintptr_t)pointer;
}

void _os_signpost_emit_with_name_impl(void *library, os_log_t log, os_signpost_type_t type, os_signpost_id_t number,
	const char *name, const char *format, uint8_t *bytes, uint32_t size) {}
