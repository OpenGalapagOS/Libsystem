// SPDX-License-Identifier: Apache-2.0
// The log of programs (include/os/log.h). libxpc brings a message to the service logd.
#include "trace_text.h"
#include <dlfcn.h>
#include <errno.h>
#include <objc/NSObject.h>
#include <objc/runtime.h>
#include <os/lock.h>
#include <os/log.h>
#include <os/log_private.h>
#include <os/object_private.h>
#include <os/trace_private.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <xpc/log.h>

@interface OS_os_log : OS_OBJECT_CLASS(object)
@end
@implementation OS_os_log
@end
extern const void *const log_class __asm__("_OBJC_CLASS_$_OS_os_log");

// An object of libdispatch's kind, which is never freed.
struct os_log_s {
	_OS_OBJECT_HEADER(const void *isa, references, outside_references);
	struct os_log_s *next;
	char *subsystem, *category;
};
#define LOG_HEAD .isa = &log_class, .references = _OS_OBJECT_GLOBAL_REFCNT, \
	.outside_references = _OS_OBJECT_GLOBAL_REFCNT
struct os_log_s _os_log_default = {LOG_HEAD};

@interface NSObject (trace)
- (id)description;
- (const char *)UTF8String;
@end

// Foundation has these methods. An object that has no such class is named by where it is.
void _trace_describe(const void *object, FILE *to)
{
	@autoreleasepool {
		id its = (id)object, text = nil;
		if (class_respondsToSelector(object_getClass(its), @selector(description))) {
			text = [its description];
		}
		if (text != nil && class_respondsToSelector(object_getClass(text), @selector(UTF8String))) {
			fputs([text UTF8String] ?: "", to);
		} else {
			fprintf(to, "<%p>", object);
		}
	}
}

static struct {
	os_unfair_lock lock;
	struct os_log_s *all;
} logs = {.lock = OS_UNFAIR_LOCK_INIT};

// What the program's environment says, as Xcode sets it: which messages are wanted beside those that
// always are, and whether the program's own error output has them too.
enum { KNOWN = 1, NOTHING = 2, INFO = 4, DEBUG_ = 8, ALSO_HERE = 16 };
static _Atomic int wishes;

static int wished(void)
{
	int its = atomic_load_explicit(&wishes, memory_order_relaxed);

	if (its & KNOWN) {
		return its;
	}
	const char *mode = getenv("OS_ACTIVITY_MODE"), *here = getenv("OS_ACTIVITY_DT_MODE");
	its |= KNOWN;
	if (mode != NULL) {
		its |= !strcmp(mode, "disable") ? NOTHING : !strcmp(mode, "info") ? INFO :
			!strcmp(mode, "debug") ? INFO | DEBUG_ : 0;
	}
	if (here != NULL && (!strcmp(here, "YES") || !strcmp(here, "1") || !strcmp(here, "enable"))) {
		its |= ALSO_HERE;
	}
	atomic_fetch_or(&wishes, its);
	return its;
}

void _libtrace_init(void) {}
void _libtrace_fork_child(void) {}

void os_trace_set_mode(uint32_t mode)
{
	if (mode & OS_TRACE_MODE_DISABLE) {
		atomic_fetch_or(&wishes, NOTHING);
	} else {
		atomic_fetch_and(&wishes, ~NOTHING);
	}
}

static struct os_log_s *find(const char *subsystem, const char *category)
{
	struct os_log_s *its = logs.all;

	while (its != NULL && (strcmp(its->subsystem, subsystem) != 0 || strcmp(its->category, category) != 0)) {
		its = its->next;
	}
	return its;
}

os_log_t os_log_create(const char *subsystem, const char *category)
{
	os_unfair_lock_lock(&logs.lock);
	struct os_log_s *its = find(subsystem, category);
	if (its == NULL && (its = calloc(1, sizeof(*its))) != NULL) {
		*its = (struct os_log_s){LOG_HEAD, .next = logs.all, .subsystem = strdup(subsystem),
			.category = strdup(category)};
		logs.all = its;
	}
	os_unfair_lock_unlock(&logs.lock);
	return its != NULL ? (os_log_t)its : OS_LOG_DEFAULT;
}

bool os_log_type_enabled(os_log_t log, os_log_type_t type)
{
	int its = wished();

	if (log == OS_LOG_DISABLED || its & NOTHING) {
		return false;
	}
	return type == OS_LOG_TYPE_INFO ? (its & INFO) != 0 : type == OS_LOG_TYPE_DEBUG ? (its & DEBUG_) != 0 : true;
}

static void send_text(const void *library, struct os_log_s *log, uint8_t level, const char *text)
{
	Dl_info image;
	const char *name = NULL;

	// The program itself is named anyway.
	if (library != NULL && dladdr(library, &image) != 0 && image.dli_fname != NULL) {
		name = strrchr(image.dli_fname, '/');
		name = name != NULL ? name + 1 : image.dli_fname;
		name = strcmp(name, getprogname()) != 0 ? name : NULL;
	}
	log = log != NULL ? log : &_os_log_default;
	xpc_log_send(level, log->subsystem, log->category, name, text);
	if (wished() & ALSO_HERE) {
		dprintf(STDERR_FILENO, "%s[%d] %s\n", getprogname(), getpid(), text);
	}
}

void _os_log_impl(void *library, os_log_t log, os_log_type_t type, const char *format, uint8_t *bytes, uint32_t size)
{
	int error = errno;
	char *text = os_log_type_enabled(log, type) ? _trace_text(format, bytes, size, error) : NULL;

	if (text != NULL) {
		send_text(library, (struct os_log_s *)log, type, text);
		free(text);
	}
	errno = error;
}

// The same by the names of older versions, one for each type.
#define OLDER(name, its) \
	OS_EXPORT void name(void *library, os_log_t log, os_log_type_t type, const char *format, uint8_t *bytes, \
		uint32_t size); \
	void name(void *library, os_log_t log, os_log_type_t type, const char *format, uint8_t *bytes, uint32_t size) \
	{ \
		_os_log_impl(library, log, its, format, bytes, size); \
	}
OLDER(_os_log_debug_impl, OS_LOG_TYPE_DEBUG)
OLDER(_os_log_error_impl, OS_LOG_TYPE_ERROR)
OLDER(_os_log_fault_impl, OS_LOG_TYPE_FAULT)

// The caller frees the text. A message's arguments are packed in a way Apple does not publish, so
// the text is the format alone.
char *os_log_pack_send_and_compose(os_log_pack_t pack, os_log_t log, os_log_type_t type,
	char *text, size_t size)
{
	send_text(NULL, (struct os_log_s *)log, type, pack->olp_format);
	if (text != NULL) {
		strlcpy(text, pack->olp_format, size);
		return text;
	}
	return strdup(pack->olp_format);
}
