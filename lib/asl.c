// SPDX-License-Identifier: Apache-2.0
// The old system log (include/asl.h), which brings its messages to where os_log(3) does. Nothing can be asked for:
// there are no messages to find, and none that are made in parts. syslog(3) itself is Libc's oldsyslog.c.
#include <asl.h>
#include <os/log.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <syslog.h>
#include <xpc/log.h>

static bool send_text(int priority, const char *text)
{
	static const uint8_t levels[] = {
		[LOG_EMERG] = OS_LOG_TYPE_FAULT, [LOG_ALERT] = OS_LOG_TYPE_FAULT, [LOG_CRIT] = OS_LOG_TYPE_FAULT,
		[LOG_ERR] = OS_LOG_TYPE_ERROR, [LOG_WARNING] = OS_LOG_TYPE_DEFAULT,
		[LOG_NOTICE] = OS_LOG_TYPE_DEFAULT, [LOG_INFO] = OS_LOG_TYPE_INFO, [LOG_DEBUG] = OS_LOG_TYPE_DEBUG};
	uint8_t level = levels[LOG_PRI(priority)];

	return !os_log_type_enabled(OS_LOG_DEFAULT, level) || xpc_log_send(level, NULL, NULL, NULL, text);
}

// oldsyslog.c speaks to a socket. tools/libraries.py gives it these in place of the kernel's, and Libc's own
// files call those that cannot be cancelled.
extern const char *_sl_LogTag;

int _syslog_connect(int, const struct sockaddr *, socklen_t) __asm__("__syslog_connect$NOCANCEL");
ssize_t _syslog_send(int, const void *, size_t, int) __asm__("__syslog_send$NOCANCEL");

int _syslog_socket(int domain, int type, int protocol) { return -2; } // neither a file, nor the -1 of an error
int _syslog_connect(int file, const struct sockaddr *address, socklen_t length) { return 0; }

ssize_t _syslog_send(int file, const void *bytes, size_t length, int flags)
{
	// "<priority>month day time name[process]: text". The log says all but the text by itself.
	char *line = strndup(bytes, length), *text = line != NULL ? strchr(line, '>') : NULL;
	size_t name = strlen(getprogname());

	if (text == NULL) {
		free(line);
		return -1;
	}
	text++;
	for (int part = 0; part < 3; part++) {
		text += strcspn(text, " ");
		text += strspn(text, " ");
	}
	if (_sl_LogTag != NULL) {
		// With no name of its own, a program has its whole path here.
		const char *tag = strrchr(_sl_LogTag, '/');
		size_t its = strlen(_sl_LogTag);
		tag = tag != NULL ? tag + 1 : _sl_LogTag;
		if (strlen(tag) == name && memcmp(tag, getprogname(), name) == 0 && strncmp(text, _sl_LogTag, its) == 0) {
			char *end = text + its;
			end += *end == '[' ? strcspn(end, "]") + 1 : 0;
			text = strncmp(end, ": ", 2) == 0 ? end + 2 : text;
		}
	}
	bool is_sent = send_text(atoi(line + 1), text);
	free(line);
	return is_sent ? (ssize_t)length : -1;
}

void _asl_fork_child(void) {}

asl_object_t asl_new(uint32_t type) { return NULL; }
asl_object_t asl_open(const char *ident, const char *facility, uint32_t options) { return NULL; }
void asl_append(asl_object_t list, asl_object_t item) {}
void asl_free(asl_object_t object) {}
void asl_release(asl_object_t object) {}
asl_object_t asl_next(asl_object_t list) { return NULL; }
asl_object_t asl_match(asl_object_t client, asl_object_t query, size_t *last, size_t start,
	size_t count, uint32_t timeout, int32_t direction)
{
	return NULL;
}
const char *asl_get(asl_object_t object, const char *key) { return NULL; }
int asl_set(asl_object_t object, const char *key, const char *value) { return -1; }
int asl_set_query(asl_object_t object, const char *key, const char *value, uint32_t operation)
{
	return -1;
}
int asl_send(asl_object_t client, asl_object_t message) { return -1; }
int asl_log(asl_object_t client, asl_object_t message, int level, const char *format, ...)
{
	char *text = NULL;
	va_list arguments;

	va_start(arguments, format);
	int length = vasprintf(&text, format, arguments);
	va_end(arguments);
	if (length == -1) {
		return -1;
	}
	bool is_sent = send_text(level, text);
	free(text);
	return is_sent ? 0 : -1;
}
