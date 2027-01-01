// SPDX-License-Identifier: Apache-2.0
// What a program logs, through logd and into its file.
#include <services.h>
#include <asl.h>
#include <os/activity.h>
#include <os/log.h>
#include <os/signpost.h>
#include <os/trace_private.h>
#include <syslog.h>
#include <uuid/uuid.h>
#include <wchar.h>
#include <xpc/log.h>

#define LOG_MOST 20000
#define main logd_main
// logd turns the log off for itself, which would be off for the program here.
#define os_trace_set_mode(mode) ((void)(mode))
#include "src/launchd/logd/files.c"
#include "src/launchd/logd/main.c"
#undef main
#undef os_trace_set_mode

static void *run_logd(void *nothing)
{
	logd_main();
	return NULL;
}

struct program programs[] = {{"/usr/libexec/logd", run_logd}, {}};

static char *file_text(const char *path)
{
	static char text[1 << 20];
	int file = open(path, O_RDONLY);
	ssize_t length = file != -1 ? read(file, text, sizeof(text) - 1) : 0;

	if (file != -1) {
		close(file);
	}
	text[length > 0 ? length : 0] = 0;
	return text;
}

// Whether the log gets a line that ends so.
static bool has(const char *end)
{
	size_t length = strlen(end);

	return comes(^{
		const char *at = file_text(LOG_FILE);
		while ((at = strstr(at, end)) != NULL && at[length] != '\n') {
			at++;
		}
		return (int)(at != NULL);
	}, 1);
}

static bool nowhere(const char *text) { return strstr(file_text(LOG_FILE), text) == NULL; }

// Each message begins with its number, so that one that is wrong is not taken for another.
#define SAYS(number, wanted, format, ...) do { \
	os_log(log, number ". " format, ##__VA_ARGS__); \
	CHECK(has("[org.example:test] " number ". " wanted)); \
} while (0)

static void check_activities(void)
{
	os_activity_t one = os_activity_create("one", OS_ACTIVITY_CURRENT, OS_ACTIVITY_FLAG_DEFAULT);
	os_activity_id_t its = os_activity_get_identifier(one, NULL), none = 0;
	__block int runs = 0;

	CHECK(its != 0 && os_activity_get_identifier(OS_ACTIVITY_CURRENT, NULL) == none);
	os_activity_apply(one, ^{
		SAME(os_activity_get_identifier(OS_ACTIVITY_CURRENT, NULL), its);
		os_activity_initiate("two", OS_ACTIVITY_FLAG_DEFAULT, ^{
			os_activity_id_t parent = 0;
			CHECK(os_activity_get_identifier(OS_ACTIVITY_CURRENT, &parent) != its);
			SAME(parent, its);
			runs++;
		});
		os_activity_initiate("no other", OS_ACTIVITY_FLAG_IF_NONE_PRESENT, ^{
			SAME(os_activity_get_identifier(OS_ACTIVITY_CURRENT, NULL), its);
			runs++;
		});
	});
	SAME(runs, 2);
	{
		os_activity_scope(one);
		SAME(os_activity_get_identifier(OS_ACTIVITY_CURRENT, NULL), its);
	}
	SAME(os_activity_get_identifier(OS_ACTIVITY_CURRENT, NULL), none);
	os_release(one);
	CHECK(!os_signpost_enabled(OS_LOG_DEFAULT));
	CHECK(os_signpost_id_generate(OS_LOG_DEFAULT) != os_signpost_id_generate(OS_LOG_DEFAULT));
}

int bench_main(void)
{
	static const char DESCRIPTION[] = {
#embed "src/launchd/logd/org.opengalapagos.logd.plist"
	};
	os_log_t log = os_log_create("org.example", "test");
	char line[300];

	begin_launchd();
	load(DESCRIPTION, sizeof(DESCRIPTION));
	mkdir("/private/var/log", 0755);

	// The same names are the same log, and one that is not wanted costs nothing.
	CHECK(os_log_create("org.example", "test") == log);
	CHECK(os_log_create("org.example", "other") != log);
	CHECK(os_log_type_enabled(log, OS_LOG_TYPE_FAULT) && !os_log_type_enabled(log, OS_LOG_TYPE_DEBUG));
	CHECK(!os_log_type_enabled(OS_LOG_DISABLED, OS_LOG_TYPE_FAULT));
	__block int made = 0;
	int (^make)(void) = ^{ return ++made; };
	os_log_debug(log, "never %d", make());
	SAME(made, 0);

	// Who, when, where from and how bad.
	uint64_t thread = 0;
	pthread_threadid_np(NULL, &thread);
	os_log_error(OS_LOG_DEFAULT, "first");
	snprintf(line, sizeof(line), " Error   test[%d:%llu] (test.dylib) first", getpid(), thread);
	CHECK(has(line));
	SAME(programs[0].starts, 1);
	struct tm parts = {};
	const char *rest = strptime(file_text(LOG_FILE), "%Y-%m-%d %H:%M:%S", &parts);
	CHECK(rest != NULL && *rest == '.');
	CHECK(labs(time(NULL) - mktime(&parts)) < 100);

	// Values of each kind.
	SAYS("1", "-1 255 44 ff 0017 x 50%", "%d %u %hhd %llx %04d %c 50%%", -1, 255u, 300, 255ull, 17, 'x');
	SAYS("2", "1.50 2.5e+00    7 00012", "%.2f %.*e %*d %.*d", 1.5, 1, 2.5, 4, 7, 5, 12);
	SAYS("3", "a text and ab|   cd|ef   |", "%{public}s and %{public}.2s|%{public}5s|%{public}-5.*s|", "a text",
	    "abc", "cd", 2, "efg");
	SAYS("4", "<private> <private> <private> 5", "%s %{private}d %{sensitive}s %{public}d", "a secret", 5, "one", 5);
	SAYS("5", "(null)", "%{public}s", (char *)NULL);
	errno = ENOENT;
	os_log(log, "6. %m");
	SAME(errno, ENOENT);
	CHECK(has("] 6. No such file or directory"));
	SAYS("7", "[13: Permission denied] true NO", "%{errno}d %{bool}d %{BOOL}d", EACCES, 1, 0);
	uuid_t uuid = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
	SAYS("8", "01020304-0506-0708-090A-0B0C0D0E0F10 <010203>", "%{public,uuid_t}.16P %{public}.*P", uuid, 3, uuid);
	SAYS("9", "127.0.0.1 0x10 L\u00f6\uc12c\U0001f600 \uc12c", "%{network:in_addr}d %p %{public}ls %lc",
	    0x0100007f, (void *)16, L"L\u00f6\uc12c\U0001f600", (wint_t)0xc12c);
	SAYS("10", "one\n\ttwo\\033[2J", "%{public}s", "one\ntwo\033[2J\n");
	CHECK(nowhere("a secret") && nowhere("never"));

	CHECK(xpc_log_send(OS_LOG_TYPE_FAULT, "org.example", NULL, "libone.dylib", "of a library"));
	CHECK(has("] (libone.dylib) [org.example:] of a library"));

	// The older ways to the same place.
	syslog(LOG_ERR, "by %s", "syslog");
	CHECK(has("] by syslog"));
	openlog("named", LOG_PID, LOG_DAEMON);
	errno = EACCES;
	syslog(LOG_NOTICE, "again: %m");
	snprintf(line, sizeof(line), "] named[%d]: again: Permission denied", getpid());
	CHECK(has(line));
	SAME(asl_log(NULL, NULL, ASL_LEVEL_WARNING, "by %s", "asl"), 0);
	CHECK(has("] by asl"));
	syslog(LOG_DEBUG, "hidden");

	// Many at once, which begin a new file when one is full. None is lost or broken, or says how many were.
	dispatch_apply(400, NULL, ^(size_t at) { os_log(log, "many %zu of them", at); });
	os_log(log, "the end");
	CHECK(has(" the end"));
	int lines = 0;
	for (int at = 0; at < LOG_FILES; at++) {
		char path[sizeof(LOG_FILE) + 8];
		snprintf(path, sizeof(path), at ? "%s.%d" : "%s", LOG_FILE, at);
		char *text = file_text(path);
		CHECK(strlen(text) <= LOG_MOST);
		for (char *many = text; (many = strstr(many, "] many ")) != NULL; many++) {
			lines++;
		}
		for (char *many = text; (many = strstr(many, " (")) != NULL; many++) {
			int lost = 0;
			if (sscanf(many, " (%d before", &lost) == 1) {
				lines += lost;
			}
		}
	}
	SAME(lines, 400);
	CHECK(nowhere("hidden"));
	struct stat its;
	CHECK(stat(LOG_FILE, &its) == 0 && (its.st_mode & 0777) == 0640);

	check_activities();
	os_trace_set_mode(OS_TRACE_MODE_DISABLE);
	CHECK(!os_log_type_enabled(log, OS_LOG_TYPE_FAULT));
	return 0;
}
