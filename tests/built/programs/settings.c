// SPDX-License-Identifier: Apache-2.0
// Settings: a program, cfprefsd that has the files, and notifyd that says when one was written.
#include <services.h>
#include <xpc/settings.h>

#define main cfprefsd_main
#include "src/launchd/cfprefsd/files.c"
#include "src/launchd/cfprefsd/main.c"
#undef main

static void *run_cfprefsd(void *nothing)
{
	cfprefsd_main();
	return NULL;
}

struct program programs[] = {{"/usr/sbin/notifyd", run_notifyd}, {"/usr/sbin/cfprefsd", run_cfprefsd}, {}};

static const char FILE_[] = "/private/tmp/Preferences/org.example.app.plist";

static int64_t number_of(xpc_settings_t settings, const char *key)
{
	xpc_object_t value = xpc_settings_copy_value(settings, key);
	int64_t is = value != NULL ? xpc_int64_get_value(value) : -1;
	if (value != NULL) {
		xpc_release(value);
	}
	return is;
}

static void set_number(xpc_settings_t settings, const char *key, int64_t number)
{
	xpc_object_t value = xpc_int64_create(number);
	xpc_settings_set_value(settings, key, value);
	xpc_release(value);
}

int bench_main(void)
{
	static const char TEXT[] = {
#embed "src/launchd/cfprefsd/org.opengalapagos.cfprefsd.plist"
	};
	int error;

	begin_launchd();
	load_notifyd();
	load(TEXT, sizeof(TEXT));

	xpc_settings_t settings = xpc_settings_open(FILE_);
	CHECK(settings != NULL);
	if (settings == NULL) {
		return 1;
	}
	SAME(programs[1].starts, 1);
	CHECK(xpc_settings_open(FILE_) == settings);
	SAME(number_of(settings, "a"), -1);

	// What the program set it has at once, and the file has it after the wait.
	uint64_t version = xpc_settings_get_version(settings);
	for (int count = 0; count <= 200; count++) {
		set_number(settings, "a", count);
		SAME(number_of(settings, "a"), count);
	}
	set_number(settings, "b", 7);
	CHECK(xpc_settings_get_version(settings) != version);
	SAME(xpc_settings_wait(settings), 0);
	xpc_object_t file = settings_read(FILE_, &error);
	SAME(xpc_dictionary_get_int64(file, "a"), 200);
	SAME(xpc_dictionary_get_count(file), 2);
	xpc_release(file);

	// Another program changes one and adds one.
	usleep(50000);
	version = xpc_settings_get_version(settings);
	SAME(xpc_settings_get_version(settings), version);
	xpc_connection_t other = xpc_connection_create_mach_service(SETTINGS_SERVICE, NULL, 0);
	xpc_connection_set_event_handler(other, ^(xpc_object_t event) {});
	xpc_connection_activate(other);
	xpc_object_t question = xpc_dictionary_create_empty(), changes = xpc_dictionary_create_empty();
	xpc_dictionary_set_int64(changes, "a", 1000);
	xpc_dictionary_set_string(changes, "c", "new");
	xpc_dictionary_set_string(question, SETTINGS_ASK, SETTINGS_WRITE);
	xpc_dictionary_set_string(question, SETTINGS_FILE, FILE_);
	xpc_dictionary_set_value(question, SETTINGS_VALUES, changes);
	xpc_object_t answer = xpc_connection_send_message_with_reply_sync(other, question);
	SAME(xpc_dictionary_get_int64(answer, SETTINGS_ERROR), 0);
	xpc_release(answer);
	CHECK(comes(^{ return (int)number_of(settings, "a"); }, 1000));
	CHECK(xpc_settings_get_version(settings) != version);
	xpc_object_t all = xpc_settings_copy_all(settings);
	SAME(xpc_dictionary_get_count(all), 3);
	SAME(xpc_dictionary_get_int64(all, "b"), 7);
	xpc_release(all);

	// What is not a file of settings is not touched, and what cannot be written is an error once.
	static const char *const others[] = {"relative.plist", "/private/tmp/other", "/.plist"};
	for (size_t at = 0; at < 3; at++) {
		xpc_dictionary_set_string(question, SETTINGS_FILE, others[at]);
		answer = xpc_connection_send_message_with_reply_sync(other, question);
		SAME(xpc_dictionary_get_int64(answer, SETTINGS_ERROR), EINVAL);
		xpc_release(answer);
	}
	xpc_connection_cancel(other);
	xpc_release(other);
	xpc_release(question);
	xpc_release(changes);
	xpc_object_t never = xpc_uuid_create((uuid_t){1});
	xpc_settings_set_value(settings, "never", never);
	xpc_release(never);
	SAME(xpc_settings_wait(settings), EINVAL);
	SAME(xpc_settings_wait(settings), 0);

	// Taken away.
	xpc_settings_set_value(settings, "a", NULL);
	SAME(number_of(settings, "a"), -1);
	xpc_settings_set_readable_by_all(settings, true);
	xpc_settings_set_value(settings, "c", NULL);
	SAME(xpc_settings_wait(settings), 0);
	file = settings_read(FILE_, &error);
	SAME(xpc_dictionary_get_count(file), 1);
	xpc_release(file);
	struct stat its;
	CHECK(stat(FILE_, &its) == 0 && (its.st_mode & 0777) == 0644);
	SAME(programs[1].starts, 1);
	return 0;
}
