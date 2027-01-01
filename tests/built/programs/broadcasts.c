// SPDX-License-Identifier: Apache-2.0
// Notifications with something in them: this program, another one, and distnoted between them.
#include <services.h>
#include <xpc/broadcast.h>

#define main distnoted_main
#define forget forget_listener
#define find find_listener
#include "src/launchd/distnoted/main.c"
#undef main
#undef forget
#undef find

static void *run_distnoted(void *nothing)
{
	distnoted_main();
	return NULL;
}

struct program programs[] = {{"/usr/sbin/distnoted", run_distnoted}, {}};

static _Atomic int came, others;
static char last[100];

static void other_asks(xpc_connection_t other, const char *what, const char *name)
{
	xpc_object_t question = xpc_dictionary_create_empty();

	xpc_dictionary_set_string(question, BROADCAST_ASK, what);
	if (name != NULL) {
		xpc_dictionary_set_string(question, BROADCAST_NAME, name);
	}
	xpc_object_t answer = xpc_connection_send_message_with_reply_sync(other, question);
	SAME(xpc_dictionary_get_int64(answer, BROADCAST_ERROR), 0);
	xpc_release(answer);
	xpc_release(question);
}

int bench_main(void)
{
	static const char DESCRIPTION[] = {
#embed "src/launchd/distnoted/org.opengalapagos.distnoted.plist"
	};
	begin_launchd();
	load(DESCRIPTION, sizeof(DESCRIPTION));
	xpc_broadcast_set_handler(^(const char *name, const char *object, xpc_object_t info, uint64_t flags) {
		snprintf(last, sizeof(last), "%s %s %lld %llu", name, object != NULL ? object : "-",
		    info != NULL ? xpc_dictionary_get_int64(info, "number") : -1, flags);
		came++;
	});
	xpc_connection_t other = xpc_connection_create_mach_service(BROADCAST_SERVICE, NULL, 0);
	xpc_connection_set_event_handler(other, ^(xpc_object_t event) { others++; });
	xpc_connection_activate(other);

	// Only what is watched comes, with all that was given.
	xpc_object_t info = xpc_dictionary_create_empty();
	xpc_dictionary_set_int64(info, "number", 7);
	SAME(xpc_broadcast_watch("one", true), 0);
	SAME(xpc_broadcast_send("two", NULL, NULL, 0), 0);
	SAME(xpc_broadcast_send("one", "about", info, 3), 0);
	CHECK(comes(^{ return (int)came; }, 1));
	CHECK(strcmp(last, "one about 7 3") == 0);
	SAME(others, 0);

	// Another program sends, and watches all names for a while.
	other_asks(other, BROADCAST_SEND, "one");
	CHECK(comes(^{ return (int)came; }, 2));
	CHECK(strcmp(last, "one - -1 0") == 0);
	other_asks(other, BROADCAST_WATCH, NULL);
	SAME(xpc_broadcast_send("two", NULL, info, 0), 0);
	CHECK(comes(^{ return (int)others; }, 1));
	other_asks(other, BROADCAST_LEAVE, NULL);
	SAME(xpc_broadcast_watch("one", false), 0);
	SAME(xpc_broadcast_send("one", NULL, NULL, 0), 0);
	SAME(xpc_broadcast_watch("three", true), 0);

	// One that ended is not sent to.
	other_asks(other, BROADCAST_WATCH, "three");
	xpc_connection_cancel(other);
	SAME(xpc_broadcast_send("three", NULL, NULL, 0), 0);
	CHECK(comes(^{ return (int)came; }, 3));
	CHECK(strcmp(last, "three - -1 0") == 0);
	SAME(programs[0].starts, 1);
	return 0;
}
