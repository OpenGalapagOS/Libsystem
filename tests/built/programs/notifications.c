// SPDX-License-Identifier: Apache-2.0
// notifyd in one program with those who use it. Its port comes from a launchd that is only a list of one, and the
// messages between both sides are the kernel's. notifyd turns notifications off for itself, which would be off for the
// others here, and it waits for its queues on the main thread, which the others have.
#include "src/launchd/launchd/service.c"
#include "src/launchd/launchd/system.c"
#include <bench.h>
#include <pthread.h>
#include <notify.h>
#include <notify_private.h>

int notifyd_main(int count, const char *arguments[]);

static const char *const NAME = "org.example.changed";
static pthread_t server;
static int starts;

static void *serve(void *nothing)
{
	const char *arguments[] = {"notifyd", NULL};
	notifyd_main(1, arguments);
	return NULL;
}

static pid_t start_here(struct service *service, mach_port_t bootstrap, int *error)
{
	CHECK(!strcmp(service->program, "/usr/sbin/notifyd"));
	starts++;
	pthread_create(&server, NULL, serve, NULL);
	return getpid();
}

static void signal_here(pid_t process, int number, bool to_group) {}

static bool comes(int (^what)(void), int is)
{
	for (int count = 0; count < 500; count++) {
		if (what() == is) {
			return true;
		}
		usleep(10000);
	}
	return false;
}

static void begin_launchd(void)
{
	static const struct processes here = {start_here, signal_here};
	dispatch_queue_t queue = dispatch_queue_create("launchd", DISPATCH_QUEUE_SERIAL);
	static const char TEXT[] = {
#embed "src/Libnotify/notifyd/com.apple.notifyd.plist"
	};
	xpc_object_t question = xpc_dictionary_create_empty(), answer = NULL;
	xpc_object_t description = xpc_create_from_plist(TEXT, sizeof(TEXT));

	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &bootstrap_port);
	mach_port_insert_right(mach_task_self(), bootstrap_port, bootstrap_port, MACH_MSG_TYPE_MAKE_SEND);
	dispatch_sync(queue, ^{ system_begin(&here, queue, bootstrap_port); });
	xpc_dictionary_set_string(question, "ask", "load");
	xpc_dictionary_set_value(question, "description", description);
	CHECK(xpc_port_ask(bootstrap_port, question, &answer) == KERN_SUCCESS);
	CHECK(xpc_dictionary_get_int64(answer, "error") == 0);
	xpc_release(answer);
	xpc_release(question);
	xpc_release(description);
}

int bench_main(void)
{
	__block int seen = 0, seen_beside = 0;
	int blocks, beside, memory, polled, descriptor, by_port, told, changed;
	uint64_t state = 1;
	mach_port_t port = MACH_PORT_NULL;
	struct {
		mach_msg_header_t header;
		mach_msg_max_trailer_t trailer;
	} message;

	begin_launchd();

	// The first who asks makes notifyd begin.
	SAME(starts, 0);
	dispatch_queue_t queue = dispatch_queue_create("mine", DISPATCH_QUEUE_SERIAL);
	SAME(notify_register_dispatch(NAME, &blocks, queue, ^(int token) { seen++; }), NOTIFY_STATUS_OK);
	SAME(starts, 1);
	CHECK(notify_is_valid_token(blocks) && !notify_is_valid_token(4711));

	// Each way to learn of it. The first look always says that something changed.
	SAME(notify_register_check(NAME, &memory), NOTIFY_STATUS_OK);
	SAME(notify_check(memory, &changed), NOTIFY_STATUS_OK);
	SAME(changed, 1);
	SAME(notify_check(memory, &changed), NOTIFY_STATUS_OK);
	SAME(changed, 0);
	SAME(notify_register_mach_port(NAME, &port, 0, &by_port), NOTIFY_STATUS_OK);
	SAME(notify_register_file_descriptor(NAME, &descriptor, 0, &polled), NOTIFY_STATUS_OK);

	SAME(notify_post(NAME), NOTIFY_STATUS_OK);
	CHECK(comes(^{ __block int is; dispatch_sync(queue, ^{ is = seen; }); return is; }, 1));
	SAME(mach_msg(&message.header, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof(message), port, 5000, MACH_PORT_NULL),
	    MACH_MSG_SUCCESS);
	SAME(message.header.msgh_id, by_port);
	SAME(read(descriptor, &told, sizeof(told)), sizeof(told));
	SAME(ntohl(told), polled);
	SAME(notify_check(memory, &changed), NOTIFY_STATUS_OK);
	SAME(changed, 1);

	// Another name is another thing.
	SAME(notify_post("org.example.other"), NOTIFY_STATUS_OK);
	SAME(notify_check(memory, &changed), NOTIFY_STATUS_OK);
	SAME(changed, 0);

	// The number a name has is the same for all.
	SAME(notify_set_state(memory, 0x123456789a), NOTIFY_STATUS_OK);
	SAME(notify_get_state(blocks, &state), NOTIFY_STATUS_OK);
	CHECK(state == 0x123456789a);

	// Held back, and then told once. Another that is not held back says when both have come.
	SAME(notify_register_dispatch(NAME, &beside, queue, ^(int token) { seen_beside++; }), NOTIFY_STATUS_OK);
	SAME(notify_suspend(blocks), NOTIFY_STATUS_OK);
	SAME(notify_post(NAME), NOTIFY_STATUS_OK);
	SAME(notify_post(NAME), NOTIFY_STATUS_OK);
	CHECK(comes(^{ __block int is; dispatch_sync(queue, ^{ is = seen_beside; }); return is; }, 2));
	dispatch_sync(queue, ^{ SAME(seen, 1); });
	SAME(notify_resume(blocks), NOTIFY_STATUS_OK);
	CHECK(comes(^{ __block int is; dispatch_sync(queue, ^{ is = seen; }); return is; }, 2));

	// Nobody hears of it after the end.
	SAME(notify_cancel(blocks), NOTIFY_STATUS_OK);
	SAME(notify_cancel(beside), NOTIFY_STATUS_OK);
	SAME(notify_cancel(by_port), NOTIFY_STATUS_OK);
	SAME(notify_cancel(polled), NOTIFY_STATUS_OK);
	SAME(notify_cancel(memory), NOTIFY_STATUS_OK);
	SAME(notify_cancel(memory), NOTIFY_STATUS_INVALID_TOKEN);
	SAME(notify_post(NAME), NOTIFY_STATUS_OK);
	usleep(50000);
	dispatch_sync(queue, ^{ SAME(seen, 2); });
	SAME(starts, 1);
	return 0;
}

#define main notifyd_main
#define notify_set_options(options) ((void)(options))
#define dispatch_main() pthread_exit(NULL)
#include "src/Libnotify/notifyd/notifyd.c"
