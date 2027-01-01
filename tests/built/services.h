// SPDX-License-Identifier: Apache-2.0
// Services of the system in one program with those who use them. Their ports come from a launchd, and the messages
// between both sides are the kernel's. A test says in `programs` what is begun for each description that it loads.
#pragma once
#include "src/launchd/launchd/service.c"
#include "src/launchd/launchd/system.c"
#include <bench.h>
#include <notify.h>
#include <notify_private.h>
#include <pthread.h>

struct program {
	const char *path;
	void *(*runs)(void *);
	int starts;
};
extern struct program programs[];

static pid_t start_here(struct service *service, mach_port_t bootstrap, int *error)
{
	pthread_t thread;
	struct program *one = programs;

	while (one->path != NULL && strcmp(one->path, service->program) != 0) {
		one++;
	}
	CHECK(one->path != NULL);
	one->starts++;
	pthread_create(&thread, NULL, one->runs, NULL);
	return getpid(); // All services are this process.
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

	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &bootstrap_port);
	mach_port_insert_right(mach_task_self(), bootstrap_port, bootstrap_port, MACH_MSG_TYPE_MAKE_SEND);
	dispatch_sync(queue, ^{ system_begin(&here, queue, bootstrap_port); });
}

static void load(const char *text, size_t length)
{
	xpc_object_t question = xpc_dictionary_create_empty(), answer = NULL;
	xpc_object_t description = xpc_create_from_plist(text, length);

	xpc_dictionary_set_string(question, "ask", "load");
	xpc_dictionary_set_value(question, "description", description);
	CHECK(xpc_port_ask(bootstrap_port, question, &answer) == KERN_SUCCESS);
	CHECK(xpc_dictionary_get_int64(answer, "error") == 0);
	xpc_release(answer);
	xpc_release(question);
	xpc_release(description);
}

static void load_notifyd(void)
{
	static const char TEXT[] = {
#embed "src/Libnotify/notifyd/com.apple.notifyd.plist"
	};
	load(TEXT, sizeof(TEXT));
}

// A service waits for its queues on the main thread, which the test has.
#define dispatch_main() pthread_exit(NULL)

// notifyd turns notifications off for itself, which would be off for the others here.
#define main notifyd_main
#define notify_set_options(options) ((void)(options))
#include "src/Libnotify/notifyd/notifyd.c"
#undef main
#undef notify_set_options

static void *run_notifyd(void *nothing)
{
	const char *arguments[] = {"notifyd", NULL};
	notifyd_main(1, arguments);
	return NULL;
}
