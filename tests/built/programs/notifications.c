// SPDX-License-Identifier: Apache-2.0
// notifyd, and each way that a program learns of a notification.
#include <services.h>

static const char *const NAME = "org.example.changed";
struct program programs[] = {{"/usr/sbin/notifyd", run_notifyd}, {}};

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
	load_notifyd();

	// The first who asks makes notifyd begin.
	SAME(programs[0].starts, 0);
	dispatch_queue_t queue = dispatch_queue_create("mine", DISPATCH_QUEUE_SERIAL);
	SAME(notify_register_dispatch(NAME, &blocks, queue, ^(int token) { seen++; }), NOTIFY_STATUS_OK);
	SAME(programs[0].starts, 1);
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
	SAME(programs[0].starts, 1);
	return 0;
}
