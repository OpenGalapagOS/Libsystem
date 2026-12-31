// SPDX-License-Identifier: Apache-2.0
// Objects of libdispatch, which are Objective-C's too, from their making to their end.
#include <bench.h>
#include <dispatch/dispatch.h>
#include <objc/runtime.h>
#include <string.h>


#define NAMED(object, name) CHECK(!strcmp(object_getClassName(object), name))

int bench_main(void)
{
	dispatch_semaphore_t semaphore = dispatch_semaphore_create(1);
	NAMED(semaphore, "OS_dispatch_semaphore");
	SAME(dispatch_semaphore_wait(semaphore, DISPATCH_TIME_NOW), 0);
	CHECK(dispatch_semaphore_wait(semaphore, DISPATCH_TIME_NOW) != 0);
	dispatch_semaphore_signal(semaphore);

	dispatch_group_t group = dispatch_group_create();
	NAMED(group, "OS_dispatch_group");
	dispatch_group_enter(group);
	dispatch_group_leave(group);
	SAME(dispatch_group_wait(group, DISPATCH_TIME_NOW), 0);

	dispatch_queue_t queue = dispatch_queue_create("reef", DISPATCH_QUEUE_SERIAL);
	NAMED(queue, "OS_dispatch_queue_serial");
	CHECK(!strcmp(dispatch_queue_get_label(queue), "reef"));
	__block int ran = 0;
	dispatch_sync(queue, ^{ ran++; });
	SAME(ran, 1);
	NAMED(dispatch_get_main_queue(), "OS_dispatch_queue_main");

	dispatch_data_t data = dispatch_data_create("finch", 5, NULL, DISPATCH_DATA_DESTRUCTOR_DEFAULT);
	SAME(dispatch_data_get_size(data), 5);
	dispatch_data_t twice = dispatch_data_create_concat(data, data);
	SAME(dispatch_data_get_size(twice), 10);
	return bench_wrong;
}
