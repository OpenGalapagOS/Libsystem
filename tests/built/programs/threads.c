// SPDX-License-Identifier: Apache-2.0
// Several threads: that each has its own variables, that locks hold, and that what waits is woken.
#include <bench.h>
#include <dispatch/dispatch.h>
#include <errno.h>
#include <os/lock.h>
#include <pthread.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t condition = PTHREAD_COND_INITIALIZER;
static os_unfair_lock unfair = OS_UNFAIR_LOCK_INIT;
static pthread_key_t key;
static _Thread_local int own = 7;
static int count, turn, gone;

static void left(void *value) { __sync_fetch_and_add(&gone, *(int *)value); }

static void *counts(void *given)
{
	static int ones[8] = {1, 1, 1, 1, 1, 1, 1, 1};
	long me = (long)given;

	CHECK(own == 7);
	own = (int)me;
	pthread_setspecific(key, &ones[me]);
	for (int one = 0; one < 2000; one++) {
		if (me & 1) {
			pthread_mutex_lock(&mutex);
			os_unfair_lock_lock(&unfair);
		} else {
			os_unfair_lock_lock(&unfair);
		}
		count++;
		os_unfair_lock_unlock(&unfair);
		if (me & 1) {
			pthread_mutex_unlock(&mutex);
		}
	}
	CHECK(own == me && pthread_getspecific(key) == &ones[me]);
	return (void *)(me * 10);
}

static void *takes_turns(void *given)
{
	int me = (int)(long)given;

	pthread_mutex_lock(&mutex);
	for (int one = 0; one < 200; one++) {
		while (turn % 3 != me) {
			pthread_cond_wait(&condition, &mutex);
		}
		turn++;
		pthread_cond_broadcast(&condition);
	}
	pthread_mutex_unlock(&mutex);
	return NULL;
}

static void of_pthreads(void)
{
	pthread_t threads[8];
	void *answer;

	CHECK(pthread_main_np() && pthread_key_create(&key, left) == 0);
	for (long one = 0; one < 8; one++) {
		CHECK(pthread_create(&threads[one], NULL, counts, (void *)one) == 0);
	}
	for (long one = 0; one < 8; one++) {
		CHECK(pthread_join(threads[one], &answer) == 0 && answer == (void *)(one * 10));
	}
	CHECK(count == 16000 && gone == 8 && own == 7);
	for (long one = 0; one < 3; one++) {
		pthread_create(&threads[one], NULL, takes_turns, (void *)one);
	}
	for (int one = 0; one < 3; one++) {
		pthread_join(threads[one], NULL);
	}
	CHECK(turn == 600);
	// A wait that nobody ends.
	struct timespec until, before, after;
	clock_gettime(CLOCK_REALTIME, &until);
	until.tv_nsec += 30000000;
	until.tv_sec += until.tv_nsec / 1000000000;
	until.tv_nsec %= 1000000000;
	clock_gettime(CLOCK_MONOTONIC, &before);
	pthread_mutex_lock(&mutex);
	CHECK(pthread_cond_timedwait(&condition, &mutex, &until) == ETIMEDOUT);
	pthread_mutex_unlock(&mutex);
	usleep(20000);
	clock_gettime(CLOCK_MONOTONIC, &after);
	CHECK((after.tv_sec - before.tv_sec) * 1000 + (after.tv_nsec - before.tv_nsec) / 1000000 >= 45);
}

static void of_dispatch(void)
{
	dispatch_queue_t global = dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0);
	dispatch_queue_t serial = dispatch_queue_create("serial", DISPATCH_QUEUE_SERIAL);
	dispatch_queue_t many = dispatch_queue_create("many", DISPATCH_QUEUE_CONCURRENT);
	dispatch_group_t group = dispatch_group_create();
	dispatch_semaphore_t semaphore = dispatch_semaphore_create(0), other = dispatch_semaphore_create(0);
	__block int done = 0, order = 0;

	for (int one = 0; one < 100; one++) {
		dispatch_group_async(group, global, ^{
			CHECK(!pthread_main_np());
			__sync_fetch_and_add(&done, 1);
		});
		dispatch_group_async(group, serial, ^{
			CHECK(order == one);
			order++;
		});
	}
	CHECK(dispatch_group_wait(group, dispatch_time(DISPATCH_TIME_NOW, 20000000000)) == 0);
	CHECK(done == 100 && order == 100);
	dispatch_sync(serial, ^{ order++; });
	CHECK(order == 101);
	// Two that wait for each other have to be at work at once.
	dispatch_async(many, ^{
		dispatch_semaphore_signal(semaphore);
		dispatch_semaphore_wait(other, DISPATCH_TIME_FOREVER);
		dispatch_semaphore_signal(semaphore);
	});
	dispatch_async(many, ^{
		dispatch_semaphore_wait(semaphore, DISPATCH_TIME_FOREVER);
		dispatch_semaphore_signal(other);
	});
	__block int last = 0;
	dispatch_barrier_sync(many, ^{ last = 1; });
	CHECK(last == 1 && dispatch_semaphore_wait(semaphore, DISPATCH_TIME_NOW) == 0);
	CHECK(dispatch_semaphore_wait(semaphore, dispatch_time(DISPATCH_TIME_NOW, 10000000)) != 0);
	dispatch_apply(50, global, ^(size_t one) { __sync_fetch_and_add(&done, (int)one); });
	CHECK(done == 100 + 1225);
	// Time.
	dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, serial);
	__block int times = 0;
	dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, 5000000), 5000000, 0);
	dispatch_source_set_event_handler(timer, ^{
		if (++times == 3) {
			dispatch_source_cancel(timer);
			dispatch_semaphore_signal(semaphore);
		}
	});
	dispatch_resume(timer);
	dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 40000000), global, ^{ dispatch_semaphore_signal(other); });
	CHECK(dispatch_semaphore_wait(semaphore, dispatch_time(DISPATCH_TIME_NOW, 10000000000)) == 0);
	CHECK(dispatch_semaphore_wait(other, dispatch_time(DISPATCH_TIME_NOW, 10000000000)) == 0 && times == 3);
}

// Many read at once, one writes alone.
static pthread_rwlock_t shared = PTHREAD_RWLOCK_INITIALIZER;
static _Atomic int reading, writing, most_reading;
static long pair[2];

static void *read_and_write(void *which)
{
	for (long turn = 0; turn < 300; turn++) {
		if ((turn + (long)which) % 4 == 0) {
			pthread_rwlock_wrlock(&shared);
			CHECK(writing++ == 0 && reading == 0);
			pair[0]++;
			sched_yield();
			pair[1]++;
			writing--;
		} else {
			pthread_rwlock_rdlock(&shared);
			int now = ++reading;
			if (now > most_reading) {
				most_reading = now;
			}
			CHECK(writing == 0 && pair[0] == pair[1]);
			sched_yield();
			reading--;
		}
		pthread_rwlock_unlock(&shared);
	}
	return NULL;
}

static void of_shared_locks(void)
{
	pthread_t threads[6];

	for (long at = 0; at < 6; at++) {
		pthread_create(&threads[at], NULL, read_and_write, (void *)at);
	}
	for (int at = 0; at < 6; at++) {
		pthread_join(threads[at], NULL);
	}
	CHECK(pair[0] == 6 * 75 && pair[1] == pair[0]);
	CHECK(most_reading > 1);
}

int bench_main(void)
{
	of_pthreads();
	of_shared_locks();
	of_dispatch();
	return bench_wrong;
}
