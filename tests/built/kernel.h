// SPDX-License-Identifier: Apache-2.0
// What the bench has in the place of the parts of macOS's kernel that programs wait on: ports and the messages
// in them, timers, semaphores, the waits at an address (ulocks) and threads. A thread is one of Linux's. There is
// one lock, and whoever waits looks again each time something changes.
#include <pthread.h>

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed;
static void asks(ucontext_t *context);

static long now_of(clockid_t clock)
{
	struct timespec now;
	clock_gettime(clock, &now);
	return now.tv_sec * 1000000000l + now.tv_nsec;
}

// The time as a program gets it from mach_absolute_time. On x86_64 that reads the processor's counter itself, and
// the page that the kernel shares with each program says how to make nanoseconds of it.
#if defined(__x86_64__)
static struct {
	unsigned long counter;
	unsigned scale, shift;
	unsigned long nanoseconds;
	unsigned generation;
} *const shared_time = (void *)(0x7FFFFFE00000 + 0x50);
static long ticks(void)
{
	return (long)(shared_time->nanoseconds +
	    (unsigned long)((unsigned __int128)(__builtin_ia32_rdtsc() - shared_time->counter) * shared_time->scale >> 32));
}
static void start_time(void)
{
	long since = now_of(CLOCK_MONOTONIC), now;
	unsigned long counter = __builtin_ia32_rdtsc();
	while ((now = now_of(CLOCK_MONOTONIC)) - since < 2000000) {
	}
	shared_time->scale = (unsigned)(((unsigned __int128)(now - since) << 32) / (__builtin_ia32_rdtsc() - counter));
	shared_time->counter = counter;
	shared_time->nanoseconds = (unsigned long)since;
}
#else
static long ticks(void) { return now_of(CLOCK_MONOTONIC); }
static void start_time(void) {}
#endif

// Waits until something changes. Whether it was before `until`, which is 0 for ever.
static int waited(long until)
{
	if (until == 0) {
		pthread_cond_wait(&changed, &lock);
		return 1;
	}
	long rest = until - ticks(), then = now_of(CLOCK_MONOTONIC) + (rest > 0 ? rest + 1000 : 0);
	struct timespec at = {then / 1000000000, then % 1000000000};
	return pthread_cond_timedwait(&changed, &lock, &at) != ETIMEDOUT;
}

// Ports. A name is the number of the thing, so that none is that of the ports in host.c.

// The right to send once has a name of its own, and in the kernel too. All others of a port have the port's.
enum { NOTHING, PORT, SET, TIMER, SEMAPHORE, SEND_ONCE };
enum { NO_RIGHT = 15, NO_NAME = 15, TIMED_OUT = 49 };
struct letter {
	struct letter *next;
	int is_ours;  // The kernel itself wrote it, and not the program.
	unsigned size, words[];
};
static struct thing {
	int kind, limit;
	unsigned in[16];  // the sets it is in
	struct letter *first;
	long count, deadline;  // of a semaphore, and of a timer
	unsigned of;  // the port that the right to send once is of
} things[4096];
enum { FIRST = 64, LAST = 4096 };

static struct thing *thing(unsigned name)
{
	unsigned at = name >> 8;
	return at >= FIRST && at < LAST && (name & 0xFF) == 3 && things[at].kind ? &things[at] : NULL;
}

// Where a port has the set, or a free place for 0.
static unsigned *in_set(struct thing *it, unsigned set)
{
	for (int one = 0; one < 16; one++) {
		if (it->in[one] == set) {
			return &it->in[one];
		}
	}
	return NULL;
}

static unsigned made(int kind)
{
	static int next = FIRST;
	if (next == LAST) {
		next = FIRST;
	}
	while (things[next].kind) {
		next++;
	}
	things[next] = (struct thing){.kind = kind, .limit = 5};
	return (unsigned)next++ << 8 | 3;
}

// Who wants to know that a port is gone.
static struct asked {
	unsigned port, notified, number;
} asked_of[256];

// What the kernel itself says to a port.
static void notify(unsigned port, unsigned number, unsigned of)
{
	struct thing *it = thing(port);
	if (!it || it->kind != PORT) {
		return;
	}
	struct letter **last = &it->first, *one = calloc(1, sizeof(*one) + 36);
	while (*last) {
		last = &(*last)->next;
	}
	*last = one;
	one->is_ours = 1;
	one->size = of ? 36 : 24;
	memcpy(one->words, (unsigned[]){18 << 8, one->size, 0, port, 0, number}, 24);
	if (of) {
		one->words[8] = of;
	}
	pthread_cond_broadcast(&changed);
}

// A right to send once goes away unused, and the receiver gets to know.
static void unused(unsigned name)
{
	struct thing *it = thing(name);
	if (it && it->kind == SEND_ONCE) {
		it->kind = NOTHING;
		notify(it->of, 71, 0); // MACH_NOTIFY_SEND_ONCE
	}
}

// Who asked for the port itself when its receiver lets go of it, gets it with what is in it. Whether one did.
static int given_back(unsigned port)
{
	for (struct asked *one = asked_of; one < asked_of + 256; one++) {
		if (one->port == port && one->number == 69 && thing(one->notified)) {
			unsigned to = one->notified;
			one->port = 0;
			struct letter **last = &thing(to)->first, *its = calloc(1, sizeof(*its) + 40);
			while (*last) {
				last = &(*last)->next;
			}
			*last = its;
			its->is_ours = 1;
			its->size = 40;
			memcpy(its->words, (unsigned[]){0x80000000 | 18 << 8, 40, 0, to, 0, 69, 1, port, 0, 16 << 16}, 40);
			pthread_cond_broadcast(&changed);
			return 1;
		}
	}
	return 0;
}

static void watch_no_more(unsigned port);
static void unmade(struct thing *it)
{
	unsigned name = (unsigned)(it - things) << 8 | 3;
	int was = it->kind;
	if (was == PORT && given_back(name)) {
		return;
	}
	it->kind = NOTHING;
	while (it->first) {
		struct letter *one = it->first;
		unsigned *words = one->words, rights = words[0] >> 31 ? words[6] : 0;
		it->first = one->next;
		if ((words[0] & 0x1F) == 18) {
			unused(words[2]);
		}
		for (unsigned *right = words + 7; rights-- && right[2] >> 24 == 0; right += 3) {
			if ((right[2] >> 16 & 0xFF) == 18) {
				unused(right[0]);
			} else if ((right[2] >> 16 & 0xFF) == 16 && thing(right[0])) {
				unmade(thing(right[0]));
			}
		}
		free(one);
	}
	for (struct asked *one = asked_of; was == PORT && one < asked_of + 256; one++) {
		if (one->port == name) {
			one->port = 0;
			if (one->number == 72) {
				notify(one->notified, 72, name); // MACH_NOTIFY_DEAD_NAME
			}
		}
	}
	watch_no_more(name);
	pthread_cond_broadcast(&changed);
}

// The port, of those that `name` stands for, that has something for its receiver, or 0. The time at which a
// timer of them will have it is in `next`.
static unsigned ready(unsigned name, long *next)
{
	long now = ticks();
	*next = 0;
	for (unsigned at = FIRST; at < LAST; at++) {
		struct thing *it = &things[at];
		unsigned its = at << 8 | 3;
		if (!it->kind || (its != name && !in_set(it, name))) {
			continue;
		}
		if (it->first || (it->deadline && it->deadline <= now)) {
			return its;
		}
		if (it->deadline && (!*next || it->deadline < *next)) {
			*next = it->deadline;
		}
	}
	return 0;
}

static long received(unsigned *to, unsigned room, unsigned name, unsigned options, unsigned timeout)
{
	static const unsigned char trailers[] = {8, 12, 20, 52, 60, 60, 60, 68};
	long until = options & 0x100 ? ticks() + timeout * 1000000l + 1 : 0, next;
	unsigned from, trailer = trailers[options >> 24 & 7];

	while (!(from = ready(name, &next))) {
		if (!thing(name)) {
			return 0x10004002; // MACH_RCV_INVALID_NAME
		}
		if (until && ticks() >= until) {
			return 0x10004003; // MACH_RCV_TIMED_OUT
		}
		waited(until && (!next || until < next) ? until : next);
	}
	struct thing *it = thing(from);
	struct letter *one = it->first;
	unsigned size = one ? one->size : 48;
	if (room < size + trailer) {
		to[1] = size;
		return 0x10004004; // MACH_RCV_TOO_LARGE
	}
	memset(to, 0, size + trailer);
	int is_ours = !one || one->is_ours;
	if (one) {
		memcpy(to, one->words, size);
		it->first = one->next;
		free(one);
		pthread_cond_broadcast(&changed);
	} else {
		it->deadline = 0;
		to[1] = size;
	}
	to[3] = from;
	to[size / 4 + 1] = trailer;
	if (trailer >= 52 && !is_ours) { // Who sent it is this program.
		to[size / 4 + 6] = to[size / 4 + 7] = 501;
		to[size / 4 + 10] = 100;
	}
	return 0;
}

// The name that the receiver gets for a right that is sent, and how it has it.
static unsigned right_for(unsigned *name, unsigned how)
{
	if (how == 21) { // MACH_MSG_TYPE_MAKE_SEND_ONCE
		unsigned port = *name;
		*name = made(SEND_ONCE);
		thing(*name)->of = port;
	}
	return how == 16 ? 16 : how == 18 || how == 21 ? 18 : 17;
}

static long sent(unsigned *m, unsigned size, unsigned bits, unsigned to, unsigned reply, unsigned number,
    unsigned options, unsigned timeout)
{
	long until = options & 0x10 ? ticks() + timeout * 1000000l + 1 : 0;
	for (;;) {
		struct thing *it = thing(to), *once = it && it->kind == SEND_ONCE ? it : NULL;
		if (once) {
			it = thing(once->of);
		}
		if (!it || it->kind != PORT) {
			return 0x10000003; // MACH_SEND_INVALID_DEST
		}
		struct letter **last = &it->first;
		int count = 0;
		for (; *last; last = &(*last)->next) {
			count++;
		}
		if (count < it->limit || once) {
			struct letter *one = *last = malloc(sizeof(*one) + size);
			one->next = NULL;
			one->is_ours = 0;
			one->size = size;
			memcpy(one->words, m, size);
			// The one who answers finds the port for it where the sender had the receiver's.
			unsigned how = reply ? right_for(&reply, bits >> 8 & 0x1F) : 0;
			unsigned all[] = {(bits & 0x80000000) | how | (once ? 18 : 17) << 8, size, reply, to, 0, number};
			memcpy(one->words, all, sizeof(all));
			unsigned rights = bits >> 31 ? one->words[6] : 0;
			for (unsigned *right = one->words + 7; rights-- && right[2] >> 24 == 0; right += 3) {
				right[2] = right_for(right, right[2] >> 16 & 0xFF) << 16;
			}
			if (once) {
				once->kind = NOTHING;
			}
			pthread_cond_broadcast(&changed);
			return 0;
		}
		if (until && ticks() >= until) {
			return 0x10000004; // MACH_SEND_TIMED_OUT
		}
		waited(until);
	}
}

// mach_msg2. Whether the message was for a port that is here, or only asked for.
static int mailed(unsigned long *a, long *got)
{
	unsigned options = (unsigned)a[1], *m = (unsigned *)a[0];
	*got = 0;
	if (options & 1) {
		if ((a[3] & 0xFF) != 3 || (unsigned)a[3] >> 8 < FIRST || (unsigned)a[3] >> 8 >= LAST) {
			return 0;
		}
		*got = sent(m, (unsigned)(a[2] >> 32), (unsigned)a[2], (unsigned)a[3], (unsigned)(a[3] >> 32),
		    (unsigned)(a[4] >> 32), options, (unsigned)a[7]);
	}
	if (!*got && options & 2) {
		*got = received(m, (unsigned)a[6], (unsigned)(a[5] >> 32), options, (unsigned)a[7]);
	}
	return 1;
}

// Waits at an address.

static struct waiter {
	struct waiter *next;
	unsigned long at;
	int woken;
} *waiters;

// Gives the error, or below 0 how many others still wait there, for which a lock keeps a mark.
static int wait_at(int operation, unsigned long at, unsigned long value, long until)
{
	int kind = operation & 0xFF, error = 0;
	unsigned long is = kind == 5 || kind == 6 ? *(volatile unsigned long *)at : *(volatile unsigned *)at;
	if (is != value) {
		return 0;
	}
	struct waiter mine = {waiters, at}, **one;
	waiters = &mine;
	while (!mine.woken) {
		if (!waited(until) && !mine.woken) {
			error = 60; // ETIMEDOUT
			break;
		}
	}
	for (one = &waiters; *one != &mine; one = &(*one)->next) {
	}
	*one = mine.next;
	int others = 0;
	for (struct waiter *other = waiters; other; other = other->next) {
		others += other->at == at && !other->woken;
	}
	return error ? error : -others;
}

static int wake_at(int operation, unsigned long at)
{
	int some = 0;
	// The last of them has waited longest.
	struct waiter *oldest = NULL;
	for (struct waiter *one = waiters; one; one = one->next) {
		if (one->at == at && !one->woken) {
			some = 1;
			oldest = one;
			one->woken = (operation & 0x100) != 0;
		}
	}
	if (!some) {
		return 2; // ENOENT
	}
	oldest->woken = 1;
	pthread_cond_broadcast(&changed);
	return 0;
}

// The locks that wait in the kernel: each one that is let go lets in one that waits, now or later.
static long *let_in(unsigned long at)
{
	static struct lock {
		struct lock *next;
		unsigned long at;
		long count;
	} *locks;
	struct lock *one = locks;
	while (one && one->at != at) {
		one = one->next;
	}
	if (!one) {
		one = malloc(sizeof(*one));
		*one = (struct lock){locks, at, 0};
		locks = one;
	}
	return &one->count;
}

// Locks that many may have to read. libpthread counts in the lock itself: how many asked for it (L), gave it back (U)
// and got it (S), each in all but the last byte of a number, which has bits. The kernel has those who wait, and when all
// who had the lock gave it back, it says who is next: all who read and came before the next one that writes, or that
// one. What it answers them goes into the lock: how many got it, and the bits.
enum { ONE_MORE = 0x100, ALL_OF_THEM = ~0xFF, KERNEL_BIT = 1, WRITES_BIT = 2, WRITER_WAITS_BIT = 4, LATE_BIT = 0x40,
	RESET_BIT = 2 };
struct lock_to_read {
	struct lock_to_read *next;
	unsigned long at;
	struct waits {
		struct waits *next;
		unsigned order;
		int writes;
		unsigned answer;
	} *all;
	// It was given back before all who asked for it were here.
	int is_free;
	unsigned asked, back, got;
	// Who reads and asks at this S asked when all who read had it already.
	int reads;
	unsigned reads_since;
};

static struct lock_to_read *lock_to_read(unsigned long at)
{
	static struct lock_to_read *locks;
	struct lock_to_read *one = locks;
	while (one && one->at != at) {
		one = one->next;
	}
	if (!one) {
		one = calloc(1, sizeof(*one));
		*one = (struct lock_to_read){.next = locks, .at = at};
		locks = one;
	}
	return one;
}

static void give_to_next(struct lock_to_read *lock)
{
	unsigned here = 0, first = ~0u, first_writer = ~0u, readers = 0, writers = 0;
	for (struct waits *one = lock->all; one; one = one->next) {
		here += one->order <= lock->asked;
		first = one->order < first ? one->order : first;
		first_writer = one->writes && one->order < first_writer ? one->order : first_writer;
	}
	if (!lock->is_free || here < (lock->asked - lock->back) / ONE_MORE) {
		return;
	}
	lock->is_free = 0;
	lock->reads = first_writer == ~0u;
	lock->reads_since = lock->got;
	for (struct waits *one = lock->all; one; one = one->next) {
		readers += one->order < first_writer;
		writers += one->writes;
	}
	unsigned answer = first == first_writer
	    ? ONE_MORE | KERNEL_BIT | WRITES_BIT | (writers > 1 ? WRITER_WAITS_BIT : 0)
	    : readers * ONE_MORE | (writers ? KERNEL_BIT | WRITER_WAITS_BIT : 0);
	for (struct waits **at = &lock->all, *one; (one = *at);) {
		if (one->order < first_writer || one->order == first) {
			one->answer = answer;
			*at = one->next;
		} else {
			at = &one->next;
		}
	}
	pthread_cond_broadcast(&changed);
}

static unsigned wait_to_read(unsigned long at, unsigned asked, unsigned got, int writes)
{
	struct lock_to_read *lock = lock_to_read(at);
	if (!writes && lock->reads && !(asked & WRITER_WAITS_BIT) && got & RESET_BIT &&
	    (got & ALL_OF_THEM) == lock->reads_since) {
		return ONE_MORE | LATE_BIT;
	}
	struct waits own = {lock->all, asked & ALL_OF_THEM, writes, 0};
	lock->all = &own;
	give_to_next(lock);
	while (!own.answer) {
		waited(0);
	}
	return own.answer;
}

static void give_back(unsigned long at, unsigned asked, unsigned back, unsigned got)
{
	struct lock_to_read *lock = lock_to_read(at);
	lock->is_free = 1;
	lock->asked = asked & ALL_OF_THEM;
	lock->back = back & ALL_OF_THEM;
	lock->got = got & ALL_OF_THEM;
	give_to_next(lock);
}

// Threads.

// What the kernel was told when libpthread started, as far as it is used here.
static struct {
	unsigned long start, start_of_worker, size, thread_data, own_port;
} told_of_threads;
static __thread unsigned own_port = 0x103;
static __thread unsigned answers_to; // The port at which the thread gets the answers to what it asks of services.

// The variables that each thread has of its own, by the number that stands for the library in the thread.
static struct {
	unsigned long at, size;
} variables_of[32];
static __thread unsigned long thread_at;
static long own_variables(const unsigned long *variable)
{
	unsigned long key = variable[1], size = variables_of[key & 31].size;
	char *room = calloc(1, size + 64);
	room += 64 - ((unsigned long)room & 63);
	memcpy(room, (void *)variables_of[key & 31].at, size);
	((void **)thread_at)[key] = room;
	return (long)room;
}

static __thread unsigned long works_for;
struct beginning {
	unsigned long function, stack, thread, arguments[6], works_for;
	unsigned port;
};

static void *begun(void *given)
{
	struct beginning its = *(struct beginning *)given;
	free(given);
	own_port = its.port;
	works_for = its.works_for;
	prepare();
	set_thread(thread_at = its.thread);
#if defined(__x86_64__)
	register unsigned long r8 __asm__("r8") = its.arguments[4], r9 __asm__("r9") = its.arguments[5],
	    r10 __asm__("r10") = its.stack, r11 __asm__("r11") = its.function;
	__asm__ volatile("mov %0, %%rsp\n\txor %%ebp, %%ebp\n\tjmp *%1" : : "r"(r10), "r"(r11),
	    "D"(its.arguments[0]), "S"(its.arguments[1]), "d"(its.arguments[2]), "c"(its.arguments[3]), "r"(r8), "r"(r9));
#else
	register unsigned long x0 __asm__("x0") = its.arguments[0], x1 __asm__("x1") = its.arguments[1],
	    x2 __asm__("x2") = its.arguments[2], x3 __asm__("x3") = its.arguments[3], x4 __asm__("x4") = its.arguments[4],
	    x5 __asm__("x5") = its.arguments[5], x9 __asm__("x9") = its.stack, x10 __asm__("x10") = its.function,
	    x11 __asm__("x11") = its.thread;
	__asm__ volatile("mov sp, x9\n\tmov x29, #0\n\tmov x30, #0\n\tmsr tpidr_el0, x11\n\tbr x10" : : "r"(x0), "r"(x1),
	    "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x9), "r"(x10), "r"(x11));
#endif
	__builtin_unreachable();
}

// The queues that a thread works for now: of a workloop its number, and of the manager 1.
static unsigned long worked_for[256];
static unsigned served_by[256];  // that thread
static unsigned long *work_for(unsigned long queue)
{
	unsigned long *one = worked_for;
	while (one < worked_for + 255 && *one != queue) {
		one++;
	}
	return one;
}

// The workloops that a thread has which is none of theirs, in dispatch_sync(3). Nobody works for one until it is let
// go.
static struct owned {
	unsigned long queue;
	unsigned owner;
} owned[256];
static struct owned *owner_of(unsigned long queue)
{
	struct owned *one = owned, *place = owned;
	for (; one < owned + 256 && (!one->owner || one->queue != queue); one++) {
		place = one->owner ? place : one;
	}
	return one < owned + 256 ? one : place;
}

static int begin(unsigned long function, unsigned long thread, unsigned long stack, const unsigned long *more,
    unsigned long for_queue)
{
	struct beginning *its = calloc(1, sizeof(*its));
	pthread_attr_t detached;
	pthread_t theirs_is;

	its->port = made(PORT);
	served_by[work_for(for_queue) - worked_for] = for_queue ? its->port : 0;
	its->function = function;
	its->works_for = for_queue;
	its->stack = stack;
	its->thread = thread + told_of_threads.thread_data;
	*(unsigned long *)(its->thread + told_of_threads.own_port) = its->port;
	its->arguments[0] = thread;
	its->arguments[1] = its->port;
	memcpy(its->arguments + 2, more, 4 * sizeof(long));
	pthread_attr_init(&detached);
	pthread_attr_setdetachstate(&detached, PTHREAD_CREATE_DETACHED);
	return pthread_create(&theirs_is, &detached, begun, its);
}

static long memory(unsigned long at, unsigned long size, unsigned long mask, int fixed);

// Events of a kqueue, as far as libdispatch has them without files: timers, and what the program tells itself.
// There is the queue of the process, 0, and one for each serial queue (a workloop). One thread at a time has the
// events of a workloop, or those of the manager. It asks for that thread as if for an event, and a thread that
// waits for its turn in dispatch_sync(3) waits for one too.
struct event {
	unsigned long ident;
	short filter;
	unsigned short flags;
	unsigned class;
	unsigned long data_of_its_own;
	unsigned which, more;
	long data;
	unsigned long rest[4];
};
enum { ADD = 1, DELETE = 2, ENABLE = 4, DISABLE = 8, ONCE = 0x10, CLEAR = 0x20, UNTIL_ENABLED = 0x80,
       ITS_OWN = 0x180 };
enum { A_TIMER = -7, TOLD = -10, PRESSURE = -14, PORTS = -8, LOOP = -17, LET_GO = 0x20, FIND_OWNER = 0x80,
       SIGNAL = -6, PROCESS = -5, FILE_CHANGES = -4, TRIGGER = 0x1000000, MANAGER = 0x2000000 };
enum { REQUEST = 1, WAIT = 4, WAKE = 8, MAY_BE_LATE = 0x100, WRONG = 0x4000 };
static struct watched {
	struct event event;
	unsigned long queue;
	int is, off, happened;
	int leaves;  // It is to go, which is said once more when who has its last event is done with that.
	long deadline;
} watching[256];

// A thread that libpthread did not ask for by itself, for libdispatch. It gets the work, or an event.
static int begin_worker(unsigned class_of, const struct event *event, unsigned long queue)
{
	// The class of it is a bit of 8 to 13, and 31 says that there may be more threads than processors.
	unsigned flags = 0x00040000 | 0x00200000 | 0x00004000 | __builtin_ffs(class_of >> 8 & 0x3F) | (class_of >> 31) << 16;
	unsigned long size = 0x80000, stack = (unsigned long)memory(0, size + told_of_threads.size, 0, 0);
	unsigned long top = stack + size - 0x80, more[] = {stack, 0, flags, 0};

	if (event) {
		// Room for as many as it gives back.
		top -= 16 * sizeof(*event);
		memcpy((void *)top, event, sizeof(*event));
		more[1] = top;
		more[2] |= 0x80000 | (queue > 1 ? 0x400000 : class_of & MANAGER ? 0x100000 : 0);
		more[3] = 1;
		((unsigned long *)top)[-1] = queue;
		top -= 0x80;
	}
	return begin(told_of_threads.start_of_worker, stack + size, top, more, queue) ? 35 : 0; // EAGAIN
}

static void watch_no_more(unsigned port)
{
	for (struct watched *one = watching; one < watching + 256; one++) {
		one->is &= one->event.filter != PORTS || one->event.ident != port;
	}
}

// Gives each event that is due to a thread. When the next timer is due, or 0.
static long tell_events(void)
{
	long now = ticks(), next = 0;
	for (struct watched *one = watching; one < watching + 256; one++) {
		if (!one->is || one->off) {
			continue;
		}
		if (one->deadline && one->deadline <= now) {
			one->happened = 1;
			one->deadline = 0;
		}
		if (one->deadline && (!next || one->deadline < next)) {
			next = one->deadline;
		}
		if (one->event.filter == PORTS && !one->leaves) {
			long later;
			one->happened = ready((unsigned)one->event.ident, &later) != 0;
		}
		unsigned long queue = one->queue ? one->queue : (one->event.class & MANAGER) != 0;
		if (!one->happened || one->event.which & (WAIT | WAKE) * (one->event.filter == LOOP) ||
		    (queue && *work_for(queue) == queue) ||
		    (queue && owner_of(queue)->owner && owner_of(queue)->queue == queue)) {
			continue;
		}
		struct event event = one->event;
		event.data = event.filter == PORTS ? (long)event.ident : event.filter == A_TIMER;
		event.which &= 0xFFFFFF;
		if (one->leaves) {
			event.flags = ITS_OWN | ONCE | DELETE;
			event.which = 0;
			event.data = 0;
		} else if (event.filter == PORTS && event.which & 2) {
			// It would take the message too. It always says that there is no room for it, so that it is asked for.
			struct letter *letter = thing(ready((unsigned)event.ident, &(long){0}))->first;
			event.which = 0x10004004;
			event.rest[0] = 0;
			event.rest[1] = letter ? letter->size : 48;
		}
		event.flags &= (unsigned short)~0x200; // It is there, which is what this would deny.
		// A thread is asked for until the request is taken back.
		one->happened = event.filter == LOOP;
		one->is = !(event.flags & ONCE);
		one->off = (event.flags & UNTIL_ENABLED) != 0;
		if (queue) {
			*work_for(0) = queue;
		}
		begin_worker(event.class, &event, queue);
	}
	return next;
}

// What is watched, for a test that takes too long.
static void tell_of_events(void)
{
	for (struct watched *one = watching; one < watching + 256; one++) {
		if (one->is) {
			fprintf(stderr, "watches %d, of %lx in %lx, %s%s, in %ld us\n", one->event.filter, one->event.ident,
			    one->queue, one->off ? "off" : "on", one->happened ? ", it happened" : "",
			    one->deadline ? (one->deadline - ticks()) / 1000 : 0);
		}
	}
	for (int one = 0; one < 256; one++) {
		if (worked_for[one]) {
			fprintf(stderr, "a thread works for %lx\n", worked_for[one]);
		}
	}
}

static void *clockwork(void *nothing)
{
	pthread_mutex_lock(&lock);
	for (;;) {
		waited(tell_events());
	}
	return nothing;
}

// What a thread has to say to a workloop. Gives the error.
static int say_to_loop(struct event *event, struct watched *its, unsigned long queue)
{
	unsigned long *state = (unsigned long *)event->rest[1];
	struct owned *its_owner = owner_of(queue);
	if (event->which & LET_GO && its_owner->queue == queue && (its_owner->owner & ~3u) == (own_port & ~3u)) {
		its_owner->owner = 0;
	}
	if (event->which & FIND_OWNER && state && !((*state ^ event->rest[3]) & event->rest[2])) {
		// The one who works for it is no owner.
		unsigned long *place = work_for(queue);
		unsigned owner = (unsigned)*state & ~3u, works = *place == queue ? served_by[place - worked_for] : 0;
		*its_owner = (struct owned){queue, owner == (works & ~3u) ? 0 : owner};
	}
	if (state && (*state ^ event->rest[3]) & event->rest[2]) {
		event->rest[3] = *state;
		return 70; // ESTALE
	}
	if (!its) {
		return event->flags & DELETE && !(event->flags & ADD) ? 2 : 0; // ENOENT
	}
	its->event = *event;
	its->off = 0;
	its->happened |= !(event->which & WAIT);
	if (event->flags & DELETE) {
		its->is = 0;
	}
	if (event->which & WAIT) {
		while (its->is && !its->happened) {
			waited(0);
		}
	}
	return 0;
}

// Takes what is to be watched, and writes over it what went wrong. How many did, or -1 for what is not known here.
static int watch(struct event *all, int count, unsigned long queue)
{
	static pthread_t clock;
	int wrong = 0;
	if (!clock) {
		pthread_create(&clock, NULL, clockwork, NULL);
	}
	for (struct event *event = all; event < all + count; event++) {
		struct watched *its = NULL, *place = NULL;
		// There is always memory, no signal comes from outside, no process ends and
		// nobody else changes a file.
		if (event->filter != A_TIMER && event->filter != TOLD && event->filter != PRESSURE && event->filter != LOOP &&
		    event->filter != PORTS && event->filter != SIGNAL && event->filter != PROCESS && event->filter != FILE_CHANGES) {
			return -1;
		}
		for (struct watched *one = watching; one < watching + 256; one++) {
			if (one->is && one->event.ident == event->ident && one->event.filter == event->filter &&
			    one->queue == queue) {
				its = one;
			} else if (!one->is) {
				place = one;
			}
		}
		if (!its && event->flags & ADD && !(event->flags & DELETE)) {
			its = place;
			*its = (struct watched){.event = *event, .is = 1, .queue = queue};
		}
		if (event->filter == LOOP) {
			pthread_cond_broadcast(&changed);
			int error = say_to_loop(event, its, queue);
			if (error == 70 && its == place) {
				its->is = 0;
			}
			if (error > 0 && !(error == 70 && event->which & MAY_BE_LATE)) {
				struct event told = *event;
				told.flags |= WRONG;
				told.data = error;
				all[wrong++] = told;
			}
			continue;
		}
		if (!its) {
			continue;
		}
		if (event->flags & DELETE && !(event->flags & ENABLE) && its->off &&
		    (its->event.flags & ITS_OWN) == ITS_OWN) {
			// A thread has an event of it.
			struct event told = *event;
			told.flags |= WRONG;
			told.data = 36; // EINPROGRESS
			its->leaves = 1;
			all[wrong++] = told;
			continue;
		}
		if (its->leaves) {
			its->happened = (event->flags & ENABLE) != 0;
			its->off = !its->happened;
			continue;
		}
		if (event->flags & ADD && event->filter == A_TIMER) {
			static const long units[] = {1000000, 1000000000, 1000, 0, 1};
			long time = event->which & 0x100 ? event->data : event->data * units[event->which & 7];
			its->event = *event;
			its->happened = 0;
			if ((event->which & 0x108) == 8) { // from 1970 on
				struct timespec now;
				clock_gettime(CLOCK_REALTIME, &now);
				time -= now.tv_sec * 1000000000l + now.tv_nsec - ticks();
			} else if (!(event->which & 8)) {
				time += ticks();
			}
			its->deadline = time > 0 ? time : 1;
		}
		its->off = event->flags & DISABLE ? 1 : event->flags & (ENABLE | ADD) ? 0 : its->off;
		its->happened |= event->filter == TOLD && event->which & TRIGGER;
		its->is = !(event->flags & DELETE);
	}
	pthread_cond_broadcast(&changed);
	return wrong;
}

static void finish(unsigned long memory_at, unsigned long size)
{
	asks(NULL);
	unmade(thing(own_port));
	pthread_mutex_unlock(&lock);
	// On the stack of the signal, which is not the one that goes.
	munmap((void *)memory_at, size);
	syscall(SYS_exit, 0);
}

// An ask for any of it. Whether it was one.
static int waits(int kind, int number, unsigned long *a, long *got, int *error)
{
	struct thing *it;
	struct timespec time;
	int answered = 1, quiet, one;

	pthread_mutex_lock(&lock);
	*got = 0;
	switch (kind << 16 | number) {
	case MACH << 16 | 16: // mach_port_allocate(task, right, name): 1 receives and 3 is a set
		*(unsigned *)a[2] = made(a[1] == 3 ? SET : PORT);
		break;
	case MACH << 16 | 18: // mach_port_deallocate: a port stays until its receiver goes
		unused((unsigned)a[1]);
		break;
	case MACH << 16 | 19: // mach_port_mod_refs(task, name, right, change)
		if (!(it = thing((unsigned)a[1]))) {
			*got = NO_NAME;
		} else if ((int)a[3] < 0 && (a[2] == 1 || a[2] == 3)) {
			unmade(it);
		} else if ((int)a[3] < 0 && a[2] == 2) {
			unused((unsigned)a[1]);
		}
		break;
	case MACH << 16 | 21: // mach_port_insert_right
		*got = thing((unsigned)a[1]) ? 0 : NO_NAME;
		break;
	case MACH << 16 | 22: // mach_port_insert_member(task, name, set), and extract_member
	case MACH << 16 | 23:
		if (!(it = thing((unsigned)a[1]))) {
			*got = NO_NAME;
		} else {
			unsigned *its = in_set(it, (unsigned)a[2]), *place = in_set(it, 0);
			if (number == 23 && its) {
				*its = 0;
			} else if (number == 22 && !its && place) {
				*place = (unsigned)a[2];
			}
			*got = number == 22 && !its && !place ? 6 : 0;
			pthread_cond_broadcast(&changed);
		}
		break;
	case MACH << 16 | 24: // mach_port_construct(task, options, context, name)
		*(unsigned *)a[3] = made(PORT);
		if (*(unsigned *)a[1] & 2) { // MPO_QLIMIT
			thing(*(unsigned *)a[3])->limit = ((int *)a[1])[1];
		}
		break;
	case MACH << 16 | 25: // mach_port_destruct(task, name, ...)
	case MACH << 16 | 92: // mk_timer_destroy(name)
		if (!(it = thing((unsigned)a[number == 25]))) {
			*got = NO_NAME;
		} else {
			unmade(it);
		}
		break;
	case MACH << 16 | 40: // mach_port_get_attributes(task, name, flavor, out, how many): of how full it is
		if (!(it = thing((unsigned)a[1])) || a[2] != 2) {
			*got = NO_NAME;
		} else {
			int *out = memset((void *)a[3], 0, 40);
			out[3] = it->limit;
			for (struct letter *each = it->first; each; each = each->next) {
				out[4]++;
			}
			*(unsigned *)a[4] = 10;
		}
		break;
	case MACH << 16 | 76: // mach_port_type(task, name, type)
		if (!(it = thing((unsigned)a[1]))) {
			*got = NO_NAME;
		} else {
			*(unsigned *)a[2] = it->kind == SET ? 1 << 19 : 3 << 16;
		}
		break;
	case MACH << 16 | 77: // mach_port_request_notification(task, name, number, at once, port to tell, how, the last)
		*(unsigned *)a[6] = 0;
		if (a[2] != 72 && a[2] != 69) { // Of the others nobody is told.
			break;
		}
		if (!thing((unsigned)a[1])) {
			notify((unsigned)a[4], 72, (unsigned)a[1]);
			break;
		}
		for (struct asked *one = asked_of; one < asked_of + 256; one++) {
			if (!one->port) {
				*one = (struct asked){(unsigned)a[1], (unsigned)a[4], (unsigned)a[2]};
				break;
			}
		}
		break;
	case MACH << 16 | 91: // mk_timer_create
		*got = made(TIMER);
		break;
	case MACH << 16 | 93: // mk_timer_arm(name, when), and _leeway(name, flags, when, leeway)
	case MACH << 16 | 95:
	case MACH << 16 | 94: // mk_timer_cancel(name, when it was)
		if (!(it = thing((unsigned)a[0]))) {
			*got = NO_NAME;
			break;
		}
		if (number == 94 && a[1]) {
			*(long *)a[1] = it->deadline;
		}
		it->deadline = number == 94 ? 0 : number == 93 ? (long)a[1] : (long)a[2];
		if (number != 94 && it->deadline < 1) {
			it->deadline = 1;
		}
		pthread_cond_broadcast(&changed);
		break;
	case MACH << 16 | 47: // mach_msg2
		answered = mailed(a, got);
		break;
	case MACH << 16 | 33: // semaphore_signal, and _all
	case MACH << 16 | 34:
		if (!(it = thing((unsigned)a[0]))) {
			*got = NO_NAME;
			break;
		}
		it->count += number == 34 ? 0 : 1;
		pthread_cond_broadcast(&changed);
		break;
	case MACH << 16 | 36: // semaphore_wait(name), and _timedwait(name, seconds, nanoseconds)
	case MACH << 16 | 38: {
		long until = number == 38 ? ticks() + (long)(unsigned)a[1] * 1000000000 + (long)a[2] + 1 : 0;
		while ((it = thing((unsigned)a[0])) && it->count <= 0) {
			if (!waited(until) && it->count <= 0) {
				*got = TIMED_OUT;
				break;
			}
		}
		if (!it) {
			*got = NO_NAME;
		} else if (!*got) {
			it->count--;
		}
		break;
	}
	case MACH << 16 | 90: // mach_wait_until
		pthread_mutex_unlock(&lock);
		for (long rest; (rest = (long)a[0] - ticks()) > 0;) {
			nanosleep(&(struct timespec){rest / 1000000000, rest % 1000000000}, NULL);
		}
		return 1;
	case MACH << 16 | 59: // swtch_pri, swtch and thread_switch
	case MACH << 16 | 60:
	case MACH << 16 | 61:
		pthread_mutex_unlock(&lock);
		sched_yield();
		return 1;
	case MACH << 16 | 27: // thread_self
		*got = own_port;
		break;
	case MACH << 16 | 50: // thread_get_special_reply_port
		*got = thing(answers_to) ? answers_to : (answers_to = made(PORT));
		break;
	case UNIX << 16 | 372: // thread_selfid
		*got = own_port >> 8;
		break;
	case UNIX << 16 | 334: // __semwait_signal(condition, mutex, has a time, which is from now, seconds, nanoseconds)
		// Nothing tells the condition of sleep(3).
		if (a[1]) {
			answered = 0;
			break;
		}
		time = (struct timespec){(long)a[4], (int)a[5]};
		pthread_mutex_unlock(&lock);
		nanosleep(&time, NULL);
		*error = 1;
		*got = 60;
		return 1;
	case UNIX << 16 | 515: // ulock_wait(operation, address, value, microseconds), and with nanoseconds
	case UNIX << 16 | 544:
	case UNIX << 16 | 516: // ulock_wake(operation, address, value)
		one = (int)a[0];
		quiet = (one & 0x1000000) != 0;
		*got = number == 516 ? wake_at(one, a[1])
		    : wait_at(one, a[1], (one & 0xFF) == 5 || (one & 0xFF) == 6 ? a[2] : (unsigned)a[2],
		        number == 515 ? ((unsigned)a[3] ? ticks() + (long)(unsigned)a[3] * 1000 : 0)
		                      : (a[3] ? ticks() + (long)a[3] : 0));
		*error = *got > 0 && !quiet;
		*got = quiet || *got < 0 ? -*got : *got;
		break;
	case UNIX << 16 | 301: { // psynch_mutexwait(lock, ...), and _mutexdrop
		long *free_ones = let_in(a[0]);
		while (*free_ones == 0) {
			waited(0);
		}
		--*free_ones;
		break;
	}
	case UNIX << 16 | 302:
		++*let_in(a[0]);
		pthread_cond_broadcast(&changed);
		break;
	case UNIX << 16 | 306: // psynch_rw_rdlock(lock, L, U, S, flags), _wrlock and _unlock
	case UNIX << 16 | 307:
		*got = wait_to_read(a[0], (unsigned)a[1], (unsigned)a[3], number == 307);
		break;
	case UNIX << 16 | 308:
		give_back(a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3]);
		break;
	case UNIX << 16 | 1000: // no ask of macOS's, but that of dyld.c for the variables of a thread
		*got = own_variables((unsigned long *)a[0]);
		break;
	case UNIX << 16 | 366: { // bsdthread_register(start, start of a worker, size, data, its size, ...)
		told_of_threads.start = a[0];
		told_of_threads.start_of_worker = a[1];
		told_of_threads.size = (unsigned)a[2];
		struct __attribute__((packed)) {
			unsigned long version, queue, class;
			unsigned data, back, own;
			unsigned long hint;
			unsigned policy;
		} *data = (void *)a[3];
		told_of_threads.thread_data = data->data;
		told_of_threads.own_port = data->own;
		// Locks wait at their address, and not in the sequences that the kernel has for them by default.
		data->policy = 0x100;
		// Every class of service, bsdthread_ctl, and events that start threads.
		*got = 0x400000DE;
		break;
	}
	case UNIX << 16 | 360: { // bsdthread_create(function, argument, stack, thread, flags)
		unsigned long more[] = {a[0], a[1], a[2], a[4] | 0x10000000};
		*error = begin(told_of_threads.start, a[3], a[2] - 0x80, more, 0);
		*got = *error ? 35 : (long)a[3];
		*error = *error != 0;
		break;
	}
	case UNIX << 16 | 361: // bsdthread_terminate(memory, size, port, semaphore)
		finish(a[0], a[1]);
		break;
	case UNIX << 16 | 478: // bsdthread_ctl: a class of service changes nothing here
		break;
	case UNIX << 16 | 368: // workq_kernreturn(what, item, number, priority)
		if (a[0] == 0x20) {
			for (int one = 0; one < (int)a[2] && !*got; one++) {
				*got = begin_worker((unsigned)a[3], NULL, 0);
			}
			*error = *got != 0;
		} else if (a[0] == 4) { // its work is done, and the next has a thread of its own
			finish(0, 0);
		} else if (a[0] == 0x40 || a[0] == 0x100) { // the same, with more to watch
			// A request that it takes back too late stands, and the next thread gets it.
			if (watch((struct event *)a[1], (int)a[2], works_for > 1 ? works_for : 0) < 0) {
				answered = 0;
				break;
			}
			if (works_for) {
				*work_for(works_for) = 0;
			}
			pthread_cond_broadcast(&changed);
			finish(0, 0);
		} else if (a[0] != 0x400 && a[0] != 0x80 && a[0] != 0x200) {
			answered = 0;
		}
		break;
	case UNIX << 16 | 336: // proc_info, with which a thread says its name
		answered = a[0] == 5 && a[2] == 2;
		break;
	case UNIX << 16 | 374: // kevent_qos(queue, what to watch, how many, ...), and kevent_id for a workloop
	case UNIX << 16 | 375:
		*got = watch((struct event *)a[1], (int)a[2], number == 375 ? a[0] : 0);
		answered = *got >= 0;
		break;
	case UNIX << 16 | 367: // workq_open
	case UNIX << 16 | 331: // disable_threadsignal, and sigaction: no signal comes from outside
	case UNIX << 16 | 46:
		if (number == 46 && a[2]) {
			memset((void *)a[2], 0, 16);
		}
		break;
	default:
		answered = 0;
	}
	pthread_mutex_unlock(&lock);
	return answered;
}
