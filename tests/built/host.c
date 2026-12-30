// SPDX-License-Identifier: Apache-2.0
// The program for Linux that holds the built libraries in its memory and calls a test (bench.py).
//   host <plan> <memory>
// The instructions that would ask macOS's kernel stop instead (SIGILL). What the tests need is answered
// here, with memory of this process. Any other ask is told and ends the program.
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

enum kind { MACH, UNIX, MACHINE };
static const char *const kinds[] = {"Mach trap", "system call", "machine call"};

// The registers a function gets, and says its answer in.
#if defined(__x86_64__)
#define PC(c) ((c)->uc_mcontext.gregs[REG_RIP])
#define FRAME(c) ((c)->uc_mcontext.gregs[REG_RBP])
#define ASK 2
#define BEFORE(c) (*(unsigned long *)(c)->uc_mcontext.gregs[REG_RSP])
static void set_thread(unsigned long at) { syscall(SYS_arch_prctl, 0x1001, at); }
#define ENTER()
#define LEAVE()
#else
#define PC(c) ((c)->uc_mcontext.pc)
#define FRAME(c) ((c)->uc_mcontext.regs[29])
#define ASK 4
#define BEFORE(c) ((c)->uc_mcontext.regs[30])
// Linux's own library has this register too, so it is changed on each way in and out.
static unsigned long own, theirs;
static void set_thread(unsigned long at) { theirs = at; }
#define ENTER() __asm__ volatile("msr tpidr_el0, %0" : : "r"(own))
#define LEAVE() __asm__ volatile("msr tpidr_el0, %0" : : "r"(theirs))
#endif

// What each library says of why it stops (its crash annotations).
static unsigned long *said[64];
static int sayers;

static void end(ucontext_t *context, const char *form, ...)
{
	char text[4096];
	va_list list;

	va_start(list, form);
	int size = vsnprintf(text, sizeof(text) - 512, form, list);
	va_end(list);
	size += snprintf(text + size, sizeof(text) - size, "\n  at <%lx>\n  after <%lx>\n",
	    (unsigned long)PC(context), (unsigned long)BEFORE(context));
	for (int one = 0; one < sayers; one++) {
		if (said[one][1] != 0) {
			size += snprintf(text + size, sizeof(text) - size, "  it says: %s (%lx)\n", (char *)said[one][1],
			    said[one][7]);
		}
	}
	// Who called, as far as the frames say.
	unsigned long *frame = (unsigned long *)FRAME(context);
	for (int count = 0; count < 12 && (unsigned long)frame > 0x1000 && !((unsigned long)frame & 7); count++) {
		unsigned long copy[2];
		int pipes[2];
		// A pipe says whether the frame can be read.
		if (pipe(pipes) || write(pipes[1], frame, 16) != 16 || read(pipes[0], copy, 16) != 16) {
			break;
		}
		close(pipes[0]);
		close(pipes[1]);
		if (copy[1] == 0) {
			break;
		}
		size += snprintf(text + size, sizeof(text) - size, "  of <%lx>\n", copy[1]);
		if (copy[0] <= (unsigned long)frame) {
			break;
		}
		frame = (unsigned long *)copy[0];
	}
	if (write(2, text, size)) {}
	_exit(99);
}

// Memory from low addresses upward, as macOS gives it: libmalloc keeps some in 32 bits. What is given back
// is not given again.
static long memory(unsigned long at, unsigned long size, unsigned long mask, int fixed)
{
	static unsigned long next = 0x2000000000;
	const int both = PROT_READ | PROT_WRITE, flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE;
	unsigned long whole = (size + 0x3FFF) & ~0x3FFFul, got;

	if (fixed) {
		return (long)mmap((void *)at, whole, both, flags | MAP_FIXED, -1, 0);
	}
	mask |= 0x3FFF;
	// An address that is only wished for, and what is after it.
	for (at = (at + mask) & ~mask; at != 0 && at < 0x1000000000; at += (whole + mask) & ~mask) {
		got = (unsigned long)mmap((void *)at, whole, both, flags | MAP_FIXED_NOREPLACE, -1, 0);
		if (got == at) {
			return at;
		}
	}
	at = (next + mask) & ~mask;
	next = at + whole + 0x4000;
	return (long)mmap((void *)at, whole, both, flags | MAP_FIXED_NOREPLACE, -1, 0);
}

// Numbers sysctlbyname(3) is asked for.
static const struct {
	const char *name;
	long value;
	int size;
} numbers[] = {
	{"hw.ncpu", 1, 4}, {"hw.pagesize", 0x4000, 8},
};

// Writes the reply to a message over it. A reply has after its header 8 bytes of the kind of numbers, 0 for
// no error, and then what was asked for.
static int message(int number, unsigned *m)
{
	unsigned asked = m[8];
	int port = number == 206 || number == 3418;

	if (number == 200 && asked == 5) { // host_info(HOST_PRIORITY_INFO)
		static const unsigned priorities[] = {80, 80, 64, 31, 0, 0, 0, 127};
		m[8] = 0;
		m[9] = 8;
		memcpy(m + 10, priorities, sizeof(priorities));
		m[1] = 40 + sizeof(priorities);
	} else if (number == 4811) { // mach_vm_map of no object
		struct __attribute__((packed)) {
			unsigned long at, size, mask;
			int flags;
			long offset;
			int copy, protection;
		} *map = (void *)(m + 12);
		long at = memory(map->at, map->size, map->mask, !(map->flags & 1));
		if (at != -1) {
			mprotect((void *)at, map->size, map->protection);
		}
		m[8] = at == -1 ? 3 : 0;
		memcpy(m + 9, &at, 8);
		m[1] = 44;
	} else if (number == 8000 || number == 8001) { // task_restartable_ranges_register, and _synchronize
		// Nothing interrupts the one thread.
		m[8] = 0;
		m[1] = 36;
	} else if (number == 4822) { // mach_vm_deferred_reclamation_buffer_allocate(length, longest)
		long at = memory(0, 256 + 16ul * m[9], 0, 0);
		m[8] = 0;
		memcpy(m + 9, &at, 8);
		// When the kernel next wants to know what can be taken back: never.
		m[11] = 0xFFFFFFFF;
		m[12] = 0x7FFFFFFF;
		m[1] = 52;
	} else if (number == 4813) { // mach_vm_remap: a copy is as good, since neither is written to
		struct __attribute__((packed)) {
			unsigned long at, size, mask;
			int flags;
			unsigned long from;
		} *map = (void *)(m + 12);
		long at = memory(map->at, map->size, map->mask, !(map->flags & 1));
		memcpy((void *)at, (void *)map->from, map->size);
		mprotect((void *)at, map->size, PROT_READ | PROT_EXEC);
		m[8] = 0;
		memcpy(m + 9, &at, 8);
		m[11] = 5;
		m[12] = 7;
		m[1] = 52;
	} else if (port) { // host_get_clock_service and semaphore_create, which answer with a port
		m[1] = 40;
		m[6] = 1;
		m[7] = 0x603;
		m[9] = 17 << 16;
	} else {
		return 0;
	}
	m[0] = port ? 0x80001200 : 0x1200;
	m[2] = 0;
	m[5] = number + 100;
	return 1;
}

static long answer(ucontext_t *context, enum kind kind, int number, unsigned long *a, int *error)
{
	struct timespec now;
	long got;

	*error = 0;
	if (getenv("BENCH_ASKS")) {
		fprintf(stderr, "%s %d (%lx, %lx, %lx, %lx, %lx, %lx)\n", kinds[kind], number, a[0], a[1], a[2], a[3],
		    a[4], a[5]);
	}
	switch (kind << 16 | number) {
	case UNIX << 16 | 4: // write
	case UNIX << 16 | 397: // the same, of a function that cannot be cancelled
		if (a[0] == 1 || a[0] == 2) {
			return write(a[0], (void *)a[1], a[2]);
		}
		break;
	case UNIX << 16 | 1: // exit
		_exit(a[0]);
	case MACH << 16 | 28: // task_self
		return 0x203;
	case MACH << 16 | 27: // thread_self
		return 0x103;
	case MACHINE << 16 | 2: // what arm64's libpthread sets its thread with
	case MACHINE << 16 | 3: // and x86_64's
		set_thread(a[0]);
		return 0;
	case MACH << 16 | 26: // mach_reply_port
	case MACH << 16 | 29: // host_self
		return number == 26 ? 0x303 : 0x403;
	case MACH << 16 | 18: // mach_port_deallocate
		return 0;
	case MACH << 16 | 47: // mach_msg2: a message, of which the number is in the fifth argument
		if (message((int)(a[4] >> 32), (unsigned *)a[0])) {
			return 0;
		}
		end(context, "it sends the message %d", (int)(a[4] >> 32));
		break;
	case MACH << 16 | 89: // mach_timebase_info: a unit of time is a nanosecond
		((unsigned *)a[0])[0] = ((unsigned *)a[0])[1] = 1;
		return 0;
	case MACH << 16 | 24: // mach_port_construct(task, options, context, name)
		*(unsigned *)a[3] = 0x503;
		return 0;
	case UNIX << 16 | 20: // getpid
		return 100;
	case UNIX << 16 | 24: // getuid, geteuid, getgid and getegid: an ordinary user
	case UNIX << 16 | 25:
	case UNIX << 16 | 47:
	case UNIX << 16 | 43:
		return 501;
	case UNIX << 16 | 327: // issetugid
		return 0;
	case UNIX << 16 | 372: // thread_selfid
		return 1;
	case UNIX << 16 | 366: // bsdthread_register: what the kernel can do, of which nothing is needed
		return 0;
	case UNIX << 16 | 500: // getentropy: always the same, so that a run can be repeated
		memset((void *)a[0], 0x5A, a[1]);
		return 0;
	case UNIX << 16 | 515: // ulock_wait and ulock_wake: there is one thread
	case UNIX << 16 | 516:
		return 0;
	case UNIX << 16 | 75: // madvise
		if (a[2] == 11) { // MADV_ZERO
			memset((void *)a[0], 0, a[1]);
		}
		return 0;
	case UNIX << 16 | 53: // sigaltstack(new, old): there is none
		if (a[1] != 0) {
			((unsigned long *)a[1])[0] = ((unsigned long *)a[1])[1] = 0;
			((unsigned long *)a[1])[2] = 4;
		}
		return 0;
	case UNIX << 16 | 184: // sigreturn, with which longjmp(3) says that it leaves the other stack
		if (a[0] == 0) {
			return 0;
		}
		break;
	case UNIX << 16 | 48: // sigprocmask(how, new, old)
		if (a[2] != 0) {
			*(unsigned *)a[2] = 0;
		}
		return 0;
	case UNIX << 16 | 5: // open: no file is there (ENOENT)
	case UNIX << 16 | 398:
	case UNIX << 16 | 33: // access
	case UNIX << 16 | 58: // readlink
	case UNIX << 16 | 338: // stat and lstat
	case UNIX << 16 | 340:
		*error = 1;
		return 2;
	case UNIX << 16 | 339: // fstat: there are no files (EBADF)
		*error = 1;
		return 9;
	case UNIX << 16 | 54: // ioctl: nothing is a terminal (ENOTTY)
		*error = 1;
		return 25;
	case UNIX << 16 | 169: // csops: no code signing state
		memset((void *)a[2], 0, a[3]);
		return 0;
	case UNIX << 16 | 74: // mprotect
		return mprotect((void *)a[0], a[1], a[2]);
	case UNIX << 16 | 73: // munmap
		return munmap((void *)a[0], a[1]);
	case MACH << 16 | 10: // mach_vm_allocate(task, address, size, flags)
		got = memory(*(unsigned long *)a[1], a[2], 0, !(a[3] & 1));
		if (got == -1) {
			return 3; // no space
		}
		*(long *)a[1] = got;
		return 0;
	case MACH << 16 | 12: // mach_vm_deallocate(task, address, size)
		return munmap((void *)a[1], a[2]) ? 1 : 0;
	case MACH << 16 | 15: // mach_vm_map(task, address, size, mask, flags, protection)
		got = memory(*(unsigned long *)a[1], a[2], a[3], !(a[4] & 1));
		if (got == -1) {
			return 3;
		}
		*(long *)a[1] = got;
		mprotect(*(void **)a[1], a[2], a[5]);
		return 0;
	case UNIX << 16 | 286: // gettid: the thread has no user of its own (ESRCH)
		*error = 1;
		return 3;
	case UNIX << 16 | 194: // getrlimit: 256 of anything
		((unsigned long *)a[1])[0] = ((unsigned long *)a[1])[1] = 256;
		return 0;
	case UNIX << 16 | 116: // gettimeofday(where to, zone, mach_absolute_time)
		clock_gettime(CLOCK_REALTIME, &now);
		if (a[0] != 0) {
			((long *)a[0])[0] = now.tv_sec;
			((int *)a[0])[2] = (int)(now.tv_nsec / 1000);
		}
		return 0;
	case UNIX << 16 | 202: // sysctl: nothing is known (ENOENT)
		*error = 1;
		return 2;
	case UNIX << 16 | 274: // sysctlbyname(name, its length, where to, its size, ...)
		for (unsigned long one = 0; one < sizeof(numbers) / sizeof(numbers[0]); one++) {
			if (strnlen((char *)a[0], a[1]) == strlen(numbers[one].name) &&
			    !strncmp((char *)a[0], numbers[one].name, a[1])) {
				unsigned long *size = (unsigned long *)a[3];
				if (a[2] != 0) {
					memcpy((void *)a[2], &numbers[one].value, *size < 8 ? *size : 8);
				}
				*size = *size < 8 && a[2] ? *size : numbers[one].size;
				return 0;
			}
		}
		end(context, "it asks for the number %.*s", (int)a[1], (char *)a[0]);
		break;
	case MACH << 16 | 3: // mach_absolute_time
		clock_gettime(CLOCK_MONOTONIC, &now);
		return now.tv_sec * 1000000000l + now.tv_nsec;
	}
	end(context, "it asks the kernel for something the bench has no answer for: %s %d (%lx, %lx, %lx, %lx, %lx, %lx)",
	    kinds[kind], number, a[0], a[1], a[2], a[3], a[4], a[5]);
	return 0;
}

static void stopped(int signal, siginfo_t *info, void *given)
{
	ucontext_t *context = given;
	ENTER();

	if (signal != SIGILL) {
		end(context, "it died of signal %d, of the address %p", signal, info->si_addr);
	}
	unsigned char *code = (unsigned char *)PC(context);
	int error;
#if defined(__x86_64__)
	greg_t *r = context->uc_mcontext.gregs;
	// Before each ask, its fourth argument was moved to r10. What stops for another reason has no number.
	unsigned long number = r[REG_RAX];
	if (code[2] == 0x0F && code[3] == 0x0B) {
		end(context, "it calls what is not there");
	}
	if (number >> 24 < 1 || number >> 24 > 3) {
		end(context, "it stopped itself");
	}
	unsigned long a[8] = {r[REG_RDI], r[REG_RSI], r[REG_RDX], r[REG_R10], r[REG_R8], r[REG_R9]};
	unsigned long *stack = (unsigned long *)r[REG_RSP];
	a[6] = stack[1];
	a[7] = stack[2];
	r[REG_RAX] = answer(context, (number >> 24) - 1, number & 0xFFFFFF, a, &error);
	r[REG_EFL] = (r[REG_EFL] & ~1l) | error;
#else
	unsigned long long *r = context->uc_mcontext.regs;
	int number = (int)r[16];
	if (*(unsigned *)code != 0) {
		end(context, "it stopped itself");
	}
	if (((unsigned *)code)[1] == 0) {
		end(context, "it calls what is not there");
	}
	enum kind kind = number == (int)0x80000000 ? MACHINE : number < 0 ? MACH : UNIX;
	r[0] = answer(context, kind, kind == MACHINE ? (int)r[3] : kind == MACH ? -number : number,
	    (unsigned long *)r, &error);
	context->uc_mcontext.pstate = (context->uc_mcontext.pstate & ~(1ul << 29)) | (unsigned long)error << 29;
#endif
	PC(context) += ASK;
	LEAVE();
}

int main(int count, char **given)
{
	static char stack[1 << 16], stack_at[64];
	static unsigned long first[4096] __attribute__((aligned(4096)));
	const char *environment[] = {NULL};
	const char *apple[] = {"executable_path=/test", "stack_guard=0x1122334455667700", "ptr_munge=0x55667788",
	    "malloc_entropy=0x0123456789abcdef,0xfedcba9876543210", "th_port=0x103", stack_at, NULL};
	// They are wiped once they were read.
	for (int one = 0; apple[one] != NULL && apple[one] != stack_at; one++) {
		apple[one] = strdup(apple[one]);
	}
	char *arguments[] = {"test", NULL};
	// Where a program has its argc, argv, environ and name, after its header.
	static const char **environ_at, *name = "test";
	static char **arguments_at;
	void *variables[] = {NULL, &count, &arguments_at, &environ_at, &name};
	unsigned long at, size, offset;
	char what[16];
	FILE *plan = fopen(given[1], "r");
	int file = open(given[2], O_RDONLY), result = 98;

	count = 1;
	arguments_at = arguments;
	environ_at = environment;
	setvbuf(stdout, NULL, _IONBF, 0);
#if !defined(__x86_64__)
	__asm__("mrs %0, tpidr_el0" : "=r"(own));
#endif
	snprintf(stack_at, sizeof(stack_at), "main_stack=0x%lx,0x100000,0x%lx,0x4000000",
	    ((unsigned long)&at + 0x4000) & ~0x3FFFul, (((unsigned long)&at + 0x4000) & ~0x3FFFul) - 0x4000000);
	sigaltstack(&(stack_t){.ss_sp = stack, .ss_size = sizeof(stack)}, NULL);
	struct sigaction action = {.sa_sigaction = stopped, .sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER};
	static const int signals[] = {SIGILL, SIGSEGV, SIGBUS, SIGTRAP, SIGFPE};
	for (int one = 0; one < 5; one++) {
		sigaction(signals[one], &action, NULL);
	}
	// dyld makes the thread before libpthread is there: its numbers begin 224 bytes into it, with where
	// it is.
	first[28] = (unsigned long)first;
	set_thread((unsigned long)(first + 28));
	while (fscanf(plan, "%15s %lx", what, &at) == 2) {
		if (!strcmp(what, "map")) {
			if (fscanf(plan, "%lx %lx", &size, &offset) != 2 ||
			    mmap((void *)at, size, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_FIXED_NOREPLACE, file,
			        offset) != (void *)at) {
				perror("the memory is not free");
				return 97;
			}
			continue;
		}
		if (!strcmp(what, "says")) {
			said[sayers++] = (unsigned long *)at;
			continue;
		}
		int (*function)(int, char **, const char **, const char **, void *) = (void *)at;
		LEAVE();
		result = function(1, arguments, environment, apple, variables);
		ENTER();
	}
	return result;
}
