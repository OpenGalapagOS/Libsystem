// SPDX-License-Identifier: Apache-2.0
// The program for Linux that holds the built libraries in its memory and calls a test (bench.py).
//   host <plan> <memory>
// The instructions that would ask macOS's kernel stop instead (SIGILL). What the tests need is answered
// here, with memory of this process. Any other ask is told and ends the program.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/xattr.h>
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
// Linux's own library has this register too, so it is changed on each way in and out. What it was is at the
// start of the stack that signals have, which each thread has one of.
struct registers {
	unsigned long own, theirs;
};
#define SIZE_OF_STACK (1ul << 16)
static struct registers *kept(void)
{
	return (struct registers *)((unsigned long)__builtin_frame_address(0) & ~(SIZE_OF_STACK - 1));
}
static __thread struct registers *mine;
static void set_thread(unsigned long at) { mine->theirs = at; }
#define ENTER() __asm__ volatile("msr tpidr_el0, %0" : : "r"(kept()->own))
#define LEAVE() __asm__ volatile("msr tpidr_el0, %0" : : "r"(kept()->theirs))
#endif

// Gives the thread a stack for its signals.
static void prepare(void)
{
	char *stack = aligned_alloc(1 << 16, 1 << 16);
#if !defined(__x86_64__)
	mine = (struct registers *)stack;
	__asm__("mrs %0, tpidr_el0" : "=r"(mine->own));
#endif
	sigaltstack(&(stack_t){.ss_sp = stack, .ss_size = 1 << 16}, NULL);
}

#include "kernel.h"

// What each library says of why it stops (its crash annotations).
static unsigned long *said[64];
static int sayers;

static void tell(ucontext_t *context, const char *form, va_list list)
{
	char text[4096];
	int size = vsnprintf(text, sizeof(text) - 512, form, list);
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
}

static void end(ucontext_t *context, const char *form, ...)
{
	va_list list;

	va_start(list, form);
	tell(context, form, list);
	_exit(99);
}

// The threads that ask for something now. They are told of when a test waits for what never comes.
static ucontext_t *asking[256];
static __thread ucontext_t **its_place;
static void late(int signal)
{
	if (write(2, "it takes too long\n", 18)) {}
	for (int one = 0; one < 256; one++) {
		if (asking[one]) {
			va_list none = {};
			tell(asking[one], "a thread waits", none);
		}
	}
	tell_of_events();
	_exit(99);
}
static void asks(ucontext_t *context)
{
	static int count;
	if (!its_place) {
		its_place = &asking[__sync_fetch_and_add(&count, 1) & 255];
	}
	*its_place = context;
}

// Memory from low addresses upward, as macOS gives it: libmalloc keeps some in 32 bits. What is given back
// is not given again.
//
// The flags are the kernel's: 1 for any address, without which the address is meant, and 0x4000 when what is
// there is to go.
static long memory(unsigned long at, unsigned long size, unsigned long mask, int how)
{
	static unsigned long next = 0x2000000000;
	static pthread_mutex_t one_at_a_time = PTHREAD_MUTEX_INITIALIZER;
	const int both = PROT_READ | PROT_WRITE, flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE;
	unsigned long whole = (size + 0x3FFF) & ~0x3FFFul, got;

	if (!(how & 1)) {
		got = (unsigned long)mmap((void *)at, whole, both, flags | (how & 0x4000 ? MAP_FIXED : MAP_FIXED_NOREPLACE), -1, 0);
		if (got != at && got != -1ul) { // in qemu the address is only a wish
			munmap((void *)got, whole);
			return -1;
		}
		return (long)got;
	}
	mask |= 0x3FFF;
	// An address that is only wished for, and what is after it.
	for (at = (at + mask) & ~mask; at != 0 && at < 0x1000000000; at += (whole + mask) & ~mask) {
		got = (unsigned long)mmap((void *)at, whole, both, flags | MAP_FIXED_NOREPLACE, -1, 0);
		if (got == at) {
			return at;
		}
	}
	// What was made longer where it was may be in the way.
	for (int tries = 0; tries < 10000; tries++) {
		pthread_mutex_lock(&one_at_a_time);
		at = (next + mask) & ~mask;
		next = at + whole + 0x4000;
		pthread_mutex_unlock(&one_at_a_time);
		got = (unsigned long)mmap((void *)at, whole, both, flags | MAP_FIXED_NOREPLACE, -1, 0);
		if (got == at) {
			return at;
		}
		if (got != -1ul) {
			munmap((void *)got, whole);
		}
	}
	return -1;
}

// Numbers sysctlbyname(3) is asked for.
static const struct {
	const char *name;
	long value;
	int size;
} numbers[] = {
	{"hw.ncpu", 1, 4}, {"hw.pagesize", 0x4000, 8}, {"hw.logicalcpu", 1, 4}, {"hw.logicalcpu_max", 1, 4},
	{"hw.memsize", 1l << 33, 8},
};

// Writes the reply to a message over it. A reply has after its header 8 bytes of the kind of numbers, 0 for
// no error, and then what was asked for.
static int message(int number, unsigned *m)
{
	unsigned asked = m[8], first = m[9];
	int port = number == 206 || number == 412 || number == 3409 || number == 3418;

	if (number == 200 && asked == 5) { // host_info(HOST_PRIORITY_INFO)
		static const unsigned priorities[] = {80, 80, 64, 31, 0, 0, 0, 127};
		m[8] = 0;
		m[9] = 8;
		memcpy(m + 10, priorities, sizeof(priorities));
		m[1] = 40 + sizeof(priorities);
	} else if (number == 3419) { // semaphore_destroy, whose port comes before its numbers
		pthread_mutex_lock(&lock);
		if (thing(m[7])) {
			unmade(thing(m[7]));
		}
		pthread_mutex_unlock(&lock);
		m[8] = 0;
		m[1] = 36;
	} else if (number == 3218 && first == 1) { // mach_port_set_attributes(MACH_PORT_LIMITS_INFO)
		pthread_mutex_lock(&lock);
		if (thing(asked)) {
			thing(asked)->limit = (int)m[11];
		}
		m[8] = thing(asked) ? 0 : NO_NAME;
		pthread_mutex_unlock(&lock);
		m[1] = 36;
	} else if (number == 1000) { // clock_get_time: seconds and nanoseconds
		m[8] = 0;
		m[9] = (unsigned)(ticks() / 1000000000);
		m[10] = (unsigned)(ticks() % 1000000000);
		m[1] = 44;
	} else if (number == 4811) { // mach_vm_map of no object
		struct __attribute__((packed)) {
			unsigned long at, size, mask;
			int flags;
			long offset;
			int copy, protection;
		} *map = (void *)(m + 12);
		long at = memory(map->at, map->size, map->mask, map->flags);
		if (at != -1) {
			mprotect((void *)at, map->size, map->protection);
		}
		m[8] = at == -1 ? 3 : 0;
		memcpy(m + 9, &at, 8);
		m[1] = 44;
	} else if (number == 4807) { // mach_vm_copy(from, size, to)
		unsigned long what[3];
		memcpy(what, m + 8, sizeof(what));
		memmove((void *)what[2], (void *)what[0], what[1]);
		m[8] = 0;
		m[1] = 36;
	} else if (number == 3405) { // task_info: nothing has been counted
		m[8] = 0;
		m[9] = first < 64 ? first : 64;
		memset(m + 10, 0, 4 * m[9]);
		m[1] = 40 + 4 * m[9];
	} else if (number == 8000 || number == 8001) { // task_restartable_ranges_register, and _synchronize
		// Nothing interrupts a thread.
		m[8] = 0;
		m[1] = 36;
	} else if (number == 4822) { // mach_vm_deferred_reclamation_buffer_allocate(length, longest)
		long at = memory(0, 256 + 16ul * m[9], 0, 1);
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
		long at = memory(map->at, map->size, map->mask, map->flags);
		memcpy((void *)at, (void *)map->from, map->size);
		mprotect((void *)at, map->size, PROT_READ | PROT_EXEC);
		m[8] = 0;
		memcpy(m + 9, &at, 8);
		m[11] = 5;
		m[12] = 7;
		m[1] = 52;
	} else if (number == 217) { // host_request_notification: nobody sets the clock
		m[8] = 0;
		m[1] = 36;
	} else if (port) { // host_get_clock_service and _special_port, task_get_special_port, semaphore_create
		m[1] = 40;
		m[6] = 1;
		m[7] = number == 3409 ? 0 : 0x603; // launchd did not start this program.
		m[9] = 17 << 16;
		if (number == 3418) {
			pthread_mutex_lock(&lock);
			thing(m[7] = made(SEMAPHORE))->count = (int)first;
			pthread_mutex_unlock(&lock);
		}
	} else {
		return 0;
	}
	m[0] = port ? 0x80001200 : 0x1200;
	m[2] = 0;
	m[5] = number + 100;
	return 1;
}

static char here[1024];  // The folder that the test is in, below its `/`.

// The files of a test are in a folder of its own, which is `/` to it.
static const char *place(unsigned long path, char room[PATH_MAX])
{
	const char *folder = getenv("BENCH_FILES");
	snprintf(room, PATH_MAX, "%s/%s/%s", folder ? folder : "/nowhere", *(const char *)path == '/' ? "" : here,
	    (const char *)path);
	return room;
}

static long told(long got, const struct stat *its, unsigned char *to)
{
	if (got < 0) {
		return got;
	}
	memset(to, 0, 144);
	*(int *)to = (int)its->st_dev;
	((unsigned short *)to)[2] = (unsigned short)its->st_mode;
	((unsigned short *)to)[3] = (unsigned short)its->st_nlink;
	((unsigned long *)to)[1] = its->st_ino;
	((unsigned *)to)[4] = ((unsigned *)to)[5] = 501;
	memcpy(to + 32, &its->st_atim, 16);
	memcpy(to + 48, &its->st_mtim, 16);
	memcpy(to + 64, &its->st_ctim, 16);
	memcpy(to + 80, &its->st_ctim, 16);
	((long *)to)[12] = its->st_size;
	((long *)to)[13] = its->st_blocks;
	((int *)to)[28] = (int)its->st_blksize;
	return 0;
}

// The numbers of errors differ from 35 on.
static int theirs_of(int error)
{
	switch (error) {
	case EAGAIN: return 35;
	case ENAMETOOLONG: return 63;
	case ENOTEMPTY: return 66;
	case ELOOP: return 62;
	case ENODATA: return 93; // an attribute that a file does not have
	case EOPNOTSUPP: return 45;
	}
	return error;
}

// What is asked of files. False where it is something else that is asked.
static int files(int number, unsigned long *a, long *got)
{
	static const int flags[][2] = {{0x4, O_NONBLOCK}, {0x8, O_APPEND}, {0x100, O_NOFOLLOW}, {0x200, O_CREAT},
	    {0x400, O_TRUNC}, {0x800, O_EXCL}, {0x200000, O_PATH | O_NOFOLLOW},
	    {0x100000, O_DIRECTORY}, {0x1000000, O_CLOEXEC}};
	char room[PATH_MAX], other[PATH_MAX], names[1024];
	struct stat its;
	int how = (int)a[1] & 3;

	// openat, mkdirat and fstatat of the folder that the test is in ask the same with one more argument before.
	if ((number == 463 || number == 464 || number == 475 || number == 470) && (int)a[0] == -2) {
		return files(number <= 464 ? 5 : number == 475 ? 136 : a[3] & 0x20 ? 340 : 338, a + 1, got);
	}
	switch (number) {
	case 5: // open, and the same of a function that cannot be cancelled
	case 398:
	case 266: // shm_open: memory that programs share is a file beside the folders
		for (unsigned long one = 0; one < sizeof(flags) / sizeof(flags[0]); one++) {
			how |= a[1] & flags[one][0] ? flags[one][1] : 0;
		}
		*got = open(place(a[0], room), how, (int)a[2]);
		return 1;
	case 6: // close
	case 399:
		*got = close((int)a[0]);
		return 1;
	case 230: // poll. What may come has the same numbers on Linux.
		*got = poll((void *)a[0], (unsigned)a[1], (int)a[2]);
		return 1;
	case 90: // dup2
		*got = dup2((int)a[0], (int)a[1]);
		return 1;
	case 83: // setitimer: no alarm is given, as the bench has one of its own
		*got = 0;
		return 1;
	case 3: // read
	case 396:
		*got = read((int)a[0], (void *)a[1], a[2]);
		return 1;
	case 4: // write
	case 397:
		*got = write((int)a[0], (void *)a[1], a[2]);
		return 1;
	case 121: // writev
	case 412:
		*got = writev((int)a[0], (void *)a[1], (int)a[2]);
		return 1;
	case 199: // lseek
		*got = lseek((int)a[0], (long)a[1], (int)a[2]);
		return 1;
	case 338: // stat
		*got = told(stat(place(a[0], room), &its), &its, (void *)a[1]);
		return 1;
	case 339: // fstat
		*got = told(fstat((int)a[0], &its), &its, (void *)a[1]);
		return 1;
	case 340: // lstat
		*got = told(lstat(place(a[0], room), &its), &its, (void *)a[1]);
		return 1;
	case 341: // the same with who may do what beyond the permissions, which is nothing here
	case 342:
	case 343:
		*got = number == 343   ? fstat((int)a[0], &its)
		       : number == 342 ? lstat(place(a[0], room), &its)
		                       : stat(place(a[0], room), &its);
		*got = told(*got, &its, (void *)a[1]);
		*(unsigned long *)a[3] = 0;
		return 1;
	case 345: // statfs and fstatfs: all is on one volume
	case 346:
		*got = number == 345 ? access(place(a[0], room), F_OK) : fcntl((int)a[0], F_GETFD);
		if (*got >= 0) {
			memset((void *)a[1], 0, 2168);
			((int *)a[1])[0] = ((int *)a[1])[1] = 4096;
			((unsigned long *)a[1])[1] = ((unsigned long *)a[1])[2] = ((unsigned long *)a[1])[3] = 1 << 20;
			strcpy((char *)a[1] + 72, "apfs");
			strcpy((char *)a[1] + 88, "/");
			*got = 0;
		}
		return 1;
	case 285: // settid: a thread works as another user, who may do the same as the first here
		*got = 0;
		return 1;
	case 194: // getrlimit, and setrlimit: there is no limit that matters here
	case 195:
		if (number == 194) {
			((long *)a[1])[0] = ((long *)a[1])[1] = LONG_MAX;
		}
		*got = 0;
		return 1;
	case 33: // access
		*got = access(place(a[0], room), (int)a[1]);
		return 1;
	case 58: // readlink
		*got = readlink(place(a[0], room), (void *)a[1], a[2]);
		return 1;
	case 57: // symlink
		*got = symlink((const char *)a[0], place(a[1], room));
		return 1;
	case 9: // link
		*got = link(place(a[0], room), place(a[1], other));
		return 1;
	case 15: // chmod
		*got = chmod(place(a[0], room), (unsigned)a[1]);
		return 1;
	case 124: // fchmod
		*got = fchmod((int)a[0], (unsigned)a[1]);
		return 1;
	case 201: // ftruncate
		*got = ftruncate((int)a[0], (long)a[1]);
		return 1;
	case 95: // fsync
		*got = fsync((int)a[0]);
		return 1;
	case 92: // fcntl(file, what, with), of which one is the path of a file, F_GETPATH
	case 406:
		if (a[1] <= 2 || a[1] == 67) { // F_DUPFD, F_GETFD, F_SETFD and F_DUPFD_CLOEXEC
			*got = fcntl((int)a[0], a[1] == 67 ? F_DUPFD_CLOEXEC : (int)a[1], (int)a[2]);
			return 1;
		}
		if (a[1] == 42) { // F_PREALLOCATE
			errno = EOPNOTSUPP;
			*got = -1;
			return 1;
		}
		// F_NOCACHE, F_FULLFSYNC and F_SINGLE_WRITER, which change nothing that shows
		if (a[1] == 48 || a[1] == 51 || a[1] == 76) {
			*got = 0;
			return 1;
		}
		if (a[1] == 50) {
			snprintf(room, sizeof(room), "/proc/self/fd/%d", (int)a[0]);
			*got = readlink(room, other, sizeof(other) - 1);
			if (*got >= 0) {
				other[*got] = 0;
				strcpy((char *)a[2], other + strlen(getenv("BENCH_FILES")));
				*got = 0;
			}
			return 1;
		}
		break;
	case 282: // chmod(path, owner, group, permissions, who may do what beyond them), and of an open file
	case 283:
		*got = (int)a[3] == -1 ? 0
		       : number == 283 ? fchmod((int)a[0], (unsigned)a[3] & 07777)
		                       : chmod(place(a[0], room), (unsigned)a[3] & 07777);
		return 1;
	case 97: // socket and sendto, with which syslog says what nobody is there to hear
	case 413:
		errno = EACCES;
		*got = -1;
		return 1;
	case 16: // chown, lchown and fchown
	case 364:
	case 123:
		*got = 0;
		return 1;
	case 12: // chdir
		*got = stat(place(a[0], room), &its) || !realpath(room, other) ? -1 : 0;
		if (*got == 0 && !S_ISDIR(its.st_mode)) {
			errno = ENOTDIR;
			*got = -1;
		} else if (*got == 0) {
			snprintf(here, sizeof(here), "%.1000s",
			    other + (realpath(getenv("BENCH_FILES"), room) ? strlen(room) : 0));
		}
		return 1;
	case 197: // mmap(where, size, how, kind, file, from)
		if (a[3] & 0x1000) { // of no file
			*got = memory(a[0], a[1], 0, a[3] & 0x10 ? 0x4000 : 1);
			if (*got != -1) {
				mprotect((void *)*got, a[1], (int)a[2]);
			}
			return 1;
		}
		*got = (long)mmap(NULL, a[1], (int)a[2], (int)a[3] & 3, (int)a[4], (long)a[5]);
		return 1;
	case 234: // getxattr(path, name, value, size, position, options), where an option is not to follow a link
	case 236: // setxattr
		snprintf(names, sizeof(names), "user.%.255s", (const char *)a[1]);
		place(a[0], room);
		if (number == 236) {
			*got = (a[5] & 1 ? lsetxattr : setxattr)(room, names, (void *)a[2], a[3], 0);
		} else {
			*got = (a[5] & 1 ? lgetxattr : getxattr)(room, names, (void *)a[2], a[3]);
		}
		return 1;
	case 235: // fgetxattr
	case 237: // fsetxattr
		snprintf(names, sizeof(names), "user.%.255s", (const char *)a[1]);
		*got = number == 237 ? fsetxattr((int)a[0], names, (void *)a[2], a[3], 0)
		                     : fgetxattr((int)a[0], names, (void *)a[2], a[3]);
		return 1;
	case 238: // removexattr(path, name, options)
		snprintf(names, sizeof(names), "user.%.255s", (const char *)a[1]);
		*got = (a[2] & 1 ? lremovexattr : removexattr)(place(a[0], room), names);
		return 1;
	case 240: // listxattr(path, names, size, options), and of an open file: Linux has `user.` before each
	case 241: {
		long given = number == 241 ? flistxattr((int)a[0], names, sizeof(names))
		                           : (a[3] & 1 ? llistxattr : listxattr)(place(a[0], room), names, sizeof(names));
		*got = given < 0 && errno != EBADF ? given : 0; // An open link has none.
		for (char *name = names; name < names + given; name += strlen(name) + 1) {
			if (strncmp(name, "user.", 5)) {
				continue;
			}
			unsigned long size = strlen(name) - 4;
			if (a[1] && (unsigned long)*got + size <= a[2]) {
				memcpy((char *)a[1] + *got, name + 5, size);
			}
			*got += (long)size;
		}
		return 1;
	}
	case 221: // setattrlist(path, which, values, size, options), of which it can set the two times
	case 229: { // and of an open file
		unsigned which = ((unsigned *)a[1])[1];
		struct timespec times[] = {{0, UTIME_OMIT}, {0, UTIME_OMIT}};
		// The time it was made comes first, then the change of its contents, of its attributes, and the last use.
		for (unsigned one = 0x200, *from = (void *)a[2]; one <= 0x1000; one <<= 1) {
			if (which & one) {
				if (one == 0x400 || one == 0x1000) {
					memcpy(&times[one == 0x400], from, 16);
				}
				from += 4;
			}
		}
		*got = number == 229 ? futimens((int)a[0], times) * (errno != EBADF) // An open link takes none.
		                     : utimensat(AT_FDCWD, place(a[0], room), times, a[4] & 1 ? AT_SYMLINK_NOFOLLOW : 0);
		return 1;
	}
	case 34: // chflags and fchflags, of which no flag stays
	case 35:
		*got = 0;
		return 1;
	case 220: // getattrlist, clonefileat and ffsctl, as on a volume that has none of these
	case 245:
	case 462:
	case 228:
		errno = EOPNOTSUPP;
		*got = -1;
		return 1;
	case 488: // renameatx_np(folder, from, folder, to, options), of which one is that nothing may be at `to`
		*got = syscall(SYS_renameat2, AT_FDCWD, place(a[1], room), AT_FDCWD, place(a[3], other), a[4] & 4 ? 1 : 0);
		return 1;
	case 10: // unlink
		*got = unlink(place(a[0], room));
		return 1;
	case 128: // rename
		*got = rename(place(a[0], room), place(a[1], other));
		return 1;
	case 136: // mkdir
		*got = mkdir(place(a[0], room), (unsigned)a[1]);
		return 1;
	case 137: // rmdir
		*got = rmdir(place(a[0], room));
		return 1;
	case 344: { // getdirentries64(folder, where to, size, place): the end of the room holds flags
		long given = syscall(SYS_getdents64, (int)a[0], names, sizeof(names)), wrote = 0;
		for (long at = 0; at < given; at += *(unsigned short *)(names + at + 16)) {
			char *name = names + at + 19, *to = (char *)a[1] + wrote;
			unsigned short length = (unsigned short)strlen(name), size = (unsigned short)((21 + length + 1 + 3) & ~3);
			memcpy(to, names + at, 16);
			memcpy(to + 16, &size, 2);
			memcpy(to + 18, &length, 2);
			to[20] = names[at + 18];
			strcpy(to + 21, name);
			wrote += size;
		}
		*(unsigned *)(a[1] + a[2] - 4) = 0;
		*got = given < 0 ? given : wrote;
		return 1;
	}
	}
	return 0;
}

static __thread int second;  // What an answer has beside the first number, or -1.

static long answer(ucontext_t *context, enum kind kind, int number, unsigned long *a, int *error)
{
	struct timespec now;
	long got;
	int both[2];

	second = -1;
	*error = 0;
	if (getenv("BENCH_ASKS")) {
		fprintf(stderr, "%s %d (%lx, %lx, %lx, %lx, %lx, %lx)\n", kinds[kind], number, a[0], a[1], a[2], a[3],
		    a[4], a[5]);
	}
	if (kind == UNIX && files(number, a, &got)) {
		*error = got < 0;
		return got < 0 ? theirs_of(errno) : got;
	}
	if (waits(kind, number, a, &got, error)) {
		return got;
	}
	switch (kind << 16 | number) {
	case UNIX << 16 | 1: // exit
		_exit(a[0]);
	case MACH << 16 | 28: // task_self
		return 0x203;
	case MACHINE << 16 | 2: // what arm64's libpthread sets its thread with
	case MACHINE << 16 | 3: // and x86_64's
		set_thread(thread_at = a[0]);
		return 0;
	case MACH << 16 | 26: // mach_reply_port
	case MACH << 16 | 29: // host_self
		return number == 26 ? 0x303 : 0x403;
	case MACH << 16 | 47: // mach_msg2: a message, of which the number is in the fifth argument
		if (message((int)(a[4] >> 32), (unsigned *)a[0])) {
			return 0;
		}
		end(context, "it sends the message %d", (int)(a[4] >> 32));
		break;
	case MACH << 16 | 89: // mach_timebase_info: a unit of time is a nanosecond
		((unsigned *)a[0])[0] = ((unsigned *)a[0])[1] = 1;
		return 0;
	case UNIX << 16 | 20: // getpid
		return 100;
	case UNIX << 16 | 24: // getuid, geteuid, getgid and getegid: an ordinary user
	case UNIX << 16 | 25:
	case UNIX << 16 | 47:
	case UNIX << 16 | 43:
		return 501;
	case UNIX << 16 | 42: // pipe
		*error = pipe(both) < 0;
		second = *error ? -1 : both[1];
		return *error ? errno : both[0];
	case UNIX << 16 | 142: // gethostuuid
		memset((void *)a[0], 0x5A, 16);
		return 0;
	case UNIX << 16 | 327: // issetugid
		return 0;
	case UNIX << 16 | 500: { // getentropy: never the same twice, and the same in every run
		static unsigned state;
		for (unsigned long at = 0; at < a[1]; at++) {
			state = state * 1103515245 + 12345;
			((unsigned char *)a[0])[at] = state >> 16;
		}
		return 0;
	}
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
	case UNIX << 16 | 220: // getattrlist: the volume has no such lists (ENOTSUP), and stat(2) is asked then
		*error = 1;
		return 45;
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
		got = memory(*(unsigned long *)a[1], a[2], 0, (int)a[3]);
		if (got == -1) {
			return 3; // no space
		}
		*(long *)a[1] = got;
		return 0;
	case MACH << 16 | 12: // mach_vm_deallocate(task, address, size)
		return munmap((void *)a[1], a[2]) ? 1 : 0;
	case MACH << 16 | 14: // mach_vm_protect(task, address, size, is the most, protection)
		return mprotect((void *)a[1], a[2], (int)a[4]) ? 1 : 0;
	case MACH << 16 | 15: // mach_vm_map(task, address, size, mask, flags, protection)
		got = memory(*(unsigned long *)a[1], a[2], a[3], (int)a[4]);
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
		if (a[2] != 0) {
			*(long *)a[2] = ticks();
		}
		return 0;
	case UNIX << 16 | 202: // sysctl: nothing but the size of a page is known (ENOENT)
		if (a[1] == 2 && ((int *)a[0])[0] == 6 && ((int *)a[0])[1] == 7 && a[2]) {
			*(int *)a[2] = 0x4000;
			return 0;
		}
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
		return ticks();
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
	asks(context);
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
	r[REG_RDX] = second < 0 ? r[REG_RDX] : second;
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
	r[1] = second < 0 ? r[1] : (unsigned)second;
	context->uc_mcontext.pstate = (context->uc_mcontext.pstate & ~(1ul << 29)) | (unsigned long)error << 29;
#endif
	PC(context) += ASK;
	asks(NULL);
	LEAVE();
}

int main(int count, char **given)
{
	static char stack_at[64];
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
	snprintf(stack_at, sizeof(stack_at), "main_stack=0x%lx,0x100000,0x%lx,0x4000000",
	    ((unsigned long)&at + 0x4000) & ~0x3FFFul, (((unsigned long)&at + 0x4000) & ~0x3FFFul) - 0x4000000);
	pthread_condattr_t clock;
	pthread_condattr_init(&clock);
	pthread_condattr_setclock(&clock, CLOCK_MONOTONIC);
	pthread_cond_init(&changed, &clock);
	prepare();
	signal(SIGALRM, late);
	alarm(40);
	struct sigaction action = {.sa_sigaction = stopped, .sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER};
	static const int signals[] = {SIGILL, SIGSEGV, SIGBUS, SIGTRAP, SIGFPE};
	for (int one = 0; one < 5; one++) {
		sigaction(signals[one], &action, NULL);
	}
	// dyld makes the thread before libpthread is there: its numbers begin 224 bytes into it, with where
	// it is, and before them is its number. Locks compare that.
	first[28] = (unsigned long)first;
	first[27] = 1;
	set_thread(thread_at = (unsigned long)(first + 28));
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
		if (!strcmp(what, "time")) {
			start_time();
			continue;
		}
		if (!strcmp(what, "says")) {
			said[sayers++] = (unsigned long *)at;
			continue;
		}
		if (!strcmp(what, "variables")) {
			if (fscanf(plan, "%lx %lx", &variables_of[at & 31].at, &variables_of[at & 31].size) != 2) {
				return 97;
			}
			continue;
		}
		if (!strcmp(what, "program")) {
			variables[0] = (void *)at;
			continue;
		}
		int (*function)(int, char **, const char **, const char **, void *) = (void *)at;
#if defined(__x86_64__)
		result = function(1, arguments, environment, apple, variables);
#else
		// The registers that a function keeps are where it finds its own again.
		register unsigned long own __asm__("x19") = mine->own, theirs = mine->theirs;
		__asm__ volatile("msr tpidr_el0, %0" : : "r"(theirs));
		result = function(1, arguments, environment, apple, variables);
		__asm__ volatile("msr tpidr_el0, %0" : : "r"(own));
#endif
	}
	return result;
}
