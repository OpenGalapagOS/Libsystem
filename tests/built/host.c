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
static void set_thread(unsigned long at) { syscall(SYS_arch_prctl, 0x1001, at); }
#define ENTER()
#define LEAVE()
#else
#define PC(c) ((c)->uc_mcontext.pc)
#define FRAME(c) ((c)->uc_mcontext.regs[29])
#define ASK 4
// Linux's own library has this register too, so it is changed on each way in and out.
static unsigned long own, theirs;
static void set_thread(unsigned long at) { theirs = at; }
#define ENTER() __asm__ volatile("msr tpidr_el0, %0" : : "r"(own))
#define LEAVE() __asm__ volatile("msr tpidr_el0, %0" : : "r"(theirs))
#endif

static void end(ucontext_t *context, const char *form, ...)
{
	char text[4096];
	va_list list;

	va_start(list, form);
	int size = vsnprintf(text, sizeof(text) - 512, form, list);
	va_end(list);
	size += snprintf(text + size, sizeof(text) - size, "\n  at <%lx>\n", (unsigned long)PC(context));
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

static long memory(unsigned long at, unsigned long size, unsigned long mask, int fixed)
{
	unsigned long whole = (size + 0x3FFF) & ~0x3FFFul;
	if (fixed) {
		return (long)mmap((void *)at, whole, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
	}
	mask |= 0x3FFF;
	unsigned long more = whole + mask + 1;
	unsigned long got = (unsigned long)mmap((void *)at, more, PROT_READ | PROT_WRITE,
	    MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
	unsigned long place = (got + mask) & ~mask;
	if (place > got) {
		munmap((void *)got, place - got);
	}
	munmap((void *)(place + whole), got + more - place - whole);
	return place;
}

// Numbers sysctlbyname(3) is asked for.
static const struct {
	const char *name;
	long value;
	int size;
} numbers[] = {
	{"hw.ncpu", 1, 4}, {"hw.pagesize", 0x4000, 8},
};

static long answer(ucontext_t *context, enum kind kind, int number, unsigned long *a, int *error)
{
	struct timespec now;

	*error = 0;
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
	case MACH << 16 | 10: // mach_vm_allocate(task, address, size, flags)
		*(unsigned long *)a[1] = memory(*(unsigned long *)a[1], a[2], 0, !(a[3] & 1));
		return 0;
	case MACH << 16 | 12: // mach_vm_deallocate(task, address, size)
		return munmap((void *)a[1], a[2]) ? 1 : 0;
	case MACH << 16 | 15: // mach_vm_map(task, address, size, mask, flags, protection)
		*(unsigned long *)a[1] = memory(*(unsigned long *)a[1], a[2], a[3], !(a[4] & 1));
		return 0;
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
	static unsigned long first[1024];
	const char *environment[] = {NULL};
	const char *apple[] = {"executable_path=/test", "stack_guard=0x1122334455667700", "ptr_munge=0x55667788",
	    "malloc_entropy=0x0123456789abcdef,0xfedcba9876543210", stack_at, "th_port=0x103", NULL};
	char *arguments[] = {"test", NULL};
	unsigned long at, size, offset;
	char what[16];
	FILE *plan = fopen(given[1], "r");
	int file = open(given[2], O_RDONLY), result = 98;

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
	// A thread's place before libpthread has given it one.
	set_thread((unsigned long)first);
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
		int (*function)(int, char **, const char **, const char **, void *) = (void *)at;
		LEAVE();
		result = function(1, arguments, environment, apple, NULL);
		ENTER();
	}
	return result;
}
