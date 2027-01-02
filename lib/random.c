// SPDX-License-Identifier: Apache-2.0
// The random numbers Libc asks Apple's cryptography library for (arc4random(3), and through it
// mkstemp(3) and others). The kernel answers each request with getentropy(2), so there is no
// generator here, no state of one, and nothing to keep apart in parent and child of fork(2).
// Libc does not look at what these functions return. So a request the kernel refuses ends the
// process: a number that is not random must never be used as one.
#include <corecrypto/cc_priv.h>
#include <corecrypto/ccrng.h>
#include <sys/random.h>
#include <sys/reason.h>

extern void abort_with_reason(uint32_t reason_namespace, uint64_t reason_code,
	const char *reason_string, uint64_t reason_flags) __attribute__((noreturn));

// The most getentropy(2) gives at once.
#define AT_ONCE 256

struct ccrng_state {
	char unused;
};

struct ccrng_state *ccrng(int *error)
{
	static struct ccrng_state only;

	if (error != NULL) {
		*error = 0;
	}
	return &only;
}

int ccrng_generate(struct ccrng_state *rng, size_t size, void *out)
{
	unsigned char *to = out;

	while (size > 0) {
		size_t now = size < AT_ONCE ? size : AT_ONCE;
		if (getentropy(to, now) != 0) {
			abort_with_reason(OS_REASON_LIBSYSTEM, 1,
				"the kernel has no random numbers for this process", 0);
		}
		to += now;
		size -= now;
	}
	return 0;
}

// A number below the bound, each as likely as the others. A bound of 0 has no such number, and
// CommonCrypto's own test asks that it be refused: *out is 0 then, as it is of the BSDs'
// arc4random_uniform(3), whose callers do not look at what this returns.
int ccrng_uniform(struct ccrng_state *rng, uint64_t bound, uint64_t *out)
{
	uint64_t number, uneven;

	*out = 0;
	if (bound == 0) {
		return -1;
	}
	if (bound == 1) {
		return 0;
	}
	// 2^64 is seldom a multiple of the bound. The first 2^64 % bound numbers are the ones too many.
	uneven = -bound % bound;
	do {
		ccrng_generate(rng, sizeof(number), &number);
	} while (number < uneven);
	*out = number % bound;
	return 0;
}

void cc_atfork_prepare(void) {}
void cc_atfork_parent(void) {}
void cc_atfork_child(void) {}
