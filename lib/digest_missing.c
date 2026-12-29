// SPDX-License-Identifier: Apache-2.0
// The digests libmalloc and dyld ask Apple's cryptography library for, as long as there is no
// library to answer. Each call ends the process and names the function: a digest that is not one
// must never be used as one. A layer with these names over a free library takes this file's place.
#include <corecrypto/ccsha1.h>
#include <corecrypto/ccsha2.h>
#include <sys/reason.h>

extern void abort_with_reason(uint32_t reason_namespace, uint64_t reason_code,
	const char *reason_string, uint64_t reason_flags) __attribute__((noreturn));

#define MISSING(function) \
	abort_with_reason(OS_REASON_LIBSYSTEM, 1, \
		function "() was called, and this system has no cryptography library yet", 0)

const struct ccdigest_info *ccsha1_di(void) { MISSING("ccsha1_di"); }
const struct ccdigest_info *ccsha256_di(void) { MISSING("ccsha256_di"); }
const struct ccdigest_info *ccsha384_di(void) { MISSING("ccsha384_di"); }

void ccdigest_init(const struct ccdigest_info *info, ccdigest_ctx_t state)
{
	MISSING("ccdigest_init");
}
void ccdigest_update(const struct ccdigest_info *info, ccdigest_ctx_t state, size_t size,
	const void *data)
{
	MISSING("ccdigest_update");
}
void ccdigest_final(const struct ccdigest_info *info, ccdigest_ctx_t state, unsigned char *digest)
{
	MISSING("ccdigest_final");
}
void ccdigest_clear(const struct ccdigest_info *info, ccdigest_ctx_t state)
{
	MISSING("ccdigest_clear");
}
