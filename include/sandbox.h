/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/* The sandbox's question. Apple publishes neither its kernel part nor its library, and without the
 * kernel part nothing is denied: the answer is 0, "allowed". */
#include <mach/message.h>
#include <stdint.h>
#include <sys/cdefs.h>
#include <sys/types.h>

enum sandbox_filter_type {
	SANDBOX_FILTER_NONE = 0,
	SANDBOX_FILTER_PATH = 1,
	SANDBOX_FILTER_SYSCALL_NUMBER = 2,
	SANDBOX_FILTER_NOTIFICATION = 3,
	SANDBOX_CHECK_NO_REPORT = 0x40000000,
};
#ifndef __cplusplus
typedef enum sandbox_filter_type sandbox_filter_type;
#endif

#define SANDBOX_NAMED 0x0001

__BEGIN_DECLS
int sandbox_check(pid_t pid, const char *operation, enum sandbox_filter_type type, ...);
int sandbox_check_by_audit_token(audit_token_t token, const char *operation, enum sandbox_filter_type type, ...);
/* Puts this program under the rules of that name. There are none, and the program runs without them. */
int sandbox_init(const char *profile, uint64_t flags, char **error);
__END_DECLS
