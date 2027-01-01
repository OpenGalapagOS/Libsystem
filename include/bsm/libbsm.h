/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/* Who sent a message, out of what the kernel puts behind it. macOS has these in a library of their own, libbsm. The
 * places of the numbers are those the kernel writes them to (osfmk's and bsd's set_security_token). */
#include <bsm/audit.h>
#include <mach/message.h>
#include <sys/types.h>

static inline uid_t audit_token_to_auid(audit_token_t token) { return token.val[0]; }
static inline uid_t audit_token_to_euid(audit_token_t token) { return token.val[1]; }
static inline gid_t audit_token_to_egid(audit_token_t token) { return token.val[2]; }
static inline uid_t audit_token_to_ruid(audit_token_t token) { return token.val[3]; }
static inline gid_t audit_token_to_rgid(audit_token_t token) { return token.val[4]; }
static inline pid_t audit_token_to_pid(audit_token_t token) { return (pid_t)token.val[5]; }
static inline au_asid_t audit_token_to_asid(audit_token_t token) { return (au_asid_t)token.val[6]; }
static inline int audit_token_to_pidversion(audit_token_t token) { return (int)token.val[7]; }

/* All at once. NULL for what nobody asks; the terminal is not said. */
static inline void
audit_token_to_au32(audit_token_t token, uid_t *auid, uid_t *euid, gid_t *egid, uid_t *ruid, gid_t *rgid,
	pid_t *pid, au_asid_t *asid, au_tid_t *terminal)
{
	if (auid != 0) *auid = audit_token_to_auid(token);
	if (euid != 0) *euid = audit_token_to_euid(token);
	if (egid != 0) *egid = audit_token_to_egid(token);
	if (ruid != 0) *ruid = audit_token_to_ruid(token);
	if (rgid != 0) *rgid = audit_token_to_rgid(token);
	if (pid != 0) *pid = audit_token_to_pid(token);
	if (asid != 0) *asid = audit_token_to_asid(token);
	if (terminal != 0) {
		terminal->port = 0;
		terminal->machine = 0;
	}
}
