/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/* What the system itself asks launchd. */
#include <servers/bootstrap.h>
#include <sys/types.h>

#define BOOTSTRAP_PRIVILEGED_SERVER (1 << 3)

__BEGIN_DECLS
kern_return_t bootstrap_look_up2(mach_port_t server, const char *name, mach_port_t *port, pid_t process,
	uint64_t flags);
__END_DECLS
