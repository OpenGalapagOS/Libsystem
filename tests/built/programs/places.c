// SPDX-License-Identifier: Apache-2.0
// Where macOS keeps what (libsystem_coreservices).
#include <NSSystemDirectories.h>
#include <bench.h>
#include <limits.h>
#include <string.h>
#include <sysdir.h>

static void places(int directory, int domains, const char *wanted)
{
	char path[PATH_MAX], all[1024] = "";
	unsigned state = sysdir_start_search_path_enumeration(directory, domains);

	while ((state = sysdir_get_next_search_path_enumeration(state, path)) != 0) {
		strlcat(all, path, sizeof(all));
		strlcat(all, ":", sizeof(all));
	}
	if (strcmp(all, wanted)) {
		printf("%d in %d is %s and not %s\n", directory, domains, all, wanted);
		bench_wrong++;
	}
}

int bench_main(void)
{
	char path[PATH_MAX] = "";

	places(SYSDIR_DIRECTORY_LIBRARY, SYSDIR_DOMAIN_MASK_ALL, "~/Library:/Library:/Network/Library:/System/Library:");
	places(SYSDIR_DIRECTORY_APPLICATION, SYSDIR_DOMAIN_MASK_LOCAL | SYSDIR_DOMAIN_MASK_SYSTEM,
	    "/Applications:/System/Applications:");
	places(SYSDIR_DIRECTORY_DOCUMENT, SYSDIR_DOMAIN_MASK_ALL, "~/Documents:");
	places(SYSDIR_DIRECTORY_CORESERVICE, SYSDIR_DOMAIN_MASK_ALL, "/System/Library/CoreServices:");
	places(SYSDIR_DIRECTORY_ALL_LIBRARIES, SYSDIR_DOMAIN_MASK_LOCAL, "/Library:/Developer:");
	places(SYSDIR_DIRECTORY_DESKTOP, SYSDIR_DOMAIN_MASK_SYSTEM, "");
	places(99, SYSDIR_DOMAIN_MASK_ALL, "");
	NSGetNextSearchPathEnumeration(NSStartSearchPathEnumeration(NSCachesDirectory, NSUserDomainMask), path);
	CHECK(!strcmp(path, "~/Library/Caches"));
	return bench_wrong;
}
