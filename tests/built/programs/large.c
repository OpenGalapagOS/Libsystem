// SPDX-License-Identifier: Apache-2.0
// Large memory that is asked for, grows and is given back, and names that are found while a program runs.
#include <bench.h>
#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

int bench_main(void)
{
	unsigned char *room = NULL;

	for (size_t size = 1 << 12; size <= 1 << 26; size *= 2) {
		unsigned char *more = realloc(room, size);
		CHECK(more != NULL);
		if (room != NULL) {
			CHECK(more[0] == 7 && more[size / 2 - 1] == 9);
		}
		room = more;
		room[0] = 7;
		room[size - 1] = 9;
	}
	free(room);

	char *pages = mmap(NULL, 1 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
	CHECK(pages != MAP_FAILED && pages[(1 << 20) - 1] == 0);
	pages[0] = 1;
	CHECK(munmap(pages, 1 << 20) == 0);

	Dl_info its;
	CHECK(dlsym(RTLD_DEFAULT, "strlen") == (void *)strlen && dlsym(RTLD_DEFAULT, "no such name") == NULL);
	CHECK(dladdr((void *)bench_main, &its) && !strcmp(its.dli_fname, "/test.dylib") &&
	    !strcmp(its.dli_sname, "bench_main"));
	CHECK(!dladdr((void *)16, &its));
	return 0;
}
