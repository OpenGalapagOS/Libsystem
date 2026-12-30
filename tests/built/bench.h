/* SPDX-License-Identifier: Apache-2.0 */
/* What a test's library in programs/ has: bench_main(), which returns how many things were wrong. */
#pragma once
#include <stdio.h>

extern int bench_wrong;
#define CHECK(what) \
	do { \
		if (!(what)) { \
			bench_wrong++; \
			printf("%s:%d: not so: %s\n", __FILE_NAME__, __LINE__, #what); \
		} \
	} while (0)
/* Two numbers, which are told when they are not the same. */
#define SAME(one, other) \
	do { \
		long long found = (long long)(one), wanted = (long long)(other); \
		if (found != wanted) { \
			bench_wrong++; \
			printf("%s:%d: %s is %lld and not %lld\n", __FILE_NAME__, __LINE__, #one, found, wanted); \
		} \
	} while (0)
