/* SPDX-License-Identifier: Apache-2.0 */
/* What a test's library in programs/ has: bench_main(), which returns how many things were wrong. */
#pragma once
#include <stdio.h>

#ifdef __cplusplus
extern "C"
#else
extern
#endif
int bench_main(void);
#ifdef __cplusplus
extern "C" int bench_wrong;
#else
extern int bench_wrong;
#endif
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
		long long bench_one = (long long)(one), bench_other = (long long)(other); \
		if (bench_one != bench_other) { \
			bench_wrong++; \
			printf("%s:%d: %s is %lld and not %lld\n", __FILE_NAME__, __LINE__, #one, bench_one, bench_other); \
		} \
	} while (0)
