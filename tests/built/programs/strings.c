// SPDX-License-Identifier: Apache-2.0
#include <bench.h>
#include <string.h>

int bench_main(void)
{
	SAME(strlen("finch"), 5);
	return bench_wrong;
}
