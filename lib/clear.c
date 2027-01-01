// SPDX-License-Identifier: Apache-2.0
#include <corecrypto/cc.h>
#include <string.h>

void cc_clear(size_t len, void *dst)
{
	if (dst == NULL || len == 0)
		return;
	memset(dst, 0, len);
	// Says that something reads the memory, so the line above stays.
	__asm__ volatile("" : : "r"(dst) : "memory");
}
