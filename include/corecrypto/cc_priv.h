/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include <stdint.h>

#define CC_LOAD32_BE(x, y)                                                     \
	do {                                                                   \
		const uint8_t *cc_in = (const uint8_t *)(y);                   \
		(x) = ((uint32_t)cc_in[0] << 24) | ((uint32_t)cc_in[1] << 16)  \
			| ((uint32_t)cc_in[2] << 8) | (uint32_t)cc_in[3];      \
	} while (0)

#ifdef __cplusplus
extern "C" {
#endif
void cc_atfork_prepare(void);
void cc_atfork_parent(void);
void cc_atfork_child(void);
#ifdef __cplusplus
}
#endif
