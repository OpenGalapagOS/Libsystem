/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/* Minimal replacement for OpenSSL's generated crypto/bn_conf.h. */
#if defined(__LP64__) || defined(_LP64)
#define SIXTY_FOUR_BIT_LONG
#else
#define THIRTY_TWO_BIT
#endif
