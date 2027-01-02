/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/*
 * OpenSSL's own build writes this file, and four more of this folder, for the computer it is for. Only
 * single files of OpenSSL are compiled here, for programs that may have no libSystem, so these say no
 * more than those files need.
 */
#define OPENSSL_CONFIGURED_API 30500
/* The functions on a state of the caller's, which OpenSSL advises programs against. */
#ifndef OPENSSL_SUPPRESS_DEPRECATED
#define OPENSSL_SUPPRESS_DEPRECATED
#endif
#ifndef OPENSSL_NO_ASM
#define OPENSSL_NO_ASM
#endif
/* Curves over other fields than those of primes, which no one here asks for. */
#ifndef OPENSSL_NO_EC2M
#define OPENSSL_NO_EC2M
#endif
/* Random numbers come from ccrng, and not from CommonCrypto, which stands on this. */
#define OPENSSL_NO_APPLE_CRYPTO_RANDOM
#ifndef RC4_INT
#define RC4_INT unsigned int
#endif
#if defined(__LP64__) || defined(_LP64)
#ifndef SIXTY_FOUR_BIT_LONG
#define SIXTY_FOUR_BIT_LONG
#endif
#else
#ifndef THIRTY_TWO_BIT
#define THIRTY_TWO_BIT
#endif
#endif
