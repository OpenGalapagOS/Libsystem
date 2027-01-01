/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/*
 * OpenSSL's own build writes this file, and four more of this folder, for the computer it is for. Only
 * single files of OpenSSL are compiled here, for programs that may have no libSystem, so these say no
 * more than those files need.
 */
#define OPENSSL_CONFIGURED_API 30500
/* The functions on a state of the caller's, which OpenSSL advises programs against. */
#define OPENSSL_SUPPRESS_DEPRECATED
#define OPENSSL_NO_ASM
#ifndef RC4_INT
#define RC4_INT unsigned int
#endif
