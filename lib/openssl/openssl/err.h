/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/* Minimal no-op error shim for OpenSSL's crypto/bn. */
#include <openssl/bnerr.h>
#include <openssl/types.h>

#define ERR_LIB_NONE 1
#define ERR_LIB_BN 3
#define ERR_LIB_CRYPTO 15
#define ERR_LIB_EC 16
#define ERR_LIB_RSA 4
#define ERR_R_MALLOC_FAILURE 0x80001
#define ERR_R_PASSED_NULL_PARAMETER 0x80002
#define ERR_R_INTERNAL_ERROR 0x80003
#define ERR_R_PASSED_INVALID_ARGUMENT 0x80004
#define ERR_R_OPERATION_FAIL 0x80005
#define ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED 0x80006
#define ERR_R_BN_LIB 3
#define ERR_R_EC_LIB 16
#define ERR_R_RSA_LIB 4

#define ERR_raise(lib, reason) ((void)0)
#define ERR_raise_data(lib, reason, ...) ((void)0)
#define ERR_set_mark() (1)
#define ERR_pop_to_mark() (1)
#define ERR_clear_last_mark() (1)
#define ERR_peek_last_error() (0UL)
#define ERR_peek_error() (0UL)
#define ERR_get_error() (0UL)
#define ERR_clear_error() ((void)0)
#define ERR_GET_LIB(l) (0)
#define ERR_GET_REASON(l) (0)
#define ERR_new() ((void)0)
#define ERR_set_debug(file, line, func) ((void)0)
#define ERR_set_error(lib, reason, ...) ((void)0)
