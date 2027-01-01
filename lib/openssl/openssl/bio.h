/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/* Minimal openssl/bio.h stub; BN_print is not compiled here. */
#include <stddef.h>
#include <stdio.h>
#include <openssl/types.h>

#define BIO_snprintf snprintf
static inline int BIO_printf(BIO *bio, const char *format, ...)
{
	(void)bio;
	(void)format;
	return 0;
}
