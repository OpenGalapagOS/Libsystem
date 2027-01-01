/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/* No-op trace shim for OpenSSL's crypto/bn. */
#include <openssl/bio.h>

#define OSSL_TRACE_ENABLED(cat) (0)
#define OSSL_TRACE_BEGIN(cat) do { BIO *trc_out = NULL; (void)trc_out; if (0) {
#define OSSL_TRACE_END(cat) } } while (0)
#define OSSL_TRACE_CANCEL(cat) ((void)0)
#define OSSL_TRACE(cat, msg) ((void)0)
#define OSSL_TRACE1(cat, fmt, a) ((void)0)
#define OSSL_TRACE2(cat, fmt, a, b) ((void)0)
#define OSSL_TRACE3(cat, fmt, a, b, c) ((void)0)
#define OSSL_TRACEV(cat, ...) ((void)0)
#define OSSL_TRACE_CATEGORY_BN 0
