/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/* The second kind of the keys in ccckg.h, which is not there for the same reason: there are no parameters to ask for. */
#include <corecrypto/ccckg.h>

typedef const struct ccckg2_params *ccckg2_params_t;
struct ccckg2_ctx { ccec_const_cp_t cp; };
typedef struct ccckg2_ctx *ccckg2_ctx_t;

#define ccckg2_params_p224_sha256_v2() ((ccckg2_params_t)0)
#define ccckg2_sizeof_ctx(params) sizeof(struct ccckg2_ctx)
#define ccckg2_sizeof_commitment(params) 0
#define ccckg2_sizeof_share(params) 0
#define ccckg2_sizeof_opening(params) 0
#define ccckg2_ctx_cp(ctx) ((ctx)->cp)
#define ccckg2_init(ctx, params) CCERR_NOT_MADE
#define ccckg2_contributor_commit(ctx, ...) CCERR_NOT_MADE
#define ccckg2_owner_generate_share(ctx, ...) CCERR_NOT_MADE
#define ccckg2_contributor_finish(ctx, ...) CCERR_NOT_MADE
#define ccckg2_owner_finish(ctx, ...) CCERR_NOT_MADE
