/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/*
 * The keys two sides make together, as CommonCrypto-600035's lib/CommonCollabKeyGen.c calls for them. What the
 * two sides send each other is not published, so none of it is made here: each function says that it is not there,
 * and the sizes are 0. CommonCrypto passes that on as kCCUnspecifiedError.
 */
#include <corecrypto/cc.h>
#include <corecrypto/ccdigest.h>
#include <corecrypto/ccec.h>
#include <corecrypto/ccrng.h>

#define CCERR_NOT_MADE (-100)

struct ccckg_ctx { ccec_const_cp_t cp; };
typedef struct ccckg_ctx *ccckg_ctx_t;

#define ccckg_sizeof_ctx(cp, di) sizeof(struct ccckg_ctx)
#define ccckg_sizeof_commitment(cp, di) 0
#define ccckg_sizeof_share(cp, di) 0
#define ccckg_sizeof_opening(cp, di) 0
#define ccckg_ctx_cp(ctx) ((ctx)->cp)

static inline void ccckg_init(ccckg_ctx_t ctx, ccec_const_cp_t curve, const struct ccdigest_info *digest,
    struct ccrng_state *random)
{
	(void)digest;
	(void)random;
	ctx->cp = curve;
}
#define ccckg_contributor_commit(ctx, count, commitment) CCERR_NOT_MADE
#define ccckg_owner_generate_share(ctx, count, commitment, share_count, share) CCERR_NOT_MADE
#define ccckg_contributor_finish(ctx, share_count, share, count, opening, point, key_count, key) CCERR_NOT_MADE
#define ccckg_owner_finish(ctx, count, opening, key, shared_count, shared) CCERR_NOT_MADE
