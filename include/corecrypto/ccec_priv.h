/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/*
 * Additional EC functions called by CommonCrypto-600035's lib/CommonECCryptor.c
 * (diversification and blinding), read from CommonECCryptor.c.
 */
#include <corecrypto/ccec.h>

#ifdef __cplusplus
extern "C" {
#endif

size_t ccec_diversify_min_entropy_len(ccec_const_cp_t cp);
int ccec_diversify_pub_twin(ccec_const_cp_t cp, ccec_pub_ctx_t pub,
    size_t entropy_len, const void *entropy,
    struct ccrng_state *masking_rng, ccec_pub_ctx_t out_pub);
int ccec_diversify_priv_twin(ccec_const_cp_t cp, const cc_unit *k,
    size_t entropy_len, const void *entropy,
    struct ccrng_state *masking_rng, ccec_full_ctx_t out_priv);

int ccec_generate_blinding_keys(ccec_const_cp_t cp, struct ccrng_state *rng,
    ccec_full_ctx_t k, ccec_full_ctx_t kinv);
int ccec_blind(struct ccrng_state *rng, ccec_full_ctx_t k,
    ccec_pub_ctx_t pk, ccec_pub_ctx_t blinded);
int ccec_unblind(struct ccrng_state *rng, ccec_full_ctx_t kinv,
    ccec_pub_ctx_t blinded, ccec_pub_ctx_t unblinded);

#ifdef __cplusplus
}
#endif
