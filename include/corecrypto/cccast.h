/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include <corecrypto/ccmode.h>

#ifdef __cplusplus
extern "C" {
#endif
const struct ccmode_ecb *cccast_ecb_encrypt_mode(void);
const struct ccmode_ecb *cccast_ecb_decrypt_mode(void);
const struct ccmode_cbc *cccast_cbc_encrypt_mode(void);
const struct ccmode_cbc *cccast_cbc_decrypt_mode(void);
const struct ccmode_cfb *cccast_cfb_encrypt_mode(void);
const struct ccmode_cfb *cccast_cfb_decrypt_mode(void);
const struct ccmode_cfb8 *cccast_cfb8_encrypt_mode(void);
const struct ccmode_cfb8 *cccast_cfb8_decrypt_mode(void);
const struct ccmode_ctr *cccast_ctr_crypt_mode(void);
const struct ccmode_ofb *cccast_ofb_crypt_mode(void);
#ifdef __cplusplus
}
#endif
