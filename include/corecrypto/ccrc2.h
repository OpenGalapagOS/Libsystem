/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include <corecrypto/ccmode.h>

#ifdef __cplusplus
extern "C" {
#endif
const struct ccmode_ecb *ccrc2_ecb_encrypt_mode(void);
const struct ccmode_ecb *ccrc2_ecb_decrypt_mode(void);
const struct ccmode_cbc *ccrc2_cbc_encrypt_mode(void);
const struct ccmode_cbc *ccrc2_cbc_decrypt_mode(void);
const struct ccmode_cfb *ccrc2_cfb_encrypt_mode(void);
const struct ccmode_cfb *ccrc2_cfb_decrypt_mode(void);
const struct ccmode_cfb8 *ccrc2_cfb8_encrypt_mode(void);
const struct ccmode_cfb8 *ccrc2_cfb8_decrypt_mode(void);
const struct ccmode_ctr *ccrc2_ctr_crypt_mode(void);
const struct ccmode_ofb *ccrc2_ofb_crypt_mode(void);
#ifdef __cplusplus
}
#endif
