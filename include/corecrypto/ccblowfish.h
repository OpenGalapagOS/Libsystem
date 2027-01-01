/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include <corecrypto/ccmode.h>

#ifdef __cplusplus
extern "C" {
#endif
const struct ccmode_ecb *ccblowfish_ecb_encrypt_mode(void);
const struct ccmode_ecb *ccblowfish_ecb_decrypt_mode(void);
const struct ccmode_cbc *ccblowfish_cbc_encrypt_mode(void);
const struct ccmode_cbc *ccblowfish_cbc_decrypt_mode(void);
const struct ccmode_cfb *ccblowfish_cfb_encrypt_mode(void);
const struct ccmode_cfb *ccblowfish_cfb_decrypt_mode(void);
const struct ccmode_cfb8 *ccblowfish_cfb8_encrypt_mode(void);
const struct ccmode_cfb8 *ccblowfish_cfb8_decrypt_mode(void);
const struct ccmode_ctr *ccblowfish_ctr_crypt_mode(void);
const struct ccmode_ofb *ccblowfish_ofb_crypt_mode(void);
#ifdef __cplusplus
}
#endif
