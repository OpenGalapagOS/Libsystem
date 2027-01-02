/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/*
 * Minimal stub for OpenSSL's x509.h so crypto/ec compiles without
 * pulling in system /usr/include/openssl/x509.h or X.509 subsystems.
 */
#include <openssl/types.h>
#include <openssl/asn1.h>
