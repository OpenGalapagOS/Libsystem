/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/* Minimal openssl/safestack.h stub to prevent leaking /usr/include/openssl/safestack.h. */
#ifndef STACK_OF
#define STACK_OF(type) struct stack_st_##type
#endif
