/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/*
 * CommonCrypto-600035's lib/CommonRandom.c includes this and calls nothing of it: the random
 * numbers it asks for are ccrng's (ccrng.h), and there is no generator here to ask instead.
 */
#include <corecrypto/ccrng.h>
