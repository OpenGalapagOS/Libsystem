/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/*
 * Memory that one thread can write while another can only run it. Only Apple's own processors offer
 * that, and what is built here runs on others too. Apple publishes this header without its contents.
 */
#include <stdbool.h>

static inline bool os_thread_self_restrict_rwx_is_supported(void) { return false; }
static inline void os_thread_self_restrict_rwx_to_rw(void) {}
static inline void os_thread_self_restrict_rwx_to_rx(void) {}
