// SPDX-License-Identifier: Apache-2.0
// Pure C constant-time CIOS Montgomery multiplication using unsigned __int128
// for OpenSSL 3.5 crypto/bn (replaces assembly bn_mul_mont when enabled with
// -DOPENSSL_BN_ASM_MONT -DMONT_WORD).
#include <openssl/bn.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#if defined(__SIZEOF_INT128__)

__extension__ typedef unsigned __int128 u128;

__attribute__((visibility("hidden")))
int bn_mul_mont(BN_ULONG *rp, const BN_ULONG *ap, const BN_ULONG *bp,
    const BN_ULONG *np, const BN_ULONG *n0, int num)
{
	if (!rp || !ap || !bp || !np || !n0 || num <= 1)
		return 0;

	size_t n = (size_t)num;
	uint64_t stack_buf[130]; /* 2 * (64 + 1) words: covers up to 4096-bit moduli */
	uint64_t *t, *d;
	int heap = 0;

	if (n <= 64) {
		t = stack_buf;
		d = stack_buf + (n + 1);
	} else {
		t = calloc(2 * (n + 1), sizeof(uint64_t));
		if (!t)
			return 0;
		d = t + (n + 1);
		heap = 1;
	}
	memset(t, 0, (n + 1) * sizeof(uint64_t));

	uint64_t n0_inv = (uint64_t)n0[0];
	uint64_t hi_carry = 0;

	/* CIOS Montgomery multiplication: t = a * b * R^{-1} mod N.
	 * Fixed loop bounds and branchless arithmetic keep execution uniform. */
	for (size_t i = 0; i < n; i++) {
		uint64_t bi = (uint64_t)bp[i];
		uint64_t c = 0;
		for (size_t j = 0; j < n; j++) {
			u128 prod = (u128)(uint64_t)ap[j] * (u128)bi + (u128)t[j] + (u128)c;
			t[j] = (uint64_t)prod;
			c = (uint64_t)(prod >> 64);
		}
		u128 sum = (u128)t[n] + (u128)c + (u128)hi_carry;
		t[n] = (uint64_t)sum;
		hi_carry = (uint64_t)(sum >> 64);

		uint64_t m = t[0] * n0_inv;
		u128 red = (u128)m * (u128)(uint64_t)np[0] + (u128)t[0];
		c = (uint64_t)(red >> 64);
		for (size_t j = 1; j < n; j++) {
			red = (u128)m * (u128)(uint64_t)np[j] + (u128)t[j] + (u128)c;
			t[j - 1] = (uint64_t)red;
			c = (uint64_t)(red >> 64);
		}
		sum = (u128)t[n] + (u128)c;
		t[n - 1] = (uint64_t)sum;
		t[n] = hi_carry + (uint64_t)(sum >> 64);
		hi_carry = 0;
	}

	/* Constant-time conditional subtraction: if t >= N, rp = t - N else t. */
	uint64_t borrow = 0;
	for (size_t i = 0; i < n; i++) {
		u128 sub = (u128)t[i] - (u128)(uint64_t)np[i] - (u128)borrow;
		d[i] = (uint64_t)sub;
		borrow = (uint64_t)((sub >> 127) & 1);
	}
	uint64_t need_sub = (t[n] | (borrow ^ 1)) & 1;
	uint64_t mask = (uint64_t)0 - need_sub;
	for (size_t i = 0; i < n; i++)
		rp[i] = (BN_ULONG)((t[i] & ~mask) | (d[i] & mask));

	OPENSSL_cleanse(t, 2 * (n + 1) * sizeof(uint64_t));
	if (heap)
		free(t);
	return 1;
}

#endif /* __SIZEOF_INT128__ */
