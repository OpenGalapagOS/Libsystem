// SPDX-License-Identifier: Apache-2.0
// RFC 3394 AES Key Wrap implemented over our ccmode_ecb interface with constant-time IV check.
#include <corecrypto/cc.h>
#include <corecrypto/ccwrap.h>
#include <stdint.h>
#include <string.h>

static int ct_equal8(const unsigned char a[8], const unsigned char b[8])
{
	unsigned char diff = 0;
	for (int i = 0; i < 8; i++)
		diff |= (unsigned char)(a[i] ^ b[i]);
	return diff == 0;
}

size_t ccwrap_wrapped_size(size_t raw_key_len)
{
	if (raw_key_len == 0 || (raw_key_len % CCWRAP_SEMIBLOCK) != 0)
		return 0;
	return raw_key_len + CCWRAP_SEMIBLOCK;
}

size_t ccwrap_unwrapped_size(size_t wrapped_key_len)
{
	if (wrapped_key_len < 2 * CCWRAP_SEMIBLOCK || (wrapped_key_len % CCWRAP_SEMIBLOCK) != 0)
		return 0;
	return wrapped_key_len - CCWRAP_SEMIBLOCK;
}

int ccwrap_auth_encrypt_withiv(const struct ccmode_ecb *ecb, ccecb_ctx *ctx,
	size_t nbytes, const void *in, size_t *obytes, void *out, const void *iv)
{
	if (!ecb || !ctx || !in || !obytes || !out || !iv)
		return CCERR_PARAMETER;
	if (ecb->block_size != 16)
		return CCERR_PARAMETER;
	if (nbytes < 16 || (nbytes % 8) != 0)
		return CCERR_PARAMETER;

	size_t out_len = nbytes + 8;
	if (*obytes < out_len)
		return CCERR_PARAMETER;

	size_t n = nbytes / 8;
	unsigned char *r = (unsigned char *)out;
	unsigned char a[8], b[16];

	// Copy plaintext into R[1..n] before writing A into R[0] (supports in == out).
	memmove(r + 8, in, nbytes);
	memcpy(a, iv, 8);

	for (size_t j = 0; j < 6; j++) {
		for (size_t i = 1; i <= n; i++) {
			memcpy(b, a, 8);
			memcpy(b + 8, r + i * 8, 8);
			ecb->ecb(ctx, 1, b, b);
			uint64_t t = (uint64_t)(n * j + i);
			for (int k = 7; k >= 0; k--) {
				a[k] = (unsigned char)(b[k] ^ (t & 0xff));
				t >>= 8;
			}
			memcpy(r + i * 8, b + 8, 8);
		}
	}
	memcpy(r, a, 8);
	*obytes = out_len;
	cc_clear(sizeof(a), a);
	cc_clear(sizeof(b), b);
	return CCERR_OK;
}

int ccwrap_auth_decrypt_withiv(const struct ccmode_ecb *ecb, ccecb_ctx *ctx,
	size_t nbytes, const void *in, size_t *obytes, void *out, const void *iv)
{
	if (!ecb || !ctx || !in || !obytes || !out || !iv)
		return CCERR_PARAMETER;
	if (ecb->block_size != 16)
		return CCERR_PARAMETER;
	if (nbytes < 24 || (nbytes % 8) != 0)
		return CCERR_PARAMETER;

	size_t out_len = nbytes - 8;
	if (*obytes < out_len)
		return CCERR_PARAMETER;

	size_t n = out_len / 8;
	const unsigned char *c = (const unsigned char *)in;
	unsigned char *r = (unsigned char *)out;
	unsigned char a[8], b[16];

	memcpy(a, c, 8);
	memmove(r, c + 8, out_len);

	for (size_t j = 6; j > 0; j--) {
		for (size_t i = n; i > 0; i--) {
			uint64_t t = (uint64_t)(n * (j - 1) + i);
			for (int k = 7; k >= 0; k--) {
				b[k] = (unsigned char)(a[k] ^ (t & 0xff));
				t >>= 8;
			}
			memcpy(b + 8, r + (i - 1) * 8, 8);
			ecb->ecb(ctx, 1, b, b);
			memcpy(a, b, 8);
			memcpy(r + (i - 1) * 8, b + 8, 8);
		}
	}

	int ok = ct_equal8(a, (const unsigned char *)iv);
	cc_clear(sizeof(a), a);
	cc_clear(sizeof(b), b);
	if (!ok) {
		cc_clear(out_len, r);
		*obytes = 0;
		return CCMODE_INTEGRITY_FAILURE;
	}
	*obytes = out_len;
	return CCERR_OK;
}
