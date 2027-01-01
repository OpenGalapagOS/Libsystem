// SPDX-License-Identifier: Apache-2.0
// Internal hardware-accelerated AES and GHASH helpers (x86_64 AES-NI/PCLMUL, arm64 NEON AES/PMULL).
// With AES_SOFTWARE they stay out, so that the tests reach the C below them on any computer.
#pragma once

#include <openssl/aes.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if defined(AES_SOFTWARE)

static inline int aes_hw_available(void) { return 0; }

#elif defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#include <cpuid.h>
#include <smmintrin.h>
#include <wmmintrin.h>

#define AES_HW_X86 1

static inline int aes_hw_available(void)
{
	static int cached = -1;
	int state = __atomic_load_n(&cached, __ATOMIC_RELAXED);
	if (state >= 0)
		return state;
	unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
	int ok = 0;
	if (__get_cpuid(1, &eax, &ebx, &ecx, &edx)) {
		// SSE4.1 (bit 19), PCLMULQDQ (bit 1), AES-NI (bit 25).
		const unsigned int need = (1u << 19) | (1u << 1) | (1u << 25);
		ok = (ecx & need) == need;
	}
	__atomic_store_n(&cached, ok, __ATOMIC_RELAXED);
	return ok;
}

static inline void aes_ctr_inc64(unsigned char ctr[16])
{
	for (int i = 15; i >= 8; i--) {
		if (++ctr[i] != 0)
			break;
	}
}

static inline void aes_ctr_inc32(unsigned char ctr[16])
{
	for (int i = 15; i >= 12; i--) {
		if (++ctr[i] != 0)
			break;
	}
}

static inline void aes_xts_mul_alpha(unsigned char t[16])
{
	unsigned char carry = 0;
	for (int i = 0; i < 16; i++) {
		unsigned char next = (unsigned char)(t[i] >> 7);
		t[i] = (unsigned char)((t[i] << 1) | carry);
		carry = next;
	}
	if (carry)
		t[0] ^= 0x87;
}

__attribute__((target("aes,sse4.1")))
static inline __m128i aes_ni_load_rk(const unsigned int *rk)
{
	const __m128i bswap32 = _mm_set_epi8(
		12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3);
	return _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)rk), bswap32);
}

__attribute__((target("aes,sse4.1")))
static inline void aes_ni_load_all_rk(const AES_KEY *ks, __m128i rkeys[15])
{
	const int nr = ks->rounds;
	for (int r = 0; r <= nr; r++)
		rkeys[r] = aes_ni_load_rk(ks->rd_key + 4 * r);
}

__attribute__((target("aes,sse4.1")))
static inline __m128i aes_ni_enc1(const __m128i rkeys[15], int nr, __m128i x)
{
	x = _mm_xor_si128(x, rkeys[0]);
	for (int r = 1; r < nr; r++)
		x = _mm_aesenc_si128(x, rkeys[r]);
	return _mm_aesenclast_si128(x, rkeys[nr]);
}

__attribute__((target("aes,sse4.1")))
static inline __m128i aes_ni_dec1(const __m128i rkeys[15], int nr, __m128i x)
{
	x = _mm_xor_si128(x, rkeys[0]);
	for (int r = 1; r < nr; r++)
		x = _mm_aesdec_si128(x, rkeys[r]);
	return _mm_aesdeclast_si128(x, rkeys[nr]);
}

__attribute__((target("aes,sse4.1")))
static inline void aes_ni_enc4(const __m128i rkeys[15], int nr,
	__m128i *x0, __m128i *x1, __m128i *x2, __m128i *x3)
{
	__m128i a = _mm_xor_si128(*x0, rkeys[0]);
	__m128i b = _mm_xor_si128(*x1, rkeys[0]);
	__m128i c = _mm_xor_si128(*x2, rkeys[0]);
	__m128i d = _mm_xor_si128(*x3, rkeys[0]);
	for (int r = 1; r < nr; r++) {
		__m128i k = rkeys[r];
		a = _mm_aesenc_si128(a, k);
		b = _mm_aesenc_si128(b, k);
		c = _mm_aesenc_si128(c, k);
		d = _mm_aesenc_si128(d, k);
	}
	__m128i kl = rkeys[nr];
	*x0 = _mm_aesenclast_si128(a, kl);
	*x1 = _mm_aesenclast_si128(b, kl);
	*x2 = _mm_aesenclast_si128(c, kl);
	*x3 = _mm_aesenclast_si128(d, kl);
}

__attribute__((target("aes,sse4.1")))
static inline void aes_ni_dec4(const __m128i rkeys[15], int nr,
	__m128i *x0, __m128i *x1, __m128i *x2, __m128i *x3)
{
	__m128i a = _mm_xor_si128(*x0, rkeys[0]);
	__m128i b = _mm_xor_si128(*x1, rkeys[0]);
	__m128i c = _mm_xor_si128(*x2, rkeys[0]);
	__m128i d = _mm_xor_si128(*x3, rkeys[0]);
	for (int r = 1; r < nr; r++) {
		__m128i k = rkeys[r];
		a = _mm_aesdec_si128(a, k);
		b = _mm_aesdec_si128(b, k);
		c = _mm_aesdec_si128(c, k);
		d = _mm_aesdec_si128(d, k);
	}
	__m128i kl = rkeys[nr];
	*x0 = _mm_aesdeclast_si128(a, kl);
	*x1 = _mm_aesdeclast_si128(b, kl);
	*x2 = _mm_aesdeclast_si128(c, kl);
	*x3 = _mm_aesdeclast_si128(d, kl);
}

__attribute__((target("aes,sse4.1")))
static inline void aes_ni_enc_block(const AES_KEY *ks, const unsigned char in[16], unsigned char out[16])
{
	__m128i rkeys[15];
	(void)memset(rkeys, 0, sizeof(rkeys));
	aes_ni_load_all_rk(ks, rkeys);
	_mm_storeu_si128((__m128i *)out, aes_ni_enc1(rkeys, ks->rounds, _mm_loadu_si128((const __m128i *)in)));
}

__attribute__((target("aes,sse4.1")))
static inline void aes_ni_dec_block(const AES_KEY *ks, const unsigned char in[16], unsigned char out[16])
{
	__m128i rkeys[15];
	(void)memset(rkeys, 0, sizeof(rkeys));
	aes_ni_load_all_rk(ks, rkeys);
	_mm_storeu_si128((__m128i *)out, aes_ni_dec1(rkeys, ks->rounds, _mm_loadu_si128((const __m128i *)in)));
}

__attribute__((target("aes,sse4.1")))
static inline void aes_ni_ecb_encrypt_blocks(const AES_KEY *ks, size_t nblocks,
	const unsigned char *in, unsigned char *out)
{
	__m128i rkeys[15];
	(void)memset(rkeys, 0, sizeof(rkeys));
	const int nr = ks->rounds;
	aes_ni_load_all_rk(ks, rkeys);
	size_t i = 0;
	for (; i + 4 <= nblocks; i += 4) {
		__m128i x0 = _mm_loadu_si128((const __m128i *)(in + (i + 0) * 16));
		__m128i x1 = _mm_loadu_si128((const __m128i *)(in + (i + 1) * 16));
		__m128i x2 = _mm_loadu_si128((const __m128i *)(in + (i + 2) * 16));
		__m128i x3 = _mm_loadu_si128((const __m128i *)(in + (i + 3) * 16));
		aes_ni_enc4(rkeys, nr, &x0, &x1, &x2, &x3);
		_mm_storeu_si128((__m128i *)(out + (i + 0) * 16), x0);
		_mm_storeu_si128((__m128i *)(out + (i + 1) * 16), x1);
		_mm_storeu_si128((__m128i *)(out + (i + 2) * 16), x2);
		_mm_storeu_si128((__m128i *)(out + (i + 3) * 16), x3);
	}
	for (; i < nblocks; i++) {
		__m128i x = _mm_loadu_si128((const __m128i *)(in + i * 16));
		_mm_storeu_si128((__m128i *)(out + i * 16), aes_ni_enc1(rkeys, nr, x));
	}
}

__attribute__((target("aes,sse4.1")))
static inline void aes_ni_ecb_decrypt_blocks(const AES_KEY *ks, size_t nblocks,
	const unsigned char *in, unsigned char *out)
{
	__m128i rkeys[15];
	(void)memset(rkeys, 0, sizeof(rkeys));
	const int nr = ks->rounds;
	aes_ni_load_all_rk(ks, rkeys);
	size_t i = 0;
	for (; i + 4 <= nblocks; i += 4) {
		__m128i x0 = _mm_loadu_si128((const __m128i *)(in + (i + 0) * 16));
		__m128i x1 = _mm_loadu_si128((const __m128i *)(in + (i + 1) * 16));
		__m128i x2 = _mm_loadu_si128((const __m128i *)(in + (i + 2) * 16));
		__m128i x3 = _mm_loadu_si128((const __m128i *)(in + (i + 3) * 16));
		aes_ni_dec4(rkeys, nr, &x0, &x1, &x2, &x3);
		_mm_storeu_si128((__m128i *)(out + (i + 0) * 16), x0);
		_mm_storeu_si128((__m128i *)(out + (i + 1) * 16), x1);
		_mm_storeu_si128((__m128i *)(out + (i + 2) * 16), x2);
		_mm_storeu_si128((__m128i *)(out + (i + 3) * 16), x3);
	}
	for (; i < nblocks; i++) {
		__m128i x = _mm_loadu_si128((const __m128i *)(in + i * 16));
		_mm_storeu_si128((__m128i *)(out + i * 16), aes_ni_dec1(rkeys, nr, x));
	}
}

__attribute__((target("aes,sse4.1")))
static inline void aes_ni_cbc_encrypt(const AES_KEY *ks, unsigned char iv[16],
	size_t nblocks, const unsigned char *in, unsigned char *out)
{
	__m128i rkeys[15];
	(void)memset(rkeys, 0, sizeof(rkeys));
	const int nr = ks->rounds;
	aes_ni_load_all_rk(ks, rkeys);
	__m128i v = _mm_loadu_si128((const __m128i *)iv);
	for (size_t i = 0; i < nblocks; i++) {
		v = aes_ni_enc1(rkeys, nr, _mm_xor_si128(_mm_loadu_si128((const __m128i *)(in + i * 16)), v));
		_mm_storeu_si128((__m128i *)(out + i * 16), v);
	}
	_mm_storeu_si128((__m128i *)iv, v);
}

__attribute__((target("aes,sse4.1")))
static inline void aes_ni_cbc_decrypt(const AES_KEY *ks, unsigned char iv[16],
	size_t nblocks, const unsigned char *in, unsigned char *out)
{
	__m128i rkeys[15];
	(void)memset(rkeys, 0, sizeof(rkeys));
	const int nr = ks->rounds;
	aes_ni_load_all_rk(ks, rkeys);
	__m128i v = _mm_loadu_si128((const __m128i *)iv);
	size_t i = 0;
	for (; i + 4 <= nblocks; i += 4) {
		__m128i c0 = _mm_loadu_si128((const __m128i *)(in + (i + 0) * 16));
		__m128i c1 = _mm_loadu_si128((const __m128i *)(in + (i + 1) * 16));
		__m128i c2 = _mm_loadu_si128((const __m128i *)(in + (i + 2) * 16));
		__m128i c3 = _mm_loadu_si128((const __m128i *)(in + (i + 3) * 16));
		__m128i x0 = c0, x1 = c1, x2 = c2, x3 = c3;
		aes_ni_dec4(rkeys, nr, &x0, &x1, &x2, &x3);
		_mm_storeu_si128((__m128i *)(out + (i + 0) * 16), _mm_xor_si128(x0, v));
		_mm_storeu_si128((__m128i *)(out + (i + 1) * 16), _mm_xor_si128(x1, c0));
		_mm_storeu_si128((__m128i *)(out + (i + 2) * 16), _mm_xor_si128(x2, c1));
		_mm_storeu_si128((__m128i *)(out + (i + 3) * 16), _mm_xor_si128(x3, c2));
		v = c3;
	}
	for (; i < nblocks; i++) {
		__m128i ct = _mm_loadu_si128((const __m128i *)(in + i * 16));
		_mm_storeu_si128((__m128i *)(out + i * 16), _mm_xor_si128(aes_ni_dec1(rkeys, nr, ct), v));
		v = ct;
	}
	_mm_storeu_si128((__m128i *)iv, v);
}

__attribute__((target("aes,sse4.1")))
static inline void aes_ni_ctr_blocks(const AES_KEY *ks, unsigned char ctr[16],
	size_t nblocks, const unsigned char *in, unsigned char *out, int is_gcm)
{
	__m128i rkeys[15];
	(void)memset(rkeys, 0, sizeof(rkeys));
	const int nr = ks->rounds;
	aes_ni_load_all_rk(ks, rkeys);
	size_t i = 0;
	for (; i + 4 <= nblocks; i += 4) {
		__m128i c0 = _mm_loadu_si128((const __m128i *)ctr);
		if (is_gcm) aes_ctr_inc32(ctr); else aes_ctr_inc64(ctr);
		__m128i c1 = _mm_loadu_si128((const __m128i *)ctr);
		if (is_gcm) aes_ctr_inc32(ctr); else aes_ctr_inc64(ctr);
		__m128i c2 = _mm_loadu_si128((const __m128i *)ctr);
		if (is_gcm) aes_ctr_inc32(ctr); else aes_ctr_inc64(ctr);
		__m128i c3 = _mm_loadu_si128((const __m128i *)ctr);
		if (is_gcm) aes_ctr_inc32(ctr); else aes_ctr_inc64(ctr);
		aes_ni_enc4(rkeys, nr, &c0, &c1, &c2, &c3);
		_mm_storeu_si128((__m128i *)(out + (i + 0) * 16),
			_mm_xor_si128(c0, _mm_loadu_si128((const __m128i *)(in + (i + 0) * 16))));
		_mm_storeu_si128((__m128i *)(out + (i + 1) * 16),
			_mm_xor_si128(c1, _mm_loadu_si128((const __m128i *)(in + (i + 1) * 16))));
		_mm_storeu_si128((__m128i *)(out + (i + 2) * 16),
			_mm_xor_si128(c2, _mm_loadu_si128((const __m128i *)(in + (i + 2) * 16))));
		_mm_storeu_si128((__m128i *)(out + (i + 3) * 16),
			_mm_xor_si128(c3, _mm_loadu_si128((const __m128i *)(in + (i + 3) * 16))));
	}
	for (; i < nblocks; i++) {
		__m128i c = aes_ni_enc1(rkeys, nr, _mm_loadu_si128((const __m128i *)ctr));
		if (is_gcm) aes_ctr_inc32(ctr); else aes_ctr_inc64(ctr);
		_mm_storeu_si128((__m128i *)(out + i * 16),
			_mm_xor_si128(c, _mm_loadu_si128((const __m128i *)(in + i * 16))));
	}
}

__attribute__((target("aes,sse4.1")))
static inline void aes_ni_xts_blocks(const AES_KEY *ks, int decrypt, unsigned char tweak[16],
	size_t nblocks, const unsigned char *in, unsigned char *out)
{
	__m128i rkeys[15];
	(void)memset(rkeys, 0, sizeof(rkeys));
	const int nr = ks->rounds;
	aes_ni_load_all_rk(ks, rkeys);
	size_t i = 0;
	for (; i + 4 <= nblocks; i += 4) {
		__m128i t0 = _mm_loadu_si128((const __m128i *)tweak);
		aes_xts_mul_alpha(tweak);
		__m128i t1 = _mm_loadu_si128((const __m128i *)tweak);
		aes_xts_mul_alpha(tweak);
		__m128i t2 = _mm_loadu_si128((const __m128i *)tweak);
		aes_xts_mul_alpha(tweak);
		__m128i t3 = _mm_loadu_si128((const __m128i *)tweak);
		aes_xts_mul_alpha(tweak);
		__m128i x0 = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(in + (i + 0) * 16)), t0);
		__m128i x1 = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(in + (i + 1) * 16)), t1);
		__m128i x2 = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(in + (i + 2) * 16)), t2);
		__m128i x3 = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(in + (i + 3) * 16)), t3);
		if (decrypt) aes_ni_dec4(rkeys, nr, &x0, &x1, &x2, &x3);
		else aes_ni_enc4(rkeys, nr, &x0, &x1, &x2, &x3);
		_mm_storeu_si128((__m128i *)(out + (i + 0) * 16), _mm_xor_si128(x0, t0));
		_mm_storeu_si128((__m128i *)(out + (i + 1) * 16), _mm_xor_si128(x1, t1));
		_mm_storeu_si128((__m128i *)(out + (i + 2) * 16), _mm_xor_si128(x2, t2));
		_mm_storeu_si128((__m128i *)(out + (i + 3) * 16), _mm_xor_si128(x3, t3));
	}
	for (; i < nblocks; i++) {
		__m128i t = _mm_loadu_si128((const __m128i *)tweak);
		__m128i x = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(in + i * 16)), t);
		x = decrypt ? aes_ni_dec1(rkeys, nr, x) : aes_ni_enc1(rkeys, nr, x);
		_mm_storeu_si128((__m128i *)(out + i * 16), _mm_xor_si128(x, t));
		aes_xts_mul_alpha(tweak);
	}
}

__attribute__((target("pclmul,sse4.1")))
static inline void ghash_clmul_pair(__m128i a, __m128i b, __m128i *lo, __m128i *hi)
{
	__m128i t0 = _mm_clmulepi64_si128(a, b, 0x00);
	__m128i t1 = _mm_clmulepi64_si128(a, b, 0x10);
	__m128i t2 = _mm_clmulepi64_si128(a, b, 0x01);
	__m128i t3 = _mm_clmulepi64_si128(a, b, 0x11);
	t1 = _mm_xor_si128(t1, t2);
	*lo = _mm_xor_si128(t0, _mm_slli_si128(t1, 8));
	*hi = _mm_xor_si128(t3, _mm_srli_si128(t1, 8));
}

__attribute__((target("pclmul,sse4.1")))
static inline __m128i ghash_reduce(__m128i lo, __m128i hi)
{
	// Shift left by 1 bit for reflected representation.
	__m128i t7 = _mm_srli_epi32(lo, 31);
	__m128i t8 = _mm_srli_epi32(hi, 31);
	lo = _mm_slli_epi32(lo, 1);
	hi = _mm_slli_epi32(hi, 1);
	__m128i t9 = _mm_srli_si128(t7, 12);
	t8 = _mm_slli_si128(t8, 4);
	t7 = _mm_slli_si128(t7, 4);
	lo = _mm_or_si128(lo, t7);
	hi = _mm_or_si128(hi, t8);
	hi = _mm_or_si128(hi, t9);

	// Polynomial reduction mod x^128 + x^7 + x^2 + x + 1.
	t7 = _mm_slli_epi32(lo, 31);
	t8 = _mm_slli_epi32(lo, 30);
	t9 = _mm_slli_epi32(lo, 25);
	t7 = _mm_xor_si128(t7, _mm_xor_si128(t8, t9));
	t8 = _mm_srli_si128(t7, 4);
	t7 = _mm_slli_si128(t7, 12);
	lo = _mm_xor_si128(lo, t7);

	__m128i t2 = _mm_xor_si128(_mm_srli_epi32(lo, 1), _mm_srli_epi32(lo, 2));
	t2 = _mm_xor_si128(t2, _mm_xor_si128(_mm_srli_epi32(lo, 7), t8));
	lo = _mm_xor_si128(lo, t2);
	return _mm_xor_si128(hi, lo);
}

// Reflected GHASH multiply in GF(2^128) using PCLMULQDQ (NIST SP 800-38D).
__attribute__((target("pclmul,sse4.1")))
static inline void ghash_hw_mul(unsigned char x[16], const unsigned char h[16])
{
	const __m128i bswap = _mm_set_epi8(
		0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
	__m128i a = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)x), bswap);
	__m128i b = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)h), bswap);
	__m128i lo, hi;
	ghash_clmul_pair(a, b, &lo, &hi);
	_mm_storeu_si128((__m128i *)x, _mm_shuffle_epi8(ghash_reduce(lo, hi), bswap));
}

// 4-block folded GHASH update using precomputed H^1, H^2, H^3, H^4 (big-endian form).
__attribute__((target("pclmul,sse4.1")))
static inline void ghash_hw_update_blocks(unsigned char s[16], const unsigned char h_pow[4][16],
	size_t nblocks, const unsigned char *data)
{
	const __m128i bswap = _mm_set_epi8(
		0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
	__m128i h1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)h_pow[0]), bswap);
	__m128i h2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)h_pow[1]), bswap);
	__m128i h3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)h_pow[2]), bswap);
	__m128i h4 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)h_pow[3]), bswap);
	__m128i acc = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)s), bswap);

	size_t i = 0;
	for (; i + 4 <= nblocks; i += 4) {
		__m128i d0 = _mm_xor_si128(acc, _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(data + (i + 0) * 16)), bswap));
		__m128i d1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(data + (i + 1) * 16)), bswap);
		__m128i d2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(data + (i + 2) * 16)), bswap);
		__m128i d3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(data + (i + 3) * 16)), bswap);
		__m128i lo0, hi0, lo1, hi1, lo2, hi2, lo3, hi3;
		ghash_clmul_pair(d0, h4, &lo0, &hi0);
		ghash_clmul_pair(d1, h3, &lo1, &hi1);
		ghash_clmul_pair(d2, h2, &lo2, &hi2);
		ghash_clmul_pair(d3, h1, &lo3, &hi3);
		__m128i lo = _mm_xor_si128(_mm_xor_si128(lo0, lo1), _mm_xor_si128(lo2, lo3));
		__m128i hi = _mm_xor_si128(_mm_xor_si128(hi0, hi1), _mm_xor_si128(hi2, hi3));
		acc = ghash_reduce(lo, hi);
	}
	for (; i < nblocks; i++) {
		__m128i d = _mm_xor_si128(acc, _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(data + i * 16)), bswap));
		__m128i lo, hi;
		ghash_clmul_pair(d, h1, &lo, &hi);
		acc = ghash_reduce(lo, hi);
	}
	_mm_storeu_si128((__m128i *)s, _mm_shuffle_epi8(acc, bswap));
}

#elif defined(__aarch64__) && (defined(__GNUC__) || defined(__clang__))
#include <arm_neon.h>

#define AES_HW_ARM64 1
#if defined(__clang__)
#define ARM_CRYPTO __attribute__((target("aes")))
#else
#define ARM_CRYPTO __attribute__((target("+crypto")))
#endif

#if defined(__APPLE__)
// Every arm64 processor macOS runs on has them.
static inline int aes_hw_available(void) { return 1; }
#else
#include <sys/auxv.h>
static inline int aes_hw_available(void)
{
	return (getauxval(AT_HWCAP) & (1 << 3 | 1 << 4)) == (1 << 3 | 1 << 4); // AES and PMULL
}
#endif

static inline void aes_ctr_inc64(unsigned char ctr[16])
{
	for (int i = 15; i >= 8; i--) {
		if (++ctr[i] != 0)
			break;
	}
}

static inline void aes_ctr_inc32(unsigned char ctr[16])
{
	for (int i = 15; i >= 12; i--) {
		if (++ctr[i] != 0)
			break;
	}
}

static inline void aes_xts_mul_alpha(unsigned char t[16])
{
	unsigned char carry = 0;
	for (int i = 0; i < 16; i++) {
		unsigned char next = (unsigned char)(t[i] >> 7);
		t[i] = (unsigned char)((t[i] << 1) | carry);
		carry = next;
	}
	if (carry)
		t[0] ^= 0x87;
}

ARM_CRYPTO
static inline void aes_neon_load_all_rk(const AES_KEY *ks, uint8x16_t rkeys[15])
{
	const int nr = ks->rounds;
	for (int r = 0; r <= nr; r++)
		rkeys[r] = vrev32q_u8(vld1q_u8((const unsigned char *)(ks->rd_key + 4 * r)));
}

ARM_CRYPTO
static inline uint8x16_t aes_neon_enc1(const uint8x16_t rkeys[15], int nr, uint8x16_t x)
{
	for (int r = 0; r < nr - 1; r++)
		x = vaesmcq_u8(vaeseq_u8(x, rkeys[r]));
	return veorq_u8(vaeseq_u8(x, rkeys[nr - 1]), rkeys[nr]);
}

ARM_CRYPTO
static inline uint8x16_t aes_neon_dec1(const uint8x16_t rkeys[15], int nr, uint8x16_t x)
{
	for (int r = 0; r < nr - 1; r++)
		x = vaesimcq_u8(vaesdq_u8(x, rkeys[r]));
	return veorq_u8(vaesdq_u8(x, rkeys[nr - 1]), rkeys[nr]);
}

ARM_CRYPTO
static inline void aes_neon_enc4(const uint8x16_t rkeys[15], int nr,
	uint8x16_t *x0, uint8x16_t *x1, uint8x16_t *x2, uint8x16_t *x3)
{
	uint8x16_t a = *x0, b = *x1, c = *x2, d = *x3;
	for (int r = 0; r < nr - 1; r++) {
		uint8x16_t k = rkeys[r];
		a = vaesmcq_u8(vaeseq_u8(a, k));
		b = vaesmcq_u8(vaeseq_u8(b, k));
		c = vaesmcq_u8(vaeseq_u8(c, k));
		d = vaesmcq_u8(vaeseq_u8(d, k));
	}
	uint8x16_t km = rkeys[nr - 1], kl = rkeys[nr];
	*x0 = veorq_u8(vaeseq_u8(a, km), kl);
	*x1 = veorq_u8(vaeseq_u8(b, km), kl);
	*x2 = veorq_u8(vaeseq_u8(c, km), kl);
	*x3 = veorq_u8(vaeseq_u8(d, km), kl);
}

ARM_CRYPTO
static inline void aes_neon_dec4(const uint8x16_t rkeys[15], int nr,
	uint8x16_t *x0, uint8x16_t *x1, uint8x16_t *x2, uint8x16_t *x3)
{
	uint8x16_t a = *x0, b = *x1, c = *x2, d = *x3;
	for (int r = 0; r < nr - 1; r++) {
		uint8x16_t k = rkeys[r];
		a = vaesimcq_u8(vaesdq_u8(a, k));
		b = vaesimcq_u8(vaesdq_u8(b, k));
		c = vaesimcq_u8(vaesdq_u8(c, k));
		d = vaesimcq_u8(vaesdq_u8(d, k));
	}
	uint8x16_t km = rkeys[nr - 1], kl = rkeys[nr];
	*x0 = veorq_u8(vaesdq_u8(a, km), kl);
	*x1 = veorq_u8(vaesdq_u8(b, km), kl);
	*x2 = veorq_u8(vaesdq_u8(c, km), kl);
	*x3 = veorq_u8(vaesdq_u8(d, km), kl);
}

ARM_CRYPTO
static inline void aes_ni_enc_block(const AES_KEY *ks, const unsigned char in[16], unsigned char out[16])
{
	uint8x16_t rkeys[15];
	aes_neon_load_all_rk(ks, rkeys);
	vst1q_u8(out, aes_neon_enc1(rkeys, ks->rounds, vld1q_u8(in)));
}

ARM_CRYPTO
static inline void aes_ni_dec_block(const AES_KEY *ks, const unsigned char in[16], unsigned char out[16])
{
	uint8x16_t rkeys[15];
	aes_neon_load_all_rk(ks, rkeys);
	vst1q_u8(out, aes_neon_dec1(rkeys, ks->rounds, vld1q_u8(in)));
}

ARM_CRYPTO
static inline void aes_ni_ecb_encrypt_blocks(const AES_KEY *ks, size_t nblocks,
	const unsigned char *in, unsigned char *out)
{
	uint8x16_t rkeys[15];
	const int nr = ks->rounds;
	aes_neon_load_all_rk(ks, rkeys);
	size_t i = 0;
	for (; i + 4 <= nblocks; i += 4) {
		uint8x16_t x0 = vld1q_u8(in + (i + 0) * 16);
		uint8x16_t x1 = vld1q_u8(in + (i + 1) * 16);
		uint8x16_t x2 = vld1q_u8(in + (i + 2) * 16);
		uint8x16_t x3 = vld1q_u8(in + (i + 3) * 16);
		aes_neon_enc4(rkeys, nr, &x0, &x1, &x2, &x3);
		vst1q_u8(out + (i + 0) * 16, x0);
		vst1q_u8(out + (i + 1) * 16, x1);
		vst1q_u8(out + (i + 2) * 16, x2);
		vst1q_u8(out + (i + 3) * 16, x3);
	}
	for (; i < nblocks; i++)
		vst1q_u8(out + i * 16, aes_neon_enc1(rkeys, nr, vld1q_u8(in + i * 16)));
}

ARM_CRYPTO
static inline void aes_ni_ecb_decrypt_blocks(const AES_KEY *ks, size_t nblocks,
	const unsigned char *in, unsigned char *out)
{
	uint8x16_t rkeys[15];
	const int nr = ks->rounds;
	aes_neon_load_all_rk(ks, rkeys);
	size_t i = 0;
	for (; i + 4 <= nblocks; i += 4) {
		uint8x16_t x0 = vld1q_u8(in + (i + 0) * 16);
		uint8x16_t x1 = vld1q_u8(in + (i + 1) * 16);
		uint8x16_t x2 = vld1q_u8(in + (i + 2) * 16);
		uint8x16_t x3 = vld1q_u8(in + (i + 3) * 16);
		aes_neon_dec4(rkeys, nr, &x0, &x1, &x2, &x3);
		vst1q_u8(out + (i + 0) * 16, x0);
		vst1q_u8(out + (i + 1) * 16, x1);
		vst1q_u8(out + (i + 2) * 16, x2);
		vst1q_u8(out + (i + 3) * 16, x3);
	}
	for (; i < nblocks; i++)
		vst1q_u8(out + i * 16, aes_neon_dec1(rkeys, nr, vld1q_u8(in + i * 16)));
}

ARM_CRYPTO
static inline void aes_ni_cbc_encrypt(const AES_KEY *ks, unsigned char iv[16],
	size_t nblocks, const unsigned char *in, unsigned char *out)
{
	uint8x16_t rkeys[15];
	const int nr = ks->rounds;
	aes_neon_load_all_rk(ks, rkeys);
	uint8x16_t v = vld1q_u8(iv);
	for (size_t i = 0; i < nblocks; i++) {
		v = aes_neon_enc1(rkeys, nr, veorq_u8(vld1q_u8(in + i * 16), v));
		vst1q_u8(out + i * 16, v);
	}
	vst1q_u8(iv, v);
}

ARM_CRYPTO
static inline void aes_ni_cbc_decrypt(const AES_KEY *ks, unsigned char iv[16],
	size_t nblocks, const unsigned char *in, unsigned char *out)
{
	uint8x16_t rkeys[15];
	const int nr = ks->rounds;
	aes_neon_load_all_rk(ks, rkeys);
	uint8x16_t v = vld1q_u8(iv);
	size_t i = 0;
	for (; i + 4 <= nblocks; i += 4) {
		uint8x16_t c0 = vld1q_u8(in + (i + 0) * 16);
		uint8x16_t c1 = vld1q_u8(in + (i + 1) * 16);
		uint8x16_t c2 = vld1q_u8(in + (i + 2) * 16);
		uint8x16_t c3 = vld1q_u8(in + (i + 3) * 16);
		uint8x16_t x0 = c0, x1 = c1, x2 = c2, x3 = c3;
		aes_neon_dec4(rkeys, nr, &x0, &x1, &x2, &x3);
		vst1q_u8(out + (i + 0) * 16, veorq_u8(x0, v));
		vst1q_u8(out + (i + 1) * 16, veorq_u8(x1, c0));
		vst1q_u8(out + (i + 2) * 16, veorq_u8(x2, c1));
		vst1q_u8(out + (i + 3) * 16, veorq_u8(x3, c2));
		v = c3;
	}
	for (; i < nblocks; i++) {
		uint8x16_t ct = vld1q_u8(in + i * 16);
		vst1q_u8(out + i * 16, veorq_u8(aes_neon_dec1(rkeys, nr, ct), v));
		v = ct;
	}
	vst1q_u8(iv, v);
}

ARM_CRYPTO
static inline void aes_ni_ctr_blocks(const AES_KEY *ks, unsigned char ctr[16],
	size_t nblocks, const unsigned char *in, unsigned char *out, int is_gcm)
{
	uint8x16_t rkeys[15];
	const int nr = ks->rounds;
	aes_neon_load_all_rk(ks, rkeys);
	size_t i = 0;
	for (; i + 4 <= nblocks; i += 4) {
		uint8x16_t c0 = vld1q_u8(ctr);
		if (is_gcm) aes_ctr_inc32(ctr); else aes_ctr_inc64(ctr);
		uint8x16_t c1 = vld1q_u8(ctr);
		if (is_gcm) aes_ctr_inc32(ctr); else aes_ctr_inc64(ctr);
		uint8x16_t c2 = vld1q_u8(ctr);
		if (is_gcm) aes_ctr_inc32(ctr); else aes_ctr_inc64(ctr);
		uint8x16_t c3 = vld1q_u8(ctr);
		if (is_gcm) aes_ctr_inc32(ctr); else aes_ctr_inc64(ctr);
		aes_neon_enc4(rkeys, nr, &c0, &c1, &c2, &c3);
		vst1q_u8(out + (i + 0) * 16, veorq_u8(c0, vld1q_u8(in + (i + 0) * 16)));
		vst1q_u8(out + (i + 1) * 16, veorq_u8(c1, vld1q_u8(in + (i + 1) * 16)));
		vst1q_u8(out + (i + 2) * 16, veorq_u8(c2, vld1q_u8(in + (i + 2) * 16)));
		vst1q_u8(out + (i + 3) * 16, veorq_u8(c3, vld1q_u8(in + (i + 3) * 16)));
	}
	for (; i < nblocks; i++) {
		uint8x16_t c = aes_neon_enc1(rkeys, nr, vld1q_u8(ctr));
		if (is_gcm) aes_ctr_inc32(ctr); else aes_ctr_inc64(ctr);
		vst1q_u8(out + i * 16, veorq_u8(c, vld1q_u8(in + i * 16)));
	}
}

ARM_CRYPTO
static inline void aes_ni_xts_blocks(const AES_KEY *ks, int decrypt, unsigned char tweak[16],
	size_t nblocks, const unsigned char *in, unsigned char *out)
{
	uint8x16_t rkeys[15];
	const int nr = ks->rounds;
	aes_neon_load_all_rk(ks, rkeys);
	size_t i = 0;
	for (; i + 4 <= nblocks; i += 4) {
		uint8x16_t t0 = vld1q_u8(tweak);
		aes_xts_mul_alpha(tweak);
		uint8x16_t t1 = vld1q_u8(tweak);
		aes_xts_mul_alpha(tweak);
		uint8x16_t t2 = vld1q_u8(tweak);
		aes_xts_mul_alpha(tweak);
		uint8x16_t t3 = vld1q_u8(tweak);
		aes_xts_mul_alpha(tweak);
		uint8x16_t x0 = veorq_u8(vld1q_u8(in + (i + 0) * 16), t0);
		uint8x16_t x1 = veorq_u8(vld1q_u8(in + (i + 1) * 16), t1);
		uint8x16_t x2 = veorq_u8(vld1q_u8(in + (i + 2) * 16), t2);
		uint8x16_t x3 = veorq_u8(vld1q_u8(in + (i + 3) * 16), t3);
		if (decrypt) aes_neon_dec4(rkeys, nr, &x0, &x1, &x2, &x3);
		else aes_neon_enc4(rkeys, nr, &x0, &x1, &x2, &x3);
		vst1q_u8(out + (i + 0) * 16, veorq_u8(x0, t0));
		vst1q_u8(out + (i + 1) * 16, veorq_u8(x1, t1));
		vst1q_u8(out + (i + 2) * 16, veorq_u8(x2, t2));
		vst1q_u8(out + (i + 3) * 16, veorq_u8(x3, t3));
	}
	for (; i < nblocks; i++) {
		uint8x16_t t = vld1q_u8(tweak);
		uint8x16_t x = veorq_u8(vld1q_u8(in + i * 16), t);
		x = decrypt ? aes_neon_dec1(rkeys, nr, x) : aes_neon_enc1(rkeys, nr, x);
		vst1q_u8(out + i * 16, veorq_u8(x, t));
		aes_xts_mul_alpha(tweak);
	}
}

ARM_CRYPTO
static inline void ghash_pmull_pair(uint8x16_t a, uint8x16_t b,
	uint64_t *z0, uint64_t *z1, uint64_t *z2, uint64_t *z3)
{
	poly64_t a0 = vgetq_lane_p64(vreinterpretq_p64_u8(a), 0);
	poly64_t a1 = vgetq_lane_p64(vreinterpretq_p64_u8(a), 1);
	poly64_t b0 = vgetq_lane_p64(vreinterpretq_p64_u8(b), 0);
	poly64_t b1 = vgetq_lane_p64(vreinterpretq_p64_u8(b), 1);
	uint64x2_t lo = vreinterpretq_u64_p128(vmull_p64(a0, b0));
	uint64x2_t hi = vreinterpretq_u64_p128(vmull_p64(a1, b1));
	uint64x2_t mid = vreinterpretq_u64_p128(vmull_p64(a0, b1) ^ vmull_p64(a1, b0));
	*z0 = vgetq_lane_u64(lo, 0);
	*z1 = vgetq_lane_u64(lo, 1) ^ vgetq_lane_u64(mid, 0);
	*z2 = vgetq_lane_u64(hi, 0) ^ vgetq_lane_u64(mid, 1);
	*z3 = vgetq_lane_u64(hi, 1);
}

ARM_CRYPTO
static inline uint8x16_t ghash_pmull_reduce(uint64_t z0, uint64_t z1, uint64_t z2, uint64_t z3)
{
	// Bit i is x^i here, so x^128 folds down to x^7 + x^2 + x + 1 with shifts to the left.
	z2 ^= (z3 >> 63) ^ (z3 >> 62) ^ (z3 >> 57);
	z1 ^= z3 ^ (z3 << 1) ^ (z3 << 2) ^ (z3 << 7);
	z1 ^= (z2 >> 63) ^ (z2 >> 62) ^ (z2 >> 57);
	z0 ^= z2 ^ (z2 << 1) ^ (z2 << 2) ^ (z2 << 7);
	return vreinterpretq_u8_u64(vcombine_u64(vdup_n_u64(z0), vdup_n_u64(z1)));
}

ARM_CRYPTO
static inline void ghash_hw_mul(unsigned char x[16], const unsigned char h[16])
{
	uint8x16_t a = vrbitq_u8(vld1q_u8(x));
	uint8x16_t b = vrbitq_u8(vld1q_u8(h));
	uint64_t z0, z1, z2, z3;
	ghash_pmull_pair(a, b, &z0, &z1, &z2, &z3);
	vst1q_u8(x, vrbitq_u8(ghash_pmull_reduce(z0, z1, z2, z3)));
}

ARM_CRYPTO
static inline void ghash_hw_update_blocks(unsigned char s[16], const unsigned char h_pow[4][16],
	size_t nblocks, const unsigned char *data)
{
	uint8x16_t h1 = vrbitq_u8(vld1q_u8(h_pow[0]));
	uint8x16_t h2 = vrbitq_u8(vld1q_u8(h_pow[1]));
	uint8x16_t h3 = vrbitq_u8(vld1q_u8(h_pow[2]));
	uint8x16_t h4 = vrbitq_u8(vld1q_u8(h_pow[3]));
	uint8x16_t acc = vrbitq_u8(vld1q_u8(s));

	size_t i = 0;
	for (; i + 4 <= nblocks; i += 4) {
		uint8x16_t d0 = veorq_u8(acc, vrbitq_u8(vld1q_u8(data + (i + 0) * 16)));
		uint8x16_t d1 = vrbitq_u8(vld1q_u8(data + (i + 1) * 16));
		uint8x16_t d2 = vrbitq_u8(vld1q_u8(data + (i + 2) * 16));
		uint8x16_t d3 = vrbitq_u8(vld1q_u8(data + (i + 3) * 16));
		uint64_t a0, a1, a2, a3, b0, b1, b2, b3, c0, c1, c2, c3, e0, e1, e2, e3;
		ghash_pmull_pair(d0, h4, &a0, &a1, &a2, &a3);
		ghash_pmull_pair(d1, h3, &b0, &b1, &b2, &b3);
		ghash_pmull_pair(d2, h2, &c0, &c1, &c2, &c3);
		ghash_pmull_pair(d3, h1, &e0, &e1, &e2, &e3);
		acc = ghash_pmull_reduce(
			a0 ^ b0 ^ c0 ^ e0,
			a1 ^ b1 ^ c1 ^ e1,
			a2 ^ b2 ^ c2 ^ e2,
			a3 ^ b3 ^ c3 ^ e3);
	}
	for (; i < nblocks; i++) {
		uint8x16_t d = veorq_u8(acc, vrbitq_u8(vld1q_u8(data + i * 16)));
		uint64_t z0, z1, z2, z3;
		ghash_pmull_pair(d, h1, &z0, &z1, &z2, &z3);
		acc = ghash_pmull_reduce(z0, z1, z2, z3);
	}
	vst1q_u8(s, vrbitq_u8(acc));
}

#else

static inline int aes_hw_available(void) { return 0; }

#endif
