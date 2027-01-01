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

__attribute__((target("aes,sse4.1")))
static inline __m128i aes_ni_load_rk(const unsigned int *rk)
{
	const __m128i bswap32 = _mm_set_epi8(
		12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3);
	return _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)rk), bswap32);
}

__attribute__((target("aes,sse4.1")))
static inline void aes_ni_enc_block(const AES_KEY *ks, const unsigned char in[16], unsigned char out[16])
{
	const int nr = ks->rounds;
	const unsigned int *rk = ks->rd_key;
	__m128i x = _mm_loadu_si128((const __m128i *)in);
	x = _mm_xor_si128(x, aes_ni_load_rk(rk));
	for (int r = 1; r < nr; r++)
		x = _mm_aesenc_si128(x, aes_ni_load_rk(rk + 4 * r));
	x = _mm_aesenclast_si128(x, aes_ni_load_rk(rk + 4 * nr));
	_mm_storeu_si128((__m128i *)out, x);
}

__attribute__((target("aes,sse4.1")))
static inline void aes_ni_dec_block(const AES_KEY *ks, const unsigned char in[16], unsigned char out[16])
{
	const int nr = ks->rounds;
	const unsigned int *rk = ks->rd_key;
	__m128i x = _mm_loadu_si128((const __m128i *)in);
	x = _mm_xor_si128(x, aes_ni_load_rk(rk));
	for (int r = 1; r < nr; r++)
		x = _mm_aesdec_si128(x, aes_ni_load_rk(rk + 4 * r));
	x = _mm_aesdeclast_si128(x, aes_ni_load_rk(rk + 4 * nr));
	_mm_storeu_si128((__m128i *)out, x);
}

__attribute__((target("aes,sse4.1")))
static inline void aes_ni_cbc_encrypt(const AES_KEY *ks, unsigned char iv[16],
	size_t nblocks, const unsigned char *in, unsigned char *out)
{
	const int nr = ks->rounds;
	__m128i rkeys[15];
	for (int r = 0; r <= nr; r++)
		rkeys[r] = aes_ni_load_rk(ks->rd_key + 4 * r);

	__m128i v = _mm_loadu_si128((const __m128i *)iv);
	for (size_t i = 0; i < nblocks; i++) {
		__m128i x = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(in + i * 16)), v);
		x = _mm_xor_si128(x, rkeys[0]);
		for (int r = 1; r < nr; r++)
			x = _mm_aesenc_si128(x, rkeys[r]);
		v = _mm_aesenclast_si128(x, rkeys[nr]);
		_mm_storeu_si128((__m128i *)(out + i * 16), v);
	}
	_mm_storeu_si128((__m128i *)iv, v);
}

__attribute__((target("aes,sse4.1")))
static inline void aes_ni_cbc_decrypt(const AES_KEY *ks, unsigned char iv[16],
	size_t nblocks, const unsigned char *in, unsigned char *out)
{
	const int nr = ks->rounds;
	__m128i rkeys[15];
	for (int r = 0; r <= nr; r++)
		rkeys[r] = aes_ni_load_rk(ks->rd_key + 4 * r);

	__m128i v = _mm_loadu_si128((const __m128i *)iv);
	for (size_t i = 0; i < nblocks; i++) {
		__m128i ct = _mm_loadu_si128((const __m128i *)(in + i * 16));
		__m128i x = _mm_xor_si128(ct, rkeys[0]);
		for (int r = 1; r < nr; r++)
			x = _mm_aesdec_si128(x, rkeys[r]);
		x = _mm_aesdeclast_si128(x, rkeys[nr]);
		_mm_storeu_si128((__m128i *)(out + i * 16), _mm_xor_si128(x, v));
		v = ct;
	}
	_mm_storeu_si128((__m128i *)iv, v);
}

// Reflected GHASH multiply in GF(2^128) using PCLMULQDQ (NIST SP 800-38D).
__attribute__((target("pclmul,sse4.1")))
static inline void ghash_hw_mul(unsigned char x[16], const unsigned char h[16])
{
	const __m128i bswap = _mm_set_epi8(
		0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
	__m128i a = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)x), bswap);
	__m128i b = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)h), bswap);

	__m128i tmp3 = _mm_clmulepi64_si128(a, b, 0x00);
	__m128i tmp4 = _mm_clmulepi64_si128(a, b, 0x10);
	__m128i tmp5 = _mm_clmulepi64_si128(a, b, 0x01);
	__m128i tmp6 = _mm_clmulepi64_si128(a, b, 0x11);

	tmp4 = _mm_xor_si128(tmp4, tmp5);
	tmp5 = _mm_slli_si128(tmp4, 8);
	tmp4 = _mm_srli_si128(tmp4, 8);
	tmp3 = _mm_xor_si128(tmp3, tmp5);
	tmp6 = _mm_xor_si128(tmp6, tmp4);

	// Shift left by 1 bit for reflected representation.
	__m128i tmp7 = _mm_srli_epi32(tmp3, 31);
	__m128i tmp8 = _mm_srli_epi32(tmp6, 31);
	tmp3 = _mm_slli_epi32(tmp3, 1);
	tmp6 = _mm_slli_epi32(tmp6, 1);
	__m128i tmp9 = _mm_srli_si128(tmp7, 12);
	tmp8 = _mm_slli_si128(tmp8, 4);
	tmp7 = _mm_slli_si128(tmp7, 4);
	tmp3 = _mm_or_si128(tmp3, tmp7);
	tmp6 = _mm_or_si128(tmp6, tmp8);
	tmp6 = _mm_or_si128(tmp6, tmp9);

	// Polynomial reduction mod x^128 + x^7 + x^2 + x + 1.
	tmp7 = _mm_slli_epi32(tmp3, 31);
	tmp8 = _mm_slli_epi32(tmp3, 30);
	tmp9 = _mm_slli_epi32(tmp3, 25);
	tmp7 = _mm_xor_si128(tmp7, tmp8);
	tmp7 = _mm_xor_si128(tmp7, tmp9);
	tmp8 = _mm_srli_si128(tmp7, 4);
	tmp7 = _mm_slli_si128(tmp7, 12);
	tmp3 = _mm_xor_si128(tmp3, tmp7);

	__m128i tmp2 = _mm_srli_epi32(tmp3, 1);
	tmp4 = _mm_srli_epi32(tmp3, 2);
	tmp5 = _mm_srli_epi32(tmp3, 7);
	tmp2 = _mm_xor_si128(tmp2, tmp4);
	tmp2 = _mm_xor_si128(tmp2, tmp5);
	tmp2 = _mm_xor_si128(tmp2, tmp8);
	tmp3 = _mm_xor_si128(tmp3, tmp2);
	tmp6 = _mm_xor_si128(tmp6, tmp3);

	_mm_storeu_si128((__m128i *)x, _mm_shuffle_epi8(tmp6, bswap));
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

ARM_CRYPTO
static inline uint8x16_t aes_neon_load_rk(const unsigned int *rk)
{
	return vrev32q_u8(vld1q_u8((const unsigned char *)rk));
}

ARM_CRYPTO
static inline void aes_ni_enc_block(const AES_KEY *ks, const unsigned char in[16], unsigned char out[16])
{
	const int nr = ks->rounds;
	const unsigned int *rk = ks->rd_key;
	uint8x16_t x = vld1q_u8(in);
	for (int r = 0; r < nr - 1; r++)
		x = vaesmcq_u8(vaeseq_u8(x, aes_neon_load_rk(rk + 4 * r)));
	x = vaeseq_u8(x, aes_neon_load_rk(rk + 4 * (nr - 1)));
	x = veorq_u8(x, aes_neon_load_rk(rk + 4 * nr));
	vst1q_u8(out, x);
}

ARM_CRYPTO
static inline void aes_ni_dec_block(const AES_KEY *ks, const unsigned char in[16], unsigned char out[16])
{
	const int nr = ks->rounds;
	const unsigned int *rk = ks->rd_key;
	uint8x16_t x = vld1q_u8(in);
	for (int r = 0; r < nr - 1; r++)
		x = vaesimcq_u8(vaesdq_u8(x, aes_neon_load_rk(rk + 4 * r)));
	x = vaesdq_u8(x, aes_neon_load_rk(rk + 4 * (nr - 1)));
	x = veorq_u8(x, aes_neon_load_rk(rk + 4 * nr));
	vst1q_u8(out, x);
}

ARM_CRYPTO
static inline void aes_ni_cbc_encrypt(const AES_KEY *ks, unsigned char iv[16],
	size_t nblocks, const unsigned char *in, unsigned char *out)
{
	uint8x16_t v = vld1q_u8(iv);
	for (size_t i = 0; i < nblocks; i++) {
		unsigned char tmp[16];
		vst1q_u8(tmp, veorq_u8(vld1q_u8(in + i * 16), v));
		aes_ni_enc_block(ks, tmp, out + i * 16);
		v = vld1q_u8(out + i * 16);
	}
	vst1q_u8(iv, v);
}

ARM_CRYPTO
static inline void aes_ni_cbc_decrypt(const AES_KEY *ks, unsigned char iv[16],
	size_t nblocks, const unsigned char *in, unsigned char *out)
{
	uint8x16_t v = vld1q_u8(iv);
	for (size_t i = 0; i < nblocks; i++) {
		uint8x16_t ct = vld1q_u8(in + i * 16);
		unsigned char tmp[16];
		aes_ni_dec_block(ks, in + i * 16, tmp);
		vst1q_u8(out + i * 16, veorq_u8(vld1q_u8(tmp), v));
		v = ct;
	}
	vst1q_u8(iv, v);
}

ARM_CRYPTO
static inline void ghash_hw_mul(unsigned char x[16], const unsigned char h[16])
{
	// Bit-reflect bytes into little-endian polynomial form, multiply with PMULL, reduce.
	uint8x16_t a = vrbitq_u8(vld1q_u8(x));
	uint8x16_t b = vrbitq_u8(vld1q_u8(h));

	poly64_t a0 = vgetq_lane_p64(vreinterpretq_p64_u8(a), 0);
	poly64_t a1 = vgetq_lane_p64(vreinterpretq_p64_u8(a), 1);
	poly64_t b0 = vgetq_lane_p64(vreinterpretq_p64_u8(b), 0);
	poly64_t b1 = vgetq_lane_p64(vreinterpretq_p64_u8(b), 1);

	poly128_t p00 = vmull_p64(a0, b0);
	poly128_t p11 = vmull_p64(a1, b1);
	poly128_t p01 = vmull_p64(a0, b1);
	poly128_t p10 = vmull_p64(a1, b0);
	poly128_t pm = p01 ^ p10;

	uint64x2_t lo = vreinterpretq_u64_p128(p00);
	uint64x2_t hi = vreinterpretq_u64_p128(p11);
	uint64x2_t mid = vreinterpretq_u64_p128(pm);

	uint64_t z0 = vgetq_lane_u64(lo, 0);
	uint64_t z1 = vgetq_lane_u64(lo, 1) ^ vgetq_lane_u64(mid, 0);
	uint64_t z2 = vgetq_lane_u64(hi, 0) ^ vgetq_lane_u64(mid, 1);
	uint64_t z3 = vgetq_lane_u64(hi, 1);

	// Bit i is x^i here, so x^128 folds down to x^7 + x^2 + x + 1 with shifts to the left.
	z2 ^= (z3 >> 63) ^ (z3 >> 62) ^ (z3 >> 57);
	z1 ^= z3 ^ (z3 << 1) ^ (z3 << 2) ^ (z3 << 7);
	z1 ^= (z2 >> 63) ^ (z2 >> 62) ^ (z2 >> 57);
	z0 ^= z2 ^ (z2 << 1) ^ (z2 << 2) ^ (z2 << 7);

	uint64x2_t res = vcombine_u64(vdup_n_u64(z0), vdup_n_u64(z1));
	vst1q_u8(x, vrbitq_u8(vreinterpretq_u8_u64(res)));
}

#else

static inline int aes_hw_available(void) { return 0; }

#endif
