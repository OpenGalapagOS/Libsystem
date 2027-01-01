// SPDX-License-Identifier: Apache-2.0
// Pure RFC 8439 implementation of ChaCha20, Poly1305, and AEAD_CHACHA20_POLY1305.
// Uses constant-time radix-2^26 Poly1305 arithmetic with no secret-dependent branches.
#include <corecrypto/cc.h>
#include <corecrypto/ccchacha20poly1305.h>
#include <stdint.h>
#include <string.h>

static uint32_t load_le32(const unsigned char *p)
{
	return ((uint32_t)p[0]) |
	       ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) |
	       ((uint32_t)p[3] << 24);
}

static void store_le32(unsigned char *p, uint32_t v)
{
	p[0] = (unsigned char)(v & 0xff);
	p[1] = (unsigned char)((v >> 8) & 0xff);
	p[2] = (unsigned char)((v >> 16) & 0xff);
	p[3] = (unsigned char)((v >> 24) & 0xff);
}

static void store_le64(unsigned char *p, uint64_t v)
{
	store_le32(p, (uint32_t)(v & 0xffffffffu));
	store_le32(p + 4, (uint32_t)(v >> 32));
}

static uint32_t rotl32(uint32_t x, unsigned int n)
{
	return (x << n) | (x >> (32u - n));
}

static void chacha20_quarter_round(uint32_t s[16], int a, int b, int c, int d)
{
	s[a] += s[b]; s[d] ^= s[a]; s[d] = rotl32(s[d], 16);
	s[c] += s[d]; s[b] ^= s[c]; s[b] = rotl32(s[b], 12);
	s[a] += s[b]; s[d] ^= s[a]; s[d] = rotl32(s[d], 8);
	s[c] += s[d]; s[b] ^= s[c]; s[b] = rotl32(s[b], 7);
}

static void chacha20_block(const unsigned char key[32], const unsigned char nonce[12],
	uint32_t counter, unsigned char out[64])
{
	static const uint32_t constants[4] = {
		0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u
	};
	uint32_t state[16];
	uint32_t work[16];

	state[0] = constants[0];
	state[1] = constants[1];
	state[2] = constants[2];
	state[3] = constants[3];
	for (int i = 0; i < 8; i++)
		state[4 + i] = load_le32(key + i * 4);
	state[12] = counter;
	state[13] = load_le32(nonce);
	state[14] = load_le32(nonce + 4);
	state[15] = load_le32(nonce + 8);

	memcpy(work, state, sizeof(state));
	for (int i = 0; i < 10; i++) {
		chacha20_quarter_round(work, 0, 4, 8, 12);
		chacha20_quarter_round(work, 1, 5, 9, 13);
		chacha20_quarter_round(work, 2, 6, 10, 14);
		chacha20_quarter_round(work, 3, 7, 11, 15);
		chacha20_quarter_round(work, 0, 5, 10, 15);
		chacha20_quarter_round(work, 1, 6, 11, 12);
		chacha20_quarter_round(work, 2, 7, 8, 13);
		chacha20_quarter_round(work, 3, 4, 9, 14);
	}
	for (int i = 0; i < 16; i++)
		store_le32(out + i * 4, work[i] + state[i]);

	cc_clear(sizeof(state), state);
	cc_clear(sizeof(work), work);
}

int ccchacha20(const void *key, const void *nonce, uint32_t counter,
	size_t nbytes, const void *in, void *out)
{
	if (!key || !nonce || (nbytes > 0 && (!in || !out)))
		return CCERR_PARAMETER;

	const unsigned char *src = (const unsigned char *)in;
	unsigned char *dst = (unsigned char *)out;
	unsigned char block[64];

	while (nbytes > 0) {
		chacha20_block((const unsigned char *)key, (const unsigned char *)nonce, counter, block);
		size_t take = nbytes < 64 ? nbytes : 64;
		for (size_t i = 0; i < take; i++)
			dst[i] = (unsigned char)(src[i] ^ block[i]);
		src += take;
		dst += take;
		nbytes -= take;
		counter++;
	}
	cc_clear(sizeof(block), block);
	return CCERR_OK;
}

// Constant-time Poly1305 (radix 2^26, 5 limbs, public domain donna/ref10 structure).
struct poly1305_state {
	uint32_t r[5];
	uint32_t h[5];
	uint32_t pad[4];
	unsigned char buf[16];
	size_t leftover;
};

static void poly1305_init(struct poly1305_state *st, const unsigned char key[32])
{
	st->r[0] = (load_le32(key + 0)) & 0x3ffffffu;
	st->r[1] = (load_le32(key + 3) >> 2) & 0x3ffff03u;
	st->r[2] = (load_le32(key + 6) >> 4) & 0x3ffc0ffu;
	st->r[3] = (load_le32(key + 9) >> 6) & 0x3f03fffu;
	st->r[4] = (load_le32(key + 12) >> 8) & 0x00fffffu;

	for (int i = 0; i < 5; i++)
		st->h[i] = 0;
	for (int i = 0; i < 4; i++)
		st->pad[i] = load_le32(key + 16 + i * 4);
	st->leftover = 0;
}

static void poly1305_block(struct poly1305_state *st, const unsigned char m[16], uint32_t hibit)
{
	uint32_t r0 = st->r[0], r1 = st->r[1], r2 = st->r[2], r3 = st->r[3], r4 = st->r[4];
	uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;

	uint32_t h0 = st->h[0] + ((load_le32(m + 0)) & 0x3ffffffu);
	uint32_t h1 = st->h[1] + ((load_le32(m + 3) >> 2) & 0x3ffffffu);
	uint32_t h2 = st->h[2] + ((load_le32(m + 6) >> 4) & 0x3ffffffu);
	uint32_t h3 = st->h[3] + ((load_le32(m + 9) >> 6) & 0x3ffffffu);
	uint32_t h4 = st->h[4] + ((load_le32(m + 12) >> 8) | hibit);

	uint64_t d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 + (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
	uint64_t d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 + (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
	uint64_t d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 + (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
	uint64_t d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 + (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
	uint64_t d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 + (uint64_t)h3 * r1 + (uint64_t)h4 * r0;

	uint32_t c;
	c = (uint32_t)(d0 >> 26); st->h[0] = (uint32_t)d0 & 0x3ffffffu; d1 += c;
	c = (uint32_t)(d1 >> 26); st->h[1] = (uint32_t)d1 & 0x3ffffffu; d2 += c;
	c = (uint32_t)(d2 >> 26); st->h[2] = (uint32_t)d2 & 0x3ffffffu; d3 += c;
	c = (uint32_t)(d3 >> 26); st->h[3] = (uint32_t)d3 & 0x3ffffffu; d4 += c;
	c = (uint32_t)(d4 >> 26); st->h[4] = (uint32_t)d4 & 0x3ffffffu; st->h[0] += c * 5;
	c = st->h[0] >> 26; st->h[0] &= 0x3ffffffu; st->h[1] += c;
}

static void poly1305_update(struct poly1305_state *st, const unsigned char *m, size_t bytes)
{
	if (st->leftover > 0) {
		size_t want = 16 - st->leftover;
		if (want > bytes)
			want = bytes;
		memcpy(st->buf + st->leftover, m, want);
		st->leftover += want;
		m += want;
		bytes -= want;
		if (st->leftover == 16) {
			poly1305_block(st, st->buf, 1u << 24);
			st->leftover = 0;
		}
	}
	while (bytes >= 16) {
		poly1305_block(st, m, 1u << 24);
		m += 16;
		bytes -= 16;
	}
	if (bytes > 0) {
		memcpy(st->buf, m, bytes);
		st->leftover = bytes;
	}
}

static void poly1305_pad16(struct poly1305_state *st, size_t len)
{
	size_t rem = len & 15u;
	if (rem != 0) {
		static const unsigned char zeros[16] = {0};
		poly1305_update(st, zeros, 16 - rem);
	}
}

static void poly1305_finish(struct poly1305_state *st, unsigned char mac[16])
{
	if (st->leftover > 0) {
		size_t i = st->leftover;
		st->buf[i++] = 1;
		while (i < 16)
			st->buf[i++] = 0;
		poly1305_block(st, st->buf, 0);
	}

	uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];
	uint32_t c;
	c = h1 >> 26; h1 &= 0x3ffffffu; h2 += c;
	c = h2 >> 26; h2 &= 0x3ffffffu; h3 += c;
	c = h3 >> 26; h3 &= 0x3ffffffu; h4 += c;
	c = h4 >> 26; h4 &= 0x3ffffffu; h0 += c * 5;
	c = h0 >> 26; h0 &= 0x3ffffffu; h1 += c;

	// Compute h + 5 - 2^130 without branching.
	uint32_t g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffffu;
	uint32_t g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffffu;
	uint32_t g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffffu;
	uint32_t g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffffu;
	uint32_t g4 = h4 + c - (1u << 26);

	uint32_t mask = (g4 >> 31) - 1u; // all 1s if h >= p, else 0
	g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
	mask = ~mask;
	h0 = (h0 & mask) | g0;
	h1 = (h1 & mask) | g1;
	h2 = (h2 & mask) | g2;
	h3 = (h3 & mask) | g3;
	h4 = (h4 & mask) | g4;

	h0 = ((h0) | (h1 << 26)) & 0xffffffffu;
	h1 = ((h1 >> 6) | (h2 << 20)) & 0xffffffffu;
	h2 = ((h2 >> 12) | (h3 << 14)) & 0xffffffffu;
	h3 = ((h3 >> 18) | (h4 << 8)) & 0xffffffffu;

	uint64_t f;
	f = (uint64_t)h0 + st->pad[0]; h0 = (uint32_t)f;
	f = (uint64_t)h1 + st->pad[1] + (f >> 32); h1 = (uint32_t)f;
	f = (uint64_t)h2 + st->pad[2] + (f >> 32); h2 = (uint32_t)f;
	f = (uint64_t)h3 + st->pad[3] + (f >> 32); h3 = (uint32_t)f;

	store_le32(mac + 0, h0);
	store_le32(mac + 4, h1);
	store_le32(mac + 8, h2);
	store_le32(mac + 12, h3);

	cc_clear(sizeof(*st), st);
}

static void compute_aead_tag(const unsigned char key[32], const unsigned char nonce[12],
	size_t aad_len, const unsigned char *aad,
	size_t ct_len, const unsigned char *ct,
	unsigned char tag[16])
{
	unsigned char poly_key_block[64];
	chacha20_block(key, nonce, 0, poly_key_block);

	struct poly1305_state st;
	poly1305_init(&st, poly_key_block);
	cc_clear(sizeof(poly_key_block), poly_key_block);

	if (aad_len > 0)
		poly1305_update(&st, aad, aad_len);
	poly1305_pad16(&st, aad_len);

	if (ct_len > 0)
		poly1305_update(&st, ct, ct_len);
	poly1305_pad16(&st, ct_len);

	unsigned char lens[16];
	store_le64(lens, (uint64_t)aad_len);
	store_le64(lens + 8, (uint64_t)ct_len);
	poly1305_update(&st, lens, 16);
	poly1305_finish(&st, tag);
}

static int ct_equal16(const unsigned char a[16], const unsigned char b[16])
{
	unsigned char diff = 0;
	for (int i = 0; i < 16; i++)
		diff |= (unsigned char)(a[i] ^ b[i]);
	return diff == 0;
}

const struct ccchacha20poly1305_info *ccchacha20poly1305_info(void)
{
	static const struct ccchacha20poly1305_info info = { .size = 256 };
	return &info;
}

int ccchacha20poly1305_encrypt_oneshot(const struct ccchacha20poly1305_info *info,
	const void *key, const void *nonce,
	size_t aad_nbytes, const void *aad,
	size_t ptext_nbytes, const void *ptext,
	void *ctext, void *tag)
{
	(void)info;
	if (!key || !nonce || !tag)
		return CCERR_PARAMETER;
	if ((aad_nbytes > 0 && !aad) || (ptext_nbytes > 0 && (!ptext || !ctext)))
		return CCERR_PARAMETER;

	int rc = ccchacha20(key, nonce, 1, ptext_nbytes, ptext, ctext);
	if (rc != CCERR_OK)
		return rc;
	compute_aead_tag((const unsigned char *)key, (const unsigned char *)nonce,
		aad_nbytes, (const unsigned char *)aad,
		ptext_nbytes, (const unsigned char *)ctext,
		(unsigned char *)tag);
	return CCERR_OK;
}

int ccchacha20poly1305_decrypt_oneshot(const struct ccchacha20poly1305_info *info,
	const void *key, const void *nonce,
	size_t aad_nbytes, const void *aad,
	size_t ctext_nbytes, const void *ctext,
	void *ptext, const void *tag)
{
	(void)info;
	if (!key || !nonce || !tag)
		return CCERR_PARAMETER;
	if ((aad_nbytes > 0 && !aad) || (ctext_nbytes > 0 && (!ctext || !ptext)))
		return CCERR_PARAMETER;

	unsigned char computed[16];
	compute_aead_tag((const unsigned char *)key, (const unsigned char *)nonce,
		aad_nbytes, (const unsigned char *)aad,
		ctext_nbytes, (const unsigned char *)ctext,
		computed);

	int ok = ct_equal16(computed, (const unsigned char *)tag);
	cc_clear(sizeof(computed), computed);
	if (!ok) {
		if (ctext_nbytes > 0)
			cc_clear(ctext_nbytes, ptext);
		return CCMODE_INTEGRITY_FAILURE;
	}
	return ccchacha20(key, nonce, 1, ctext_nbytes, ctext, ptext);
}
