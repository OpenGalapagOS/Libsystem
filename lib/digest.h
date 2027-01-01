// SPDX-License-Identifier: Apache-2.0
// What digest.c, digest_old.c and digest_sha3.c share: how a digest of OpenSSL's is held in the
// pieces a ccdigest_ctx is made of (ccdigest.h), and what callers do not see. OpenSSL's functions
// fail for a digest of an unknown size alone, so what they return says nothing here.
//
// OpenSSL holds these digests as the hash state, how many bits have been taken in, the data not
// yet taken in, and how many bytes of it are held, in that order, and SHA-2 keeps its output size
// after those. The pieces are the same things in another order, so making OpenSSL's context from
// them and taking it back is copying each piece to its place.
#pragma once
#include <corecrypto/ccdigest.h>
#include <string.h>

#define DIGEST_PACK(name, context, state_size, block, nbits_size, md_len) \
	_Static_assert(sizeof(context) <= 512, #name " does not fit where a context is made"); \
	_Static_assert(_Alignof(context) <= _Alignof(struct ccdigest_ctx), \
		"a caller's state is not aligned for " #name); \
	static void name##_pack(const struct ccdigest_info *info, void *made, const void *state) \
	{ \
		unsigned char *context_bytes = made; \
		memset(made, 0, sizeof(context)); \
		memcpy(context_bytes, ccdigest_state_u8(info, state), state_size); \
		memcpy(context_bytes + state_size, &ccdigest_nbits(info, state), sizeof(uint64_t)); \
		memcpy(context_bytes + state_size + nbits_size, ccdigest_data(info, state), block); \
		memcpy(context_bytes + state_size + nbits_size + block, \
			&ccdigest_num(info, state), sizeof(uint32_t)); \
		if (md_len) { \
			unsigned int size = info->output_size; \
			memcpy(context_bytes + state_size + nbits_size + block + sizeof(uint32_t), \
				&size, sizeof(size)); \
		} \
	} \
	static void name##_unpack(const struct ccdigest_info *info, void *state, const void *made) \
	{ \
		const unsigned char *context_bytes = made; \
		memset(state, 0, ccdigest_di_size(info)); \
		memcpy(ccdigest_state_u8(info, state), context_bytes, state_size); \
		memcpy(ccdigest_data(info, state), context_bytes + state_size + nbits_size, block); \
		memcpy(&ccdigest_nbits(info, state), context_bytes + state_size, sizeof(uint64_t)); \
		memcpy(&ccdigest_num(info, state), \
			context_bytes + state_size + nbits_size + block, sizeof(uint32_t)); \
	}

#define DIGEST_RUN(name, openssl) \
	static int name##_init(const struct ccdigest_info *info, void *context) \
	{ \
		(void)info; \
		return openssl##_Init(context); \
	} \
	static int name##_update(void *context, const void *data, size_t size) \
	{ \
		return openssl##_Update(context, data, size); \
	} \
	static int name##_final(const struct ccdigest_info *info, unsigned char *digest, \
		void *context) \
	{ \
		(void)info; \
		return openssl##_Final(digest, context); \
	}

#define DIGEST_INFO(name, context, output, state_size, block, oid, initial, compress) \
	{ output, state_size, block, sizeof(oid), oid, initial, compress, sizeof(context), \
		name##_pack, name##_unpack, name##_init, name##_update, name##_final }

#define DIGEST(name, openssl, context, output, state_size, block, nbits_size, md_len, oid, \
		initial, compress) \
	DIGEST_PACK(name, context, state_size, block, nbits_size, md_len) \
	DIGEST_RUN(name, openssl) \
	const struct ccdigest_info *name##_di(void) \
	{ \
		static const struct ccdigest_info it = \
			DIGEST_INFO(name, context, output, state_size, block, oid, initial, compress); \
		return &it; \
	}

/* For a digest OpenSSL does not hold as above: its pack and unpack are written where it is. */
#define DIGEST_CUSTOM(name, openssl, context, output, state_size, block, oid, initial, \
		compress) \
	DIGEST_RUN(name, openssl) \
	const struct ccdigest_info *name##_di(void) \
	{ \
		static const struct ccdigest_info it = \
			DIGEST_INFO(name, context, output, state_size, block, oid, initial, compress); \
		return &it; \
	}
#define DIGEST_OBJECT_CUSTOM(name, openssl, context, output, state_size, block, oid, initial, \
		compress) \
	DIGEST_RUN(name, openssl) \
	const struct ccdigest_info name##_di = \
		DIGEST_INFO(name, context, output, state_size, block, oid, initial, compress);

/* For those CommonCrypto takes the address of instead of calling (ccmd2.h, ccmd4.h, ccripemd.h). */
#define DIGEST_OBJECT(name, openssl, context, output, state_size, block, nbits_size, md_len, \
		oid, initial, compress) \
	DIGEST_PACK(name, context, state_size, block, nbits_size, md_len) \
	DIGEST_RUN(name, openssl) \
	const struct ccdigest_info name##_di = \
		DIGEST_INFO(name, context, output, state_size, block, oid, initial, compress);
