/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/*
 * Minimal stub for OpenSSL's ASN.1 header so crypto/ec compiles
 * without pulling in OpenSSL's ASN.1 or X.509 subsystems.
 */
#include <stddef.h>
#include <openssl/types.h>
#include <openssl/bio.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ASN1_ITEM_st ASN1_ITEM;
typedef struct X509_algor_st X509_ALGOR;
typedef int ASN1_BOOLEAN;

#define DECLARE_ASN1_ITEM(name) \
	const ASN1_ITEM *name##_it(void);

#define DECLARE_ASN1_ALLOC_FUNCTIONS(type) \
	type *type##_new(void); \
	void type##_free(type *a);

#define DECLARE_ASN1_ALLOC_FUNCTIONS_name(type, name) \
	type *name##_new(void); \
	void name##_free(type *a);

#define DECLARE_ASN1_DUP_FUNCTION(type) \
	type *type##_dup(const type *x);

#define DECLARE_ASN1_DUP_FUNCTION_name(type, name) \
	type *name##_dup(const type *x);

#define DECLARE_ASN1_DUP_FUNCTION_name_attr(attr, type, name) \
	attr type *name##_dup(const type *x);

#define DECLARE_ASN1_FUNCTIONS(type) \
	type *type##_new(void); \
	void type##_free(type *a); \
	type *d2i_##type(type **a, const unsigned char **in, long len); \
	int i2d_##type(const type *a, unsigned char **out);

#define DECLARE_ASN1_ENCODE_FUNCTIONS_name(type, name) \
	type *d2i_##name(type **a, const unsigned char **in, long len); \
	int i2d_##name(const type *a, unsigned char **out);

#define DECLARE_ASN1_ENCODE_FUNCTIONS_name_attr(attr, type, name) \
	attr type *d2i_##name(type **a, const unsigned char **in, long len); \
	attr int i2d_##name(const type *a, unsigned char **out);

#define DECLARE_ASN1_ENCODE_FUNCTIONS_only(type, name) \
	type *d2i_##name(type **a, const unsigned char **in, long len); \
	int i2d_##name(const type *a, unsigned char **out);

#define DECLARE_ASN1_ENCODE_FUNCTIONS_only_attr(attr, type, name) \
	attr type *d2i_##name(type **a, const unsigned char **in, long len); \
	attr int i2d_##name(const type *a, unsigned char **out);

#define DECLARE_ASN1_FUNCTIONS_const(type) DECLARE_ASN1_FUNCTIONS(type)

#define V_ASN1_INTEGER 2
#define V_ASN1_OCTET_STRING 4
#define V_ASN1_OBJECT 6

typedef struct asn1_object_st ASN1_OBJECT;
typedef struct asn1_string_st ASN1_STRING;
typedef struct asn1_string_st ASN1_OCTET_STRING;
typedef struct asn1_string_st ASN1_INTEGER;
typedef struct asn1_string_st ASN1_BIT_STRING;

void ASN1_OBJECT_free(ASN1_OBJECT *object);

struct asn1_string_st {
	int length;
	int type;
	unsigned char *data;
	long flags;
};

#define OPENSSL_EC_EXPLICIT_CURVE 0x000
#define OPENSSL_EC_NAMED_CURVE    0x001

#define i2d_EC_PUBKEY(a, b) (-1)
#define d2i_EC_PUBKEY(a, b, c) NULL

#define OPENSSL_EC_OID_NEEDED 0

/* Used by include/openssl/objects.h */
#define ASN1_OBJECT_FLAG_DYNAMIC         0x01
#define ASN1_OBJECT_FLAG_CRITICAL        0x02
#define ASN1_OBJECT_FLAG_DYNAMIC_STRINGS 0x04
#define ASN1_OBJECT_FLAG_DYNAMIC_DATA    0x08

#ifdef __cplusplus
}
#endif
