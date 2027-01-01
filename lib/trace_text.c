// SPDX-License-Identifier: Apache-2.0
// A message of os_log(3) as a text.
//
// The bytes are as clang writes them (clang/AST/OSLog.h): one that says something of all, the count of
// the values, and for each value one with its kind and who may see it, one with its size, and the value.
// A precision or a width that is a value comes before the one it is for.
#include "trace_text.h"
#include <arpa/inet.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <uuid/uuid.h>
#include <wchar.h>

enum kind { SCALAR, COUNT, STRING, POINTER, OBJECT, WIDE_STRING, ERROR, MASK };
#define IS_PRIVATE 1
#define IS_PUBLIC 2
#define IS_SENSITIVE 4

#define MOST_TEXT 32768

struct value {
	enum kind kind;
	uint8_t who, size;
	const uint8_t *bytes;
};

struct values {
	const uint8_t *at, *end;
	int left;
};

// A place of the format, from its '%' to its letter.
struct place {
	char shape[40];       // what printf gets, without a size and the letter
	char about[80];       // what was between the braces
	bool has_width, has_precision; // as values
	int short_by;         // the count of h
	bool is_long;
	char letter;
	const char *after;
};

static bool next(struct values *all, struct value *value)
{
	if (all->left == 0 || all->end - all->at < 2 || all->end - all->at - 2 < all->at[1]) {
		return false;
	}
	*value = (struct value){.kind = all->at[0] >> 4, .who = all->at[0] & 15, .size = all->at[1],
		.bytes = all->at + 2};
	all->at += 2 + value->size;
	all->left--;
	return true;
}

static uint64_t number(struct value value, int size, bool is_signed)
{
	uint64_t whole = 0;

	size = size < value.size ? size : value.size;
	size = size < 8 ? size : 8;
	if (size == 0) {
		return 0;
	}
	memcpy(&whole, value.bytes, (size_t)size);
	int unused = 64 - size * 8;
	return is_signed ? (uint64_t)((int64_t)(whole << unused) >> unused) : whole;
}

static struct place read_place(const char *from)
{
	struct place place = {.shape = "%"};
	size_t length = 1;

	from++;
	if (*from == '{') {
		size_t count = strcspn(++from, "}");
		snprintf(place.about, sizeof(place.about), "%.*s", (int)count, from);
		from += count + (from[count] == '}');
	}
	for (bool is_precision = false; *from != 0 && strchr("-+ #0'123456789.*hlqjztL", *from) != NULL; from++) {
		if (*from == '.') {
			is_precision = true;
		}
		if (*from == '*') {
			*(is_precision ? &place.has_precision : &place.has_width) = true;
		} else if (*from == 'h') {
			place.short_by++;
		} else if (*from == 'l') {
			place.is_long = true;
		}
		if (strchr("hlqjztL", *from) == NULL && length < sizeof(place.shape) - 4) {
			place.shape[length++] = *from;
			place.shape[length] = 0;
		}
	}
	place.letter = *from;
	place.after = *from != 0 ? from + 1 : from;
	return place;
}

static bool is_about(const struct place *place, const char *what)
{
	size_t length = strlen(what);

	for (const char *at = place->about; *at != 0;) {
		at += strspn(at, ", ");
		size_t its = strcspn(at, ", ");
		if (its == length && strncmp(at, what, length) == 0) {
			return true;
		}
		at += its;
	}
	return false;
}

// printf with the values of '*' that the place has.
#define PUT(to, place, sizes, width, precision, value) do { \
	char shape[sizeof((place)->shape) + 4]; \
	snprintf(shape, sizeof(shape), "%s%s%c", (place)->shape, sizes, (place)->letter); \
	if ((place)->has_width && (place)->has_precision) { \
		fprintf(to, shape, width, precision, value); \
	} else if ((place)->has_width || (place)->has_precision) { \
		fprintf(to, shape, (place)->has_width ? width : precision, value); \
	} else { \
		fprintf(to, shape, value); \
	} \
} while (0)

static void put_error(FILE *to, int error)
{
	char text[256];

	strerror_r(error, text, sizeof(text));
	fputs(text, to);
}

// Whether the value has a form of its own, by what the format says it is about.
static bool put_known(FILE *to, const struct place *place, struct value value)
{
	uint64_t its = number(value, 8, true);

	if (is_about(place, "errno") || is_about(place, "darwin.errno")) {
		fprintf(to, "[%d: ", (int)its);
		put_error(to, (int)its);
		putc(']', to);
	} else if (is_about(place, "bool")) {
		fputs(its ? "true" : "false", to);
	} else if (is_about(place, "BOOL")) {
		fputs(its ? "YES" : "NO", to);
	} else if (is_about(place, "time_t") || is_about(place, "darwin.time_t")) {
		time_t when = (time_t)its;
		struct tm parts = {};
		char text[40];
		localtime_r(&when, &parts);
		strftime(text, sizeof(text), "%Y-%m-%d %H:%M:%S%z", &parts);
		fputs(text, to);
	} else if (is_about(place, "network:in_addr")) {
		char text[INET_ADDRSTRLEN];
		in_addr_t address = (in_addr_t)its;
		fputs(inet_ntop(AF_INET, &address, text, sizeof(text)) ?: "?", to);
	} else {
		return false;
	}
	return true;
}

// A letter as UTF-8, whatever the program's locale is.
static void put_letter(FILE *to, uint32_t letter)
{
	if (letter < 0x80) {
		putc((int)letter, to);
		return;
	}
	int more = letter < 0x800 ? 1 : letter < 0x10000 ? 2 : 3;
	putc((int)((0xff00 >> (more + 1) & 0xff) | (letter >> 6 * more & (0x3fu >> more))), to);
	while (more-- > 0) {
		putc((int)(0x80 | (letter >> 6 * more & 0x3f)), to);
	}
}

static void put_wide(FILE *to, const wchar_t *text, int count)
{
	text = text != NULL ? text : L"(null)";
	for (int at = 0; at < count && text[at] != 0; at++) {
		put_letter(to, (uint32_t)text[at]);
	}
}

static void put_scalar(FILE *to, const struct place *place, struct value value, int width, int precision)
{
	int size = place->short_by == 0 ? 8 : place->short_by == 1 ? 2 : 1;

	if (put_known(to, place, value)) {
		return;
	}
	switch (place->letter) {
	case 'd': case 'i': case 'D':
		PUT(to, place, "ll", width, precision, (long long)number(value, size, true));
		break;
	case 'u': case 'x': case 'X': case 'o': case 'U': case 'O':
		PUT(to, place, "ll", width, precision, (unsigned long long)number(value, size, false));
		break;
	case 'c':
		if (place->is_long) {
			put_letter(to, (uint32_t)number(value, 4, false));
			break;
		}
		PUT(to, place, "", width, precision, (int)number(value, 1, false));
		break;
	case 'C':
		put_letter(to, (uint32_t)number(value, 4, false));
		break;
	case 'p':
		PUT(to, place, "", width, precision, (void *)number(value, 8, false));
		break;
	case 'a': case 'A': case 'e': case 'E': case 'f': case 'F': case 'g': case 'G':
		if (value.size == sizeof(double)) {
			double real;
			memcpy(&real, value.bytes, sizeof(real));
			PUT(to, place, "", width, precision, real);
		} else if (value.size == sizeof(long double)) {
			long double real;
			memcpy(&real, value.bytes, sizeof(real));
			PUT(to, place, "L", width, precision, real);
		}
		break;
	default:
		fprintf(to, "0x%llx", number(value, 8, false));
	}
}

static void put_bytes(FILE *to, const struct place *place, const uint8_t *bytes, int count)
{
	if (bytes == NULL) {
		fputs("(null)", to);
	} else if (is_about(place, "uuid_t") && count == sizeof(uuid_t)) {
		uuid_string_t text;
		uuid_unparse_upper(bytes, text);
		fputs(text, to);
	} else if (is_about(place, "network:in6_addr") && count == sizeof(struct in6_addr)) {
		char text[INET6_ADDRSTRLEN];
		fputs(inet_ntop(AF_INET6, bytes, text, sizeof(text)) ?: "?", to);
	} else {
		putc('<', to);
		for (int at = 0; at < count; at++) {
			fprintf(to, "%02x", bytes[at]);
		}
		putc('>', to);
	}
}

static void put_place(FILE *to, struct place *place, struct values *all, int error)
{
	struct value value;
	int width = 0, precision = -1, count = -1;
	bool is_there = true;

	if (place->letter == 'm') {
		// Some compilers give it a value without a size, and some give it none.
		if (all->left != 0 && all->end - all->at >= 2 && all->at[0] >> 4 == ERROR) {
			next(all, &value);
		}
		put_error(to, error);
		return;
	}
	if (place->has_width && (is_there = next(all, &value))) {
		width = (int)number(value, 4, true);
	}
	bool is_data = strchr("sS@P", place->letter) != NULL;
	if (is_there && place->has_precision && !is_data && (is_there = next(all, &value))) {
		precision = (int)number(value, 4, true);
	}
	while (is_there && (is_there = next(all, &value)) && (value.kind == COUNT || value.kind == MASK)) {
		count = value.kind == COUNT ? (int)number(value, 4, true) : count;
	}
	if (!is_there) {
		fputs("<missing>", to);
		return;
	}
	bool is_open = value.who & IS_PUBLIC || (value.kind == SCALAR && !(value.who & (IS_PRIVATE | IS_SENSITIVE)));
	if (!is_open) {
		fputs("<private>", to);
		return;
	}
	void *pointer = (void *)number(value, 8, false);
	// A count that came as a value of its own, or stands in the format, holds for a text too.
	char *dot = strchr(place->shape, '.');
	if (is_data && dot != NULL) {
		*dot = 0;
	}
	place->has_precision &= !is_data;
	switch (value.kind) {
	case STRING:
		if (place->is_long) {
			put_wide(to, pointer, count < 0 ? MOST_TEXT : count);
			break;
		}
		if (pointer == NULL) {
			pointer = "(null)";
			count = -1;
		}
		strlcat(place->shape, ".*", sizeof(place->shape));
		place->has_precision = true;
		PUT(to, place, "", width, count < 0 ? MOST_TEXT : count, (const char *)pointer);
		break;
	case WIDE_STRING:
		put_wide(to, pointer, count < 0 ? MOST_TEXT : count);
		break;
	case OBJECT:
		if (pointer == NULL) {
			fputs("(null)", to);
		} else {
			_trace_describe(pointer, to);
		}
		break;
	case POINTER:
		put_bytes(to, place, pointer, count < 0 ? 0 : count);
		break;
	default:
		put_scalar(to, place, value, width, precision);
	}
}

char *_trace_text(const char *format, const uint8_t *bytes, size_t size, int error)
{
	char *text = NULL;
	size_t length = 0;
	FILE *to = open_memstream(&text, &length);
	struct values all = {};

	if (to == NULL) {
		return NULL;
	}
	if (size >= 2) {
		all = (struct values){.at = bytes + 2, .end = bytes + size, .left = bytes[1]};
	}
	while (*format != 0) {
		size_t plain = strcspn(format, "%");
		fwrite(format, 1, plain, to);
		format += plain;
		if (format[0] == '%' && format[1] == '%') {
			putc('%', to);
			format += 2;
		} else if (*format == '%') {
			struct place place = read_place(format);
			format = place.after;
			if (place.letter != 0) {
				put_place(to, &place, &all, error);
			}
		}
	}
	if (fclose(to) != 0) {
		free(text);
		return NULL;
	}
	if (length > MOST_TEXT) {
		text[MOST_TEXT] = 0;
	}
	return text;
}
