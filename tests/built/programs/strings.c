// SPDX-License-Identifier: Apache-2.0
// Strings, memory, sorting, numbers as text and the heap, of the C library that was built.
#include <Block.h>
#include <bench.h>
#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <locale.h>
#include <malloc/malloc.h>
#include <regex.h>
#include <setjmp.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <wchar.h>

static unsigned next(void)
{
	static unsigned state = 1;
	return state = state * 1103515245 + 12345, state >> 8;
}

static void memory(void)
{
	static unsigned char one[600], other[600], wanted[600];

	// Every length, from and to every place in a word, also where the two lie over each other.
	for (int size = 0; size < 130; size++) {
		for (int from = 0; from < 9; from++) {
			for (int to = 0; to < 17; to += 1 + size / 40) {
				for (int at = 0; at < 600; at++) one[at] = wanted[at] = other[at] = next();
				for (int at = 0; at < size; at++) wanted[200 + to + at] = other[200 + from + at];
				memmove(one + 200 + to, one + 200 + from, size);
				CHECK(!memcmp(one, wanted, 600));
				memcpy(one, other, 600);
				CHECK(memcpy(one + 400 + to, one + 200 + from, size) == one + 400 + to);
				CHECK(!memcmp(one + 400 + to, other + 200 + from, size));
				memset(one + 200 + to, 0x7E, size);
				for (int at = 190; at < 200 + to; at++) CHECK(one[at] == other[at]);
				for (int at = 0; at < size; at++) CHECK(one[200 + to + at] == 0x7E);
				CHECK(one[200 + to + size] == other[200 + to + size]);
			}
		}
	}
	bzero(one, 600);
	SAME(memcmp(one, "\0\0\0", 3), 0);
	CHECK(memcmp("abc", "abd", 3) < 0 && memcmp("ab\xff", "ab\1", 3) > 0);
	CHECK(memchr("finch", 'c', 5) && !memchr("finch", 'h', 4));
	CHECK(!strcmp(memmem("galapagos", 9, "pag", 3), "pagos"));
	memset_pattern4(one, "abcd", 11);
	CHECK(!memcmp(one, "abcdabcdabc\0", 12));
}

static void strings(void)
{
	char text[64];

	for (size_t size = 0; size < 60; size++) {
		memset(text, 'x', sizeof(text));
		text[size] = 0;
		SAME(strlen(text), size);
		SAME(strnlen(text, 30), size < 30 ? size : 30);
		CHECK(strchr(text, 0) == text + size);
	}
	SAME(strlcpy(text, "island", 4), 6);
	CHECK(!strcmp(text, "isl"));
	SAME(strlcat(text, "and", sizeof(text)), 6);
	CHECK(!strcmp(text, "island"));
	CHECK(strcmp("a", "b") < 0 && strcmp("b", "a") > 0 && !strncmp("abc", "abd", 2));
	CHECK(!strcasecmp("FinCH", "fINch") && strncasecmp("ab", "ac", 2) < 0);
	CHECK(!strcmp(strstr("galapagos", "apa"), "apagos") && !strstr("galapagos", "apx"));
	CHECK(!strcmp(strrchr("a/b/c", '/'), "/c"));
	SAME(strspn("aabbc", "ab"), 4);
	SAME(strcspn("aabbc", "c"), 4);
	char parts[] = "one two  three", *rest = parts;
	CHECK(!strcmp(strsep(&rest, " "), "one") && !strcmp(strsep(&rest, " "), "two") && !*strsep(&rest, " "));
	char *copy = strdup("finch");
	CHECK(copy && !strcmp(copy, "finch"));
	free(copy);
	CHECK(!strcmp(strerror(ENOENT), "No such file or directory"));
	CHECK(isalpha('a') && !isalpha('1') && toupper('q') == 'Q' && isspace('\t'));
	wchar_t wide[8];
	SAME(mbstowcs(wide, "abc", 8), 3);
	CHECK(!wcscmp(wide, L"abc"));
}

static void numbers(void)
{
	char text[128], *rest;

	snprintf(text, sizeof(text), "%d|%5u|%-5d|%05d|%+d|%x|%#o|%ld|%lld|%hhd|%zu", -7, 42u, 42, 42, 42, 0xBEEF, 8,
	    LONG_MIN, LLONG_MAX, (signed char)300, (size_t)9);
	CHECK(!strcmp(text, "-7|   42|42   |00042|+42|beef|010|-9223372036854775808|9223372036854775807|44|9"));
	snprintf(text, sizeof(text), "%.3f|%g|%e|%10.2f|%a|%.0f", 3.14159, 1e-5, 12345.678, -2.5, 1.0, 2.5);
	CHECK(!strcmp(text, "3.142|1e-05|1.234568e+04|     -2.50|0x1p+0|2"));
	snprintf(text, sizeof(text), "%.17g|%.1Lf|%s|%.2s|%c|%%|%5s", 0.1, 2.25L, "s", "cut", 'c', "pad");
	CHECK(!strcmp(text, "0.10000000000000001|2.2|s|cu|c|%|  pad"));
	SAME(snprintf(text, 4, "%d", 123456), 6);
	CHECK(!strcmp(text, "123"));
	snprintf(text, sizeof(text), "%2$s %1$s", "one", "two");
	CHECK(!strcmp(text, "two one"));

	SAME(strtol("  -0x1fz", &rest, 0), -31);
	CHECK(*rest == 'z');
	errno = 0;
	SAME(strtol("99999999999999999999", NULL, 10), LONG_MAX);
	SAME(errno, ERANGE);
	SAME(strtoull("18446744073709551615", NULL, 10), ULLONG_MAX);
	CHECK(strtod("0.1", NULL) == 0.1 && strtod("1e308", NULL) == 1e308 && strtod("0x1.8p1", NULL) == 3.0);
	CHECK(strtod("4.9406564584124654e-324", NULL) == 0x1p-1074 && strtof("3.4028235e38", NULL) == 0x1.fffffep127f);
	SAME(atoi("77"), 77);
	int day, month;
	float part;
	SAME(sscanf("30/12 0.5", "%d/%d %f", &day, &month, &part), 3);
	CHECK(day == 30 && month == 12 && part == 0.5f);
	// Each double that is written with 17 digits is read back as itself.
	for (int count = 0; count < 2000; count++) {
		union {
			uint64_t bits;
			double value;
		} number = {.bits = (uint64_t)next() << 40 ^ (uint64_t)next() << 20 ^ next()};
		if (number.value == number.value && number.value - number.value == 0) {
			snprintf(text, sizeof(text), "%.17g", number.value);
			CHECK(strtod(text, NULL) == number.value);
		}
	}
}

static int by_value(const void *one, const void *other)
{
	int a = *(const int *)one, b = *(const int *)other;
	return a < b ? -1 : a > b;
}
struct pair {
	int key, place;
};

static void sorting(void)
{
	static int values[3000];
	static struct pair pairs[1000];
	int (*const sorts[])(void *, size_t, size_t, int (*)(const void *, const void *)) = {heapsort, mergesort};

	for (int size = 0; size <= 3000; size = size * 3 + 1) {
		for (int how = 0; how < 3; how++) {
			long sum = 0;
			for (int at = 0; at < size; at++) sum += values[at] = next() % 1000 - 500;
			if (how == 2) qsort(values, size, sizeof(int), by_value);
			else SAME(sorts[how](values, size, sizeof(int), by_value), 0);
			for (int at = 0; at < size; at++) {
				sum -= values[at];
				CHECK(at == 0 || values[at - 1] <= values[at]);
			}
			SAME(sum, 0);
		}
	}
	int wanted = values[17], *found = bsearch(&wanted, values, 1000, sizeof(int), by_value);
	CHECK(found && *found == wanted);
	// Equal ones stay in their order.
	for (int at = 0; at < 1000; at++) pairs[at] = (struct pair){next() % 10, at};
	mergesort(pairs, 1000, sizeof(struct pair), by_value);
	for (int at = 1; at < 1000; at++)
		CHECK(pairs[at - 1].key < pairs[at].key ||
		    (pairs[at - 1].key == pairs[at].key && pairs[at - 1].place < pairs[at].place));
	qsort_b(values, 100, sizeof(int), ^(const void *one, const void *other) { return by_value(other, one); });
	for (int at = 1; at < 100; at++) CHECK(values[at - 1] >= values[at]);
}

static void heap(void)
{
	static struct {
		unsigned char *at;
		size_t size;
		unsigned char mark;
	} kept[400];

	for (int round = 0; round < 20000; round++) {
		int one = next() % 400;
		if (kept[one].at != NULL) {
			CHECK(kept[one].at[0] == kept[one].mark && kept[one].at[kept[one].size - 1] == kept[one].mark);
			if (next() % 4 == 0) {
				size_t size = 1 + next() % 5000;
				unsigned char *moved = realloc(kept[one].at, size);
				CHECK(moved && moved[0] == kept[one].mark);
				kept[one].at = moved;
				kept[one].size = size;
				memset(moved, kept[one].mark, size);
				continue;
			}
			free(kept[one].at);
		}
		size_t size = next() % 50 == 0 ? 1 + next() % 300000 : 1 + next() % 700;
		kept[one].mark = next();
		kept[one].size = size;
		kept[one].at = malloc(size);
		CHECK(kept[one].at && !((unsigned long)kept[one].at & 15) && malloc_size(kept[one].at) >= size);
		memset(kept[one].at, kept[one].mark, size);
	}
	for (int one = 0; one < 400; one++) free(kept[one].at);
	for (size_t size = 1; size < 100000; size = size * 3 + 1) {
		unsigned char *clean = calloc(1, size);
		for (size_t at = 0; at < size; at++) CHECK(!clean[at]);
		free(clean);
	}
	void *aligned;
	SAME(posix_memalign(&aligned, 4096, 100), 0);
	SAME((unsigned long)aligned & 4095, 0);
	free(aligned);
	errno = 0;
	CHECK(malloc((size_t)-1 / 2 + 1) == NULL && errno == ENOMEM);
	CHECK(malloc_zone_check(NULL));
}

static jmp_buf place;
static void leave(int value) { longjmp(place, value); }

static void others(void)
{
	volatile int kept = 5;
	int came = setjmp(place);
	if (came == 0) leave(3);
	SAME(came, 3);
	SAME(kept, 5);

	__block int sum = 0;
	int more = 4;
	void (^add)(int) = Block_copy(^(int value) { sum += value + more; });
	add(1);
	Block_release(add);
	SAME(sum, 5);

	regex_t pattern;
	regmatch_t found[2];
	SAME(regcomp(&pattern, "([a-z]+)[0-9]{2}$", REG_EXTENDED), 0);
	SAME(regexec(&pattern, "10 finch42", 2, found, 0), 0);
	SAME(found[1].rm_so, 3);
	SAME(found[1].rm_eo, 8);
	SAME(regexec(&pattern, "finch4", 0, NULL, 0), REG_NOMATCH);
	regfree(&pattern);

	time_t when = 1798588800; // 2026-12-30
	struct tm day;
	char text[64];
	gmtime_r(&when, &day);
	SAME(strftime(text, sizeof(text), "%Y-%m-%d %H:%M:%S %a %j", &day), 27);
	CHECK(!strcmp(text, "2026-12-30 00:00:00 Wed 364"));
	SAME(timegm(&day), when);
	CHECK(!setenv("ISLAND", "finch", 1) && !strcmp(getenv("ISLAND"), "finch"));
	CHECK(!unsetenv("ISLAND") && !getenv("ISLAND"));
	CHECK(!strcmp(setlocale(LC_ALL, NULL), "C"));
}

int bench_main(void)
{
	memory();
	strings();
	numbers();
	sorting();
	heap();
	others();
	return bench_wrong;
}
