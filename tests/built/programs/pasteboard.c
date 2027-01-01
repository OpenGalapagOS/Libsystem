// SPDX-License-Identifier: Apache-2.0
// Copy and paste: a program, another one, and pboard between them.
#include <services.h>
#include <xpc/pasteboard.h>

#define PATIENCE 1
#define main pboard_main
#include "src/launchd/pboard/main.c"
#undef main

static void *run_pboard(void *nothing)
{
	pboard_main();
	return NULL;
}

struct program programs[] = {{"/usr/libexec/pboard", run_pboard}, {}};

static const char BOARD[] = "general", TEXT[] = "public.utf8-plain-text", PICTURE[] = "public.png";

// The other program, which has a connection of its own and speaks for itself.
static xpc_connection_t other;
static uint64_t other_lost;
static const char *other_gives; // or NULL: it does not answer

static xpc_object_t other_question(const char *what, uint64_t count, uint64_t item, const char *type)
{
	xpc_object_t question = xpc_dictionary_create_empty();

	xpc_dictionary_set_string(question, PASTEBOARD_ASK, what);
	xpc_dictionary_set_string(question, PASTEBOARD_NAME, BOARD);
	xpc_dictionary_set_uint64(question, PASTEBOARD_COUNT, count);
	xpc_dictionary_set_uint64(question, PASTEBOARD_ITEM, item);
	if (type != NULL) {
		xpc_dictionary_set_string(question, PASTEBOARD_TYPE, type);
	}
	return question;
}

static xpc_object_t other_asks(const char *what, uint64_t count, uint64_t item, const char *type, const char *data)
{
	xpc_object_t question = other_question(what, count, item, type);

	if (data != NULL) {
		xpc_dictionary_set_data(question, PASTEBOARD_DATA, data, strlen(data));
	}
	xpc_object_t answer = xpc_connection_send_message_with_reply_sync(other, question);
	xpc_release(question);
	return answer;
}

static int error_of(xpc_object_t answer)
{
	int error = (int)xpc_dictionary_get_int64(answer, PASTEBOARD_ERROR);

	xpc_release(answer);
	return error;
}

static void begin_other(void)
{
	other = xpc_connection_create_mach_service(PASTEBOARD_SERVICE, NULL, 0);
	xpc_connection_set_event_handler(other, ^(xpc_object_t event) {
		if (xpc_get_type(event) != XPC_TYPE_DICTIONARY) {
			return;
		}
		const char *says = xpc_dictionary_get_string(event, PASTEBOARD_SAY);
		if (!strcmp(says, PASTEBOARD_ENDED)) {
			other_lost = xpc_dictionary_get_uint64(event, PASTEBOARD_COUNT);
		} else if (other_gives != NULL) {
			xpc_object_t answer = xpc_dictionary_create_reply(event);
			if (*other_gives != 0) {
				SAME(error_of(other_asks(PASTEBOARD_SET, xpc_dictionary_get_uint64(event, PASTEBOARD_COUNT),
				    xpc_dictionary_get_uint64(event, PASTEBOARD_ITEM),
				    xpc_dictionary_get_string(event, PASTEBOARD_TYPE), other_gives)), 0);
			}
			xpc_connection_send_message(other, answer);
			xpc_release(answer);
		} else {
			xpc_retain(event); // It hangs: a question that is let go is answered by the kernel.
		}
	});
	xpc_connection_activate(other);
}

static uint64_t other_copies(const char *promised)
{
	xpc_object_t answer = other_asks(PASTEBOARD_BEGIN, 0, 0, NULL, NULL);
	uint64_t count = xpc_dictionary_get_uint64(answer, PASTEBOARD_COUNT);

	SAME(error_of(answer), 0);
	answer = other_asks(PASTEBOARD_ADD, count, 0, NULL, NULL);
	uint64_t item = xpc_dictionary_get_uint64(answer, PASTEBOARD_ITEM);
	SAME(error_of(answer), 0);
	SAME(error_of(other_asks(PASTEBOARD_SET, count, item, promised, NULL)), 0);
	return count;
}

static bool holds(uint64_t count, uint64_t item, const char *type, const char *text)
{
	int error = -1;
	xpc_object_t data = xpc_pasteboard_copy_data(BOARD, count, item, type, &error);
	bool same = data != NULL && error == 0 && xpc_data_get_length(data) == strlen(text) &&
	    memcmp(xpc_data_get_bytes_ptr(data), text, strlen(text)) == 0;

	if (data != NULL) {
		xpc_release(data);
	}
	return same;
}

static int reading(uint64_t count, uint64_t item, const char *type)
{
	int error = -1;
	xpc_object_t data = xpc_pasteboard_copy_data(BOARD, count, item, type, &error);

	CHECK((data == NULL) == (error != 0));
	return error;
}

static uint64_t first_item(uint64_t *count, size_t *items)
{
	xpc_object_t all = xpc_pasteboard_copy_items(BOARD, count, NULL);
	uint64_t item = 0;

	*items = xpc_array_get_count(all);
	if (*items != 0) {
		item = xpc_dictionary_get_uint64(xpc_array_get_dictionary(all, 0), PASTEBOARD_ITEM);
	}
	xpc_release(all);
	return item;
}

static xpc_object_t text_of(const char *text) { return xpc_data_create(text, strlen(text)); }

int bench_main(void)
{
	static const char DESCRIPTION[] = {
#embed "src/launchd/pboard/org.opengalapagos.pboard.plist"
	};
	__block int provided = 0, ended = 0;
	__block uint64_t ended_count = 0;
	uint64_t count, now, item, second;
	size_t items;

	begin_launchd();
	load(DESCRIPTION, sizeof(DESCRIPTION));
	SAME(xpc_pasteboard_get_count(BOARD, &now), 0);
	SAME(now, 0);
	SAME(programs[0].starts, 1);

	// A copy: two items, one with a type that is only promised.
	SAME(xpc_pasteboard_begin(BOARD, ^(uint64_t its, uint64_t which, const char *type) {
		xpc_object_t data = text_of("promised");
		provided++;
		SAME(xpc_pasteboard_set(BOARD, its, which, type, data, 0), 0);
		xpc_release(data);
	}, ^(uint64_t its) {
		ended_count = its;
		ended++;
	}, &count), 0);
	SAME(xpc_pasteboard_add_item(BOARD, count, &item), 0);
	SAME(xpc_pasteboard_add_item(BOARD, count, &second), 0);
	CHECK(item != second);
	xpc_object_t data = text_of("a text");
	SAME(xpc_pasteboard_set(BOARD, count, item, TEXT, data, 5), 0);
	SAME(xpc_pasteboard_set(BOARD, count, item, PICTURE, NULL, 0), 0);
	SAME(xpc_pasteboard_set(BOARD, count, second, TEXT, NULL, 0), 0);
	SAME(xpc_pasteboard_set(BOARD, count, 99, TEXT, data, 0), ENOENT);
	xpc_release(data);
	SAME(xpc_pasteboard_get_count(BOARD, &now), 0);
	SAME(now, count);

	// All see the same list, and nothing is made before somebody wants it.
	xpc_object_t all = xpc_pasteboard_copy_items(BOARD, &now, NULL);
	SAME(now, count);
	SAME(xpc_array_get_count(all), 2);
	xpc_object_t types = xpc_dictionary_get_array(xpc_array_get_dictionary(all, 0), PASTEBOARD_TYPES);
	SAME(xpc_array_get_count(types), 2);
	xpc_object_t type = xpc_array_get_dictionary(types, 0);
	CHECK(strcmp(xpc_dictionary_get_string(type, PASTEBOARD_TYPE), TEXT) == 0);
	CHECK(!xpc_dictionary_get_bool(type, PASTEBOARD_PROMISED));
	SAME(xpc_dictionary_get_uint64(type, PASTEBOARD_FLAGS), 5);
	type = xpc_array_get_dictionary(types, 1);
	CHECK(strcmp(xpc_dictionary_get_string(type, PASTEBOARD_TYPE), PICTURE) == 0);
	CHECK(xpc_dictionary_get_bool(type, PASTEBOARD_PROMISED));
	xpc_release(all);
	SAME(provided, 0);
	CHECK(holds(count, item, TEXT, "a text"));
	SAME(reading(count, item, "public.none"), ENOENT);
	SAME(reading(count - 1, item, TEXT), ESTALE);

	// Another program pastes what was promised, twice: it is made once. This program reads its own promise too.
	begin_other();
	for (int turn = 0; turn < 2; turn++) {
		xpc_object_t answer = other_asks(PASTEBOARD_READ, count, item, PICTURE, NULL);
		size_t length = 0;
		const char *bytes = xpc_dictionary_get_data(answer, PASTEBOARD_DATA, &length);
		CHECK(length == 8 && memcmp(bytes, "promised", 8) == 0);
		SAME(error_of(answer), 0);
		SAME(provided, 1);
	}
	CHECK(holds(count, second, TEXT, "promised"));
	SAME(provided, 2);

	// It cannot add to what this program copied, and it can copy something itself. Then this program is told.
	SAME(error_of(other_asks(PASTEBOARD_ADD, count, 0, NULL, NULL)), ESTALE);
	SAME(error_of(other_asks(PASTEBOARD_SET, count, item, TEXT, "not mine")), ESTALE);
	SAME(ended, 0);
	other_gives = "of the other";
	uint64_t its = other_copies(TEXT);
	SAME(its, count + 1);
	CHECK(comes(^{ return ended; }, 1));
	SAME(ended_count, count);
	SAME(xpc_pasteboard_add_item(BOARD, count, &second), ESTALE);
	item = first_item(&now, &items);
	SAME(now, its);
	SAME(items, 1);
	CHECK(holds(its, item, TEXT, "of the other"));

	// A promise that is not kept: the program says so, does not answer, copies something else, or ends.
	other_gives = "";
	its = other_copies(TEXT);
	item = first_item(&now, &items);
	SAME(reading(its, item, TEXT), ENOENT);
	other_gives = NULL;
	SAME(reading(its, item, TEXT), ETIMEDOUT);
	__block int error = -1;
	dispatch_queue_t reader = dispatch_queue_create("reader", NULL);
	dispatch_async(reader, ^{ error = reading(its, item, TEXT); });
	usleep(100000);
	SAME(error, -1);
	uint64_t newer = other_copies(TEXT);
	dispatch_sync(reader, ^{});
	SAME(error, ESTALE);
	SAME(other_lost, its);
	item = first_item(&now, &items);
	SAME(error_of(other_asks(PASTEBOARD_SET, newer, item, "public.html", "stays")), 0);
	error = -1;
	dispatch_async(reader, ^{ error = reading(newer, item, TEXT); });
	usleep(100000);
	xpc_connection_cancel(other);
	xpc_release(other);
	dispatch_sync(reader, ^{});
	SAME(error, ENOENT);
	SAME(first_item(&now, &items), item);
	SAME(now, newer);
	CHECK(holds(newer, item, "public.html", "stays"));
	SAME(reading(newer, item, TEXT), ENOENT);

	// Something large, and a pasteboard with a name of its own.
	static char large[20 << 20];
	memset(large, 'x', sizeof(large));
	SAME(xpc_pasteboard_begin("own", NULL, NULL, &count), 0);
	SAME(xpc_pasteboard_add_item("own", count, &item), 0);
	data = xpc_data_create(large, sizeof(large));
	SAME(xpc_pasteboard_set("own", count, item, TEXT, data, 0), 0);
	xpc_object_t back = xpc_pasteboard_copy_data("own", count, item, TEXT, NULL);
	CHECK(back != NULL && xpc_equal(back, data));
	xpc_release(back);
	xpc_release(data);
	SAME(xpc_pasteboard_remove("own"), 0);
	SAME(xpc_pasteboard_get_count("own", &now), 0);
	SAME(now, 0);
	SAME(xpc_pasteboard_get_count(BOARD, &now), 0);
	SAME(now, newer);
	SAME(xpc_pasteboard_get_count("", &now), EINVAL);
	SAME(programs[0].starts, 1);
	return 0;
}
