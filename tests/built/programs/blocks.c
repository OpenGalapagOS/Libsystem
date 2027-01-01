// SPDX-License-Identifier: Apache-2.0
// Blocks: what a copy takes along, who is asked when it goes, and what is said of one.
#include <Block.h>
#include <Block_private.h>
#include <bench.h>
#include <pthread.h>
#include <string.h>

static int kept, let_go;

// C has no objects, but pointers that are kept as if they were.
typedef struct thing { int number; } *Thing __attribute__((NSObject));

static void retain_it(const void *object) { __sync_fetch_and_add(&kept, 1); }
static void release_it(const void *object) { __sync_fetch_and_add(&let_go, 1); }
static void nothing_more(const void *object) {}

static const void *isa_of(const void *block) { return *(void *const *)block; }

static int calls_here(__attribute__((noescape)) int (^block)(int)) { return block(1); }

static void *keeps_and_lets_go(void *block)
{
	for (int count = 0; count < 20000; count++) {
		_Block_release(_Block_copy(block));
	}
	return NULL;
}

int bench_main(void)
{
	static const Block_callbacks_RR objects = {sizeof(objects), retain_it, release_it, nothing_more};
	_Block_use_RR2(&objects);

	// One that takes nothing along is no copy.
	int (^fixed)(int) = ^(int number) { return number + 1; };
	CHECK(isa_of(fixed) == _NSConcreteGlobalBlock && _Block_copy(fixed) == (void *)fixed);
	_Block_release(fixed);
	SAME(fixed(1), 2);

	// Numbers, and a structure.
	struct { double a; char text[40]; } large = {2.5, "along"};
	int number = 4;
	int (^on_stack)(int) = ^(int more) { return number + more + (int)(large.a * 2) + large.text[1]; };
	CHECK(isa_of(on_stack) == _NSConcreteStackBlock);
	int (^copy)(int) = Block_copy(on_stack);
	CHECK(copy != on_stack && isa_of(copy) == _NSConcreteMallocBlock);
	number = 100;
	SAME(copy(1), 10 + 'l');
	SAME(Block_size(copy), Block_size(on_stack));
	CHECK(Block_size(copy) >= sizeof(struct Block_layout) + sizeof(large) + sizeof(int));
	CHECK(_Block_copy(copy) == (void *)copy);
	_Block_release(copy);
	SAME(copy(1), 10 + 'l');
	CHECK(_Block_tryRetain(copy) && !_Block_isDeallocating(copy));
	_Block_release(copy);
	_Block_release(copy);

	// An object, one in a block of its own, and a block in a block.
	static struct thing one_thing = {7};
	Thing object = &one_thing;
	Thing (^has)(void) = Block_copy(^{ return object; });
	SAME(kept, 1);
	CHECK(has() == object);
	Thing (^outer)(void) = Block_copy(^{ return has(); });
	_Block_release(has);
	SAME(let_go, 0);
	CHECK(outer() == object);
	_Block_release(outer);
	SAME(let_go, 1);

	// A variable that all share, before and after it moved. Under retain and release nobody keeps the object in one.
	__block int shared = 1;
	__block Thing with = object;
	__block int (^itself)(int) = NULL;
	void (^more)(void) = Block_copy(^{ shared++; with->number++; });
	void (^again)(void) = Block_copy(more);
	void (^other)(void) = Block_copy(^{ shared *= 10; });
	more();
	other();
	SAME(shared, 20);
	CHECK(with == object && with->number == 8 && kept == 1);
	itself = Block_copy(^(int count) { return count == 0 ? 0 : count + itself(count - 1); });
	SAME(itself(4), 10);
	_Block_release(itself);
	_Block_release(again);
	_Block_release(more);
	_Block_release(other);
	shared++;
	SAME(shared, 21);
	SAME(let_go, 1);

	// One that is only called keeps to the stack, whoever copies it.
	SAME(calls_here(^(int one) { return one + number; }), 101);

	// What is said of it.
	CHECK(_Block_has_signature(on_stack) && !strcmp(_Block_signature(on_stack), "i12@?0i8"));
	CHECK(!_Block_use_stret(on_stack) && _Block_layout(on_stack) == NULL);
	struct {
		struct Block_descriptor_1 first;
		struct Block_descriptor_3 third;
	} says = {{0, sizeof(struct Block_layout)}, {"v8@?0", (const char *)0x100}};
	struct Block_layout laid_out = {_NSConcreteGlobalBlock,
	    BLOCK_IS_GLOBAL | BLOCK_HAS_SIGNATURE | BLOCK_HAS_EXTENDED_LAYOUT, 0, NULL, &says.first};
	CHECK(_Block_extended_layout(&laid_out) == (const char *)0x100 && _Block_layout(&laid_out) == NULL);
	laid_out.flags |= BLOCK_HAS_OTHER_LAYOUT;
	CHECK(_Block_extended_layout(&laid_out) == NULL && !strcmp(_Block_signature(&laid_out), "v8@?0"));

	// One whose descriptor is not known: what may be left unsaid is, and a global one is not read at all.
	static struct Block_descriptor_1 unread;
	struct Block_layout apart = {_NSConcreteGlobalBlock,
	    BLOCK_IS_GLOBAL | BLOCK_HAS_SIGNATURE | BLOCK_HAS_EXTENDED_LAYOUT | BLOCK_HAS_OTHER_DESCRIPTOR, 0, NULL, &unread};
	CHECK(_Block_copy(&apart) == &apart && _Block_signature(&apart) == NULL && _Block_extended_layout(&apart) == NULL);

	// Many at once.
	copy = Block_copy(on_stack);
	pthread_t threads[4];
	for (int one = 0; one < 4; one++) {
		pthread_create(&threads[one], NULL, keeps_and_lets_go, copy);
	}
	for (int one = 0; one < 4; one++) {
		pthread_join(threads[one], NULL);
	}
	SAME(((struct Block_layout *)copy)->flags & BLOCK_REFCOUNT_MASK, 2);
	_Block_release(copy);
	return 0;
}
