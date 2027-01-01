// SPDX-License-Identifier: Apache-2.0
// The runtime of blocks as it is for arm64e, where the pointers in a block are signed. The system is not built for
// arm64e, and the compiler here writes no such blocks. So the runtime is compiled into this test with its signing on,
// and the blocks are written by hand as Clang's documents have them.
#include <bench.h>

#if !defined(__arm64__)
int bench_main(void) { return 0; }
#else
#define BLOCKS_SIGN_POINTERS 1
#include "src/swift-corelibs-libdispatch/src/BlocksRuntime/runtime.c"

enum { FUNCTION = ptrauth_key_asia, DATA = ptrauth_key_asda };
#define SIGNED_FUNCTION(function, place) \
	((void *)ptrauth_sign_unauthenticated((void *)(function), FUNCTION, (unsigned long)(place)))
#define SIGNED_DATA(data, place, number) \
	((void *)ptrauth_sign_unauthenticated((void *)(data), DATA, ptrauth_blend_discriminator(place, number)))

static int copies, disposals, moves, ends;

static int answer(struct Block_layout *block) { return ((int *)(block + 1))[2]; }

struct taker {
	struct Block_layout block;
	struct Block_byref *shared;
	int number;
};

static void copy_taker(struct taker *to, struct taker *from)
{
	copies++;
	_Block_object_assign(&to->shared, from->shared, BLOCK_FIELD_IS_BYREF);
}

static void dispose_taker(struct taker *it)
{
	disposals++;
	_Block_object_dispose(it->shared, BLOCK_FIELD_IS_BYREF);
}

struct shared {
	struct Block_byref head;
	struct Block_byref_2 helpers;
	long value;
};

static void move_shared(struct shared *to, struct shared *from)
{
	moves++;
	to->value = from->value;
}

static void end_shared(struct shared *it)
{
	ends++;
	SAME(it->value, 77);
}

static void copied(bool signs_descriptor)
{
	static struct {
		struct Block_descriptor_1 first;
		struct Block_descriptor_2 second;
	} descriptor = {{0, sizeof(struct taker)}};
	struct shared shared = {{NULL, &shared.head, BLOCK_BYREF_HAS_COPY_DISPOSE, sizeof(shared)}, {}, 77};
	struct taker block = {{NULL, BLOCK_HAS_COPY_DISPOSE, 0, NULL, &descriptor.first}, &shared.head, 42};

	descriptor.second.copy = SIGNED_FUNCTION(copy_taker, &descriptor.second.copy);
	descriptor.second.dispose = SIGNED_FUNCTION(dispose_taker, &descriptor.second.dispose);
	shared.helpers.byref_keep = SIGNED_FUNCTION(move_shared, &shared.helpers.byref_keep);
	shared.helpers.byref_destroy = SIGNED_FUNCTION(end_shared, &shared.helpers.byref_destroy);
	block.block.isa = SIGNED_DATA(_NSConcreteStackBlock, &block.block.isa, 0x6AE1);
	block.block.invoke = SIGNED_FUNCTION(answer, &block.block.invoke);
	if (signs_descriptor) {
		block.block.descriptor = SIGNED_DATA(&descriptor, &block.block.descriptor, 0xC0BB);
	}
	copies = disposals = moves = ends = 0;

	struct taker *copy = _Block_copy(&block);
	CHECK(copy != &block && copies == 1 && moves == 1);
	// Each is signed for the place it is at now.
	CHECK(copy->block.isa == SIGNED_DATA(_NSConcreteMallocBlock, &copy->block.isa, 0x6AE1));
	CHECK((void *)copy->block.invoke == SIGNED_FUNCTION(answer, &copy->block.invoke));
	CHECK(copy->block.descriptor == (signs_descriptor ? SIGNED_DATA(&descriptor, &copy->block.descriptor, 0xC0BB)
	                                                  : (void *)&descriptor));
	struct shared *moved = (struct shared *)copy->shared;
	CHECK(moved != &shared && shared.head.forwarding == &moved->head && moved->value == 77);
	CHECK((void *)moved->helpers.byref_keep == SIGNED_FUNCTION(move_shared, &moved->helpers.byref_keep));
	CHECK((void *)moved->helpers.byref_destroy == SIGNED_FUNCTION(end_shared, &moved->helpers.byref_destroy));
	SAME(Block_size(copy), sizeof(struct taker));
	int (*call)(void *) = ptrauth_auth_data((void *)copy->block.invoke, FUNCTION, (unsigned long)&copy->block.invoke);
	SAME(call(copy), 42);

	_Block_release(copy);
	CHECK(disposals == 1 && ends == 0);
	_Block_object_dispose(&shared, BLOCK_FIELD_IS_BYREF); // as the function that has the variable does at its end
	SAME(ends, 1);
}

int bench_main(void)
{
	// The signature is only a few bits, and can be the same for two places by chance. It is not for eight.
	int differ = 0;
	void *places[8];
	for (int one = 0; one < 8; one++) {
		differ += SIGNED_FUNCTION(answer, &places[one]) != (void *)answer;
	}
	CHECK(differ > 0);
	for (int count = 0; count < 64; count++) {
		copied(count & 1);
	}
	return 0;
}
#endif
