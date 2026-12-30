// SPDX-License-Identifier: Apache-2.0
// The digests and random numbers of libcorecrypto. tests/sourced/digest_test.py has more of the digests.
#include <bench.h>
#include <corecrypto/ccsha1.h>
#include <corecrypto/ccsha2.h>
#include <stdlib.h>
#include <string.h>

static void digest(const struct ccdigest_info *info, const char *wanted)
{
	unsigned char result[64];
	char text[129] = "";

	ccdigest_di_decl(info, state);
	ccdigest_init(info, state);
	ccdigest_update(info, state, 1, "a");
	ccdigest_update(info, state, 2, "bc");
	ccdigest_final(info, state, result);
	for (size_t at = 0; at < info->output_size; at++) snprintf(text + 2 * at, 3, "%02x", result[at]);
	CHECK(!strcmp(text, wanted));
}

int bench_main(void)
{
	digest(ccsha1_di(), "a9993e364706816aba3e25717850c26c9cd0d89d");
	digest(ccsha256_di(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
	digest(ccsha384_di(), "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed"
	                      "8086072ba1e7cc2358baeca134c825a7");
	digest(ccsha512_di(), "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
	                      "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
	for (int count = 0; count < 100; count++) CHECK(arc4random_uniform(10) < 10);
	return bench_wrong;
}
