// SPDX-License-Identifier: Apache-2.0
// libc++ and libc++abi: containers, text, and an exception through several functions.
#include <bench.h>
#include <algorithm>
#include <functional>
#include <map>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

static int left;
struct Leaves {
	~Leaves() { left++; }
};
__attribute__((noinline)) static void deep(int more)
{
	Leaves here;
	if (more == 0) throw std::out_of_range("the reef");
	deep(more - 1);
}
struct Base {
	virtual ~Base() = default;
};
struct Derived : Base {
	int value = 7;
};
static thread_local std::string mine = "own";

extern "C" int bench_main()
{
	std::vector<std::string> words;
	for (int at = 0; at < 1000; at++) words.push_back(std::to_string(at * 7919 % 1000));
	std::sort(words.begin(), words.end());
	CHECK(std::is_sorted(words.begin(), words.end()) && words.size() == 1000 && words[1] == "1");
	std::map<std::string, int> ordered;
	std::unordered_map<std::string, int> other;
	for (auto &word : words) ordered[word]++, other[word] += 2;
	SAME(ordered.size(), 1000);
	SAME(other["77"], 2);
	std::ostringstream text;
	text << 42 << ' ' << 1.5 << ' ' << std::hex << 255 << ' ' << std::boolalpha << true;
	CHECK(text.str() == "42 1.5 ff true");
	std::istringstream given("10 0.25 finch");
	int whole;
	double part;
	std::string word;
	CHECK((given >> whole >> part >> word) && whole == 10 && part == 0.25 && word == "finch");

	std::string said;
	try {
		deep(10);
	} catch (const std::logic_error &error) {
		said = error.what();
	}
	CHECK(said == "the reef");
	SAME(left, 11);
	try {
		std::rethrow_exception(std::make_exception_ptr(5));
	} catch (int number) {
		SAME(number, 5);
	}
	std::unique_ptr<Base> base = std::make_unique<Derived>();
	CHECK(dynamic_cast<Derived *>(base.get())->value == 7);
	Base plain;
	CHECK(dynamic_cast<Derived *>(&plain) == nullptr);
	std::function<int(int)> add = [&](int more) { return whole + more; };
	SAME(add(5), 15);
	mine += "ed";
	CHECK(mine == "owned");
	return bench_wrong;
}
