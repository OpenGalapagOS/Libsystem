// SPDX-License-Identifier: Apache-2.0
// Objective-C: what a compiler writes for classes, and the runtime's own functions.
#include <bench.h>
#import <objc/NSObject.h>
#import <objc/message.h>
#import <objc/objc-exception.h>
#import <objc/objc-sync.h>
#import <objc/runtime.h>
#include <string.h>

static int gone, loaded, started;

struct place {
	double x, y, z, w, v;
};

@protocol Singing
- (int)sing;
@optional
- (int)dance;
@end

@interface Bird : NSObject <Singing> {
	int _age;
	__weak id _friend;
}
@property(nonatomic) int age;
@property(nonatomic, weak) id friend;
@property(nonatomic, strong) id nest;
@property(nonatomic, strong) id (^song)(int); // To copy one with a message takes the classes of Foundation.
+ (instancetype)birdOfAge:(int)age;
- (struct place)place;
@end

@implementation Bird
@synthesize age = _age, friend = _friend;
+ (void)load { loaded++; }
+ (void)initialize
{
	if (self == [Bird class]) started++;
}
+ (instancetype)birdOfAge:(int)age
{
	Bird *bird = [self new];
	bird.age = age;
	return bird;
}
- (int)sing { return 1; }
- (struct place)place
{
	return (struct place){1, 2, 3, 4, self.age};
}
- (void)dealloc { gone++; }
@end

@interface Finch : Bird
@end
@implementation Finch
- (int)sing { return [super sing] + 10; }
@end

@interface Bird (More)
- (int)twice;
@end
@implementation Bird (More)
- (int)twice { return self.age * 2; }
@end

@interface Wrong : NSObject
@end
@implementation Wrong
@end

static int added(id self, SEL name, int more) { return ((Bird *)self).age + more; }

static void compiled(void)
{
	SAME(loaded, 1);
	SAME(started, 0);
	@autoreleasepool {
		Finch *finch = [Finch birdOfAge:3];
		SAME(started, 1);
		SAME(finch.age, 3);
		SAME([finch sing], 11);
		SAME([finch twice], 6);
		CHECK([finch place].v == 3 && [finch place].y == 2);
		CHECK([finch isKindOfClass:[Bird class]] && ![finch isMemberOfClass:[Bird class]]);
		CHECK([finch conformsToProtocol:@protocol(Singing)] && [finch respondsToSelector:@selector(sing)]);
		CHECK(![finch respondsToSelector:@selector(dance)]);
		Bird *none = nil;
		SAME([none sing], 0);

		Bird *other = [Bird birdOfAge:4];
		finch.friend = other;
		CHECK(finch.friend == other);
		int before = gone;
		other = nil;
		(void)before;
		finch.nest = [Bird birdOfAge:5];
		int base = 7;
		finch.song = ^id(int more) { return [Bird birdOfAge:base + more]; };
		SAME([finch.song(1) age], 8);
	}
	SAME(gone, 4);
}

static void weak_ones(void)
{
	__weak Bird *seen;
	int before = gone;
	@autoreleasepool {
		Bird *bird = [Bird birdOfAge:1];
		seen = bird;
		CHECK(seen == bird);
	}
	CHECK(seen == nil);
	SAME(gone, before + 1);
}

static void many(void)
{
	// More counts than fit in an object's first word, and many objects in one pool.
	long (*send)(id, SEL) = (void *)objc_msgSend;
	int before = gone;
	@autoreleasepool {
		Bird *bird = [Bird birdOfAge:1];
		for (int count = 0; count < 3000; count++) send(bird, sel_registerName("retain"));
		SAME(send(bird, sel_registerName("retainCount")) >= 3001, 1);
		for (int count = 0; count < 3000; count++) send(bird, sel_registerName("release"));
		id kept[100];
		for (int count = 0; count < 20000; count++) kept[count % 100] = [Bird birdOfAge:count];
		SAME([kept[7] age], 19907);
	}
	SAME(gone, before + 20001);
}

static void made_now(void)
{
	Class made = objc_allocateClassPair([Bird class], "Parrot", 0);
	CHECK(made && class_addMethod(made, @selector(older:), (IMP)added, "i@:i"));
	CHECK(class_addIvar(made, "_words", sizeof(long), 3, "q"));
	objc_registerClassPair(made);
	CHECK(objc_getClass("Parrot") == made && class_getSuperclass(made) == [Bird class]);
	@autoreleasepool {
		id parrot = [made birdOfAge:20];
		SAME(((int (*)(id, SEL, int))objc_msgSend)(parrot, @selector(older:), 5), 25);
		SAME(((int (*)(id, SEL))objc_msgSend)(parrot, @selector(twice)), 40);
		objc_setAssociatedObject(parrot, "key", [Bird birdOfAge:6], OBJC_ASSOCIATION_RETAIN);
		SAME([objc_getAssociatedObject(parrot, "key") age], 6);
	}
	IMP block = imp_implementationWithBlock(^int(id self, int more) { return more * 100; });
	CHECK(class_replaceMethod(made, @selector(older:), block, "i@:i") == (IMP)added);
	@autoreleasepool {
		SAME(((int (*)(id, SEL, int))objc_msgSend)([made new], @selector(older:), 5), 500);
	}
	Method one = class_getInstanceMethod([Finch class], @selector(sing));
	Method other = class_getInstanceMethod([Finch class], @selector(twice));
	method_exchangeImplementations(one, other);
	@autoreleasepool {
		SAME([[Finch birdOfAge:50] sing], 100);
	}
	method_exchangeImplementations(one, other);
	unsigned count = 0;
	Method *listed = class_copyMethodList([Finch class], &count);
	SAME(count, 1);
	CHECK(!strcmp(sel_getName(method_getName(listed[0])), "sing"));
	free(listed);
	objc_property_t property = class_getProperty([Bird class], "nest");
	CHECK(property && !strcmp(property_getAttributes(property), "T@,&,N,V_nest"));
}

static void thrown(void)
{
	int came = 0;
	@try {
		@try {
			@throw [Wrong new];
		} @catch (Bird *bird) {
			came = 1;
		} @finally {
			came += 10;
		}
	} @catch (Wrong *wrong) {
		came += 100;
	}
	SAME(came, 110);
	Bird *lock = [Bird new];
	@synchronized(lock) {
		@synchronized(lock) {
			came = 5;
		}
	}
	SAME(came, 5);
	SAME(objc_sync_exit(lock), OBJC_SYNC_NOT_OWNING_THREAD_ERROR);
}

int bench_main(void)
{
	compiled();
	weak_ones();
	many();
	made_now();
	thrown();
	return bench_wrong;
}
