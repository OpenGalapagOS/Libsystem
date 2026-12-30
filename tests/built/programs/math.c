// SPDX-License-Identifier: Apache-2.0
// libsystem_m: known values, the forms for float and long double, and what the compiler calls.
#include <bench.h>
#include <complex.h>
#include <fenv.h>
#include <float.h>
#include <math.h>
#include <stdint.h>
#include <string.h>

// How many doubles lie between the two.
static long apart(double one, double other)
{
	int64_t a, b;
	memcpy(&a, &one, 8);
	memcpy(&b, &other, 8);
	return a > b ? a - b : b - a;
}
#define NEAR(what, value) \
	do { \
		double bench_got = (what); \
		if (apart(bench_got, value) > 1) { \
			bench_wrong++; \
			printf("%s:%d: %s is %.17g and not %.17g\n", __FILE_NAME__, __LINE__, #what, bench_got, value); \
		} \
	} while (0)

struct pair {
	double sin, cos;
};
extern struct pair __sincos_stret(double);
extern double __exp10(double);

int bench_main(void)
{
	// The values are those of the exact results, rounded.
	NEAR(sin(1.0), 0.8414709848078965);
	NEAR(cos(1.0), 0.5403023058681398);
	NEAR(tan(1.0), 1.5574077246549023);
	NEAR(sin(1e22), -0.8522008497671888);
	NEAR(asin(0.5), 0.5235987755982989);
	NEAR(acos(0.5), 1.0471975511965979);
	NEAR(atan(2.0), 1.1071487177940904);
	NEAR(atan2(-1.0, -1.0), -2.356194490192345);
	NEAR(sinh(1.0), 1.1752011936438014);
	NEAR(cosh(1.0), 1.5430806348152437);
	NEAR(tanh(0.5), 0.46211715726000973);
	NEAR(asinh(1.0), 0.881373587019543);
	NEAR(acosh(2.0), 1.3169578969248166);
	NEAR(atanh(0.5), 0.5493061443340548);
	NEAR(exp(1.0), 2.718281828459045);
	NEAR(exp2(0.5), 1.4142135623730951);
	NEAR(expm1(1e-10), 1.00000000005e-10);
	NEAR(log(10.0), 2.302585092994046);
	NEAR(log2(10.0), 3.321928094887362);
	NEAR(log10(2.0), 0.3010299956639812);
	NEAR(log1p(1e-10), 9.9999999995e-11);
	NEAR(pow(2.0, 0.5), 1.4142135623730951);
	NEAR(pow(10.0, 15.0), 1e15);
	NEAR(cbrt(27.0), 3.0);
	NEAR(hypot(3e200, 4e200), 5e200);
	NEAR(erf(0.5), 0.5204998778130465);
	NEAR(tgamma(5.0), 24.0);
	NEAR(lgamma(10.0), 12.801827480081469);
	NEAR(__exp10(3.0), 1000.0);
	struct pair both = __sincos_stret(1.0);
	NEAR(both.sin, 0.8414709848078965);
	NEAR(both.cos, 0.5403023058681398);
	CHECK(sinf(1.0f) == 0.84147098f && sqrtf(2.0f) == 1.41421356f && powf(2, 10) == 1024);

	CHECK(floor(-1.5) == -2 && ceil(-1.5) == -1 && trunc(-1.5) == -1 && round(2.5) == 3 && rint(2.5) == 2);
	CHECK(fma(1 + 0x1p-30, 1 - 0x1p-30, -1) == -0x1p-60);
	CHECK(fmod(7, 3) == 1 && remainder(7, 4) == -1 && fmax(1, NAN) == 1 && fdim(3, 5) == 0);
	SAME(lround(-2.5), -3);
	SAME(llrint(3.5), 4);
	SAME(ilogb(1000.0), 9);
	int power;
	CHECK(frexp(48.0, &power) == 0.75 && power == 6 && ldexp(0.75, 6) == 48 && scalbn(1.0, -1074) == 0x1p-1074);
	double whole;
	CHECK(modf(-3.25, &whole) == -0.25 && whole == -3);
	CHECK(nextafter(1.0, 2.0) == 1 + DBL_EPSILON && nexttoward(1.0, 0.0L) == 1 - DBL_EPSILON / 2);
	CHECK(copysign(1.0, -0.0) == -1 && signbit(-0.0) && !signbit(0.0L) && signbit(-1.0L));
	CHECK(isnan(sqrt(-1.0)) && isinf(exp(1000.0)) && !isfinite(log(0.0)) && isnormal(1.0) && !isnormal(0x1p-1074));
	SAME(fpclassify(0x1p-1074), FP_SUBNORMAL);
	SAME(fpclassify(0.0L), FP_ZERO);
	SAME(fpclassify(INFINITY), FP_INFINITE);

	// A long double is 80 bits on Intel and a double on ARM. It is its own function on both.
	long double root = sqrtl(2.0L);
	CHECK(fabsl(root * root - 2) <= 4 * LDBL_EPSILON);
	CHECK(fabsl(expl(logl(5.0L)) - 5) <= 16 * LDBL_EPSILON);
	CHECK(fabsl(sinl(0.5L) * sinl(0.5L) + cosl(0.5L) * cosl(0.5L) - 1) <= 4 * LDBL_EPSILON);
	CHECK(ldexpl(1.0L, 3) == 8 && floorl(-0.5L) == -1 && fmodl(7, 3) == 1 && nearbyintl(2.5L) == 2);
	SAME(lroundl(2.5L), 3);

	double complex number = cexp(I * M_PI);
	CHECK(fabs(creal(number) + 1) < 1e-15 && fabs(cimag(number)) < 1e-15);
	number = csqrt(-4.0);
	CHECK(creal(number) == 0 && cimag(number) == 2 && cabs(3 + 4 * I) == 5);

	fesetround(FE_UPWARD);
	CHECK(rint(1.25) == 2 && lrint(-1.75) == -1);
	fesetround(FE_TONEAREST);
	feclearexcept(FE_ALL_EXCEPT);
	volatile double zero = 0, one = 1 / zero;
	CHECK(fetestexcept(FE_DIVBYZERO) && isinf(one));
	return bench_wrong;
}
