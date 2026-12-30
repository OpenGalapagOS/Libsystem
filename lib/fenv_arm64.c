// SPDX-License-Identifier: Apache-2.0
// The floating point environment of ARM: the FPSR, which says what happened, and the FPCR, which says
// how to compute (tools/sdk/arm64/fenv.h).
#include <fenv.h>
#include <stdint.h>

// The bits of the FPCR that stop the program are as far to the left of the exceptions.
#define TRAPS(excepts) ((uint64_t)(excepts) << 8)

const fenv_t _FE_DFL_ENV = {0, 0};
const fenv_t _FE_DFL_DISABLE_DENORMS_ENV = {0, __fpcr_flush_to_zero};

static uint64_t fpsr(void)
{
	uint64_t value;
	__asm__ volatile("mrs %0, fpsr" : "=r"(value));
	return value;
}
static void set_fpsr(uint64_t value) { __asm__ volatile("msr fpsr, %0" : : "r"(value)); }

static uint64_t fpcr(void)
{
	uint64_t value;
	__asm__ volatile("mrs %0, fpcr" : "=r"(value));
	return value;
}
static void set_fpcr(uint64_t value) { __asm__ volatile("msr fpcr, %0" : : "r"(value)); }

int feclearexcept(int excepts)
{
	set_fpsr(fpsr() & ~(uint64_t)(excepts & FE_ALL_EXCEPT));
	return 0;
}

int fetestexcept(int excepts) { return fpsr() & excepts & FE_ALL_EXCEPT; }

int fegetexceptflag(fexcept_t *flagp, int excepts)
{
	*flagp = fetestexcept(excepts);
	return 0;
}

int fesetexceptflag(const fexcept_t *flagp, int excepts)
{
	excepts &= FE_ALL_EXCEPT;
	set_fpsr((fpsr() & ~(uint64_t)excepts) | (*flagp & excepts));
	return 0;
}

int feraiseexcept(int excepts)
{
	excepts &= FE_ALL_EXCEPT;
	if (!(fpcr() & TRAPS(excepts))) {
		set_fpsr(fpsr() | excepts);
		return 0;
	}
	// The program is to stop at one of them, and only an operation that has it does that.
	double zero = 0, one = 1, large = 0x1p1023, small = 0x1p-1022, result;
	if (excepts & FE_INVALID) {
		__asm__ volatile("fdiv %d0, %d1, %d1" : "=w"(result) : "w"(zero));
	}
	if (excepts & FE_DIVBYZERO) {
		__asm__ volatile("fdiv %d0, %d1, %d2" : "=w"(result) : "w"(one), "w"(zero));
	}
	if (excepts & FE_OVERFLOW) {
		__asm__ volatile("fmul %d0, %d1, %d1" : "=w"(result) : "w"(large));
	}
	if (excepts & FE_UNDERFLOW) {
		__asm__ volatile("fmul %d0, %d1, %d1" : "=w"(result) : "w"(small));
	}
	if (excepts & FE_INEXACT) {
		__asm__ volatile("fadd %d0, %d1, %d2" : "=w"(result) : "w"(large), "w"(one));
	}
	set_fpsr(fpsr() | excepts);
	return 0;
}

int fegetround(void) { return fpcr() & FE_TOWARDZERO; }

int fesetround(int round)
{
	if (round & ~FE_TOWARDZERO) {
		return 1;
	}
	set_fpcr((fpcr() & ~(uint64_t)FE_TOWARDZERO) | round);
	return 0;
}

int fegetenv(fenv_t *envp)
{
	*envp = (fenv_t){.__fpsr = fpsr(), .__fpcr = fpcr()};
	return 0;
}

int fesetenv(const fenv_t *envp)
{
	set_fpcr(envp->__fpcr);
	set_fpsr(envp->__fpsr);
	return 0;
}

int feholdexcept(fenv_t *envp)
{
	fegetenv(envp);
	set_fpsr(envp->__fpsr & ~(uint64_t)FE_ALL_EXCEPT);
	set_fpcr(envp->__fpcr & ~TRAPS(FE_ALL_EXCEPT));
	return 0;
}

int feupdateenv(const fenv_t *envp)
{
	int raised = fetestexcept(FE_ALL_EXCEPT);
	fesetenv(envp);
	return feraiseexcept(raised);
}
