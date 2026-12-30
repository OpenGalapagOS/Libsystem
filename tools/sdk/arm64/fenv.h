/* SPDX-License-Identifier: Apache-2.0 */
/* The floating point environment on ARM. Apple's Libm was published for Intel and 32-bit ARM alone. The
 * values here are the bits of the processor's two registers, the FPSR and the FPCR, as Arm describes
 * them, and the names and the size of fenv_t are those LLVM's libc uses on macOS. */
#ifndef __FENV_H__
#define __FENV_H__

typedef struct {
	unsigned long long __fpsr;
	unsigned long long __fpcr;
} fenv_t;
typedef unsigned short fexcept_t;

/* Exceptions, as the FPSR says that they happened. */
#define FE_INVALID      0x0001
#define FE_DIVBYZERO    0x0002
#define FE_OVERFLOW     0x0004
#define FE_UNDERFLOW    0x0008
#define FE_INEXACT      0x0010
/* A number too small to be normal was taken as 0. */
#define FE_FLUSHTOZERO  0x0080
#define FE_ALL_EXCEPT   0x009f

/* Rounding, as the FPCR has it. */
#define FE_TONEAREST    0x00000000
#define FE_UPWARD       0x00400000
#define FE_DOWNWARD     0x00800000
#define FE_TOWARDZERO   0x00c00000

/* What the FPCR is told to stop the program for, and to take small numbers as 0. */
enum {
	__fpcr_trap_invalid   = 0x00000100,
	__fpcr_trap_divbyzero = 0x00000200,
	__fpcr_trap_overflow  = 0x00000400,
	__fpcr_trap_underflow = 0x00000800,
	__fpcr_trap_inexact   = 0x00001000,
	__fpcr_trap_denormal  = 0x00008000,
	__fpcr_flush_to_zero  = 0x01000000,
};

#ifdef __cplusplus
extern "C" {
#endif

extern const fenv_t _FE_DFL_ENV;
#define FE_DFL_ENV (&_FE_DFL_ENV)
extern const fenv_t _FE_DFL_DISABLE_DENORMS_ENV;
#define FE_DFL_DISABLE_DENORMS_ENV (&_FE_DFL_DISABLE_DENORMS_ENV)

extern int feclearexcept(int);
extern int fegetexceptflag(fexcept_t *, int);
extern int feraiseexcept(int);
extern int fesetexceptflag(const fexcept_t *, int);
extern int fetestexcept(int);
extern int fegetround(void);
extern int fesetround(int);
extern int fegetenv(fenv_t *);
extern int feholdexcept(fenv_t *);
extern int fesetenv(const fenv_t *);
extern int feupdateenv(const fenv_t *);

#ifdef __cplusplus
}
#endif

#endif /* __FENV_H__ */
