# SPDX-License-Identifier: Apache-2.0
"""Tests of the floating point environment (lib/fenv_*.c) on the computer that builds: as a program for
each processor, of which the other one's runs in QEMU."""

import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent.parent.parent
WORK = pathlib.Path(os.environ.get("LIBSYSTEM_WORK") or HERE / ".scratch/work").resolve()
PROCESSORS = {
    "x86_64": (["cc"], [], WORK / "src/Libm/Source/Intel/fenv.h"),
    "arm64": (["aarch64-linux-gnu-gcc", "-static"], ["qemu-aarch64"], HERE / "tools/sdk/arm64/fenv.h"),
}

# Says the line of the first thing that is not as C's standard has it.
PROGRAM = """
#include <fenv.h>
#include <stdio.h>
#ifdef __x86_64__
#define FE_DFL_DISABLE_DENORMS_ENV FE_DFL_DISABLE_SSE_DENORMS_ENV
#endif
#define HOLDS(what) do { if (!(what)) { printf("line %d: %s\\n", __LINE__, #what); return 1; } } while (0)

static volatile double zero = 0, one = 1, three = 3, large = 0x1.fffffffffffffp1023, small = 0x1p-1022;
static volatile double result;

int main(void)
{
	static const int each[] = {FE_INVALID, FE_DIVBYZERO, FE_OVERFLOW, FE_UNDERFLOW, FE_INEXACT};
	fenv_t before, held;
	fexcept_t flags;

	HOLDS(fegetround() == FE_TONEAREST);
	feclearexcept(FE_ALL_EXCEPT);
	HOLDS(fetestexcept(FE_ALL_EXCEPT) == 0);

	// What an operation does is seen under its own name.
	result = zero / zero;
	HOLDS(fetestexcept(FE_ALL_EXCEPT) == FE_INVALID);
	feclearexcept(FE_ALL_EXCEPT);
	result = one / zero;
	HOLDS(fetestexcept(FE_ALL_EXCEPT) == FE_DIVBYZERO);
	feclearexcept(FE_ALL_EXCEPT);
	result = large * large;
	HOLDS(fetestexcept(FE_ALL_EXCEPT) == (FE_OVERFLOW | FE_INEXACT));
	feclearexcept(FE_ALL_EXCEPT);
	result = small * small;
	HOLDS(fetestexcept(FE_ALL_EXCEPT) == (FE_UNDERFLOW | FE_INEXACT));
	feclearexcept(FE_INEXACT);
	HOLDS(fetestexcept(FE_ALL_EXCEPT) == FE_UNDERFLOW);
	feclearexcept(FE_ALL_EXCEPT);

	for (int at = 0; at < 5; at++) {
		HOLDS(feraiseexcept(each[at]) == 0);
		HOLDS(fetestexcept(each[at]) == each[at]);
		HOLDS(fegetexceptflag(&flags, FE_ALL_EXCEPT) == 0);
		feclearexcept(FE_ALL_EXCEPT);
		HOLDS(fetestexcept(FE_ALL_EXCEPT) == 0);
		HOLDS(fesetexceptflag(&flags, each[at]) == 0);
		HOLDS(fetestexcept(FE_ALL_EXCEPT) == each[at]);
		feclearexcept(FE_ALL_EXCEPT);
	}

	// Each way to round changes what is computed.
	HOLDS(fesetround(FE_UPWARD) == 0 && fegetround() == FE_UPWARD);
	volatile double up = one / three, minus_up = -one / three;
	HOLDS(fesetround(FE_DOWNWARD) == 0 && fegetround() == FE_DOWNWARD);
	volatile double down = one / three, minus_down = -one / three;
	HOLDS(fesetround(FE_TOWARDZERO) == 0 && fegetround() == FE_TOWARDZERO);
	volatile double toward = one / three, minus_toward = -one / three;
	HOLDS(down < up && minus_down < minus_up);
	HOLDS(toward == down && minus_toward == minus_up);
	HOLDS(fesetround(1) != 0 && fegetround() == FE_TOWARDZERO);

	// The whole of it is kept and brought back.
	feclearexcept(FE_ALL_EXCEPT);
	feraiseexcept(FE_DIVBYZERO);
	HOLDS(fegetenv(&before) == 0);
	HOLDS(fesetenv(FE_DFL_ENV) == 0);
	HOLDS(fegetround() == FE_TONEAREST && fetestexcept(FE_ALL_EXCEPT) == 0);
	HOLDS(fesetenv(&before) == 0);
	HOLDS(fegetround() == FE_TOWARDZERO && fetestexcept(FE_ALL_EXCEPT) == FE_DIVBYZERO);
	HOLDS(feholdexcept(&held) == 0);
	HOLDS(fegetround() == FE_TOWARDZERO && fetestexcept(FE_ALL_EXCEPT) == 0);
	result = zero / zero;
	fesetround(FE_UPWARD);
	HOLDS(feupdateenv(&held) == 0);
	HOLDS(fegetround() == FE_TOWARDZERO);
	HOLDS(fetestexcept(FE_ALL_EXCEPT) == (FE_DIVBYZERO | FE_INVALID));

	// The environment that takes numbers too small to be normal as 0.
	fesetenv(FE_DFL_ENV);
	HOLDS(small / three != 0);
	fesetenv(FE_DFL_DISABLE_DENORMS_ENV);
	result = small / three;
	fesetenv(FE_DFL_ENV);
	HOLDS(result == 0);
	return 0;
}
"""


class Environment(unittest.TestCase):
    def test_o_fr6_it_is_as_the_standard_has_it_on_each_processor(self):
        for name, (compiler, runner, header) in PROCESSORS.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as folder:
                folder = pathlib.Path(folder)
                shutil.copyfile(header, folder / "fenv.h")
                (folder / "program.c").write_text(PROGRAM)
                subprocess.run([*compiler, "-O2", "-std=gnu17", "-frounding-math", "-w", "-I", folder,
                                folder / "program.c", HERE / f"lib/fenv_{name}.c", "-o", folder / "program"],
                               check=True)
                done = subprocess.run([*runner, folder / "program"], text=True, stdout=subprocess.PIPE)
                self.assertEqual((done.returncode, done.stdout), (0, ""))


if __name__ == "__main__":
    unittest.main()
