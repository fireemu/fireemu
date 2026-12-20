#ifndef FEMU_CBMC_FINITE_H
#define FEMU_CBMC_FINITE_H

#include <math.h>

/* CBMC 6.6 has no body for glibc's __builtin_isfinite. Use its IEEE predicate
 * only for double expressions in the harnesses that include this header.
 * proof_finite_binary64 checks the mapping against all exponent patterns. */
#if defined(__CPROVER__) && defined(__GLIBC__)
#undef isfinite
#define isfinite(x) _Generic((x), double: __CPROVER_isfinited(x))
#endif

#endif
