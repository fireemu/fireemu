/* Single-threaded allocation injection. CBMC has no model of Darwin's __c11_atomic_* builtins. */
#include <stdatomic.h>
#undef atomic_load_explicit
#undef atomic_store_explicit
#undef atomic_fetch_add_explicit
#define atomic_load_explicit(p, order) (*(p))
#define atomic_store_explicit(p, value, order) (*(p) = (value))
#define atomic_fetch_add_explicit(p, value, order) ((*(p) += (value)) - (value))
