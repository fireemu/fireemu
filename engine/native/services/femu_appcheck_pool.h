#ifndef FEMU_APPCHECK_POOL_H
#define FEMU_APPCHECK_POOL_H

#include "femu_crypto.h"

/* Call once per instance that needs a key; if the pool is empty the caller generates its own.
 * Always call release once on teardown even on failure or cancellation. Keys are never returned. */
bool femu_appcheck_pool_acquire(femu_rsa2048_key_t *out, bool (*cancel)(const void *), const void *ctx);
void femu_appcheck_pool_release(void);

#ifdef FEMU_TEST_ALLOC_COUNTERS
unsigned femu_appcheck_pool_debug_ready(void);
unsigned femu_appcheck_pool_debug_hits(void);
#endif

#endif
