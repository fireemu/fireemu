#ifndef FEMU_REF_H
#define FEMU_REF_H

/* Reference-count and single-word weight-cache primitives shared across Root and Test World shards.
 *
 * When no shard thread exists (`g_femu_mt_shared == false`), retain/release/unique use plain relaxed
 * loads/stores without RMW instructions so single-instance (0-world) performance is unaffected.
 * Before spawning the first shard thread, Root sets `g_femu_mt_shared = true`; only after joining
 * all shard threads does Root reset it to `false`.
 *
 * Release synchronization avoids `atomic_thread_fence(memory_order_acquire)` in favor of an
 * acquire load on the reference count itself, which is both valid C11 synchronization and tracked
 * cleanly by ThreadSanitizer without GCC `-Wtsan` warnings. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_ref_rules.h"

#ifdef C2PULSE
typedef struct {
  size_t count;
} femu_ref_t;

typedef struct {
  uint64_t encoded;
} femu_atomic_weight_t;
#else
#include <stdatomic.h>

typedef struct {
  _Atomic size_t count;
} femu_ref_t;

typedef struct {
  _Atomic uint64_t encoded;
} femu_atomic_weight_t;

extern _Atomic bool g_femu_mt_shared;
void femu_mt_shared_acquire(void);
void femu_mt_shared_release(void);

static inline void femu_ref_init(femu_ref_t *r, size_t n) {
  atomic_init(&r->count, n);
}

static inline size_t femu_ref_load_relaxed(const femu_ref_t *r) {
  return atomic_load_explicit(&r->count, memory_order_relaxed);
}

static inline void femu_ref_retain_mode(femu_ref_t *r, bool shared) {
  if (shared) {
    (void)atomic_fetch_add_explicit(&r->count, 1U, memory_order_relaxed);
    return;
  }
  size_t cur = atomic_load_explicit(&r->count, memory_order_relaxed);
  atomic_store_explicit(&r->count, cur + 1U, memory_order_relaxed);
}

static inline void femu_ref_retain(femu_ref_t *r) {
  femu_ref_retain_mode(r, atomic_load_explicit(&g_femu_mt_shared, memory_order_relaxed));
}

/* Returns true iff this call released the final reference and the caller must destroy the object. */
static inline bool femu_ref_release_mode(femu_ref_t *r, bool shared) {
  if (!shared) {
    size_t old = atomic_load_explicit(&r->count, memory_order_relaxed);
    atomic_store_explicit(&r->count, old - 1U, memory_order_relaxed);
    return femu_ref_is_last(old);
  }
  size_t old = atomic_fetch_sub_explicit(&r->count, 1U, memory_order_release);
  if (!femu_ref_is_last(old)) return false;
  (void)atomic_load_explicit(&r->count, memory_order_acquire);
  return true;
}

static inline bool femu_ref_release(femu_ref_t *r) {
  return femu_ref_release_mode(r, atomic_load_explicit(&g_femu_mt_shared, memory_order_relaxed));
}

/* Top-down exclusivity check: uses acquire ordering when shared so prior reads by threads that
 * released their reference happen-before any subsequent in-place mutation. */
static inline bool femu_ref_unique_mode(const femu_ref_t *r, bool shared) {
  if (!shared) {
    return atomic_load_explicit(&r->count, memory_order_relaxed) == 1U;
  }
  return atomic_load_explicit(&r->count, memory_order_acquire) == 1U;
}

static inline bool femu_ref_unique(const femu_ref_t *r) {
  return femu_ref_unique_mode(r, atomic_load_explicit(&g_femu_mt_shared, memory_order_relaxed));
}

static inline void femu_weight_cache_clear(femu_atomic_weight_t *w) {
  atomic_store_explicit(&w->encoded, 0U, memory_order_relaxed);
}

static inline bool femu_weight_cache_load(const femu_atomic_weight_t *w, uint64_t *out_sum) {
  return femu_weight_decode(atomic_load_explicit(&w->encoded, memory_order_relaxed), out_sum);
}

static inline void femu_weight_cache_store(femu_atomic_weight_t *w, uint64_t sum) {
  uint64_t enc = femu_weight_encode(sum);
  if (enc != 0U) {
    atomic_store_explicit(&w->encoded, enc, memory_order_relaxed);
  }
}

#endif /* !C2PULSE */

#endif
