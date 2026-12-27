#include "femu_appcheck_pool.h"
#include "femu_appcheck_pool_rules.h"
#include "femu_thread.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>

/* lifecycle serializes user count and worker lifetime. The filler only takes lock so it can
 * interrupt generation and wipe temporary keys while the last user is joining. */
static pthread_mutex_t lifecycle = PTHREAD_MUTEX_INITIALIZER;
static size_t users;
static pthread_t worker;
static bool running;

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t demand = PTHREAD_COND_INITIALIZER;
static atomic_bool stopping;
static femu_rsa2048_key_t keys[FEMU_APPCHECK_POOL_CAP];
static uint32_t count;
#ifdef FEMU_TEST_ALLOC_COUNTERS
static unsigned hits;
#endif

static bool pool_cancelled(const void *ctx) {
  (void)ctx;
  return atomic_load_explicit(&stopping, memory_order_relaxed);
}

static void *pool_fill(void *ctx) {
  (void)ctx;
  pthread_mutex_lock(&lock);
  while (!pool_cancelled(NULL)) {
    if (!femu_ac_pool_refill(count, pool_cancelled(NULL))) {
      pthread_cond_wait(&demand, &lock);
      continue;
    }
    pthread_mutex_unlock(&lock);
    femu_rsa2048_key_t fresh;
    bool ok = femu_rsa2048_generate_cancellable(&fresh, pool_cancelled, NULL);
    pthread_mutex_lock(&lock);
    if (ok && femu_ac_pool_refill(count, pool_cancelled(NULL))) keys[count++] = fresh;
    femu_rsa2048_wipe(&fresh);
    /* On RNG failure, pause refilling until the next acquire request. */
    if (!ok && !pool_cancelled(NULL)) pthread_cond_wait(&demand, &lock);
  }
  pthread_mutex_unlock(&lock);
  return NULL;
}

bool femu_appcheck_pool_acquire(femu_rsa2048_key_t *out, bool (*cancel)(const void *), const void *ctx) {
  pthread_mutex_lock(&lifecycle);
  ++users;
  /* Caller will still call release even when cancelled; only track the consumer count. */
  if (cancel && cancel(ctx)) {
    pthread_mutex_unlock(&lifecycle);
    return false;
  }
  pthread_mutex_lock(&lock);
  if (cancel && cancel(ctx)) {
    pthread_mutex_unlock(&lock);
    pthread_mutex_unlock(&lifecycle);
    return false;
  }
  uint32_t slot = femu_ac_pool_slot(count);
  if (slot < FEMU_APPCHECK_POOL_CAP) {
    count = slot;
    *out = keys[slot];
    femu_rsa2048_wipe(&keys[slot]);
#ifdef FEMU_TEST_ALLOC_COUNTERS
    ++hits;
#endif
  }
  pthread_cond_signal(&demand);
  pthread_mutex_unlock(&lock);
  if (femu_ac_pool_start(running, users)) running = femu_thread_spawn(&worker, pool_fill, NULL);
  pthread_mutex_unlock(&lifecycle);
  return slot < FEMU_APPCHECK_POOL_CAP || femu_rsa2048_generate_cancellable(out, cancel, ctx);
}

void femu_appcheck_pool_release(void) {
  pthread_mutex_lock(&lifecycle);
  if (--users == 0 && running) {
    pthread_mutex_lock(&lock);
    atomic_store_explicit(&stopping, true, memory_order_relaxed);
    pthread_cond_signal(&demand);
    pthread_mutex_unlock(&lock);
    if (pthread_join(worker, NULL) != 0) abort();
    running = false;
    while (count) femu_rsa2048_wipe(&keys[--count]);
#ifdef FEMU_TEST_ALLOC_COUNTERS
    hits = 0;
#endif
    atomic_store_explicit(&stopping, false, memory_order_relaxed);
  }
  pthread_mutex_unlock(&lifecycle);
}

#ifdef FEMU_TEST_ALLOC_COUNTERS
unsigned femu_appcheck_pool_debug_ready(void) {
  pthread_mutex_lock(&lifecycle);
  pthread_mutex_lock(&lock);
  unsigned ready = count;
  pthread_mutex_unlock(&lock);
  pthread_mutex_unlock(&lifecycle);
  return ready;
}

unsigned femu_appcheck_pool_debug_hits(void) {
  pthread_mutex_lock(&lifecycle);
  unsigned result = hits;
  pthread_mutex_unlock(&lifecycle);
  return result;
}
#endif
