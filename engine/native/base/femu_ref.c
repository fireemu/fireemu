#include "femu_ref.h"

#include <pthread.h>
#include <stdlib.h>

_Atomic bool g_femu_mt_shared = false;
static pthread_mutex_t g_mt_shared_lock = PTHREAD_MUTEX_INITIALIZER;
static size_t g_mt_shared_pools;

void femu_mt_shared_acquire(void) {
  pthread_mutex_lock(&g_mt_shared_lock);
  if (g_mt_shared_pools++ == 0) atomic_store_explicit(&g_femu_mt_shared, true, memory_order_relaxed);
  pthread_mutex_unlock(&g_mt_shared_lock);
}

void femu_mt_shared_release(void) {
  pthread_mutex_lock(&g_mt_shared_lock);
  if (!g_mt_shared_pools) abort();
  if (--g_mt_shared_pools == 0) atomic_store_explicit(&g_femu_mt_shared, false, memory_order_relaxed);
  pthread_mutex_unlock(&g_mt_shared_lock);
}
