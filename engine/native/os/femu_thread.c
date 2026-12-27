#include "femu_thread.h"
#include "femu_thread_rules.h"

#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
#include <signal.h>
#include <unistd.h>
#endif

#if defined(__APPLE__)
#include <sys/sysctl.h>
#elif defined(__linux__)
#include <stdio.h>
#elif defined(_WIN32)
#include <windows.h>
#endif

typedef struct {
  void *(*fn)(void *);
  void *arg;
} thread_trampoline_t;

static void *thread_entry(void *raw) {
  thread_trampoline_t ctx = *(thread_trampoline_t *)raw;
  free(raw);
#if defined(__APPLE__)
  (void)pthread_set_qos_class_self_np(QOS_CLASS_USER_INITIATED, 0);
#endif
  return ctx.fn(ctx.arg);
}

bool femu_thread_spawn(pthread_t *out, void *(*fn)(void *), void *arg) {
  if (!femu_thread_args_ok(out != NULL, fn != NULL)) return false;
  thread_trampoline_t *ctx = (thread_trampoline_t *)malloc(sizeof(*ctx));
  if (ctx == NULL) return false;
  ctx->fn = fn;
  ctx->arg = arg;

  pthread_attr_t attr;
  if (pthread_attr_init(&attr) != 0) {
    free(ctx);
    return false;
  }
  if (pthread_attr_setstacksize(&attr, FEMU_THREAD_STACK_BYTES) != 0) {
    (void)pthread_attr_destroy(&attr);
    free(ctx);
    return false;
  }

#ifndef _WIN32
  sigset_t blocked, prev;
  (void)sigemptyset(&blocked);
  (void)sigaddset(&blocked, SIGINT);
  (void)sigaddset(&blocked, SIGTERM);
  (void)sigaddset(&blocked, SIGHUP);
  (void)sigaddset(&blocked, SIGQUIT);
  if (pthread_sigmask(SIG_BLOCK, &blocked, &prev) != 0) {
    (void)pthread_attr_destroy(&attr);
    free(ctx);
    return false;
  }
#endif

  int rc = pthread_create(out, &attr, thread_entry, ctx);

#ifndef _WIN32
  if (pthread_sigmask(SIG_SETMASK, &prev, NULL) != 0) abort();
#endif
  (void)pthread_attr_destroy(&attr);
  if (rc != 0) {
    free(ctx);
    return false;
  }
  return true;
}

uint32_t femu_online_cpus(void) {
  uint32_t cpus = 0U;
  uint64_t quota = 0ULL, period = 0ULL;
#if defined(__APPLE__)
  int n = 0;
  size_t len = sizeof(n);
  if (sysctlbyname("hw.ncpu", &n, &len, NULL, 0) == 0 && n > 0) cpus = (uint32_t)n;
#elif defined(_WIN32)
  DWORD n = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
  if (n > 0U) cpus = (uint32_t)n;
#else
  long n = sysconf(_SC_NPROCESSORS_ONLN);
  if (n > 0) cpus = (uint32_t)n;
#if defined(__linux__)
  FILE *f = fopen("/sys/fs/cgroup/cpu.max", "re");
  if (f != NULL) {
    char quota_str[64] = {0};
    unsigned long long p = 0ULL;
    if (fscanf(f, "%63s %llu", quota_str, &p) == 2 && strcmp(quota_str, "max") != 0 && p > 0ULL) {
      quota = strtoull(quota_str, NULL, 10);
      period = (uint64_t)p;
    }
    fclose(f);
  }
#endif
#endif
  return femu_effective_cpus(cpus, quota, period);
}
