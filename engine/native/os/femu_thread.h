#ifndef FEMU_THREAD_H
#define FEMU_THREAD_H

/* Thread creation and host CPU topology helpers shared by Test World shards and auxiliary workers.
 *
 * Every auxiliary thread is created with an explicit 8 MiB stack (matching 128-level CEL rule
 * parsing which can exceed macOS's 512 KiB and musl's 128 KiB default secondary-thread stacks),
 * with daemon shutdown signals (SIGINT, SIGTERM, SIGHUP, SIGQUIT) blocked prior to pthread_create
 * so signals stay on the Root reactor, and with QOS_CLASS_USER_INITIATED on macOS Apple Silicon. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <pthread.h>

#define FEMU_THREAD_STACK_BYTES ((size_t)8U * 1024U * 1024U)

/* Spawns a joinable thread with 8 MiB stack, blocked shutdown signals, and interactive QoS on macOS. */
bool femu_thread_spawn(pthread_t *out, void *(*fn)(void *), void *arg);

/* Returns the effective online logical CPU count (>= 1), respecting Linux cgroup cpu.max when present. */
uint32_t femu_online_cpus(void);

#endif
