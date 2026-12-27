/* The poll backend, the one Windows runs, built on this system: it must hold more descriptors than a fixed small table. */
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <unistd.h>

#include <fcntl.h>
#include "femu_event_loop.h"
#include "femu_event_loop_decide.h"
#include "femu_wake.h"

#ifndef FEMU_EVENT_LOOP_POLL
#error "build this test with -DFEMU_EVENT_LOOP_POLL"
#endif

#define PIPES 1500U

#define CHECK(cond) \
  do { \
    if (!(cond)) { \
      fprintf(stderr, "TEST FAILED at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
      exit(1); \
    } \
  } while (0)

static int pipes[PIPES][2];
static bool seen[PIPES];

/* Collect the ready pipes until a wait reports none, in `seen`. Each answer must carry its own descriptor and data. */
static size_t ready_pipes(femu_event_loop_t *loop, uint32_t expected) {
  femu_io_event_t events[FEMU_EVENT_LOOP_MAX_EVENTS];
  size_t total = 0U;
  for (size_t i = 0U; i < PIPES; i++) seen[i] = false;
  for (;;) {
    int n = femu_event_loop_wait(loop, events, FEMU_EVENT_LOOP_MAX_EVENTS, 0);
    CHECK(n >= 0);
    if (n == 0) return total;
    for (int i = 0; i < n; i++) {
      size_t at = (size_t)((int (*)[2])events[i].user_data - pipes);
      char byte;
      CHECK(at < PIPES && events[i].fd == pipes[at][0] && (events[i].events & expected) == expected && !seen[at]);
      CHECK(read(pipes[at][0], &byte, 1U) == 1);
      seen[at] = true;
      total++;
    }
  }
}

/* Notifier claimed armed first, with only the OS write still delayed. */
static bool claim_wake(void *ctx) {
  femu_wake_t *wake = ctx;
  return !atomic_exchange(&wake->armed, false);
}

int main(void) {
  CHECK(femu_wake_peer_matches(1, 2, 1, 2));
  CHECK(!femu_wake_peer_matches(1, 2, 3, 2));
  CHECK(!femu_wake_peer_matches(1, 2, 1, 3));
  struct rlimit limit;
  CHECK(getrlimit(RLIMIT_NOFILE, &limit) == 0);
  if (limit.rlim_cur < 2U * PIPES + 64U) {
    limit.rlim_cur = 2U * PIPES + 64U;
    CHECK(setrlimit(RLIMIT_NOFILE, &limit) == 0);
  }
  femu_event_loop_t loop;
  CHECK(femu_event_loop_init(&loop));
  CHECK(loop.backend_fd == -1);
  for (size_t i = 0U; i < PIPES; i++) {
    CHECK(pipe(pipes[i]) == 0);
    CHECK(femu_event_loop_add(&loop, pipes[i][0], FEMU_EV_READ, &pipes[i]));
  }
  CHECK(loop.poll_count == PIPES);
  CHECK(ready_pipes(&loop, FEMU_EV_READ) == 0U);
  CHECK(loop.poll_start == 1U);

  /* Every one is watched, the last ones registered included. */
  for (size_t i = 0U; i < PIPES; i++) CHECK(write(pipes[i][1], "a", 1U) == 1);
  /* Leave every pipe readable. Even a one-event budget must reach the last slot. */
  for (size_t i = 0; i < PIPES; i++) {
    femu_io_event_t one;
    CHECK(femu_event_loop_wait(&loop, &one, 1, 0) == 1);
    size_t at = (size_t)((int (*)[2])one.user_data - pipes);
    CHECK(at < PIPES && !seen[at]);
    seen[at] = true;
  }
  CHECK(ready_pipes(&loop, FEMU_EV_READ) == PIPES);

  /* A removed one is silent, and the rest keep their own data after the table is compacted. */
  for (size_t i = 0U; i < PIPES; i += 3U) femu_event_loop_del(&loop, pipes[i][0]);
  CHECK(loop.poll_count == PIPES - (PIPES + 2U) / 3U);
  for (size_t i = 0U; i < PIPES; i++) CHECK(write(pipes[i][1], "b", 1U) == 1);
  CHECK(ready_pipes(&loop, FEMU_EV_READ) == loop.poll_count);
  for (size_t i = 0U; i < PIPES; i++) CHECK(seen[i] == (i % 3U != 0U));

  /* A removed descriptor cannot be modified, and one added again reports what it missed. */
  CHECK(!femu_event_loop_mod(&loop, pipes[0][0], FEMU_EV_READ, &pipes[0]));
  for (size_t i = 0U; i < PIPES; i += 3U) CHECK(femu_event_loop_add(&loop, pipes[i][0], FEMU_EV_READ, &pipes[i]));
  CHECK(ready_pipes(&loop, FEMU_EV_READ) == (PIPES + 2U) / 3U);

  /* The interest and the data of a late slot can be changed. */
  femu_io_event_t event;
  int out = pipes[PIPES - 1U][1];
  CHECK(femu_event_loop_add(&loop, out, FEMU_EV_READ, NULL));
  CHECK(femu_event_loop_mod(&loop, out, FEMU_EV_WRITE, &loop));
  CHECK(femu_event_loop_wait(&loop, &event, 1U, 0) == 1);
  CHECK(event.fd == out && event.user_data == &loop && (event.events & FEMU_EV_WRITE) != 0U);

  femu_event_loop_destroy(&loop);
  CHECK(loop.poll_slots == NULL && loop.poll_set == NULL && loop.poll_count == 0U);
  for (size_t i = 0U; i < PIPES; i++) {
    (void)close(pipes[i][0]);
    (void)close(pipes[i][1]);
  }
  femu_wake_t wake;
  CHECK(femu_event_loop_init_direct(&loop) && femu_wake_init(&wake, &loop));
  CHECK((fcntl(wake.reader, F_GETFD) & FD_CLOEXEC) && (fcntl(wake.writer, F_GETFD) & FD_CLOEXEC));
  CHECK(femu_wake_wait(&wake, &loop, &event, 1, 1, claim_wake, &wake) == 0);
  CHECK(wake.missed_wakeups == 0);
  femu_wake_destroy(&wake);
  femu_event_loop_destroy(&loop);
  puts("event loop poll backend: ok");
  return 0;
}
