#ifndef FEMU_PS_PUSHER_H
#define FEMU_PS_PUSHER_H

/* Push delivery over the network (reference lib.rs `run_push_dispatcher`, `run_push_quantum`,
 * `deliver_push_messages`, push.rs `deliver`): at most one worker per push subscription and FEMU_PS_PUSH_MAX_WORKERS
 * in all. A worker pulls up to 100 messages and posts them one request at a time to the loopback endpoint, on a
 * non-blocking socket the reactor wakes for. An acknowledging answer acknowledges the message; any other answer, a
 * transport failure or the ack deadline passing nacks only that message. The worker continues its batch and backs off
 * the next scan once per failed batch (100 ms doubling to 60 s). A successful batch clears it. A subscription deleted,
 * recreated or turned back to pull while its worker runs is left alone: the worker stops and its leases lapse.
 *
 * The request carries no credential: only Host, Content-Type, Content-Length and Connection. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_event_loop.h"
#include "femu_ps_service.h"

typedef struct femu_ps_pusher femu_ps_pusher_t;

/* NULL when memory runs out. `loop` (may be NULL) is woken by the workers' sockets. */
femu_ps_pusher_t *femu_ps_pusher_new(femu_ps_service_t *svc, femu_event_loop_t *loop);
/* Closes every connection; leases taken stay for the broker to expire. */
void femu_ps_pusher_free(femu_ps_pusher_t *pusher);

/* One turn: every in-flight request makes what progress its socket allows (`now_ms` times the ack deadline), and
 * with `scan` every push subscription without a worker or a backoff in force at `at` gets one when it has messages. */
void femu_ps_pusher_tick(femu_ps_pusher_t *pusher, femu_ps_reading_t at, uint64_t now_ms, bool scan);

/* Whether a finished batch asks for another scan right away (the reference's `Continue`). Cleared by the call. */
bool femu_ps_pusher_take_rescan(femu_ps_pusher_t *pusher)
  _ensures(return == _old(pusher->rescan) && !pusher->rescan)
  _ensures(pusher->worker_count == _old(pusher->worker_count));

/* Workers in flight. */
size_t femu_ps_pusher_active(const femu_ps_pusher_t *pusher)
  _ensures(return == pusher->worker_count);

/* The instant (logical nanoseconds) push delivery to `subscription` may resume and its consecutive failures; false
 * when no backoff is recorded (`push_backoff_resume_at`). */
bool femu_ps_pusher_backoff(const femu_ps_pusher_t *pusher, femu_slice_t subscription, int64_t *resume_at,
                            uint32_t *failures);

#endif
