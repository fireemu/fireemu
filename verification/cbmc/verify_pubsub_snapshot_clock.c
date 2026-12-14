/* Check the live port hook. Clock sampling and registry expiration are observations at the service boundary. */
#include <assert.h>
#include <time.h>

static int read_wall(clockid_t id, struct timespec *ts) {
  assert(id == CLOCK_MONOTONIC);
  ts->tv_sec = 1;
  ts->tv_nsec = 7;
  return 0;
}

#define clock_gettime read_wall
#include "../../native/pubsub/femu_ps_port.c"
#undef clock_gettime

/* ps_running_port scans every product slot: --unwind in verify-cbmc.sh must be one more than the slot count. */
_Static_assert(FEMU_SERVER_MAX_PRODUCT_PORTS + 1U == 7U, "update --unwind for proof_pubsub_snapshot_clock");

static femu_server_t server;
static ps_port_t port;
static int64_t logical;
static femu_ps_times_t pair;
static unsigned samples, expires;

uint64_t nondet_u64(void);
int64_t nondet_i64(void);
_Bool nondet_bool(void);
size_t nondet_size(void);
femu_ps_registry_t *nondet_registry(void);

femu_i128_t femu_vclock_sample(femu_vclock_t *vc, femu_i128_t source) {
  assert(vc == &server.clock);
  assert(source.hi == 0 && source.lo == 1000000007ULL);
  return (femu_i128_t){logical < 0 ? -1 : 0, (uint64_t)logical};
}

femu_ps_times_t femu_ps_service_times(femu_ps_service_t *svc, femu_ps_reading_t reading) {
  assert(svc == &port.svc && samples == 0U);
  assert(reading.logical == logical && reading.still == !server.clock.following);
  assert(reading.wall_nanos == 1000000007ULL);
  ++samples;
  return pair;
}

void femu_ps_expire_all(femu_ps_registry_t *reg, femu_ps_times_t times) {
  assert(reg == port.svc.reg && samples == 1U && expires == 0U);
  assert(times.logical == pair.logical && times.delivery == pair.delivery);
  assert(!port.delivery_stale);
  ++expires;
}

void proof_pubsub_snapshot_clock(void) {
  const uint64_t now = nondet_u64(), next = nondet_u64();
  size_t slot = nondet_size();
  __CPROVER_assume(slot < FEMU_SERVER_MAX_PRODUCT_PORTS);
  const bool enabled = nondet_bool(), allocated = nondet_bool();
  server.product_ops[slot] = enabled ? &femu_ps_product_ops : NULL;
  server.product_ctx[slot] = allocated ? &port : NULL;
  port.svc.reg = nondet_registry();
  server.clock.following = nondet_bool();
  logical = nondet_i64();
  pair = (femu_ps_times_t){logical, nondet_i64()};
  __CPROVER_assume(pair.delivery >= logical);
  femu_ps_port_clock_changed(&server);
  assert(samples == (enabled && allocated ? 1U : 0U));
  assert(expires == samples);
  assert(port.delivery_stale == (enabled && allocated));
  bool poll = femu_ps_clock_poll_due(port.delivery_stale, now, next);
  if (enabled && allocated) assert(poll);
  else assert(poll == (next <= now));
}
