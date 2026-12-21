#include <assert.h>
#define FEMU_CONTROL_PICK_LIMIT 3U
#include "femu_listener_policy.h"

uint16_t nondet_port(void);
_Bool nondet_bool(void);

static bool disabled;
static uint16_t requested, ports[3], offered[3];
static bool fails[3], closed[3];
static size_t calls, releases;

static int scripted_pick(uint16_t port, uint16_t *bound) {
  assert(calls < 3U && releases == 0U);
  assert(port == (disabled ? 0U : requested));
  size_t index = calls++;
  if (fails[index]) return -1;
  *bound = offered[index];
  return (int)index;
}

static void release_pick(int *fd) {
  assert(*fd >= 0 && (size_t)*fd < calls && !fails[*fd] && !closed[*fd]);
  closed[*fd] = true;
  releases++;
  *fd = -1;
}

void proof_control_port_pick(void) {
  bool v4 = nondet_bool(), mapped = nondet_bool(), local = nondet_bool();
  uint8_t first = (uint8_t)nondet_port();
  assert(femu_peer_loopback(v4, mapped, local, first) ==
         (((v4 || mapped) && first == 127U) || (!v4 && !mapped && local)));
  disabled = nondet_bool();
  requested = nondet_port();
  for (size_t i = 0U; i < 3U; i++) {
    ports[i] = nondet_port();
    offered[i] = nondet_port();
    fails[i] = nondet_bool();
    __CPROVER_assume(offered[i] != 0U);
  }
  uint16_t bound = 0U;
  int fd = femu_choose_control_listener(disabled, requested, ports, 3U, &bound, scripted_pick, release_pick);
  assert(calls >= 1U && calls <= 3U);
  for (size_t i = 0U; i < calls; i++) {
    bool conflict = offered[i] == ports[0] || offered[i] == ports[1] || offered[i] == ports[2];
    bool rejected = disabled && conflict && !fails[i];
    assert(closed[i] == rejected);
    if (i + 1U < calls) assert(rejected);
    if (i + 1U == calls) {
      assert(!rejected || calls == 3U);
      if (fails[i] || rejected) assert(fd == -1 && bound == 0U);
      else assert(fd == (int)i && bound == offered[i]);
    }
  }
  assert(releases == calls - 1U || releases == calls);
}
