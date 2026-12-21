#ifndef FEMU_LISTENER_POLICY_H
#define FEMU_LISTENER_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* IPv4-mapped IPv6 peers use the embedded IPv4 address, as in IpAddr::to_canonical. */
static inline bool femu_peer_loopback(bool ipv4, bool mapped, bool ipv6_loopback, uint8_t first)
  _ensures(return == ((ipv4 || mapped) ? first == 127 : ipv6_loopback))
{
  if (ipv4 || mapped) return first == 127U;
  return ipv6_loopback;
}

/* Return a configured port's index, or the list length for a fresh candidate. */
static inline size_t femu_control_port_match(_array const uint16_t *ports, size_t count, uint16_t offered)
  _requires(count <= ports._length)
  _ensures(return <= count)
  _ensures(return < count ==> ports[return] == offered)
  _ensures(return == count ==> _forall(size_t k, k < count ==> ports[k] != offered))
{
  size_t i = count;
  while (i > 0U)
    _invariant(i <= count && count <= ports._length)
    _invariant(_forall(size_t k, (i <= k && k < count) ==> ports[k] != offered))
    _decreases(i)
  {
    size_t previous = i - 1U;
    if (ports[previous] == offered) return previous;
    i = previous;
  }
  return count;
}

/* The first port at or above `from` that no service is configured on, or 65536 when all of them are. */
static inline uint32_t femu_next_unconfigured_port(_array const uint16_t *ports, size_t count, uint32_t from)
  _requires(count <= ports._length && from <= 65536)
  _ensures(return >= from && return <= 65536)
  _ensures(return < 65536 ==> _forall(size_t k, k < count ==> ports[k] != return))
  _ensures(_forall(uint32_t p, (from <= p && p < return) ==> !_forall(size_t k, k < count ==> ports[k] != p)))
{
  uint32_t port = from;
  while (port < 65536U)
    _invariant(port >= from && port <= 65536 && count <= ports._length)
    _invariant(_forall(uint32_t p, (from <= p && p < port) ==> !_forall(size_t k, k < count ==> ports[k] != p)))
    _decreases(65536 - port)
  {
    size_t match = femu_control_port_match(ports, count, (uint16_t)port);
    if (match == count) return port;
    port = port + 1U;
  }
  return port;
}

/* A listener on `localhost` (an empty bind host) has an IPv6 companion on the port its IPv4 listener bound. */
static inline bool femu_companion_wanted(size_t host_len, uint16_t bound_port)
  _ensures(return == (host_len == 0 && bound_port != 0))
{
  return host_len == 0U && bound_port != 0U;
}

/* A companion is registered under its IPv4 listener's tag plus `base`, which lies above every pointer the event loop
 * holds. The answer is whether `ud` is a companion's; `*tag` is the listener's own tag, or `ud` for any other event. */
#define FEMU_COMPANION_TAGS 131072U
static inline bool femu_companion_tag(uint64_t ud, uint64_t base, _out uint64_t *tag)
  _ensures(return == (ud > base && (_specint)ud - (_specint)base < 131072))
  _ensures((_specint)*tag == (return ? (_specint)ud - (_specint)base : (_specint)ud))
{
  *tag = ud;
  if (ud <= base || ud - base >= 131072U) return false;
  *tag = ud - base;
  return true;
}

/* The descriptor to accept from: the IPv4 listener, or its IPv6 companion when the event was the companion's. */
static inline int32_t femu_listener_pick(bool companion, int32_t listener, int32_t ipv6)
  _ensures(return == (companion ? ipv6 : listener))
{
  if (companion) return ipv6;
  return listener;
}

#ifndef C2PULSE
#ifndef FEMU_CONTROL_PICK_LIMIT
#define FEMU_CONTROL_PICK_LIMIT 256U
#endif

typedef int (*femu_listen_fn)(uint16_t, uint16_t *);
typedef void (*femu_close_fn)(int *);

static inline int femu_choose_control_listener(bool disabled, uint16_t requested, uint16_t *ports, size_t count,
                                               uint16_t *bound, int (*pick)(uint16_t, uint16_t *),
                                               void (*release)(int *)) {
  if (!disabled) return pick(requested, bound);
  /* Hold rejected listeners until the search ends so the kernel cannot offer the same port again. */
  int held[FEMU_CONTROL_PICK_LIMIT];
  size_t used = 0U;
  int chosen = -1;
  while (used < FEMU_CONTROL_PICK_LIMIT) {
    uint16_t candidate = 0U;
    int fd = pick(0U, &candidate);
    if (fd < 0) break;
    if (femu_control_port_match(ports, count, candidate) == count) {
      *bound = candidate;
      chosen = fd;
      break;
    }
    held[used++] = fd;
  }
  while (used > 0U) release(&held[--used]);
  return chosen;
}
#endif
#endif
