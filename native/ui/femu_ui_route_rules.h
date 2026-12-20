#ifndef FEMU_UI_ROUTE_RULES_H
#define FEMU_UI_ROUTE_RULES_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

static inline bool femu_ui_session_route(uint32_t kind)
  _ensures(return == (kind == 8 || kind == 9 || kind == 10))
{
  return kind == 8U || kind == 9U || kind == 10U;
}

static inline bool femu_ui_database_route(uint32_t kind)
  _ensures(return == (kind == 4 || kind == 3))
{
  return kind == 4U || kind == 3U;
}

static inline bool femu_ui_runner_framing(bool invoke, uint32_t kind)
  _ensures(return == (invoke || kind == 2 || kind == 4 || kind == 3))
{
  return invoke || kind == 2U || kind == 4U || kind == 3U;
}

static inline bool femu_ui_service_relay(uint32_t kind)
  _ensures(return == (kind == 2 || kind == 4))
{
  return kind == 2U || kind == 4U;
}

static inline bool femu_ui_console_oversize(bool enabled, uint64_t n)
  _ensures(return == (enabled && n > 4194304))
{
  return enabled && n > 4194304U;
}

static inline bool femu_ui_expired(bool ps, uint64_t elapsed)
  _ensures(return == ((ps && elapsed >= 25000) || (!ps && elapsed >= 15000)))
{
  return (ps && elapsed >= 25000U) || (!ps && elapsed >= 15000U);
}

static inline bool femu_ui_matching_conn(uint64_t i, uint64_t g, uint64_t j, uint64_t h)
  _ensures(return == (i == j && g == h))
{
  return i == j && g == h;
}

static inline bool femu_ui_poll_pending(uint64_t elapsed)
  _ensures(return == (elapsed < 250))
{
  return elapsed < 250U;
}

static inline bool femu_ui_heartbeat_due(uint64_t elapsed)
  _ensures(return == (elapsed >= 15000))
{
  return elapsed >= 15000U;
}

static inline bool femu_ui_resync_due(bool functions, uint64_t seen, uint64_t current)
  _ensures(return == (!functions && seen != current))
{
  return !functions && seen != current;
}

#endif
