#ifndef FEMU_AUTHCFG_QUOTA_RULES_H
#define FEMU_AUTHCFG_QUOTA_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

typedef struct {
  int mode;
  uint64_t default_quota_per_hour;
  uint64_t max_tracked_buckets;
} cfg_quota_sim_t;

#define FEMU_AUTHCFG_OFF (len == 3 && s[0] == 111 && s[1] == 102 && s[2] == 102)
#define FEMU_AUTHCFG_OBSERVE (len == 7 && s[0] == 111 && s[1] == 98 && s[2] == 115 && s[3] == 101 && s[4] == 114 && s[5] == 118 && s[6] == 101)
#define FEMU_AUTHCFG_ENFORCE (len == 7 && s[0] == 101 && s[1] == 110 && s[2] == 102 && s[3] == 111 && s[4] == 114 && s[5] == 99 && s[6] == 101)

/* Unknown stored modes fall back to off. An update must reject them, so preserve a separate failure result here. */
static inline int32_t femu_authcfg_quota_mode(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (FEMU_AUTHCFG_OFF ? 0 : (FEMU_AUTHCFG_OBSERVE ? 1 : (FEMU_AUTHCFG_ENFORCE ? 2 : -1))))
{
  if (len == 3U && s[0] == 'o' && s[1] == 'f' && s[2] == 'f') return 0;
  if (len != 7U) return -1;
  if (s[0] == 'o' && s[1] == 'b' && s[2] == 's' && s[3] == 'e' && s[4] == 'r' && s[5] == 'v' && s[6] == 'e') return 1;
  if (s[0] == 'e' && s[1] == 'n' && s[2] == 'f' && s[3] == 'o' && s[4] == 'r' && s[5] == 'c' && s[6] == 'e') return 2;
  return -1;
}

#undef FEMU_AUTHCFG_OFF
#undef FEMU_AUTHCFG_OBSERVE
#undef FEMU_AUTHCFG_ENFORCE

static inline cfg_quota_sim_t femu_authcfg_stored_quota(int32_t mode, bool got_hourly, uint64_t hourly, bool got_buckets, uint64_t buckets)
  _ensures(return.mode == (mode == 1 || mode == 2 ? mode : 0))
  _ensures(return.default_quota_per_hour == (got_hourly ? hourly : 100))
  _ensures(return.max_tracked_buckets == (got_buckets ? buckets : 4096))
{
  cfg_quota_sim_t q = {0, 100U, 4096U};
  if (mode == 1 || mode == 2) q.mode = mode;
  if (got_hourly) q.default_quota_per_hour = hourly;
  if (got_buckets) q.max_tracked_buckets = buckets;
  return q;
}

/* The sidecar omits the default configuration. Its read-back must recover all three simulation settings. */
static inline bool femu_authcfg_same_quota(cfg_quota_sim_t a, cfg_quota_sim_t b)
  _ensures(return == (a.mode == b.mode && a.default_quota_per_hour == b.default_quota_per_hour &&
                      a.max_tracked_buckets == b.max_tracked_buckets))
{
  if (a.mode != b.mode) return false;
  if (a.default_quota_per_hour != b.default_quota_per_hour) return false;
  return a.max_tracked_buckets == b.max_tracked_buckets;
}

/* The store uses zero for an absent generation. An update starts at one and wraps a saturated counter to one. */
static inline int64_t femu_authcfg_quota_generation(bool integer, int64_t value, bool advance)
  _ensures(!advance ==> return == (integer && value > 0 ? value : 0))
  _ensures(advance ==> return == (integer && value >= 0 && value < 9223372036854775807 ? value + 1 : 1))
  _ensures(return >= 0 && (advance ==> return > 0))
{
  if (!integer || value < 0) return advance ? 1 : 0;
  if (!advance) return value;
  if (value == INT64_MAX) return 1;
  return value + 1;
}

typedef struct {
  bool changed;
  bool conflict;
  bool reset;
  bool simulation;
  bool leaves;
} femu_authcfg_quota_plan_t;

/* With a missing body a whole simulation overrides leaf masks. With a supplied body the selected leaves are written last. */
static inline femu_authcfg_quota_plan_t femu_authcfg_quota_plan(size_t fields, bool whole, bool simulation, bool leaf, bool missing)
  _ensures(return.changed == (fields != 0))
  _ensures(return.conflict == (whole && fields > 1))
  _ensures(return.reset == (whole && missing))
  _ensures(return.simulation == (whole || simulation))
  _ensures(return.leaves == (leaf && (!missing || !simulation)))
{
  femu_authcfg_quota_plan_t plan;
  plan.changed = fields != 0U;
  plan.conflict = whole && fields > 1U;
  plan.reset = whole && missing;
  plan.simulation = whole || simulation;
  plan.leaves = leaf && !(missing && simulation);
  return plan;
}

/* Import accepts exactly the four fields of a simulation and optionally a temporary window. */
static inline bool femu_authcfg_quota_artifact(size_t fields, bool temporary, int32_t mode, bool algorithm, int64_t hourly, int64_t buckets)
  _ensures(return == (fields == (temporary ? 5 : 4) && mode >= 0 && mode <= 2 && algorithm &&
                      hourly >= 0 && hourly <= 1000000 && buckets >= 1 && buckets <= 65536))
{
  if (fields != (temporary ? 5U : 4U) || mode < 0 || mode > 2 || !algorithm) return false;
  if (hourly < 0 || hourly > 1000000) return false;
  return buckets >= 1 && buckets <= 65536;
}

static inline bool femu_authcfg_temporary_artifact(size_t fields, int64_t quota, size_t start_len, size_t duration_len)
  _ensures(return == (fields == 3 && quota >= 0 && start_len > 0 && duration_len > 0))
{
  if (fields != 3U || quota < 0) return false;
  return start_len != 0U && duration_len != 0U;
}

#endif
