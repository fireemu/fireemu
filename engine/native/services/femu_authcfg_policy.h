#ifndef FEMU_AUTHCFG_POLICY_H
#define FEMU_AUTHCFG_POLICY_H

#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include "pal.h"

typedef enum { CFG_POLICY_OFF = 0, CFG_POLICY_ENFORCE = 1, CFG_POLICY_UNSPECIFIED = 2 } cfg_policy_state_t;

typedef struct {
  cfg_policy_state_t state;
  bool force_upgrade_on_signin;
  int64_t min_length;
  bool has_max;
  int64_t max_length;
  bool upper, lower, numeric, non_alphanumeric;
  bool configured;
  bool min_length_written;
} cfg_policy_t;

static inline cfg_policy_t cfg_policy_default(void)
  _ensures(return.state == 0 && !return.force_upgrade_on_signin && return.min_length == 6)
  _ensures(!return.has_max && return.max_length == 0 && !return.upper && !return.lower && !return.numeric)
  _ensures(!return.non_alphanumeric && !return.configured && !return.min_length_written)
{
  cfg_policy_t p;
  memset(&p, 0, sizeof(p));
  p.state = CFG_POLICY_OFF;
  p.min_length = 6;
  return p;
}

#endif
