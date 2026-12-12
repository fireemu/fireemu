#ifndef FEMU_PS_PROVISION_H
#define FEMU_PS_PROVISION_H
#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_PS_PROVISION_CONFLICT 0U
#define FEMU_PS_PROVISION_REUSE 1U
#define FEMU_PS_PROVISION_SUB 2U
#define FEMU_PS_PROVISION_BOTH 3U

/* A subscription bound to another topic (including a deleted topic) must never be replaced. */
static inline uint8_t femu_ps_provision_action(bool topic, bool subscription, bool matches)
  _ensures((return == 0) == (subscription && !matches))
  _ensures((return == 1) == (subscription && matches))
  _ensures((return == 2) == (!subscription && topic))
  _ensures((return == 3) == (!subscription && !topic))
{
  if (subscription) return matches ? FEMU_PS_PROVISION_REUSE : FEMU_PS_PROVISION_CONFLICT;
  return topic ? FEMU_PS_PROVISION_SUB : FEMU_PS_PROVISION_BOTH;
}
#endif
