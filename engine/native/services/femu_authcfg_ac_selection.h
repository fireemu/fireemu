#ifndef FEMU_AUTHCFG_AC_SELECTION_H
#define FEMU_AUTHCFG_AC_SELECTION_H

#include <stdint.h>
#include <stdbool.h>
#include "pal.h"

typedef struct {
  bool valid;
  uint32_t active;
} femu_authcfg_ac_modes_t;

/* Service modes are validated after reading the complete block, regardless of key order. */
static inline femu_authcfg_ac_modes_t femu_authcfg_ac_modes(bool enabled, bool auth, bool firestore, bool storage, bool database)
  _ensures(return.valid == (enabled || (!auth && !firestore && !storage && !database)))
  _ensures(return.active == (enabled ? ((auth ? 1 : 0) + (firestore ? 2 : 0) + (storage ? 4 : 0) + (database ? 32 : 0)) : 0))
  _ensures(return.active <= 39)
{
  femu_authcfg_ac_modes_t modes = {enabled || (!auth && !firestore && !storage && !database), 0U};
  if (enabled) {
    if (auth) modes.active += 1U;
    if (firestore) modes.active += 2U;
    if (storage) modes.active += 4U;
    if (database) modes.active += 32U;
  }
  return modes;
}

typedef struct {
  bool open_exchange;
  bool served;
} femu_authcfg_ac_selection_t;

/* An explicit block owns the exchange setting. A named enabled flag, even false, disables implicit service. */
static inline femu_authcfg_ac_selection_t femu_authcfg_ac_selection(bool block, bool configured, bool profile, bool named,
                                                                    bool enabled, uint32_t active, uint32_t targets)
  _ensures(return.open_exchange == (block ? configured : profile))
  _ensures(return.served == (((targets & 24) != 0 || (enabled && (targets & active) != 0)) &&
                            (enabled || (!named && return.open_exchange))))
{
  bool open = block ? configured : profile;
  bool implicit = !named && open;
  bool selected = (targets & 24U) != 0U || (enabled && (targets & active) != 0U);
  femu_authcfg_ac_selection_t result = {open, selected && (enabled || implicit)};
  return result;
}

/* Bound the shift even for an out-of-range service code. */
static inline uint8_t femu_authcfg_ac_selected_mode(bool served, uint32_t targets, uint32_t service, uint8_t mode)
  _ensures(service >= 6 ==> return == 0)
  _ensures(service < 6 ==> return == (served && (targets & ((uint32_t)1 << service)) != 0 ? mode : 0))
{
  if (!served || service >= 6U) return 0U;
  return (targets & (1U << service)) == 0U ? 0U : mode;
}

#endif
