#ifndef FEMU_AUTHCFG_TENANT_VIEW_H
#define FEMU_AUTHCFG_TENANT_VIEW_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

typedef struct {
  bool write;
  bool enabled;
  bool mark;
} femu_authcfg_tenant_privacy_t;

/* A supplied value wins. A disabled override is stored but does not create a written-privacy marker. */
static inline femu_authcfg_tenant_privacy_t femu_authcfg_tenant_privacy(bool emulator, bool supplied, bool parent, bool override,
                                                                       bool tenant)
  _ensures(return.enabled == (override ? tenant : parent))
  _ensures(return.write == (emulator && !supplied && (override || parent)))
  _ensures(return.mark == (return.write && return.enabled))
{
  femu_authcfg_tenant_privacy_t select;
  select.enabled = override ? tenant : parent;
  select.write = emulator && !supplied && (override || select.enabled);
  select.mark = select.write && select.enabled;
  return select;
}

/* Stored project flags override both seeded sources when they contain the complete two-byte record. */
static inline bool femu_authcfg_parent_privacy(bool profile, bool project, bool configured, bool stored, bool saved)
  _ensures(return == (stored ? saved : (project ? configured : profile)))
{
  if (stored) return saved;
  if (project) return configured;
  return profile;
}

typedef struct {
  bool first;
  size_t restore;
  bool timestamp;
} femu_authcfg_tenant_policy_t;

/* Reconstruct explicit false options even when the stored version list is empty. */
static inline femu_authcfg_tenant_policy_t femu_authcfg_tenant_policy(bool array, size_t versions, bool list, size_t written, bool time)
  _ensures(return.first == (array && versions > 0))
  _ensures(return.restore == (list ? written : 0))
  _ensures(return.timestamp == time)
{
  femu_authcfg_tenant_policy_t view = {array && versions != 0U, list ? written : 0U, time};
  return view;
}

typedef struct {
  bool display;
  bool numbers;
  bool privacy;
  bool client;
} femu_authcfg_tenant_members_t;

/* Empty phone maps disappear. Explicit client and privacy objects stay visible even when all switches are off. */
static inline femu_authcfg_tenant_members_t femu_authcfg_tenant_members(uint32_t display, uint32_t phones, size_t count,
                                                                        bool privacy, bool client)
  _ensures(return.display == (display == 4))
  _ensures(return.numbers == (phones == 6 && count > 0))
  _ensures(return.privacy == privacy && return.client == client)
{
  femu_authcfg_tenant_members_t members = {display == 4U, phones == 6U && count != 0U, privacy, client};
  return members;
}

#endif
