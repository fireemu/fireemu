#ifndef FEMU_SCOPE_EPOCH_H
#define FEMU_SCOPE_EPOCH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* OIDC always follows the live lifecycle. Strict ID tokens can follow a restored snapshot. */
static inline uint64_t femu_scope_token_serial(bool token, uint64_t live, uint64_t restored)
  _ensures(return == (token && restored != 0 ? restored : live))
{
  return token && restored != 0U ? restored : live;
}

/* Include each terminating NUL before the next field, then append the eight-byte serial. */
static inline size_t femu_scope_epoch_layout(size_t project, size_t tenant, _out size_t *tenant_at, _out size_t *serial_at)
  _ensures((return != 0) == (project <= 63 && tenant <= 128))
  _ensures(return == 0 ==> (*tenant_at == 0 && *serial_at == 0))
  _ensures(return > 0 ==> (*tenant_at == 20 + project && *serial_at == *tenant_at + tenant + 1 && return == *serial_at + 8))
  _ensures(return <= 220)
{
  if (project > 63U || tenant > 128U) {
    *tenant_at = 0U;
    *serial_at = 0U;
    return 0U;
  }
  size_t t = 20U + project;
  size_t s = t + tenant + 1U;
  *tenant_at = t;
  *serial_at = s;
  return s + 8U;
}

/* The default project bypasses epoch checking. A retired project must have no claim.
 * A named project must have a current epoch and a string claim of exactly 64 bytes. */
enum { SCOPE_EPOCH_DENY, SCOPE_EPOCH_ACCEPT, SCOPE_EPOCH_COMPARE };
static inline uint32_t femu_scope_epoch_claim(bool current, bool named, bool present, uint32_t kind, size_t length)
  _ensures(return == (!current ? (!present && !named ? 1 : 0) : (present && kind == 4 && length == 64 ? 2 : 0)))
{
  if (!current) return !present && !named ? 1U : 0U;
  if (!present || kind != 4U || length != 64U) return 0U;
  return 2U;
}

/* Borrowing the daemon store needs no cleanup. A failed named lookup never installs a tree. */
static inline bool femu_scope_store_switch(bool named, bool opened, _out bool *active)
  _ensures(return == (!named || opened))
  _ensures(*active == (named && opened))
  _ensures(!return ==> !*active)
{
  *active = named && opened;
  return !named || opened;
}

/* A missing registry and a missing session have the same status. */
static inline uint16_t femu_scope_project_status(bool present, bool daemon)
  _ensures(return == (!present ? 404 : daemon ? 400 : 200))
{
  if (!present) return 404U;
  return daemon ? 400U : 200U;
}

#endif
