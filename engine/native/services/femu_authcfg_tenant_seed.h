#ifndef FEMU_AUTHCFG_TENANT_SEED_H
#define FEMU_AUTHCFG_TENANT_SEED_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

typedef enum { FEMU_AUTHCFG_NO_ROWS, FEMU_AUTHCFG_BAD_ROWS, FEMU_AUTHCFG_READ_ROWS } femu_authcfg_tenant_rows_t;

/* Missing and null tenant lists have the same effect as a zero-length array. */
static inline femu_authcfg_tenant_rows_t femu_authcfg_tenant_rows(uint32_t kind, size_t count)
  _ensures(return == (kind == 0 ? 0 : (kind != 5 ? 1 : (count == 0 ? 0 : 2))))
{
  if (kind == 0U) return FEMU_AUTHCFG_NO_ROWS;
  if (kind != 5U) return FEMU_AUTHCFG_BAD_ROWS;
  return count == 0U ? FEMU_AUTHCFG_NO_ROWS : FEMU_AUTHCFG_READ_ROWS;
}

/* Limit the precision passed to snprintf to the output capacity and to the signed precision range. */
static inline int32_t femu_authcfg_tenant_precision(uint64_t len, uint64_t capacity)
  _ensures(return >= 0 && return <= 2147483647)
  _ensures((_specint)return == (len <= capacity ? (len < 2147483647 ? (_specint)len : 2147483647)
                                               : (capacity < 2147483647 ? (_specint)capacity : 2147483647)))
{
  uint64_t n = len < capacity ? len : capacity;
  if (n > 2147483647U) return INT32_MAX;
  return (int32_t)n;
}

#endif
