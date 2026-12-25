#ifndef FEMU_AUTH_TENANT_BYTES_H
#define FEMU_AUTH_TENANT_BYTES_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_auth_name_scan.h"

/* Resource names, hash labels and namespaced keys all reserve an extra byte. */
static inline size_t femu_tn_concat_space(size_t a, size_t b, size_t c, size_t limit)
  _ensures((return == 0) == ((_specint)a + b + c + 1 > limit))
  _ensures(return > 0 ==> (return <= limit && (_specint)return == (_specint)a + b + c + 1))
{
  if (a >= limit || b >= limit - a) return 0U;
  size_t first = a + b;
  if (c >= limit - first) return 0U;
  return first + c + 1U;
}

static inline void femu_tn_concat(_array const uint8_t *a, size_t na, _array const uint8_t *b, size_t nb,
                                  _array const uint8_t *c, size_t nc, _array uint8_t *dst, size_t space)
  _requires(na <= a._length && nb <= b._length && nc <= c._length)
  _requires(dst._length == space && (_specint)na + nb + nc < space)
  _ensures(dst._length == space && _forall(size_t k, k < na ==> dst[k] == a[k]))
  _ensures(_forall(size_t k, k < nb ==> dst[na + k] == b[k]))
  _ensures(_forall(size_t k, k < nc ==> dst[na + nb + k] == c[k]))
{
  femu_auth_key_text(a, na, b, nb, dst, space);
  size_t i = 0U;
  while (i < nc)
    _invariant(i <= nc && na <= a._length && nb <= b._length && nc <= c._length)
    _invariant(dst._length == space && (_specint)na + nb + nc < space)
    _invariant(_forall(size_t k, k < na ==> dst[k] == a[k]))
    _invariant(_forall(size_t k, k < nb ==> dst[na + k] == b[k]))
    _invariant(_forall(size_t k, k < i ==> dst[na + nb + k] == c[k]))
    _decreases(nc - i)
  {
    dst[na + nb + i] = c[i];
    i++;
  }
}

/* The range is half open, with either end independently allowed to be absent. */
static inline void femu_tn_scan_bounds(bool lower, bool upper, _out uint32_t *from, _out uint32_t *to)
  _ensures(*from == (lower ? 1 : 0) && *to == (upper ? 2 : 0))
{
  *from = lower ? 1U : 0U;
  *to = upper ? 2U : 0U;
}

/* The arena may represent a successfully copied empty key or value with a null pointer. */
static inline bool femu_tn_row_copied(size_t key, bool have_key, size_t value, bool have_value)
  _ensures(return == ((key == 0 || have_key) && (value == 0 || have_value)))
{
  if (!have_key && key != 0U) return false;
  return have_value || value == 0U;
}

/* Length after removing the store prefix. The empty inner key is valid when installing a tenant's store. */
static inline bool femu_tn_key_suffix(size_t total, size_t prefix, bool allow_empty, _out size_t *len)
  _ensures(return == (total > prefix || (allow_empty && total == prefix)))
  _ensures((_specint)*len == (total > prefix ? (_specint)total - prefix : 0))
  _ensures(return ==> prefix + (_specint)*len == total)
{
  *len = 0U;
  if (total < prefix) return false;
  *len = total - prefix;
  return allow_empty || *len > 0U;
}

/* A hash label is required only for reads. A successful write returns the public document only. */
static inline bool femu_tn_answer_ready(bool name, bool read, bool label)
  _ensures(return == (name && (!read || label)))
{
  return name && (!read || label);
}

#endif
