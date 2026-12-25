#ifndef FEMU_AUTH_DOMAIN_H
#define FEMU_AUTH_DOMAIN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

static inline bool femu_auth_domain_char_ok(uint8_t c)
  _ensures(return == ((c >= 97 && c <= 122) || (c >= 65 && c <= 90) || (c >= 48 && c <= 57) || c == 45))
{
  return (c >= 97U && c <= 122U) || (c >= 65U && c <= 90U) || (c >= 48U && c <= 57U) || c == 45U;
}

/* Labels of `femu_auth_authorized_domain` (femu_auth_byte_scan.h) / Rust `valid_authorized_domain`: non-empty dot-separated DNS labels (1..=63 chars, no leading/trailing `-`, ASCII alnum or `-`). */
static inline bool femu_auth_domain_label_ok(_array const uint8_t *buf, size_t start, size_t end)
  _requires(start <= end && end <= buf._length)
  _ensures(return ==> (end > start && end - start <= 63 && buf[start] != 45 && buf[end - 1] != 45))
  _ensures(return ==> _forall(size_t k, (start <= k && k < end) ==>
                                ((buf[k] >= 97 && buf[k] <= 122) || (buf[k] >= 65 && buf[k] <= 90) ||
                                 (buf[k] >= 48 && buf[k] <= 57) || buf[k] == 45)))
  _ensures((end > start && end - start <= 63 && buf[start] != 45 && buf[end - 1] != 45 &&
            _forall(size_t k, (start <= k && k < end) ==>
                      ((buf[k] >= 97 && buf[k] <= 122) || (buf[k] >= 65 && buf[k] <= 90) ||
                       (buf[k] >= 48 && buf[k] <= 57) || buf[k] == 45))) ==> return)
{
  size_t len = end - start;
  if (len == 0U || len > 63U) return false;
  if (buf[start] == 45U || buf[end - 1U] == 45U) return false;
  size_t k = start;
  while (k < end)
    _invariant(start <= k && k <= end && end <= buf._length)
    _invariant(_forall(size_t j, (start <= j && j < k) ==>
                         ((buf[j] >= 97 && buf[j] <= 122) || (buf[j] >= 65 && buf[j] <= 90) ||
                          (buf[j] >= 48 && buf[j] <= 57) || buf[j] == 45)))
    _decreases(end - k)
  {
    if (!femu_auth_domain_char_ok(buf[k])) return false;
    k = k + 1U;
  }
  return true;
}

#endif
