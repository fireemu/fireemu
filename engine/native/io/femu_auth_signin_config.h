#ifndef FEMU_AUTH_SIGNIN_CONFIG_H
#define FEMU_AUTH_SIGNIN_CONFIG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Matches Rust `config.rs:4990` (`numbers.len() <= 10`). */
static inline bool femu_auth_test_phone_count_ok(size_t count)
  _ensures(return == (count <= 10))
{
  return count <= 10U;
}

/* Matches Rust `config.rs:4996-5000`: `+` followed by 2..=15 ASCII digits, first digit nonzero. */
static inline bool femu_auth_e164_valid(_array const uint8_t *buf, size_t len)
  _requires(len <= buf._length)
  _ensures(return ==> (len >= 3 && len <= 16))
  _ensures(return ==> (buf[0] == 43 && buf[1] >= 49 && buf[1] <= 57))
  _ensures(return ==> _forall(size_t k, (1 <= k && k < len) ==> (buf[k] >= 48 && buf[k] <= 57)))
  _ensures((len >= 3 && len <= 16 && buf[0] == 43 && buf[1] >= 49 && buf[1] <= 57 &&
            _forall(size_t k, (1 <= k && k < len) ==> (buf[k] >= 48 && buf[k] <= 57))) ==> return)
{
  if (len < 3U || len > 16U) return false;
  if (buf[0] != 43U) return false;
  if (buf[1] < 49U || buf[1] > 57U) return false;
  size_t i = 2U;
  while (i < len)
    _invariant(2 <= i && i <= len && len <= buf._length)
    _invariant(_forall(size_t k, (1 <= k && k < i) ==> (buf[k] >= 48 && buf[k] <= 57)))
    _decreases(len - i)
  {
    if (buf[i] < 48U || buf[i] > 57U) return false;
    i = i + 1U;
  }
  return true;
}

/* Matches Rust `auth_startup.rs:17` -> `store.rs:3143`: runtime testPhoneNumbers require 7..=15 digits (`len` 8..=16). */
static inline bool femu_auth_e164_runtime_valid(_array const uint8_t *buf, size_t len)
  _requires(len <= buf._length)
  _ensures(return ==> (len >= 8 && len <= 16))
  _ensures(return ==> (buf[0] == 43 && buf[1] >= 49 && buf[1] <= 57))
  _ensures(return ==> _forall(size_t k, (1 <= k && k < len) ==> (buf[k] >= 48 && buf[k] <= 57)))
  _ensures((len >= 8 && len <= 16 && buf[0] == 43 && buf[1] >= 49 && buf[1] <= 57 &&
            _forall(size_t k, (1 <= k && k < len) ==> (buf[k] >= 48 && buf[k] <= 57))) ==> return)
{
  if (len < 8U) return false;
  return femu_auth_e164_valid(buf, len);
}

#endif
