#ifndef FEMU_AUTH_HOOK_RULES_H
#define FEMU_AUTH_HOOK_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Trim one comma-delimited updateMask entry. An all-space entry ends at the original right boundary. */
static inline void femu_auth_mask_trim(_array const uint8_t *text, size_t begin, size_t end, _out size_t *lo, _out size_t *hi)
  _requires(begin <= end && end <= text._length)
  _ensures(begin <= *lo && *lo <= *hi && *hi <= end)
  _ensures(_forall(size_t k, (begin <= k && k < *lo) ==> (text[k] == 32 || (text[k] >= 9 && text[k] <= 13))))
  _ensures(_forall(size_t k, (*hi <= k && k < end) ==> (text[k] == 32 || (text[k] >= 9 && text[k] <= 13))))
  _ensures(*lo < end ==> text[*lo] != 32 && (text[*lo] < 9 || text[*lo] > 13))
  _ensures(*lo < *hi ==> text[*hi - 1] != 32 && (text[*hi - 1] < 9 || text[*hi - 1] > 13))
{
  size_t left = begin;
  while (left < end && (text[left] == 32U || (text[left] >= 9U && text[left] <= 13U)))
    _invariant(begin <= left && left <= end && end <= text._length)
    _invariant(_forall(size_t k, (begin <= k && k < left) ==> (text[k] == 32 || (text[k] >= 9 && text[k] <= 13))))
    _decreases(end - left)
  {
    left++;
  }
  size_t right = end;
  while (right > left && (text[right - 1U] == 32U || (text[right - 1U] >= 9U && text[right - 1U] <= 13U)))
    _invariant(begin <= left && left <= right && right <= end && end <= text._length)
    _invariant(_forall(size_t k, (begin <= k && k < left) ==> (text[k] == 32 || (text[k] >= 9 && text[k] <= 13))))
    _invariant(left < end ==> text[left] != 32 && (text[left] < 9 || text[left] > 13))
    _invariant(_forall(size_t k, (right <= k && k < end) ==> (text[k] == 32 || (text[k] >= 9 && text[k] <= 13))))
    _decreases(right - left)
  {
    right--;
  }
  *lo = left;
  *hi = right;
}

/* The first malformed component determines the failure shown to the caller. */
static inline uint32_t femu_auth_hook_mask(bool object, bool text)
  _ensures(return == (!object ? 1 : (!text ? 2 : 0)))
{
  if (!object) return 1U;
  return text ? 0U : 2U;
}

static inline uint32_t femu_auth_claim_limit(bool object, size_t length, size_t limit)
  _ensures(return == (!object ? 1 : (length > limit ? 2 : 0)))
{
  if (!object) return 1U;
  return length > limit ? 2U : 0U;
}

/* Only the platform's own deadline has a dedicated error. A hook's 504 is masked with the other server errors. */
static inline uint32_t femu_auth_hook_refusal(uint16_t status, bool named, bool exact_message)
  _ensures(return == (status == 400 && named && exact_message ? 1 : (status == 429 || status >= 500 ? 2 : 0)))
{
  if (status == 400U && named && exact_message) return 1U;
  return status == 429U || status >= 500U ? 2U : 0U;
}

/* Zero selects production error rendering, including capacity failures in the emulator. */
static inline uint16_t femu_auth_hook_status(bool strict, uint16_t status, uint16_t capacity)
  _ensures(return == (strict || status == capacity ? 0 : (status >= 500 ? status : 400)))
{
  if (strict || status == capacity) return 0U;
  return status >= 500U ? status : 400U;
}

/* A failed hook call is kept only when it is an actual refusal on a new account. */
static inline uint32_t femu_auth_sign_in_result(bool accepted, bool is_new, bool refused)
  _ensures(return == (accepted ? 1 : (is_new && refused ? 2 : 0)))
{
  if (accepted) return 1U;
  return is_new && refused ? 2U : 0U;
}

/* The profile passes through non-string family_name and given_name values. */
static inline bool femu_auth_hook_profile_field(size_t index, bool present, bool string_value)
  _ensures(return == (present && (string_value || index == 1 || index == 2)))
{
  return present && (string_value || index == 1U || index == 2U);
}

static inline bool femu_auth_hook_credential(size_t id, size_t access, size_t refresh)
  _ensures(return == (id > 0 || access > 0 || refresh > 0))
{
  return id != 0U || access != 0U || refresh != 0U;
}

/* A refusal or disabled account keeps a newly created record without opening a session. */
static inline bool auth_new_account_kept_without_session(bool is_new, bool refused, bool disabled)
  _ensures(return == (is_new && (refused || disabled)))
{
  return is_new && (refused || disabled);
}

#endif
