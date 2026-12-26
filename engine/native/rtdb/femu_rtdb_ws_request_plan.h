#ifndef FEMU_RTDB_WS_REQUEST_PLAN_H
#define FEMU_RTDB_WS_REQUEST_PLAN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* Check the profile before interpreting an optional override. An unsupported override is a malformed message. */
static inline int ws_admin_role(bool owner, bool strict, uint32_t kind, uint32_t flag, bool noauth)
  _ensures(return == (!owner && strict ? -1 :
                     (flag != 6 && flag != 1 ? -2 :
                     (flag == 1 && noauth ? (kind == 6 || kind == 0 ? 5 : -2) :
                     (kind == 6 ? (owner ? 1 : 2) : (kind == 0 ? 5 : (kind == 5 ? 4 : -2)))))))
{
  if (!owner && strict) return -1;
  if (flag != 6U && flag != 1U) return -2;
  if (flag == 1U && noauth) return kind == 6U || kind == 0U ? 5 : -2;
  if (kind == 6U) return owner ? 1 : 2;
  if (kind == 0U) return 5;
  return kind == 5U ? 4 : -2;
}

/* Publish the new identity before rechecking listeners. Ordinary lookup misses retain the previous identity only in the lenient profile. */
static inline int ws_auth_result(bool valid, bool strict, bool admin, bool logout, bool string,
                                 _out bool *publish)
  _ensures(*publish == (valid || strict || admin))
  _ensures(return == (!valid ? (admin && string ? -1 : -2) : (logout ? 0 : 1)))
{
  *publish = valid || strict || admin;
  if (!valid) return admin && string ? -1 : -2;
  return logout ? 0 : 1;
}

/* The response clock is measured in whole seconds, rounded toward zero before adding one hour. */
static inline int64_t ws_auth_expiry(int64_t millis)
  _ensures((_specint)return == (millis < 0 ? 3600 - ((-(_specint)millis) / 1000) : 3600 + (_specint)millis / 1000))
{
  if (millis < 0) {
    uint64_t magnitude = (uint64_t)(-(millis + 1LL)) + 1U;
    return 3600LL - (int64_t)(magnitude / 1000U);
  }
  return 3600LL + millis / 1000LL;
}

/* A payload parse must produce an object. An exhausted arena closes the connection. */
static inline int ws_app_payload(uint32_t error, bool object)
  _ensures(return == (error == 2 ? -1 : (error == 0 && object ? 1 : 0)))
{
  if (error == 2U) return -1;
  return error == 0U && object ? 1 : 0;
}

/* The wire response has a separate error for an explicitly unsupported algorithm. */
static inline int ws_app_header(uint32_t error, bool object, bool unsupported)
  _ensures(return == (error == 2 ? -1 : (error == 0 && object && unsupported ? 0 : 1)))
{
  if (error == 2U) return -1;
  return error == 0U && object && unsupported ? 0 : 1;
}

/* A request number is optional, but a supplied number must be a nonnegative integer. */
static inline bool ws_request_header(bool data, bool numbered, bool integer, int64_t value,
                                     bool action, bool body, _out int64_t *request)
  _ensures(return == (data && (!numbered || (integer && value >= 0)) && action && body))
  _ensures(*request == (return && numbered ? value : 0) && *request >= 0)
{
  *request = 0;
  if (!data || (numbered && (!integer || value < 0)) || !action || !body) return false;
  if (numbered) *request = value;
  return true;
}

/* A missing statistics object closes the connection. A null value is ignored without a reply. */
static inline int ws_request_stats(uint32_t kind)
  _ensures(return == (kind == 6 ? -1 : (kind == 0 ? 0 : (kind == 5 ? 1 : 2))))
{
  if (kind == 6U) return -1;
  if (kind == 0U) return 0;
  return kind == 5U ? 1 : 2;
}

/* Classify only data operations. Longer strings are never prefixes of these wire actions. */
static inline int ws_request_operation(_array const uint8_t *action, size_t len)
  _requires(len <= action._length)
  _ensures(return == (len == 1 ? (action[0] == 113 ? 1 : (action[0] == 110 ? 2 : (action[0] == 103 ? 3 :
                     (action[0] == 112 ? 4 : (action[0] == 109 ? 5 : (action[0] == 111 ? 6 : 0)))))) :
                     (len == 2 && action[0] == 111 ? (action[1] == 109 ? 7 : (action[1] == 99 ? 8 : 0)) : 0)))
{
  if (len == 1U) {
    uint8_t c = action[0];
    if (c == 'q') return 1;
    if (c == 'n') return 2;
    if (c == 'g') return 3;
    if (c == 'p') return 4;
    if (c == 'm') return 5;
    if (c == 'o') return 6;
  }
  if (len == 2U && action[0] == 'o') {
    if (action[1] == 'm') return 7;
    if (action[1] == 'c') return 8;
  }
  return 0;
}

/* 0 ignores an absent path for a deferred operation, -1 closes, -2 reports malformed input, 2 renders a number. */
static inline int ws_request_path(bool deferred, uint32_t kind)
  _ensures(return == (kind == 6 ? (deferred ? 0 : -1) : (kind == 2 ? 2 : (kind == 3 ? 1 : -2))))
{
  if (kind == 6U) return deferred ? 0 : -1;
  if (kind == 2U) return 2;
  return kind == 3U ? 1 : -2;
}

#endif
