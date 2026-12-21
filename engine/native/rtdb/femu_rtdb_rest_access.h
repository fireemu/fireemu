#ifndef FEMU_RTDB_REST_ACCESS_H
#define FEMU_RTDB_REST_ACCESS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* A failed arena takes priority even if the token provider returned valid claims. */
static inline int rest_token_result(uint32_t result, bool failed)
  _ensures(return == (failed || result == 2 ? -1 : (result == 0 ? 1 : 0)))
{
  if (failed || result == 2U) return -1;
  return result == 0U ? 1 : 0;
}

/* A bearer header supplies the value after its seven-byte prefix. The strict refusal distinguishes an empty bearer. */
static inline bool rest_bearer_span(bool bearer, size_t len, bool nonempty, _out size_t *length)
  _ensures(return == (bearer && len >= 7 && (!nonempty || len > 7)))
  _ensures(*length == (return ? len - 7 : 0))
  _ensures(return ==> (*length + 7 == len && (!nonempty || *length > 0)))
{
  if (!bearer || len < 7U || (nonempty && len == 7U)) {
    *length = 0U;
    return false;
  }
  *length = len - 7U;
  return true;
}

/* An accepted administrator can carry an optional auth variable override. */
static inline int rest_administrator(bool owner, bool strict)
  _ensures(return == (owner ? 1 : (strict ? -1 : 2)))
{
  if (owner) return 1;
  return strict ? -1 : 2;
}

/* Only null and object overrides are meaningful. Distinguish malformed input from an exhausted arena. */
static inline int rest_override(uint32_t error, uint32_t kind, _out bool *oom)
  _ensures(*oom == (error == 2))
  _ensures(return == (error != 0 ? -1 : (kind == 0 ? 5 : (kind == 5 ? 4 : -1))))
{
  *oom = error == 2U;
  if (error != 0U) return -1;
  if (kind == 0U) return 5;
  return kind == 5U ? 4 : -1;
}

/* The regular profile falls back to an anonymous request only after an ordinary lookup miss. */
static inline int rest_named_user(bool valid, bool strict, bool oom)
  _ensures(return == (valid ? 3 : (strict || oom ? -1 : 0)))
{
  if (valid) return 3;
  if (strict || oom) return -1;
  return 0;
}

/* Only failed, strict, non-streaming data reads use the recorded credential-specific responses. */
static inline int rest_failure_route(bool oom, bool strict, bool data_read, bool streaming)
  _ensures(return == (oom ? -1 : (strict && data_read && !streaming ? 1 : 0)))
{
  if (oom) return -1;
  return strict && data_read && !streaming ? 1 : 0;
}

/* A non-owner access token is refused first. An opaque auth value without another credential names no user. */
static inline int rest_read_refusal(bool unauthorized, bool opaque)
  _ensures(return == (unauthorized ? 401 : (opaque ? 0 : -1)))
{
  if (unauthorized) return 401;
  return opaque ? 0 : -1;
}

/* A write the tree rejects has its own diagnostic. Rule evaluation only supplies the verdict after a valid trial write. */
static inline int rest_trial_verdict(uint32_t error, bool allowed)
  _ensures(return == (error == 13 ? 2 : (error != 0 || allowed ? 1 : 0)))
{
  if (error == 13U) return 2;
  return error != 0U || allowed ? 1 : 0;
}

/* A failing observer consumes the candidate. Only a request with a response buffer can emit the HTTP error. */
static inline int rest_admission(uint16_t error, bool responding)
  _ensures(return == (error == 0 ? 0 : (responding ? 2 : 1)))
{
  if (error == 0U) return 0;
  return responding ? 2 : 1;
}

/* The read permission for a conditional write must hold as well. Keep an earlier denial or resource failure. */
static inline int rest_conditional_verdict(uint32_t write, bool readable)
  _requires(write <= 2)
  _ensures((_specint)return == (write == 1 && !readable ? 0 : (_specint)write))
{
  if (write == 1U && !readable) return 0;
  return (int)write;
}

#endif
