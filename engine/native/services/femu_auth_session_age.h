#ifndef FEMU_AUTH_SESSION_AGE_H
#define FEMU_AUTH_SESSION_AGE_H

#include "femu_auth_time_scan.h"

/* Reject malformed timestamps and lifetimes. A session remains usable through the final nanosecond of its grace period. */
static inline bool femu_auth_totp_expired(bool has, int64_t at, int64_t sub, int64_t ttl, int64_t grace, int64_t now_s, uint32_t ns)
  _requires(ns < 1000000000)
  _ensures(return == (!has || (_specint)sub < 0 || (_specint)sub >= 1000000 || (_specint)ttl < 0 || (_specint)grace < 0 ||
                      ((_specint)now_s * 1000000000 + (_specint)ns) - ((_specint)at * 1000000 + (_specint)sub) >
                      (((_specint)ttl + (_specint)grace > 9223372036854775807 ? 9223372036854775807 : (_specint)ttl + (_specint)grace) * 1000000000)))
{
  if (!has || sub < 0 || sub >= 1000000 || ttl < 0 || grace < 0) return true;
  return femu_auth_expired(at, (uint32_t)sub, auth_sat_add_i64(ttl, grace), now_s, ns);
}

#endif
