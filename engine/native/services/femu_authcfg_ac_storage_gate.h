#ifndef FEMU_AUTHCFG_AC_STORAGE_GATE_H
#define FEMU_AUTHCFG_AC_STORAGE_GATE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A browser metadata header is evidence when present with a non-empty value or repeated more than once. */
static inline bool femu_authcfg_ac_browser_evidence_hit(bool present, size_t count, size_t value_len)
  _ensures(return == (present && (count > 1 || value_len > 0)))
{
  return present && (count > 1U || value_len > 0U);
}

/* Server-side JSON API shape: exactly one loopback Host, no browser evidence, and no repeated or Firebase Authorization. */
static inline bool femu_authcfg_ac_storage_server_shape(bool has_host,
                                                        size_t host_count,
                                                        bool host_loopback,
                                                        bool browser_evidence,
                                                        bool has_auth,
                                                        size_t auth_count,
                                                        bool auth_firebase)
  _ensures(return == (has_host && host_count == 1 && host_loopback && !browser_evidence &&
                      (!has_auth || (auth_count <= 1 && !auth_firebase))))
{
  if (!has_host || host_count != 1U || !host_loopback) return false;
  if (browser_evidence) return false;
  if (has_auth && (auth_count > 1U || auth_firebase)) return false;
  return true;
}

/* Storage HTTP/1 gate bypass: 0 = NONE, 1 = STORAGE_JSON_API. Mode: 0 = OFF, 1 = UNENFORCED, 2 = ENFORCED. */
static inline uint8_t femu_authcfg_ac_storage_http1_bypass(uint8_t mode,
                                                           bool json_api,
                                                           bool owner,
                                                           bool storage_loopback,
                                                           bool server_shape)
  _ensures(return == ((json_api && (owner || ((mode != 2 || storage_loopback) && server_shape))) ? 1 : 0))
{
  if (json_api && owner) return 1U;
  if (json_api && (mode != 2U || storage_loopback) && server_shape) return 1U;
  return 0U;
}

/* Length of `"Basic " + base64("fireemu:" + capability)` for `1..256` capability bytes, or `0` when cleared/invalid. */
static inline size_t femu_authcfg_ac_capability_auth_len(size_t cap_len)
  _ensures((cap_len == 0 || cap_len > 256) ==> return == 0)
  _ensures((cap_len > 0 && cap_len <= 256) ==> return == 6 + 4 * ((8 + cap_len + 2) / 3))
  _ensures(return <= 358)
{
  if (cap_len == 0U || cap_len > 256U) return 0U;
  size_t n = 8U + cap_len;
  return 6U + 4U * ((n + 2U) / 3U);
}

/* Standard base64 alphabet byte for a 6-bit value `0..63`. */
static inline uint8_t femu_authcfg_ac_b64_digit(uint8_t v)
  _requires(v < 64)
  _ensures(v < 26 ==> return == 65 + v)
  _ensures((v >= 26 && v < 52) ==> return == 71 + v)
  _ensures((v >= 52 && v < 62) ==> return == v - 4)
  _ensures(v == 62 ==> return == 43)
  _ensures(v == 63 ==> return == 47)
{
  if (v < 26U) return (uint8_t)(65U + v);
  if (v < 52U) return (uint8_t)(71U + v);
  if (v < 62U) return (uint8_t)(v - 4U);
  return v == 62U ? 43U : 47U;
}

/* Admin storage capability check: configured capability, single Authorization header, no browser evidence, constant-time match. */
static inline bool femu_authcfg_ac_capability_check(bool has_cap,
                                                    bool has_auth,
                                                    size_t auth_count,
                                                    bool browser_evidence,
                                                    bool ct_eq)
  _ensures(return == (has_cap && has_auth && auth_count == 1 && !browser_evidence && ct_eq))
{
  return has_cap && has_auth && auth_count == 1U && !browser_evidence && ct_eq;
}

/* Full Storage request gate bypass: 0 = NONE, 1 = STORAGE_JSON_API, 2 = STORAGE_DOWNLOAD_TOKEN. */
static inline uint8_t femu_authcfg_ac_storage_req_bypass(uint8_t mode,
                                                         bool json_api,
                                                         bool owner,
                                                         bool cap_presented,
                                                         bool json_api_route,
                                                         bool remote_peer,
                                                         bool storage_loopback,
                                                         bool server_shape,
                                                         bool download_token)
  _ensures(return == (((json_api && (owner || cap_presented)) ||
                       (json_api_route && !remote_peer && (mode != 2 || storage_loopback) && server_shape))
                          ? 1
                          : (download_token ? 2 : 0)))
{
  bool authenticated = json_api && (owner || cap_presented);
  bool server_side = json_api_route && !remote_peer && (mode != 2U || storage_loopback) && server_shape;
  if (authenticated || server_side) return 1U;
  if (download_token) return 2U;
  return 0U;
}

/* Only an enforced admission with a verified identity of valid length and a known project epoch binds a resumable upload. */
static inline bool femu_authcfg_ac_storage_should_bind(uint8_t mode,
                                                       bool has_identity,
                                                       size_t app_id_len,
                                                       bool has_epoch)
  _ensures(return == (mode == 2 && has_identity && app_id_len <= 256 && has_epoch))
{
  return mode == 2U && has_identity && app_id_len <= 256U && has_epoch;
}

/* A resumable upload may continue when unbound, privileged, or bound to the same app and epoch. */
static inline bool femu_authcfg_ac_storage_may_continue(bool req_bound,
                                                        bool privileged,
                                                        bool adm_bound,
                                                        bool same_app,
                                                        bool same_epoch)
  _ensures(return == (!req_bound || privileged || (adm_bound && same_app && same_epoch)))
{
  if (!req_bound || privileged) return true;
  return adm_bound && same_app && same_epoch;
}

#endif
