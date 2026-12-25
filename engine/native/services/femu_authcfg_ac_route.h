#ifndef FEMU_AUTHCFG_AC_ROUTE_H
#define FEMU_AUTHCFG_AC_ROUTE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_svc_ascii.h"
#include "femu_auth_token_scan.h"

/* Finds the index immediately after the last `:` in `s[0..len)`, or `0` if `s` contains no `:`. */
static inline size_t femu_authcfg_ac_last_colon(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return <= len)
  _ensures((return == 0) == _forall(size_t k, k < len ==> s[k] != 58))
  _ensures(return > 0 ==> (s[return - 1] == 58 && _forall(size_t k, (return <= k && k < len) ==> s[k] != 58)))
{
  size_t colon = len;
  while (colon > 0U && s[colon - 1U] != 58U)
    _invariant(colon <= len && len <= s._length)
    _invariant(_forall(size_t k, (colon <= k && k < len) ==> s[k] != 58))
    _decreases(colon)
  {
    colon--;
  }
  return colon;
}

#define FEMU_AC_EMU_PREFIX(p, n) \
  ((n) >= 22 && (p)[0] == 47 && (p)[1] == 101 && (p)[2] == 109 && (p)[3] == 117 && \
   (p)[4] == 108 && (p)[5] == 97 && (p)[6] == 116 && (p)[7] == 111 && \
   (p)[8] == 114 && (p)[9] == 47 && (p)[10] == 118 && (p)[11] == 49 && \
   (p)[12] == 47 && (p)[13] == 112 && (p)[14] == 114 && (p)[15] == 111 && \
   (p)[16] == 106 && (p)[17] == 101 && (p)[18] == 99 && (p)[19] == 116 && \
   (p)[20] == 115 && (p)[21] == 47)
#define FEMU_AC_V1_PREFIX(p, n) \
  ((n) >= 4 && (p)[0] == 47 && (p)[1] == 118 && (p)[2] == 49 && (p)[3] == 47)
#define FEMU_AC_V1BETA_PREFIX(p, n) \
  ((n) >= 8 && (p)[0] == 47 && (p)[1] == 118 && (p)[2] == 49 && (p)[3] == 98 && \
   (p)[4] == 101 && (p)[5] == 116 && (p)[6] == 97 && (p)[7] == 47)

/* Recognizes App Check HTTP route prefixes: 1=`/emulator/v1/projects/` (22), 2=`/v1/` (4), 3=`/v1beta/` (8), 0=other. */
static inline uint32_t femu_authcfg_ac_route_prefix(_array const uint8_t *path, size_t len)
  _requires(len <= path._length)
  _ensures(return == (FEMU_AC_EMU_PREFIX(path, len) ? 1 :
                      FEMU_AC_V1_PREFIX(path, len) ? 2 :
                      FEMU_AC_V1BETA_PREFIX(path, len) ? 3 : 0))
{
  if (len < 4U) return 0U;
  if (path[0] != 47U) return 0U;
  if (path[1] == 101U) {
    if (len < 22U) return 0U;
    if (path[2] != 109U) return 0U;
    if (path[3] != 117U) return 0U;
    if (path[4] != 108U) return 0U;
    if (path[5] != 97U) return 0U;
    if (path[6] != 116U) return 0U;
    if (path[7] != 111U) return 0U;
    if (path[8] != 114U) return 0U;
    if (path[9] != 47U) return 0U;
    if (path[10] != 118U) return 0U;
    if (path[11] != 49U) return 0U;
    if (path[12] != 47U) return 0U;
    if (path[13] != 112U) return 0U;
    if (path[14] != 114U) return 0U;
    if (path[15] != 111U) return 0U;
    if (path[16] != 106U) return 0U;
    if (path[17] != 101U) return 0U;
    if (path[18] != 99U) return 0U;
    if (path[19] != 116U) return 0U;
    if (path[20] != 115U) return 0U;
    if (path[21] != 47U) return 0U;
    return 1U;
  }
  if (path[1] != 118U) return 0U;
  if (path[2] != 49U) return 0U;
  if (path[3] == 47U) return 2U;
  if (len < 8U) return 0U;
  if (path[3] != 98U) return 0U;
  if (path[4] != 101U) return 0U;
  if (path[5] != 116U) return 0U;
  if (path[6] != 97U) return 0U;
  if (path[7] != 47U) return 0U;
  return 3U;
}

typedef struct {
  bool valid;
  bool has_token_id;
  size_t proj_len;
  size_t app_off;
  size_t app_len;
  size_t tok_off;
  size_t tok_len;
} femu_authcfg_ac_emu_route_t;

/* Parses `<project>/apps/<app>/debugTokens` or `<project>/apps/<app>/debugTokens/<tokenId>` after `/emulator/v1/projects/`. */
static inline femu_authcfg_ac_emu_route_t femu_authcfg_ac_parse_emulator_route(_array const uint8_t *rest, size_t len)
  _requires(len <= rest._length)
  _ensures(return.valid ==> (return.proj_len > 0 && return.proj_len < len &&
                             return.app_off <= len && return.app_len > 0 && return.app_len <= len - return.app_off &&
                             (!return.has_token_id || (return.tok_off <= len && return.tok_len > 0 && return.tok_len <= len - return.tok_off))))
  _ensures(!return.valid ==> (!return.has_token_id && return.proj_len == 0 && return.app_off == 0 &&
                              return.app_len == 0 && return.tok_off == 0 && return.tok_len == 0))
{
  femu_authcfg_ac_emu_route_t bad = {false, false, 0U, 0U, 0U, 0U, 0U};
  size_t cut = femu_svc_find(rest, 0U, len, 47U);
  if (cut == 0U || cut == len) return bad;
  size_t after_proj = cut + 1U;
  if (len - after_proj < 5U) return bad;
  const uint8_t p_apps[5] = {97U, 112U, 112U, 115U, 47U};
  size_t k1 = 0U;
  while (k1 < 5U)
    _invariant(k1 <= 5 && cut > 0 && cut < len && after_proj == cut + 1 && len - after_proj >= 5 && len <= rest._length)
    _decreases(5 - k1)
  {
    if (rest[after_proj + k1] != p_apps[k1]) {
      femu_authcfg_ac_emu_route_t fail = {false, false, 0U, 0U, 0U, 0U, 0U};
      return fail;
    }
    k1++;
  }
  size_t app_off = after_proj + 5U;
  size_t app_end = femu_svc_find(rest, app_off, len, 47U);
  if (app_end == app_off || app_end == len) return bad;
  size_t tail_off = app_end + 1U;
  size_t tail_len = len - tail_off;
  if (tail_len < 11U) return bad;
  const uint8_t p_dbg[11] = {100U, 101U, 98U, 117U, 103U, 84U, 111U, 107U, 101U, 110U, 115U};
  size_t k2 = 0U;
  while (k2 < 11U)
    _invariant(k2 <= 11 && cut > 0 && cut < len && app_off <= len && app_end > app_off && app_end < len &&
               tail_off == app_end + 1 && tail_len == len - tail_off && tail_len >= 11 && len <= rest._length)
    _decreases(11 - k2)
  {
    if (rest[tail_off + k2] != p_dbg[k2]) {
      femu_authcfg_ac_emu_route_t fail = {false, false, 0U, 0U, 0U, 0U, 0U};
      return fail;
    }
    k2++;
  }
  if (tail_len == 11U) {
    femu_authcfg_ac_emu_route_t ok = {true, false, cut, app_off, app_end - app_off, 0U, 0U};
    return ok;
  }
  if (rest[tail_off + 11U] != 47U) return bad;
  size_t tok_off = tail_off + 12U;
  size_t tok_len = len - tok_off;
  if (tok_len == 0U || femu_svc_find(rest, tok_off, len, 47U) < len) return bad;
  femu_authcfg_ac_emu_route_t ok = {true, true, cut, app_off, app_end - app_off, tok_off, tok_len};
  return ok;
}

typedef struct {
  uint32_t kind; /* 0=none, 1=jwks, 2=exchange */
  size_t proj_off;
  size_t proj_len;
  size_t app_off;
  size_t app_len;
} femu_authcfg_ac_v1_route_t;

/* Parses `jwks` or `projects/<project>/apps/<app>:exchangeDebugToken` after `/v1/` or `/v1beta/`. */
static inline femu_authcfg_ac_v1_route_t femu_authcfg_ac_parse_v1_route(_array const uint8_t *rest, size_t len)
  _requires(len <= rest._length)
  _ensures(return.kind <= 2)
  _ensures(return.kind == 2 ==> (return.proj_off <= len && return.proj_len > 0 && return.proj_len <= len - return.proj_off &&
                                 return.app_off <= len && return.app_len > 0 && return.app_len <= len - return.app_off))
  _ensures(return.kind != 2 ==> (return.proj_off == 0 && return.proj_len == 0 && return.app_off == 0 && return.app_len == 0))
{
  femu_authcfg_ac_v1_route_t bad = {0U, 0U, 0U, 0U, 0U};
  if (len == 4U) {
    const uint8_t p_jwks[4] = {106U, 119U, 107U, 115U};
    size_t k0 = 0U;
    while (k0 < 4U)
      _invariant(k0 <= 4 && len == 4 && len <= rest._length)
      _decreases(4 - k0)
    {
      if (rest[k0] != p_jwks[k0]) {
        femu_authcfg_ac_v1_route_t fail = {0U, 0U, 0U, 0U, 0U};
        return fail;
      }
      k0++;
    }
    femu_authcfg_ac_v1_route_t jwks = {1U, 0U, 0U, 0U, 0U};
    return jwks;
  }
  if (len < 9U) return bad;
  const uint8_t p_proj[9] = {112U, 114U, 111U, 106U, 101U, 99U, 116U, 115U, 47U};
  size_t k1 = 0U;
  while (k1 < 9U)
    _invariant(k1 <= 9 && len >= 9 && len <= rest._length)
    _decreases(9 - k1)
  {
    if (rest[k1] != p_proj[k1]) {
      femu_authcfg_ac_v1_route_t fail = {0U, 0U, 0U, 0U, 0U};
      return fail;
    }
    k1++;
  }
  size_t proj_off = 9U;
  size_t cut = femu_svc_find(rest, proj_off, len, 47U);
  if (cut == proj_off || cut == len) return bad;
  size_t after_proj = cut + 1U;
  if (len - after_proj < 5U) return bad;
  const uint8_t p_apps[5] = {97U, 112U, 112U, 115U, 47U};
  size_t k2 = 0U;
  while (k2 < 5U)
    _invariant(k2 <= 5 && proj_off == 9 && cut > proj_off && cut < len &&
               after_proj == cut + 1 && len - after_proj >= 5 && len <= rest._length)
    _decreases(5 - k2)
  {
    if (rest[after_proj + k2] != p_apps[k2]) {
      femu_authcfg_ac_v1_route_t fail = {0U, 0U, 0U, 0U, 0U};
      return fail;
    }
    k2++;
  }
  size_t app_off = after_proj + 5U;
  if (femu_svc_find(rest, app_off, len, 47U) < len) return bad;
  size_t tail_len = len - app_off;
  size_t colon = femu_authcfg_ac_last_colon(rest + app_off, tail_len);
  if (colon <= 1U) return bad;
  size_t verb_off = app_off + colon;
  size_t verb_len = len - verb_off;
  if (verb_len != 18U) return bad;
  const uint8_t p_verb[18] = {
      101U, 120U, 99U, 104U, 97U, 110U, 103U, 101U, 68U,
      101U, 98U, 117U, 103U, 84U, 111U, 107U, 101U, 110U
  };
  size_t k3 = 0U;
  while (k3 < 18U)
    _invariant(k3 <= 18 && proj_off == 9 && cut > proj_off && cut < len &&
               app_off <= len && colon > 1 && colon <= len - app_off &&
               verb_off == app_off + colon && verb_len == 18 && len - verb_off == 18 && len <= rest._length)
    _decreases(18 - k3)
  {
    if (rest[verb_off + k3] != p_verb[k3]) {
      femu_authcfg_ac_v1_route_t fail = {0U, 0U, 0U, 0U, 0U};
      return fail;
    }
    k3++;
  }
  femu_authcfg_ac_v1_route_t ex = {2U, proj_off, cut - proj_off, app_off, colon - 1U};
  return ex;
}

#endif
