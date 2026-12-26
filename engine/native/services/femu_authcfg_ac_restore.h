#ifndef FEMU_AUTHCFG_AC_RESTORE_H
#define FEMU_AUTHCFG_AC_RESTORE_H

#include "femu_auth_token_scan.h"

/* A global capture can contain two registrations with the same app ID in different projects. */
static inline bool femu_authcfg_ac_restore_match(_array const uint8_t *app, size_t app_len, _array const uint8_t *saved, size_t saved_len,
                                                _array const uint8_t *project, size_t project_len, _array const uint8_t *owner, size_t owner_len)
  _requires(app_len <= app._length && saved_len <= saved._length)
  _requires(project_len <= project._length && owner_len <= owner._length)
  _ensures(return == (app_len == saved_len && project_len == owner_len &&
                      _forall(size_t k, k < saved_len ==> app[k] == saved[k]) &&
                      _forall(size_t k, k < owner_len ==> project[k] == owner[k])))
{
  if (!femu_auth_text_is(app, app_len, saved, saved_len)) return false;
  return femu_auth_text_is(project, project_len, owner, owner_len);
}

#define FEMU_AUTHCFG_AC_COST(entry, id, count, token) \
  ((_specint)entry + (_specint)id + 1 + (_specint)count * (_specint)token)

/* Count the captured entry, terminated app ID, and dynamic registrations or replay slots. Saturate if an accounting limit is exceeded. */
static inline uint64_t femu_authcfg_ac_snapshot_charge(uint64_t used, uint64_t entry, uint64_t id, uint64_t count, uint64_t token)
  _ensures((entry > 256 || id > 256 || count > 1024 || token > 256) ==> return == 18446744073709551615)
  _ensures((entry <= 256 && id <= 256 && count <= 1024 && token <= 256) ==>
           (_specint)return == ((_specint)used + FEMU_AUTHCFG_AC_COST(entry, id, count, token) > 18446744073709551615 ?
                              18446744073709551615 : (_specint)used + FEMU_AUTHCFG_AC_COST(entry, id, count, token)))
  _ensures(return >= used)
{
  if (entry > 256U || id > 256U || count > 1024U || token > 256U) return UINT64_MAX;
  uint64_t cost = entry + id + 1U + count * token;
  if (used > UINT64_MAX - cost) return UINT64_MAX;
  return used + cost;
}

#endif
