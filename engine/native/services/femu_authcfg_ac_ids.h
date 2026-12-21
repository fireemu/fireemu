#ifndef FEMU_AUTHCFG_AC_IDS_H
#define FEMU_AUTHCFG_AC_IDS_H

#include "femu_appcheck_metadata_pal.h"
#include "femu_appcheck_runtime_id.h"
#include "femu_appcheck_scan.h"
#include "femu_auth_token_scan.h"

/* The display view can preserve zero bytes. Live IDs must also round-trip through a C string. */
static inline bool femu_authcfg_ac_registration_id_ok(_array const uint8_t *id, size_t len, bool project, bool display, bool utf8)
  _requires(len <= id._length)
  _ensures(return == (utf8 && len > 0 && len <= (project ? 63 : 256) &&
                      (display || _forall(size_t k, k < len ==> id[k] != 0))))
{
  if (!femu_appcheck_metadata_size(len, project) || !utf8) return false;
  if (display) return true;
  return femu_appcheck_id_zero(id, len) == len;
}

typedef enum { AC_FROM_CONFIG, AC_FROM_EXCHANGE, AC_FROM_TEST_MINT } ac_registration_source_t;

/* Dynamic sources always reject control characters, including when the registry is a display view. */
static inline bool femu_authcfg_ac_source_id_ok(_array const uint8_t *id, size_t len, bool project, bool display, bool utf8, ac_registration_source_t source)
  _requires(len <= id._length)
  _ensures(source == AC_FROM_CONFIG ==> return == (utf8 && len > 0 && len <= (project ? 63 : 256) &&
            (display || _forall(size_t k, k < len ==> id[k] != 0))))
  _ensures(source != AC_FROM_CONFIG ==> return == (utf8 && len > 0 && len <= (project ? 63 : 256) &&
            _forall(size_t k, k < len ==> (id[k] >= 32 && id[k] != 127)) &&
            _forall(size_t j, (0 < j && j < len) ==> !FEMU_AC_C1_ENDS_AT(id, j))))
{
  if (source == AC_FROM_CONFIG) return femu_authcfg_ac_registration_id_ok(id, len, project, display, utf8);
  return femu_appcheck_text_ok(id, len, project ? 63U : 256U, utf8);
}

/* A global lookup may find an ID in any project. A scoped lookup must match both owner and ID. */
static inline bool femu_authcfg_ac_same_app(bool global, size_t wanted, size_t owner, _array const uint8_t *app, size_t bytes,
                                            _array const uint8_t *id, size_t len)
  _requires(bytes <= app._length && len <= id._length)
  _ensures(return == ((global || wanted == owner) && bytes == len && _forall(size_t k, k < len ==> app[k] == id[k])))
{
  if (!global && wanted != owner) return false;
  return femu_auth_text_is(app, bytes, id, len);
}

/* Preserve all ID bytes, including zeros in the metadata view, and append a terminator for string consumers. */
static inline void femu_authcfg_ac_copy_id(_array uint8_t *dst, _array const uint8_t *src, size_t len)
  _requires(len < dst._length && len <= src._length)
  _ensures(dst._length == _old(dst._length) && dst[len] == 0)
  _ensures(_forall(size_t k, k < len ==> dst[k] == src[k]))
  _ensures(_forall(size_t k, (len < k && k < dst._length) ==> dst[k] == _old(dst[k])))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len < dst._length && len <= src._length && dst._length == _old(dst._length))
    _invariant(_forall(size_t k, k < i ==> dst[k] == src[k]))
    _invariant(_forall(size_t k, (i <= k && k < dst._length) ==> dst[k] == _old(dst[k])))
    _decreases(len - i)
  {
    dst[i] = src[i];
    i++;
  }
  dst[len] = 0U;
}

#endif
