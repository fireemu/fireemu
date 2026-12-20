#ifndef FEMU_FS_WEBCHANNEL_SESSION_H
#define FEMU_FS_WEBCHANNEL_SESSION_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_fs_webchannel_scan.h"

/* Which session a WebChannel request reaches, what it asks of it, and which form fields it reads (femu_fs_webchannel.c). */

/* A session met while looking for a SID: 1 it answers the request, 2 it has that SID for another kind of channel or
 * another origin, which hides it, 0 look on. */
static inline uint32_t femu_wc_session_reach(bool live, bool same_sid, bool same_kind, bool same_origin)
  _ensures(return == ((!live || !same_sid) ? 0 : (same_kind && same_origin) ? 1 : 2))
{
  if (!live || !same_sid) return 0U;
  return same_kind && same_origin ? 1U : 2U;
}

/* How long a long poll waits: what `TO` asks, within the bounds, or the usual time when it asks nothing. */
static inline uint64_t femu_wc_long_poll_wait(bool asked, uint64_t timeout, uint64_t usual, uint64_t least, uint64_t most)
  _requires(least <= usual && usual <= most)
  _ensures(!asked ==> return == usual)
  _ensures(asked ==> return == (timeout < least ? least : timeout > most ? most : timeout))
{
  if (!asked) return usual;
  if (timeout < least) return least;
  return timeout > most ? most : timeout;
}

/* What a channel request asks: 1 to end the session, 2 to open one, 3 to take messages, 4 to send them, 0 nothing that
 * the transport knows. */
static inline uint32_t femu_wc_request_kind(bool terminate, bool post, bool get, bool has_sid)
  _ensures(return == (terminate ? 1 : (post && !has_sid) ? 2 : !has_sid ? 0 : post ? 3 : get ? 4 : 0))
{
  if (terminate) return 1U;
  if (!has_sid) return post ? 2U : 0U;
  if (post) return 3U;
  return get ? 4U : 0U;
}

#define FEMU_WC_COUNT(s, n) (n == 5 && s[0] == 99 && s[1] == 111 && s[2] == 117 && s[3] == 110 && s[4] == 116)
#define FEMU_WC_OFS(s, n) (n == 3 && s[0] == 111 && s[1] == 102 && s[2] == 115)
#define FEMU_WC_HEADERS(s, n) \
  (n == 7 && s[0] == 104 && s[1] == 101 && s[2] == 97 && s[3] == 100 && s[4] == 101 && s[5] == 114 && s[6] == 115)

/* The form field of a decoded key: 1 `count`, 2 `ofs`, 3 `headers`, 4 the data of message `*n`, 0 any other. */
static inline uint32_t femu_wc_form_field(_array const uint8_t *s, size_t len, _out uint64_t *n)
  _requires(len <= s._length)
  _ensures((return == 1) == FEMU_WC_COUNT(s, len))
  _ensures((return == 2) == FEMU_WC_OFS(s, len))
  _ensures((return == 3) == FEMU_WC_HEADERS(s, len))
  _ensures((return == 4) == (FEMU_WC_MAP_KEY(s, len) && _forall(size_t j, (3 <= j && j < len - 9) ==>
                                                                              FEMU_SVC_DIGIT(s[j])) &&
                             FEMU_SVC_DECIMAL(s, 3, len - 9) <= 999))
  _ensures(return == 4 ==> (len >= 13 && (_specint)*n == FEMU_SVC_DECIMAL(s, 3, len - 9)))
  _ensures(return != 4 ==> *n == 0)
  _ensures(return <= 4)
{
  *n = 0U;
  if (len == 3U) return s[0] == 111U && s[1] == 102U && s[2] == 115U ? 2U : 0U;
  if (len == 5U) return s[0] == 99U && s[1] == 111U && s[2] == 117U && s[3] == 110U && s[4] == 116U ? 1U : 0U;
  if (len == 7U) {
    if (s[0] != 104U || s[1] != 101U || s[2] != 97U || s[3] != 100U) return 0U;
    return s[4] == 101U && s[5] == 114U && s[6] == 115U ? 3U : 0U;
  }
  return femu_wc_map_key(s, len, n) ? 4U : 0U;
}

#endif
