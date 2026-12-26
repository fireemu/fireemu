#ifndef FEMU_CONTROL_DECIDE_H
#define FEMU_CONTROL_DECIDE_H
/* Decisions of the control routes (/emulator/v1/sessions and the reports beside them) over scalars and bytes, proved
 * with C-with-PAL (scripts/verify-pal.sh). femu_control_sessions.c keeps the registry, the JSON and the replies. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_bytes_decide.h"

/* HTTP methods the control routes tell apart. */
#define FEMU_CTL_OTHER 0
#define FEMU_CTL_GET 1
#define FEMU_CTL_HEAD 2
#define FEMU_CTL_POST 3
#define FEMU_CTL_PUT 4
#define FEMU_CTL_DELETE 5
#define FEMU_CTL_PATCH 6

/* A zero slot is unused, even when the request has an unknown method. */
static inline bool femu_ctl_allowed(uint8_t verb, uint8_t first, uint8_t second, uint8_t third)
  _ensures(return == (verb != 0 && (verb == first || verb == second || verb == third)))
{
  return verb != 0U && (verb == first || verb == second || verb == third);
}

#define FEMU_CTL_IS3(m, a, b, c) ((m)[0] == (a) && (m)[1] == (b) && (m)[2] == (c))
#define FEMU_CTL_IS4(m, a, b, c, d) (FEMU_CTL_IS3(m, a, b, c) && (m)[3] == (d))

/* The method of a request line, exactly and case-sensitively (RFC 9110 9.1). */
static inline uint8_t femu_ctl_method(_array const uint8_t *m, size_t len)
  _requires(m._length == len)
  _ensures(return <= 6)
  _ensures((return == 1) == (len == 3 && FEMU_CTL_IS3(m, 71, 69, 84)))
  _ensures((return == 2) == (len == 4 && FEMU_CTL_IS4(m, 72, 69, 65, 68)))
  _ensures((return == 3) == (len == 4 && FEMU_CTL_IS4(m, 80, 79, 83, 84)))
  _ensures((return == 4) == (len == 3 && FEMU_CTL_IS3(m, 80, 85, 84)))
  _ensures((return == 5) == (len == 6 && FEMU_CTL_IS4(m, 68, 69, 76, 69) && m[4] == 84 && m[5] == 69))
  _ensures((return == 6) == (len == 5 && FEMU_CTL_IS4(m, 80, 65, 84, 67) && m[4] == 72))
{
  if (len == 3U) {
    if (m[0] == 71U && m[1] == 69U && m[2] == 84U) return 1U;
    if (m[0] == 80U && m[1] == 85U && m[2] == 84U) return 4U;
    return 0U;
  }
  if (len == 4U) {
    if (m[0] == 72U && m[1] == 69U && m[2] == 65U && m[3] == 68U) return 2U;
    if (m[0] == 80U && m[1] == 79U && m[2] == 83U && m[3] == 84U) return 3U;
    return 0U;
  }
  if (len == 5U && m[0] == 80U && m[1] == 65U && m[2] == 84U && m[3] == 67U && m[4] == 72U) return 6U;
  if (len == 6U && m[0] == 68U && m[1] == 69U && m[2] == 76U && m[3] == 69U && m[4] == 84U && m[5] == 69U) return 5U;
  return 0U;
}

/* A Storage key of the shape `obj/<bucket>/...` (1, live) or `ver/<bucket>/...` (2, archived); 0 for any other key.
 * `*name_end` is the index of the `/` that ends the bucket name (4 when the answer is 0). */
static inline uint8_t femu_ctl_bucket_key(_array const uint8_t *key, size_t len, _out size_t *name_end)
  _requires(key._length == len)
  _ensures(return <= 2)
  _ensures(return != 0 ==> (len > 4 && 4 <= *name_end && *name_end < len && key[*name_end] == 47 &&
                            _forall(size_t j, (4 <= j && j < *name_end) ==> key[j] != 47)))
  _ensures(return == 1 ==> (key[0] == 111 && key[1] == 98 && key[2] == 106 && key[3] == 47))
  _ensures(return == 2 ==> (key[0] == 118 && key[1] == 101 && key[2] == 114 && key[3] == 47))
  _ensures(return == 0 ==> (len <= 4 ||
                            !((key[0] == 111 && key[1] == 98 && key[2] == 106 && key[3] == 47) ||
                              (key[0] == 118 && key[1] == 101 && key[2] == 114 && key[3] == 47)) ||
                            _forall(size_t j, (4 <= j && j < len) ==> key[j] != 47)))
  _ensures(return == 0 ==> *name_end == 4)
{
  *name_end = 4U;
  if (len <= 4U) return 0U;
  uint8_t kind = 0U;
  if (key[0] == 111U && key[1] == 98U && key[2] == 106U && key[3] == 47U) kind = 1U;
  else if (key[0] == 118U && key[1] == 101U && key[2] == 114U && key[3] == 47U) kind = 2U;
  if (kind == 0U) return 0U;
  size_t j = 4U;
  while (j < len)
    _invariant(key._length == len && 4 <= j && j <= len && *name_end == 4)
    _invariant((kind == 1 && key[0] == 111 && key[1] == 98 && key[2] == 106 && key[3] == 47) ||
               (kind == 2 && key[0] == 118 && key[1] == 101 && key[2] == 114 && key[3] == 47))
    _invariant(_forall(size_t k, (4 <= k && k < j) ==> key[k] != 47))
    _decreases(len - j)
  {
    if (key[j] == 47U) {
      *name_end = j;
      return kind;
    }
    j = j + 1U;
  }
  return 0U;
}

/* The reason phrase of a control reply's status: 0 OK, 1 Bad Request, 2 Not Found, 3 Method Not Allowed, 4 Conflict,
 * 5 Too Many Requests, 6 Not Implemented, 7 Internal Server Error (any other status). */
static inline uint8_t femu_ctl_reason(uint32_t status)
  _ensures(return <= 7)
  _ensures((return == 0) == (status == 200))
  _ensures((return == 1) == (status == 400))
  _ensures((return == 2) == (status == 404))
  _ensures((return == 3) == (status == 405))
  _ensures((return == 4) == (status == 409))
  _ensures((return == 5) == (status == 429))
  _ensures((return == 6) == (status == 501))
{
  if (status == 200U) return 0U;
  if (status == 400U) return 1U;
  if (status == 404U) return 2U;
  if (status == 405U) return 3U;
  if (status == 409U) return 4U;
  if (status == 429U) return 5U;
  if (status == 501U) return 6U;
  return 7U;
}

/* What a snapshot operation's status asks the route to answer: 0 go on (200 with the snapshots at hand), 1 no such
 * snapshot (404), 2 snapshot budget (429, only when `budget` applies), 3 an error with status `*reply_status`. */
static inline uint8_t femu_ctl_snapshot_outcome(uint32_t st, bool budget, bool have_snaps, _out uint32_t *reply_status)
  _ensures(return <= 3)
  _ensures((return == 0) == (st == 200 && have_snaps))
  _ensures((return == 1) == (st == 404 && !budget))
  _ensures((return == 2) == (st == 429 && budget))
  _ensures(return == 3 ==> *reply_status == (st == 200 ? 500 : st))
  _ensures(return != 3 ==> *reply_status == st)
{
  *reply_status = st;
  if (budget && st == 429U) return 2U;
  if (!budget && st == 404U) return 1U;
  if (st == 200U && have_snaps) return 0U;
  if (st == 200U) *reply_status = 500U;
  return 3U;
}

/* The bytes a history view's key costs in the retained-bytes estimate: the key, 32 bytes of header, and 7 (the newest
 * view) or 4 sixteen-byte words, saturating. */
static inline uint64_t femu_ctl_history_overhead(uint64_t key_len, bool newest)
  _ensures(key_len <= 18446744073709551615 - (newest ? 144 : 96) ==> return == key_len + (newest ? 144 : 96))
  _ensures(key_len > 18446744073709551615 - (newest ? 144 : 96) ==> return == 18446744073709551615)
{
  uint64_t add = 96U;
  if (newest) add = 144U;
  if (key_len > 18446744073709551615ULL - add) return 18446744073709551615ULL;
  return key_len + add;
}

/* A JSON list member the session request reads: present, an array, and not empty; otherwise it counts as absent. */
static inline bool femu_ctl_list_present(bool found, bool is_array, uint64_t count)
  _ensures(return == (found && is_array && count > 0))
{
  return found && is_array && count > 0U;
}

/* The snapshot gauges of a resources reply: `*limit` is the retained-count limit (the store's own snapshots for the
 * default session, the session's otherwise); the answer is whether the retained-bytes gauge is shown (named sessions,
 * or no snapshot at all). */
static inline bool femu_ctl_snapshot_gauges(bool default_store, bool named, uint64_t count, uint64_t store_max,
                                            uint64_t session_max, _out uint64_t *limit)
  _ensures(*limit == (default_store ? store_max : session_max))
  _ensures(return == (named || count == 0))
{
  if (default_store) *limit = store_max;
  else *limit = session_max;
  return named || count == 0U;
}

/* Whether a control character (C0, DEL, C1) or a character that is invisible or changes the text direction (U+200B to
 * U+200F, U+202A to U+202E, U+2060 to U+2069 but U+2065, U+FEFF) starts at `j` of UTF-8 text. */
#define FEMU_CTL_HIDDEN(s, len, j) \
  (s[j] < 32 || s[j] == 127 || (len - j >= 2 && s[j] == 194 && s[j + 1] <= 159) || \
   (len - j >= 3 && ((s[j] == 239 && s[j + 1] == 187 && s[j + 2] == 191) || \
                     (s[j] == 226 && s[j + 1] == 128 && ((s[j + 2] >= 139 && s[j + 2] <= 143) || \
                                                         (s[j + 2] >= 170 && s[j + 2] <= 174))) || \
                     (s[j] == 226 && s[j + 1] == 129 && s[j + 2] >= 160 && s[j + 2] <= 169 && s[j + 2] != 165))))
static inline bool femu_ctl_hidden_at(_array const uint8_t *s, size_t len, size_t j)
  _requires(len == s._length && j < len)
  _ensures(return == FEMU_CTL_HIDDEN(s, len, j))
{
  uint8_t a = s[j];
  if (a < 32U || a == 127U) return true;
  size_t left = len - j;
  if (left < 2U) return false;
  uint8_t b = s[j + 1U];
  if (a == 194U) return b <= 159U;
  if (left < 3U) return false;
  uint8_t c = s[j + 2U];
  if (a == 239U) return b == 187U && c == 191U;
  if (a != 226U) return false;
  if (b == 128U) return (c >= 139U && c <= 143U) || (c >= 170U && c <= 174U);
  return b == 129U && c >= 160U && c <= 169U && c != 165U;
}

/* Whether a text a request gives may be shown: nothing in it is hidden. */
static inline bool femu_ctl_text_ok(_array const uint8_t *s, size_t len)
  _requires(len == s._length)
  _ensures(return == _forall(size_t j, j < len ==> !FEMU_CTL_HIDDEN(s, len, j)))
{
  size_t i = 0U;
  while (i < len)
    _invariant(len == s._length && i <= len)
    _invariant(_forall(size_t j, j < i ==> !FEMU_CTL_HIDDEN(s, len, j)))
    _decreases(len - i)
  {
    if (femu_ctl_hidden_at(s, len, i)) return false;
    i = i + 1U;
  }
  return true;
}

/* The end of the session name a path starts with: the first '/' (a sub-route) or ':' (a verb such as
 * `default:awaitIdle`), or `len`. */
static inline size_t femu_ctl_name_end(_array const uint8_t *s, size_t len)
  _requires(len == s._length)
  _ensures(return <= len && (return < len ==> (s[return] == 47 || s[return] == 58)))
  _ensures(_forall(size_t k, k < return ==> (s[k] != 47 && s[k] != 58)))
{
  size_t i = 0U;
  while (i < len)
    _invariant(len == s._length && i <= len)
    _invariant(_forall(size_t k, k < i ==> (s[k] != 47 && s[k] != 58)))
    _decreases(len - i)
  {
    if (s[i] == 47U || s[i] == 58U) return i;
    i = i + 1U;
  }
  return i;
}

#endif
