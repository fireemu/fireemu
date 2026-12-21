#ifndef FEMU_FS_WEBCHANNEL_SCAN_H
#define FEMU_FS_WEBCHANNEL_SCAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_svc_ascii.h"
#include "femu_svc_decimal.h"

/* Scans and limits of the WebChannel transport (femu_fs_webchannel.c, femu_fs_webchannel_server.c). */

_include_pulse(FemuFsWebchannelScan,
  let rec pow10 (n: nat) : Tot pos (decreases n) = if n = 0 then 1 else 10 * pow10 (n - 1)

  (* `v` without its last `k` decimal digits. *)
  let tdig (v: nat) (k: int) : nat = if k < 0 then v else v / pow10 k

  let tdig_step (v: nat) (k: nat) : Lemma (ensures tdig v (k + 1) == tdig v k / 10) =
    FStar.Math.Lemmas.division_multiplication_lemma v (pow10 k) 10
)

/* `value` without its last `k` decimal digits. */
#define FEMU_WC_TDIG(value, k) ((_specint)_inline_pulse(FemuFsWebchannelScan.tdig $((_specint)(value)) $((_specint)(k))))
#define FEMU_WC_CRLF(s, len, j) ((_specint)(j) + 1 < (_specint)(len) && s[j] == 13 && s[(j) + 1] == 10)
#define FEMU_WC_STOP(c, query) ((c) == 32 || (c) == 13 || (c) == 10 || ((query) && (c) == 63))

/* Where the header line that starts at `at` ends: its CRLF, or `len`. */
static inline size_t femu_wc_line_end(_array const uint8_t *s, size_t at, size_t len)
  _requires(at <= len && len <= s._length)
  _ensures(at <= return && return <= len)
  _ensures(return < len ==> FEMU_WC_CRLF(s, len, return))
  _ensures(_forall(size_t j, (at <= j && j < return) ==> !FEMU_WC_CRLF(s, len, j)))
{
  size_t i = at;
  while (i < len)
    _invariant(at <= i && i <= len && len <= s._length)
    _invariant(_forall(size_t j, (at <= j && j < i) ==> !FEMU_WC_CRLF(s, len, j)))
    _decreases(len - i)
  {
    uint8_t c = s[i];
    if (c == 13U && len - i >= 2U) {
      uint8_t d = s[i + 1U];
      if (d == 10U) return i;
    }
    i++;
  }
  return len;
}

/* The first space, CR or LF (or `?`, when `query`) from `lo`, or `hi`. */
static inline size_t femu_wc_token_end(_array const uint8_t *s, size_t lo, size_t hi, bool query)
  _requires(lo <= hi && hi <= s._length)
  _ensures(lo <= return && return <= hi)
  _ensures(return < hi ==> FEMU_WC_STOP(s[return], query))
  _ensures(_forall(size_t j, (lo <= j && j < return) ==> !FEMU_WC_STOP(s[j], query)))
{
  size_t i = lo;
  while (i < hi)
    _invariant(lo <= i && i <= hi && hi <= s._length)
    _invariant(_forall(size_t j, (lo <= j && j < i) ==> !FEMU_WC_STOP(s[j], query)))
    _decreases(hi - i)
  {
    uint8_t c = s[i];
    if (c == 32U || c == 13U || c == 10U || (query && c == 63U)) return i;
    i++;
  }
  return hi;
}

/* The path of a request line: after a method of at most 16 bytes and one space, up to `?` or the end of the target.
 * False while the line is not complete or does not start so. */
static inline bool femu_wc_head_path(_array const uint8_t *buf, size_t len, _out size_t *start, _out size_t *end)
  _requires(len <= buf._length)
  _ensures(!return ==> (*start == 0 && *end == 0))
  _ensures(return ==> (*start >= 1 && *start <= 17 && *start <= *end && *end < len))
  _ensures(return ==> (buf[*start - 1] == 32 && FEMU_WC_STOP(buf[*end], true)))
  _ensures(return ==> _forall(size_t j, (_specint)j + 1 < (_specint)*start ==> !FEMU_WC_STOP(buf[j], false)))
  _ensures(return ==> _forall(size_t j, (*start <= j && j < *end) ==> !FEMU_WC_STOP(buf[j], true)))
  _ensures(!return ==> _forall(size_t j, (j < len && j < 17 && buf[j] == 32 &&
                                          _forall(size_t k, k < j ==> !FEMU_WC_STOP(buf[k], false))) ==>
                                         _forall(size_t m, (j < m && m < len) ==> !FEMU_WC_STOP(buf[m], true))))
{
  *start = 0U;
  *end = 0U;
  size_t cap = len < 17U ? len : 17U;
  size_t sp = femu_wc_token_end(buf, 0U, cap, false);
  if (sp == cap) return false;
  uint8_t c = buf[sp];
  if (c != 32U) return false;
  size_t stop = femu_wc_token_end(buf, sp + 1U, len, true);
  if (stop == len) return false;
  *start = sp + 1U;
  *end = stop;
  return true;
}

#define FEMU_WC_MAP_KEY(key, len) \
  (len >= 13 && len <= 15 && key[0] == 114 && key[1] == 101 && key[2] == 113 && key[len - 9] == 95 && \
   key[len - 8] == 95 && key[len - 7] == 95 && key[len - 6] == 100 && key[len - 5] == 97 && \
   key[len - 4] == 116 && key[len - 3] == 97 && key[len - 2] == 95 && key[len - 1] == 95 && \
   (len == 13 || key[3] != 48))

/* The map number of a form key `req<n>___data__`: one to three digits without a leading zero. */
static inline bool femu_wc_map_key(_array const uint8_t *key, size_t len, _out uint64_t *n)
  _requires(len <= key._length)
  _ensures(return == (FEMU_WC_MAP_KEY(key, len) && _forall(size_t j, (3 <= j && j < len - 9) ==>
                                                                        FEMU_SVC_DIGIT(key[j])) &&
                      FEMU_SVC_DECIMAL(key, 3, len - 9) <= 999))
  _ensures(return ==> (len >= 13 && (_specint)*n == FEMU_SVC_DECIMAL(key, 3, len - 9)))
  _ensures(!return ==> *n == 0)
{
  *n = 0U;
  if (len < 13U || len > 15U) return false;
  size_t tail = len - 9U;
  if (key[0] != 114U || key[1] != 101U || key[2] != 113U) return false;
  if (key[tail] != 95U || key[tail + 1U] != 95U || key[tail + 2U] != 95U) return false;
  if (key[tail + 3U] != 100U || key[tail + 4U] != 97U || key[tail + 5U] != 116U) return false;
  if (key[tail + 6U] != 97U || key[tail + 7U] != 95U || key[tail + 8U] != 95U) return false;
  if (len > 13U && key[3] == 48U) return false;
  return femu_svc_decimal_bounded(key, 3U, tail, 999U, n);
}

/* Writes the last `digits` decimal digits of `value` at the start of `out`. */
static inline void femu_wc_decimal_put(uint64_t value, size_t digits, _array uint8_t *out)
  _requires(digits <= out._length)
  _ensures(out._length == _old(out._length))
  _ensures(_forall(size_t j, j < digits ==> (_specint)out[j] == 48 + FEMU_WC_TDIG(value, (_specint)digits - 1 - j) % 10))
  _ensures(_forall(size_t j, (digits <= j && j < out._length) ==> out[j] == _old(out[j])))
{
  size_t at = digits;
  uint64_t rest = value;
  while (at > 0U)
    _invariant(at <= digits && digits <= out._length && out._length == _old(out._length))
    _invariant((_specint)rest == FEMU_WC_TDIG(value, (_specint)digits - at))
    _invariant(_forall(size_t j, (at <= j && j < digits) ==>
                                 (_specint)out[j] == 48 + FEMU_WC_TDIG(value, (_specint)digits - 1 - j) % 10))
    _invariant(_forall(size_t j, (digits <= j && j < out._length) ==> out[j] == _old(out[j])))
    _decreases(at)
  {
    _ghost_stmt(FemuFsWebchannelScan.tdig_step (UInt64.v $(value)) (SizeT.v $(digits) - SizeT.v $(at)));
    at--;
    out[at] = (uint8_t)(rest % 10U + 48U);
    rest = rest / 10U;
  }
}

/* An array of `len` bytes may wait for its acknowledgement: within its own limit, the session's bytes and arrays, and
 * the bytes of all sessions. */
static inline bool femu_wc_array_fits(size_t len, size_t most, size_t session, size_t session_most, size_t count,
                                      size_t count_most, size_t all, size_t all_most)
  _ensures(return == (len <= most && (_specint)session + len <= (_specint)session_most && count < count_most &&
                      (_specint)all + len <= (_specint)all_most))
{
  if (len > most || count >= count_most || len > session_most || len > all_most) return false;
  return session <= session_most - len && all <= all_most - len;
}

/* A batch of `bytes` bytes, with the `digits` digits of its length and a newline before it, within `most` bytes. */
static inline bool femu_wc_batch_fits(size_t bytes, size_t digits, size_t most)
  _ensures(return == ((_specint)bytes + digits + 1 <= (_specint)most))
{
  return most > 0U && bytes <= most - 1U && digits <= most - 1U - bytes;
}

/* A session stays: not terminated; after its stream ended, until the terminal time is over; before that, while it was
 * seen lately or a back channel waits. */
static inline bool femu_wc_session_keeps(bool terminated, bool ended, bool held, uint64_t since_seen, uint64_t idle_most,
                                         uint64_t since_ended, uint64_t terminal_most)
  _ensures(return == (!terminated && (ended ? since_ended < terminal_most : (held || since_seen < idle_most))))
{
  if (terminated) return false;
  if (ended) return since_ended < terminal_most;
  return held || since_seen < idle_most;
}

/* The poll timeout once a deadline is also waited for: 0 when it passed, else the sooner of both, the deadline's wait
 * at most `most`. A negative timeout waits for ever. */
static inline int femu_wc_poll_wait(int timeout, uint64_t deadline, uint64_t now, uint32_t most)
  _requires(most <= 2147483647)
  _ensures(deadline <= now ==> return == 0)
  _ensures((deadline > now && timeout >= 0 && (_specint)deadline - now >= (_specint)timeout) ==> return == timeout)
  _ensures((deadline > now && (timeout < 0 || (_specint)deadline - now < (_specint)timeout)) ==>
           (_specint)return == ((_specint)deadline - now > (_specint)most ? (_specint)most : (_specint)deadline - now))
{
  if (deadline <= now) return 0;
  uint64_t remaining = deadline - now;
  if (timeout >= 0 && remaining >= (uint64_t)timeout) return timeout;
  if (remaining > (uint64_t)most) return (int)most;
  return (int)remaining;
}

/* How much of a refused body is read before the answer: all of `target`, but for a REST call that is no commit at most
 * one byte over the request limit. */
static inline uint64_t femu_wc_discard_first(bool rest, bool commit, uint64_t target, uint32_t limit)
  _ensures((_specint)return == ((rest && !commit && (_specint)target > (_specint)limit + 1) ? (_specint)limit + 1 : (_specint)target))
{
  uint64_t over = (uint64_t)limit + 1U;
  return rest && !commit && target > over ? over : target;
}

/* How much a REST call reads after its answer: what `target` has beyond both the first part and what arrived. */
static inline uint64_t femu_wc_discard_after(bool rest, uint64_t target, uint64_t first, uint64_t arrived)
  _ensures((_specint)return == ((!rest || target <= first || target <= arrived) ? 0 :
                                (_specint)target - (first > arrived ? (_specint)first : (_specint)arrived)))
{
  uint64_t taken = first > arrived ? first : arrived;
  return rest && target > taken ? target - taken : 0U;
}

#endif
