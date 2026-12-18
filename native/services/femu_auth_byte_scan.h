#ifndef FEMU_AUTH_BYTE_SCAN_H
#define FEMU_AUTH_BYTE_SCAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_svc_ascii.h"
#include "femu_svc_decimal.h"
#include "../io/femu_auth_domain.h"

/* Decisions over Auth text read as bytes (phone numbers, domains, URLs, stored rows, tenant refresh tokens), proved
 * with PAL. */

/* A stored E.164 phone number as the Auth service keeps it: `+` and then 7 to 15 digits. */
static inline bool femu_auth_phone_e164(_array const uint8_t *p, size_t len)
  _requires(len <= p._length)
  _ensures(return == (len >= 8 && len <= 16 && p[0] == 43 && _forall(size_t k, (1 <= k && k < len) ==> FEMU_SVC_DIGIT(p[k]))))
{
  if (len < 8U || len > 16U || p[0] != 43U) return false;
  size_t i = 1U;
  while (i < len)
    _invariant(1 <= i && i <= len && len <= p._length)
    _invariant(_forall(size_t k, (1 <= k && k < i) ==> FEMU_SVC_DIGIT(p[k])))
    _decreases(len - i)
  {
    if (p[i] < 48U || p[i] > 57U) return false;
    i++;
  }
  return true;
}

#define FEMU_AUTH_DOM_BYTE(c) (((c) >= 97 && (c) <= 122) || ((c) >= 65 && (c) <= 90) || ((c) >= 48 && (c) <= 57) || (c) == 45)

_include_pulse(FemuAuthByteScan,
  (* How many bytes before `i` follow the last dot (or the start): the length of the label so far. *)
  let rec run (s: Seq.seq FStar.UInt8.t) (i: nat) : Tot nat (decreases i) =
    if i = 0 || i > Seq.length s then 0
    else if FStar.UInt8.v (Seq.index s (i - 1)) = 46 then 0
    else run s (i - 1) + 1

  let run_step (s: Seq.seq FStar.UInt8.t) (i: nat)
    : Lemma (requires i < Seq.length s)
            (ensures run s (i + 1) == (if FStar.UInt8.v (Seq.index s i) = 46 then 0 else run s i + 1)) = ()
)

#define FEMU_AUTH_DOM_RUN(s, i) ((_specint)_inline_pulse(FemuAuthByteScan.run (reveal val_##s) $((_specint)(i))))

/* `valid_authorized_domain`: dot-separated DNS labels, each 1 to 63 letters, digits and `-`, not starting or ending
 * with `-`. */
static inline bool femu_auth_authorized_domain(_array const uint8_t *p, size_t len)
  _requires(len <= p._length)
  _ensures(return == (len > 0 && p[0] != 45 && p[0] != 46 && p[len - 1] != 45 && p[len - 1] != 46 &&
                      _forall(size_t k, k < len ==> (FEMU_AUTH_DOM_BYTE(p[k]) || p[k] == 46)) &&
                      _forall(size_t k, (k + 1 < len && p[k] == 46) ==> (p[k + 1] != 46 && p[k + 1] != 45)) &&
                      _forall(size_t k, (k + 1 < len && p[k + 1] == 46) ==> p[k] != 45) &&
                      _forall(size_t k, k < len ==> FEMU_AUTH_DOM_RUN(p, k + 1) <= 63)))
{
  if (len == 0U || p[0] == 45U || p[0] == 46U || p[len - 1U] == 45U || p[len - 1U] == 46U) return false;
  size_t run = 0U;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= p._length && run <= 63 &&
               len > 0 && p[0] != 45 && p[0] != 46 && p[len - 1] != 45 && p[len - 1] != 46)
    _invariant((_specint)run == FEMU_AUTH_DOM_RUN(p, i))
    _invariant(i > 0 ==> (run > 0 || p[i - 1] == 46))
    _invariant(_forall(size_t k, k < i ==> (FEMU_AUTH_DOM_BYTE(p[k]) || p[k] == 46)))
    _invariant(_forall(size_t k, (k + 1 < i && p[k] == 46) ==> (p[k + 1] != 46 && p[k + 1] != 45)))
    _invariant(_forall(size_t k, (k + 1 < i && p[k + 1] == 46) ==> p[k] != 45))
    _invariant(_forall(size_t k, k < i ==> FEMU_AUTH_DOM_RUN(p, k + 1) <= 63))
    _decreases(len - i)
  {
    uint8_t c = p[i];
    _ghost_stmt(FemuAuthByteScan.run_step (reveal val_p) (SizeT.v $(i)));
    uint8_t prev = i > 0U ? p[i - 1U] : 46U;
    bool dot = c == 46U;
    bool ok_byte = (c >= 97U && c <= 122U) || (c >= 65U && c <= 90U) || (c >= 48U && c <= 57U) || c == 45U;
    bool bad = dot ? (prev == 46U || prev == 45U) : (!ok_byte || (prev == 46U && c == 45U) || run == 63U);
    if (bad) return false;
    run = dot ? 0U : run + 1U;
    i++;
  }
  return true;
}

/* No byte from `lo` up to `len` is white space or a control character (at most 0x20, or 0x7F). */
static inline bool femu_auth_visible_from(_array const uint8_t *p, size_t lo, size_t len)
  _requires(lo <= len && len <= p._length)
  _ensures(return == _forall(size_t k, (lo <= k && k < len) ==> (p[k] > 32 && p[k] != 127)))
{
  size_t i = lo;
  while (i < len)
    _invariant(lo <= i && i <= len && len <= p._length)
    _invariant(_forall(size_t k, (lo <= k && k < i) ==> (p[k] > 32 && p[k] != 127)))
    _decreases(len - i)
  {
    if (p[i] <= 32U || p[i] == 127U) return false;
    i++;
  }
  return true;
}

/* `valid_url`: `https://` (or, unless `https_only`, `http://`) and then at least one byte, none of them white space
 * or a control character (at most 0x20, or 0x7F). */
static inline bool femu_auth_valid_url(_array const uint8_t *p, size_t len, bool https_only)
  _requires(len <= p._length)
  _ensures(return == ((len > 8 && p[0] == 104 && p[1] == 116 && p[2] == 116 && p[3] == 112 && p[4] == 115 &&
                       p[5] == 58 && p[6] == 47 && p[7] == 47 &&
                       _forall(size_t k, (8 <= k && k < len) ==> (p[k] > 32 && p[k] != 127))) ||
                      (!https_only && len > 7 && p[0] == 104 && p[1] == 116 && p[2] == 116 && p[3] == 112 &&
                       p[4] == 58 && p[5] == 47 && p[6] == 47 &&
                       _forall(size_t k, (7 <= k && k < len) ==> (p[k] > 32 && p[k] != 127)))))
{
  if (len >= 8U && p[0] == 104U && p[1] == 116U && p[2] == 116U && p[3] == 112U && p[4] == 115U && p[5] == 58U &&
      p[6] == 47U && p[7] == 47U) {
    if (len == 8U) return false;
    return femu_auth_visible_from(p, 8U, len);
  }
  if (!https_only && len >= 7U && p[0] == 104U && p[1] == 116U && p[2] == 116U && p[3] == 112U && p[4] == 58U &&
      p[5] == 47U && p[6] == 47U) {
    if (len == 7U) return false;
    return femu_auth_visible_from(p, 7U, len);
  }
  return false;
}

/* The `<20 digits><space>` prefix of a stored provider row: its sequence number, or `false` (and 0) for a row this
 * service did not write (too short, no space at 20, a non-digit, or a number past UINT64_MAX). */
static inline bool femu_auth_stored_seq(_array const uint8_t *p, size_t len, _out uint64_t *seq)
  _requires(len <= p._length)
  _ensures(return == (len >= 22 && p[20] == 32 && _forall(size_t k, k < 20 ==> FEMU_SVC_DIGIT(p[k])) &&
                      FEMU_SVC_DECIMAL(p, 0, 20) <= 18446744073709551615))
  _ensures((_specint)*seq == (return ? FEMU_SVC_DECIMAL(p, 0, 20) : 0))
{
  *seq = 0U;
  if (len < 22U || p[20] != 32U) return false;
  return femu_svc_decimal_bounded(p, 0U, 20U, UINT64_MAX, seq);
}

/* Where a run of digits from `lo` stops, reading at most `max` of them. */
static inline size_t femu_auth_digits_end(_array const uint8_t *s, size_t lo, size_t len, size_t max)
  _requires(lo <= len && len <= s._length)
  _ensures(lo <= return && return <= len && return - lo <= max)
  _ensures(_forall(size_t j, (lo <= j && j < return) ==> FEMU_SVC_DIGIT(s[j])))
  _ensures(return == len || return - lo == max || !FEMU_SVC_DIGIT(s[return]))
{
  size_t i = lo;
  while (i < len && i - lo < max && s[i] >= 48U && s[i] <= 57U)
    _invariant(lo <= i && i <= len && len <= s._length && i - lo <= max)
    _invariant(_forall(size_t j, (lo <= j && j < i) ==> FEMU_SVC_DIGIT(s[j])))
    _decreases(len - i)
  {
    i++;
  }
  return i;
}

/* A decimal of 1 to 20 digits at `lo` (it stops at the first other byte or after 20, at `*end`) that fits a
 * `uint64_t`, and where the text after it goes on (`*rest`): past one space if one follows. `false` for no digit or
 * a number too large. */
static inline bool femu_auth_u64_at(_array const uint8_t *s, size_t lo, size_t len, _out uint64_t *value,
                                    _out size_t *end, _out size_t *rest)
  _requires(lo <= len && len <= s._length)
  _ensures(lo <= *end && *end <= len && *end - lo <= 20)
  _ensures(_forall(size_t j, (lo <= j && j < *end) ==> FEMU_SVC_DIGIT(s[j])))
  _ensures(*end == len || *end - lo == 20 || !FEMU_SVC_DIGIT(s[*end]))
  _ensures(return == (lo < *end && FEMU_SVC_DECIMAL(s, lo, *end) <= 18446744073709551615))
  _ensures((_specint)*value == (return ? FEMU_SVC_DECIMAL(s, lo, *end) : 0))
  _ensures(*rest == ((return && *end < len && s[*end] == 32) ? *end + 1 : (return ? *end : lo)))
{
  *end = femu_auth_digits_end(s, lo, len, 20U);
  *rest = lo;
  if (!femu_svc_decimal_bounded(s, lo, *end, UINT64_MAX, value)) return false;
  *rest = *end < len && s[*end] == 32U ? *end + 1U : *end;
  return true;
}

/* A stored SAML row: an 8-byte sequence number and then a JSON object of at least two more bytes, `{` to `}`. */
static inline bool femu_auth_saml_row_ok(_array const uint8_t *p, size_t len)
  _requires(len <= p._length)
  _ensures(return == (len > 10 && p[8] == 123 && p[len - 1] == 125))
{
  return len > 10U && p[8] == 123U && p[len - 1U] == 125U;
}

/* Where the text after the incarnation's digits goes on: past one space if one follows them. */
#define FEMU_AUTH_TENANT_REST(p, len, end) ((end) < (len) && (p)[end] == 32 ? (end) + 1 : (end))

/* The parts of a tenant refresh token `t.<tenant>.<incarnation>.<inner>`: the dot after the tenant (`*dot`), the
 * incarnation (`*inc`, a decimal as `femu_auth_u64_at` reads it, its digits stopping at `*end`) and where the non-empty
 * inner token starts (`*inner`). `*dot` and `*end` say how far a refused token was read. */
static inline bool femu_auth_tenant_refresh_split(_array const uint8_t *p, size_t len, _out size_t *dot,
                                                  _out uint64_t *inc, _out size_t *end, _out size_t *inner)
  _requires(len <= p._length)
  _ensures(!(len >= 2 && p[0] == 116 && p[1] == 46) ==> !return)
  _ensures((len >= 2 && p[0] == 116 && p[1] == 46) ==>
           (2 <= *dot && *dot <= len && (*dot < len ==> p[*dot] == 46) &&
            _forall(size_t j, (2 <= j && j < *dot) ==> p[j] != 46)))
  _ensures((len >= 2 && p[0] == 116 && p[1] == 46 && *dot < len) ==>
           (*dot < *end && *end <= len && *end - *dot <= 21 &&
            _forall(size_t j, (*dot < j && j < *end) ==> FEMU_SVC_DIGIT(p[j])) &&
            (*end == len || *end - *dot == 21 || !FEMU_SVC_DIGIT(p[*end]))))
  _ensures((len >= 2 && p[0] == 116 && p[1] == 46) ==>
           return == (*dot < len && *dot + 1 < *end && FEMU_SVC_DECIMAL(p, *dot + 1, *end) <= 18446744073709551615 &&
                      FEMU_AUTH_TENANT_REST(p, len, *end) + 1 < len && p[FEMU_AUTH_TENANT_REST(p, len, *end)] == 46))
  _ensures(return ==> ((_specint)*inc == FEMU_SVC_DECIMAL(p, *dot + 1, *end) &&
                       *inner == FEMU_AUTH_TENANT_REST(p, len, *end) + 1))
{
  *dot = 0U;
  *inc = 0U;
  *end = 0U;
  *inner = 0U;
  if (len < 2U || p[0] != 116U || p[1] != 46U) return false;
  size_t d = femu_svc_find(p, 2U, len, 46U);
  *dot = d;
  if (d >= len) return false;
  size_t rest = d + 1U;
  size_t stop = d + 1U;
  uint64_t v = 0U;
  bool number = femu_auth_u64_at(p, d + 1U, len, &v, &stop, &rest);
  *end = stop;
  if (!number) return false;
  if (rest >= len || p[rest] != 46U || len - rest < 2U) return false;
  *inc = v;
  *inner = rest + 1U;
  return true;
}

#endif
