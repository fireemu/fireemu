#ifndef FEMU_AUTH_NAME_SCAN_H
#define FEMU_AUTH_NAME_SCAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_svc_ascii.h"

/* Names Auth looks up and writes (tables of names, store keys, display names of tenants, URLs), and the clearing of secrets, proved with PAL. */

_include_pulse(FemuAuthNameScan,
  (* The first 0 at or after i, or n. *)
  let rec zero (t: Seq.seq FStar.UInt8.t) (i: nat) (n: nat) : Tot nat (decreases (if i >= n then 0 else n - i)) =
    if i >= n || i >= Seq.length t then n
    else if FStar.UInt8.v (Seq.index t i) = 0 then i else zero t (i + 1) n

  let rec zero_ge (t: Seq.seq FStar.UInt8.t) (i: nat) (n: nat)
    : Lemma (requires i <= n) (ensures zero t i n >= i) (decreases (n - i)) =
    if i < n && i < Seq.length t && FStar.UInt8.v (Seq.index t i) <> 0 then zero_ge t (i + 1) n

  (* Whether t from at on agrees with s from k up to len; 1 for yes. *)
  let rec same (t: Seq.seq FStar.UInt8.t) (at: nat) (s: Seq.seq FStar.UInt8.t) (k: nat) (len: nat)
    : Tot int (decreases (if k >= len then 0 else len - k)) =
    if k >= len then 1
    else if at + k < Seq.length t && k < Seq.length s && Seq.index t (at + k) = Seq.index s k then same t at s (k + 1) len
    else 0

  let same_step (t: Seq.seq FStar.UInt8.t) (at: nat) (s: Seq.seq FStar.UInt8.t) (k: nat) (len: nat)
    : Lemma (ensures same t at s k len ==
                     (if k >= len then 1
                      else if at + k < Seq.length t && k < Seq.length s && Seq.index t (at + k) = Seq.index s k
                      then same t at s (k + 1) len else 0)) = ()

  (* The start of the name among those of t from at up to n, each closed by a 0, that is s; n when none is. *)
  let rec find (t: Seq.seq FStar.UInt8.t) (n: nat) (at: nat) (s: Seq.seq FStar.UInt8.t) (len: nat)
    : Tot nat (decreases (if at >= n then 0 else n - at)) =
    if at >= n then n
    else (zero_ge t at n;
          let e = zero t at n in
          if e >= n then n
          else if e - at = len && same t at s 0 len = 1 then at
          else find t n (e + 1) s len)

  let find_step (t: Seq.seq FStar.UInt8.t) (n: nat) (at: nat) (s: Seq.seq FStar.UInt8.t) (len: nat)
    : Lemma (requires at < n)
            (ensures zero t at n >= at /\ find t n at s len ==
                     (if zero t at n >= n then n
                      else if zero t at n - at = len && same t at s 0 len = 1 then at
                      else find t n (zero t at n + 1) s len)) = zero_ge t at n

  (* Past a name that is not s, the search goes on at the next name. *)
  let find_next (t: Seq.seq FStar.UInt8.t) (n: FStar.SizeT.t) (at: FStar.SizeT.t) (e: FStar.SizeT.t) (nx: FStar.SizeT.t)
                (s: Seq.seq FStar.UInt8.t) (len: FStar.SizeT.t)
    : Lemma (requires FStar.SizeT.v at <= FStar.SizeT.v e /\ FStar.SizeT.v e < FStar.SizeT.v n
                      /\ zero t (FStar.SizeT.v at) (FStar.SizeT.v n) == FStar.SizeT.v e
                      /\ FStar.SizeT.v nx == FStar.SizeT.v e + 1
                      /\ ~(FStar.SizeT.v e - FStar.SizeT.v at == FStar.SizeT.v len
                           /\ same t (FStar.SizeT.v at) s 0 (FStar.SizeT.v len) == 1))
            (ensures find t (FStar.SizeT.v n) (FStar.SizeT.v at) s (FStar.SizeT.v len)
                     == find t (FStar.SizeT.v n) (FStar.SizeT.v nx) s (FStar.SizeT.v len)) = ()

  let rec zero_is (t: Seq.seq FStar.UInt8.t) (i: FStar.SizeT.t) (n: FStar.SizeT.t) (e: FStar.SizeT.t)
    : Lemma (requires FStar.SizeT.v i <= FStar.SizeT.v e /\ FStar.SizeT.v e <= FStar.SizeT.v n
                      /\ FStar.SizeT.v n <= Seq.length t
                      /\ (forall (j: FStar.SizeT.t). FStar.SizeT.v i <= FStar.SizeT.v j /\ FStar.SizeT.v j < FStar.SizeT.v e ==>
                        FStar.UInt8.v (Seq.index t (FStar.SizeT.v j)) <> 0)
                      /\ (FStar.SizeT.v e < FStar.SizeT.v n ==> FStar.UInt8.v (Seq.index t (FStar.SizeT.v e)) = 0))
            (ensures zero t (FStar.SizeT.v i) (FStar.SizeT.v n) == FStar.SizeT.v e)
            (decreases (FStar.SizeT.v e - FStar.SizeT.v i)) =
    if FStar.SizeT.v i < FStar.SizeT.v e then
      (FStar.SizeT.fits_lte (FStar.SizeT.v i + 1) (FStar.SizeT.v n);
       zero_is t (FStar.SizeT.uint_to_t (FStar.SizeT.v i + 1)) n e)
)

#define FEMU_AUTH_NAME_SAME(t, at, s, k, len)                                                         \
  ((_specint)_inline_pulse(FemuAuthNameScan.same (reveal val_##t) $((_specint)(at)) (reveal val_##s) \
                $((_specint)(k)) $((_specint)(len))))
#define FEMU_AUTH_NAME_FIND(t, n, at, s, len)                                                         \
  ((_specint)_inline_pulse(FemuAuthNameScan.find (reveal val_##t) $((_specint)(n)) $((_specint)(at)) \
                (reveal val_##s) $((_specint)(len))))

/* The bytes of `table` from `at` up to `end` are `s`. */
static inline bool femu_auth_name_here(_array const uint8_t *table, size_t at, size_t end, _array const uint8_t *s, size_t len)
  _requires(at <= end && end <= table._length && len <= s._length)
  _ensures(return == (end - at == len && FEMU_AUTH_NAME_SAME(table, at, s, 0, len) == 1))
{
  if (end - at != len) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && at <= end && end <= table._length && len <= s._length && len == end - at)
    _invariant(FEMU_AUTH_NAME_SAME(table, at, s, i, len) == FEMU_AUTH_NAME_SAME(table, at, s, 0, len))
    _decreases(len - i)
  {
    _ghost_stmt(FemuAuthNameScan.same_step (reveal val_table) (SizeT.v $(at)) (reveal val_s) (SizeT.v $(i)) (SizeT.v $(len)));
    if (table[at + i] != s[i]) return false;
    i++;
  }
  return true;
}

/* Where `s` stands among the names of `table`, each of them closed by a 0 byte ("iss\0" "sub\0"; the 0 a C literal
 * adds is not counted in `tlen`), or `tlen` when it is none of them. A text holding a 0 is no name. */
static inline size_t femu_auth_name_find(_array const uint8_t *table, size_t tlen, _array const uint8_t *s, size_t len)
  _requires(tlen <= table._length && len <= s._length)
  _ensures(return <= tlen && return == FEMU_AUTH_NAME_FIND(table, tlen, 0, s, len))
{
  size_t at = 0U;
  while (at < tlen)
    _invariant(at <= tlen && tlen <= table._length && len <= s._length)
    _invariant(FEMU_AUTH_NAME_FIND(table, tlen, at, s, len) == FEMU_AUTH_NAME_FIND(table, tlen, 0, s, len))
    _decreases(tlen - at)
  {
    size_t end = femu_svc_find(table, at, tlen, 0U);
    _ghost_stmt(FemuAuthNameScan.zero_is (reveal val_table) $(at) $(tlen) $(end));
    _ghost_stmt(FemuAuthNameScan.find_step (reveal val_table) (SizeT.v $(tlen)) (SizeT.v $(at)) (reveal val_s) (SizeT.v $(len)));
    if (end == tlen) return tlen;
    if (femu_auth_name_here(table, at, end, s, len)) return at;
    size_t next = end + 1U;
    _ghost_stmt(FemuAuthNameScan.find_next (reveal val_table) $(tlen) $(at) $(end) $(next) (reveal val_s) $(len));
    at = next;
  }
  return tlen;
}

/* The store key `prefix` then `id`, into `out`. */
static inline void femu_auth_key_text(_array const uint8_t *prefix, size_t prefix_len, _array const uint8_t *id,
                                      size_t id_len, _array uint8_t *out, size_t out_len)
  _requires(prefix_len <= prefix._length && id_len <= id._length && out._length == out_len)
  _requires((_specint)prefix_len + (_specint)id_len <= (_specint)out_len)
  _ensures(out._length == out_len)
  _ensures(_forall(size_t k, k < prefix_len ==> out[k] == prefix[k]))
  _ensures(_forall(size_t k, k < id_len ==> out[prefix_len + k] == id[k]))
{
#ifndef C2PULSE
  (void)out_len;
#endif
  size_t i = 0U;
  while (i < prefix_len)
    _invariant(i <= prefix_len && prefix_len <= prefix._length && out._length == out_len)
    _invariant((_specint)prefix_len + (_specint)id_len <= (_specint)out_len)
    _invariant(_forall(size_t k, k < i ==> out[k] == prefix[k]))
    _decreases(prefix_len - i)
  {
    out[i] = prefix[i];
    i++;
  }
  size_t j = 0U;
  while (j < id_len)
    _invariant(j <= id_len && id_len <= id._length && prefix_len <= prefix._length && out._length == out_len)
    _invariant((_specint)prefix_len + (_specint)id_len <= (_specint)out_len)
    _invariant(_forall(size_t k, k < prefix_len ==> out[k] == prefix[k]))
    _invariant(_forall(size_t k, k < j ==> out[prefix_len + k] == id[k]))
    _decreases(id_len - j)
  {
    out[prefix_len + j] = id[j];
    j++;
  }
}

#define FEMU_AUTH_LETTER(c) ((c >= 65 && c <= 90) || (c >= 97 && c <= 122))

/* A tenant's display name: 4 to 20 letters, digits and hyphens, a letter first. */
static inline bool femu_auth_tenant_name_ok(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len >= 4 && len <= 20 && FEMU_AUTH_LETTER(s[0]) &&
                      _forall(size_t k, k < len ==> (FEMU_AUTH_LETTER(s[k]) || (s[k] >= 48 && s[k] <= 57) || s[k] == 45))))
{
  if (len < 4U || len > 20U) return false;
  uint8_t first = s[0];
  if (!((first >= 65U && first <= 90U) || (first >= 97U && first <= 122U))) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length && len >= 4 && len <= 20)
    _invariant(_forall(size_t k, k < i ==> (FEMU_AUTH_LETTER(s[k]) || (s[k] >= 48 && s[k] <= 57) || s[k] == 45)))
    _decreases(len - i)
  {
    uint8_t c = s[i];
    if (!((c >= 65U && c <= 90U) || (c >= 97U && c <= 122U) || (c >= 48U && c <= 57U) || c == 45U)) return false;
    i++;
  }
  return true;
}

/* The bytes `a`, `b`, `c` start the UTF-8 of a white space character outside ASCII and the C1 controls: U+00A0, U+1680,
 * U+2000 to U+200A, U+2028, U+2029, U+202F, U+205F and U+3000. */
#define FEMU_AUTH_SPACE2(a, b) (a == 194 && b == 160)
#define FEMU_AUTH_SPACE3(a, b, c)                                                                                      \
  ((a == 225 && b == 154 && c == 128) ||                                                                             \
   (a == 226 && b == 128 && ((c >= 128 && c <= 138) || c == 168 || c == 169 || c == 175)) ||                         \
   (a == 226 && b == 129 && c == 159) || (a == 227 && b == 128 && c == 128))

static inline bool femu_auth_space3(uint8_t a, uint8_t b, uint8_t c)
  _ensures(return == FEMU_AUTH_SPACE3(a, b, c))
{
  if (a == 226U && b == 128U) return (c >= 128U && c <= 138U) || c == 168U || c == 169U || c == 175U;
  if (a == 226U) return b == 129U && c == 159U;
  if (a == 225U) return b == 154U && c == 128U;
  return a == 227U && b == 128U && c == 128U;
}

#define FEMU_AUTH_SPACE_AT(s, len, i)                        \
  ((len - i >= 2 && FEMU_AUTH_SPACE2(s[i], s[i + 1])) || \
   (len - i >= 3 && FEMU_AUTH_SPACE3(s[i], s[i + 1], s[i + 2])))

/* Such a character starts at `i`. */
static inline bool femu_auth_space_at(_array const uint8_t *s, size_t len, size_t i)
  _requires(i < len && len <= s._length)
  _ensures(return == FEMU_AUTH_SPACE_AT(s, len, i))
{
  if (len - i < 2U) return false;
  uint8_t a = s[i];
  uint8_t b = s[i + 1U];
  if (a == 194U && b == 160U) return true;
  if (len - i < 3U) return false;
  return femu_auth_space3(a, b, s[i + 2U]);
}

/* Whether UTF-8 text holds such a character. */
static inline bool femu_auth_wide_space(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == _exists(size_t i, i < len && FEMU_AUTH_SPACE_AT(s, len, i)))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t k, k < i ==> !FEMU_AUTH_SPACE_AT(s, len, k)))
    _decreases(len - i)
  {
    if (femu_auth_space_at(s, len, i)) return true;
    i++;
  }
  return false;
}

/* Clears a secret: the first `n` of the `cap` bytes at `p` become 0, through a volatile pointer so that the compiler
 * keeps the writes. */
static inline void femu_auth_wipe(_array uint8_t *p, size_t n, size_t cap)
  _requires(n <= cap && p._length == cap)
  _ensures(p._length == cap)
  _ensures(_forall(size_t k, k < n ==> p[k] == 0))
{
#ifndef C2PULSE
  (void)cap;
#endif
  volatile uint8_t *v = p;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= cap && p._length == cap)
    _invariant(_forall(size_t k, k < i ==> p[k] == 0))
    _decreases(n - i)
  {
    v[i] = 0U;
    i++;
  }
}

#endif
