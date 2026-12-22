#ifndef FEMU_PS_REST_RULES_H
#define FEMU_PS_REST_RULES_H
/* Pub/Sub REST decisions: field spellings, query refusals, JSON scanning, routes, statuses and limits, proved with
 * C-with-PAL (scripts/verify-pal.sh). femu_ps_rest.c calls these and keeps only the glue that reads parsed JSON,
 * allocates and renders. This header defines its own spec module, so femu_ps_rest.c includes it before any header
 * that defines another one. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

_include_pulse(PsRestRules,
  (* The byte at i, or zero past the end *)
  let b (s: FStar.Seq.seq FStar.UInt8.t) (i: nat) : int = if i < FStar.Seq.length s then FStar.UInt8.v (FStar.Seq.index s i) else 0
  let up (c: int) = 65 <= c && c <= 90

  (* The ASCII upper-case letters among the first n bytes *)
  let rec uppers (s: FStar.Seq.seq FStar.UInt8.t) (n: nat) : Tot nat (decreases n) =
    if n = 0 then 0 else uppers s (n - 1) + (if up (b s (n - 1)) then 1 else 0)

  let rec uppers_mono (s: FStar.Seq.seq FStar.UInt8.t) (i: nat) (n: nat)
    : Lemma (requires i <= n) (ensures i + uppers s i <= n + uppers s n) (decreases n) =
    if i = n then () else uppers_mono s i (n - 1)

  (* Where byte i of a key starts in its snake_case spelling, and how many bytes it becomes there *)
  let at (s: FStar.Seq.seq FStar.UInt8.t) (i: nat) : nat = i + uppers s i
  let width (s: FStar.Seq.seq FStar.UInt8.t) (i: nat) : nat = if up (b s i) then 2 else 1

  (* Byte o of the snake_case spelling of the key bytes from i up to n: an upper-case letter becomes an underscore
     and its lower case *)
  let rec snake_at (s: FStar.Seq.seq FStar.UInt8.t) (i: nat) (n: nat) (o: nat) : Tot int (decreases (if n > i then n - i else 0)) =
    if i >= n then 0
    else if o < width s i then (if up (b s i) then (if o = 0 then 95 else b s i + 32) else b s i)
    else snake_at s (i + 1) n (o - width s i)

  let rec snake_shift (s: FStar.Seq.seq FStar.UInt8.t) (n: nat) (i: nat) (d: nat)
    : Lemma (requires i <= n) (ensures snake_at s 0 n (at s i + d) == snake_at s i n d) (decreases i) =
    if i = 0 then () else snake_shift s n (i - 1) (width s (i - 1) + d)

  (* The number the first k bytes spell as decimal digits *)
  let digit (c: FStar.UInt8.t) : prop = 48 <= FStar.UInt8.v c /\ FStar.UInt8.v c <= 57
  let rec value (s: FStar.Seq.seq FStar.UInt8.t) (hi: nat) : Tot int (decreases hi) =
    if hi = 0 || hi > FStar.Seq.length s then 0
    else value s (hi - 1) * 10 + (FStar.UInt8.v (FStar.Seq.index s (hi - 1)) - 48)

  let value_step (s: FStar.Seq.seq FStar.UInt8.t) (k: nat)
    : Lemma (requires k < FStar.Seq.length s)
            (ensures value s (k + 1) == value s k * 10 + (FStar.UInt8.v (FStar.Seq.index s k) - 48)) = ()

  let rec value_nonnegative (s: FStar.Seq.seq FStar.UInt8.t) (hi: nat)
    : Lemma (requires hi <= FStar.Seq.length s /\ (forall (j: nat). j < hi ==> digit (FStar.Seq.index s j)))
            (ensures value s hi >= 0) (decreases hi) =
    if hi = 0 then () else value_nonnegative s (hi - 1)

  let rec value_grows (s: FStar.Seq.seq FStar.UInt8.t) (k: nat) (hi: nat)
    : Lemma (requires k <= hi /\ hi <= FStar.Seq.length s /\ (forall (j: nat). j < hi ==> digit (FStar.Seq.index s j)))
            (ensures value s hi >= value s k) (decreases hi - k) =
    if k = hi then () else (value_nonnegative s (hi - 1); value_grows s k (hi - 1))

  let value_grows_over_digits (s: FStar.Seq.seq FStar.UInt8.t) (k: nat) (hi: nat)
    : Lemma (requires k <= hi /\ hi <= FStar.Seq.length s /\ SizeT.fits hi)
            (ensures (forall (j: SizeT.t). SizeT.v j < hi ==> digit (FStar.Seq.index s (SizeT.v j))) ==>
                     value s hi >= value s k) =
    let all_digits () : Lemma (requires forall (j: SizeT.t). SizeT.v j < hi ==> digit (FStar.Seq.index s (SizeT.v j)))
                              (ensures value s hi >= value s k) =
      let step (j: nat) : Lemma (j < hi ==> digit (FStar.Seq.index s j)) =
        if j < hi then (SizeT.fits_lte j hi; let at = SizeT.uint_to_t j in ignore at) else ()
      in
      FStar.Classical.forall_intro step;
      value_grows s k hi
    in
    FStar.Classical.move_requires all_digits ()

  (* Whether a query, scanned from i, holds a percent sign that does not start two hexadecimal digits *)
  let hex (c: int) = (48 <= c && c <= 57) || (97 <= c && c <= 102) || (65 <= c && c <= 70)
  let rec bad_escape (s: FStar.Seq.seq FStar.UInt8.t) (n: nat) (i: nat) : Tot nat (decreases (if n > i then n - i else 0)) =
    if i >= n then 0
    else if b s i <> 37 then bad_escape s n (i + 1)
    else if i + 2 < n && hex (b s (i + 1)) && hex (b s (i + 2)) then bad_escape s n (i + 3)
    else 1

  (* The closing quote of a JSON string whose content starts at e: a backslash skips the byte after it, and one
     that ends the text stops the scan at n *)
  let rec string_end (s: FStar.Seq.seq FStar.UInt8.t) (n: nat) (e: nat) : Tot nat (decreases (if n > e then n - e else 0)) =
    if e >= n || b s e = 34 then e
    else if b s e = 92 then (if e + 2 > n then n else string_end s n (e + 2))
    else string_end s n (e + 1)

  let ws (c: int) = c = 32 || c = 9 || c = 10 || c = 13

  (* Scanning one JSON value: at byte c, nesting depth and ins 1 inside a string, whether the value ends here
     (1, before c) or just after c (2), or goes on (0); and the depth and string state after c *)
  let stop (c: int) (depth: nat) (ins: nat) : nat =
    if ins = 1 then (if c = 34 && depth = 0 then 2 else 0)
    else if c = 125 || c = 93 then (if depth = 0 then 1 else if depth = 1 then 2 else 0)
    else if depth = 0 && (c = 44 || ws c) then 1
    else 0
  let next_depth (c: int) (depth: nat) (ins: nat) : nat =
    if ins <> 1 && (c = 125 || c = 93) && depth >= 1 then depth - 1
    else if ins <> 1 && (c = 123 || c = 91) then depth + 1
    else depth
  let next_ins (c: int) (ins: nat) : nat =
    if ins = 1 then (if c = 34 then 0 else 1) else (if c = 34 then 1 else 0)

  (* The end of one JSON value scanned from j: a backslash in a string skips the byte after it, and one that ends
     the text stops the scan at n *)
  let rec value_end (s: FStar.Seq.seq FStar.UInt8.t) (n: nat) (j: nat) (depth: nat) (ins: nat)
    : Tot nat (decreases (if n > j then n - j else 0)) =
    if j >= n then j
    else if ins = 1 && b s j = 92 then (if j + 2 > n then n else value_end s n (j + 2) depth 1)
    else if stop (b s j) depth ins = 1 then j
    else if stop (b s j) depth ins = 2 then j + 1
    else value_end s n (j + 1) (next_depth (b s j) depth ins) (next_ins (b s j) ins)

  (* One step of value_end, stated for the loop that computes it *)
  let value_end_step (s: FStar.Seq.seq FStar.UInt8.t) (n: nat) (j: nat) (depth: nat) (ins: nat)
    : Lemma (requires j < n)
            (ensures value_end s n j depth ins ==
              (if ins = 1 && b s j = 92 then (if j + 2 > n then n else value_end s n (j + 2) depth 1)
               else if stop (b s j) depth ins = 1 then j
               else if stop (b s j) depth ins = 2 then j + 1
               else value_end s n (j + 1) (next_depth (b s j) depth ins) (next_ins (b s j) ins))) = ()
);

#define FEMU_PS_UP(c) ((c) >= 65 && (c) <= 90)
#define FEMU_PS_UPPERS(s, n) ((_specint)_inline_pulse(PsRestRules.uppers (reveal val_##s) (SizeT.v $(n))))
#define FEMU_PS_SNAKE_POS(s, i) ((_specint)_inline_pulse(PsRestRules.at (reveal val_##s) (SizeT.v $(i))))
#define FEMU_PS_SNAKE_AT(s, n, o) ((_specint)_inline_pulse(PsRestRules.snake_at (reveal val_##s) 0 (SizeT.v $(n)) (SizeT.v $(o))))
#define FEMU_PS_DIGITS_VALUE(s, k) ((_specint)_inline_pulse(PsRestRules.value (reveal val_##s) (SizeT.v $(k))))

/* --- Bytes --- */

/* Whether `a[0..an)` and `b[0..bn)` are the same bytes. */
static inline bool femu_ps_text_equals(_array const uint8_t *a, size_t an, _array const uint8_t *b, size_t bn)
  _requires(an <= a._length && bn <= b._length)
  _ensures(return == (an == bn && _forall(size_t j, j < an ==> a[j] == b[j])))
{
  if (an != bn) return false;
  size_t i = 0U;
  while (i < an)
    _invariant(i <= an && an == bn && an <= a._length && bn <= b._length)
    _invariant(_forall(size_t j, j < i ==> a[j] == b[j]))
    _decreases(an - i)
  {
    if (a[i] != b[i]) return false;
    i++;
  }
  return true;
}

/* The end of a run of decimal digits at `start`. */
static inline size_t femu_ps_digits_end(_array const uint8_t *s, size_t n, size_t start)
  _requires(start <= n && n <= s._length)
  _ensures(start <= return && return <= n)
  _ensures(return < n ==> !(s[return] >= 48 && s[return] <= 57))
  _ensures(_forall(size_t j, (start <= j && j < return) ==> (s[j] >= 48 && s[j] <= 57)))
{
  size_t i = start;
  while (i < n)
    _invariant(start <= i && i <= n && n <= s._length)
    _invariant(_forall(size_t j, (start <= j && j < i) ==> (s[j] >= 48 && s[j] <= 57)))
    _decreases(n - i)
  {
    if (s[i] < 48U || s[i] > 57U) return i;
    i++;
  }
  return n;
}

/* --- Field spellings --- */

/* How many ASCII upper-case letters `s[0..n)` holds: the bytes its snake_case spelling adds. */
static inline size_t femu_ps_upper_count(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_specint)return == FEMU_PS_UPPERS(s, n) && return <= n)
{
  size_t count = 0U;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= s._length && count <= i)
    _invariant((_specint)count == FEMU_PS_UPPERS(s, i))
    _decreases(n - i)
  {
    if (s[i] >= 65U && s[i] <= 90U) count++;
    i++;
  }
  return count;
}

/* `snake_case_field` into `out`: every ASCII upper-case letter of `key` becomes `_` and its lower case. */
static inline void femu_ps_snake_write(_array const uint8_t *key, size_t kn, _array uint8_t *out, size_t on)
  _requires(kn <= key._length && on <= out._length && (_specint)on == (_specint)kn + FEMU_PS_UPPERS(key, kn))
  _ensures(out._length == _old(out._length))
  _ensures(_forall(size_t o, o < on ==> (_specint)out[o] == FEMU_PS_SNAKE_AT(key, kn, o)))
{
  size_t i = 0U;
  size_t o = 0U;
  while (i < kn)
    _invariant(i <= kn && kn <= key._length && on <= out._length && out._length == _old(out._length))
    _invariant((_specint)on == (_specint)kn + FEMU_PS_UPPERS(key, kn))
    _invariant((_specint)o == FEMU_PS_SNAKE_POS(key, i) && o <= on)
    _invariant(_forall(size_t p, p < o ==> (_specint)out[p] == FEMU_PS_SNAKE_AT(key, kn, p)))
    _decreases(kn - i)
  {
    _ghost_stmt(PsRestRules.uppers_mono (reveal val_key) (SizeT.v $(i) + 1) (SizeT.v $(kn));
                PsRestRules.snake_shift (reveal val_key) (SizeT.v $(kn)) (SizeT.v $(i)) 0;
                PsRestRules.snake_shift (reveal val_key) (SizeT.v $(kn)) (SizeT.v $(i)) 1);
    (void)on;
    uint8_t ch = key[i];
    if (ch >= 65U && ch <= 90U) {
      out[o] = 95U;
      out[o + 1U] = (uint8_t)(ch + 32U);
      o += 2U;
    } else {
      out[o] = ch;
      o++;
    }
    i++;
  }
}

/* Whether `want[0..wn)` is the snake_case spelling of `key[0..kn)`. */
static inline bool femu_ps_snake_equals(_array const uint8_t *key, size_t kn, _array const uint8_t *want, size_t wn)
  _requires(kn <= key._length && wn <= want._length)
  _ensures(return == ((_specint)wn == (_specint)kn + FEMU_PS_UPPERS(key, kn) &&
                      _forall(size_t o, o < wn ==> (_specint)want[o] == FEMU_PS_SNAKE_AT(key, kn, o))))
{
  size_t extra = femu_ps_upper_count(key, kn);
  if (wn < kn || wn - kn != extra) return false;
  size_t i = 0U;
  size_t o = 0U;
  while (i < kn)
    _invariant(i <= kn && kn <= key._length && wn <= want._length)
    _invariant((_specint)wn == (_specint)kn + FEMU_PS_UPPERS(key, kn))
    _invariant((_specint)o == FEMU_PS_SNAKE_POS(key, i) && o <= wn)
    _invariant(_forall(size_t p, p < o ==> (_specint)want[p] == FEMU_PS_SNAKE_AT(key, kn, p)))
    _decreases(kn - i)
  {
    _ghost_stmt(PsRestRules.uppers_mono (reveal val_key) (SizeT.v $(i) + 1) (SizeT.v $(kn));
                PsRestRules.snake_shift (reveal val_key) (SizeT.v $(kn)) (SizeT.v $(i)) 0;
                PsRestRules.snake_shift (reveal val_key) (SizeT.v $(kn)) (SizeT.v $(i)) 1);
    uint8_t ch = key[i];
    uint8_t first = want[o];
    if (ch >= 65U && ch <= 90U) {
      uint8_t lower = want[o + 1U];
      if (first != 95U) return false;
      if (lower != (uint8_t)(ch + 32U)) return false;
      _assert((_specint)want[o] == FEMU_PS_SNAKE_AT(key, kn, o));
      size_t next = o + 1U;
      _assert((_specint)want[next] == FEMU_PS_SNAKE_AT(key, kn, next));
      (void)next;
      o += 2U;
    } else {
      if (first != ch) return false;
      _assert((_specint)want[o] == FEMU_PS_SNAKE_AT(key, kn, o));
      o++;
    }
    i++;
  }
  return true;
}

/* One dot segment `s[from..to)` of a field path is wholly lowerCamelCase or wholly snake_case: `snake_case` then
 * `lower_camel` gives it back exactly when it does not hold both an upper-case letter and an underscore. */
static inline bool femu_ps_json_name_segment(_array const uint8_t *s, size_t from, size_t to)
  _requires(from <= to && to <= s._length)
  _ensures(return == (_forall(size_t j, (from <= j && j < to) ==> !FEMU_PS_UP(s[j])) ||
                      _forall(size_t j, (from <= j && j < to) ==> s[j] != 95)))
{
  size_t upper_at = to;
  size_t under_at = to;
  size_t i = from;
  while (i < to)
    _invariant(from <= i && i <= to && to <= s._length)
    _invariant(upper_at == to ==> _forall(size_t j, (from <= j && j < i) ==> !FEMU_PS_UP(s[j])))
    _invariant(upper_at != to ==> (from <= upper_at && upper_at < i && FEMU_PS_UP(s[upper_at])))
    _invariant(under_at == to ==> _forall(size_t j, (from <= j && j < i) ==> s[j] != 95))
    _invariant(under_at != to ==> (from <= under_at && under_at < i && s[under_at] == 95))
    _decreases(to - i)
  {
    if (s[i] >= 65U && s[i] <= 90U && upper_at == to) upper_at = i;
    if (s[i] == 95U && under_at == to) under_at = i;
    i++;
  }
  return upper_at == to || under_at == to;
}

/* --- Numbers --- */

/* The seconds of a duration, its digits `s[0..digits)`: false when they pass `i64`, else `*seconds` is their value. */
static inline bool femu_ps_duration_seconds(_array const uint8_t *s, size_t digits, _out uint64_t *seconds)
  _requires(digits <= s._length && _forall(size_t j, j < digits ==> (s[j] >= 48 && s[j] <= 57)))
  _ensures(return == (FEMU_PS_DIGITS_VALUE(s, digits) <= 9223372036854775807))
  _ensures((_specint)*seconds == (return ? FEMU_PS_DIGITS_VALUE(s, digits) : 0))
{
  *seconds = 0U;
  uint64_t number = 0U;
  size_t i = 0U;
  while (i < digits)
    _invariant(i <= digits && digits <= s._length && *seconds == 0U)
    _invariant(_forall(size_t j, j < digits ==> (s[j] >= 48 && s[j] <= 57)))
    _invariant((_specint)number == FEMU_PS_DIGITS_VALUE(s, i) && number <= 9223372036854775807ULL)
    _decreases(digits - i)
  {
    uint64_t digit = (uint64_t)s[i] - 48U;
    if (number > (9223372036854775807ULL - digit) / 10U) {
      _ghost_stmt(PsRestRules.value_grows_over_digits (reveal val_s) (SizeT.v $(i) + 1) (SizeT.v $(digits)));
      return false;
    }
    _ghost_stmt(PsRestRules.value_step (reveal val_s) (SizeT.v $(i)));
    number = number * 10U + digit;
    i++;
  }
  *seconds = number;
  return true;
}

/* Whether a duration text ends in its unit `s`. */
static inline bool femu_ps_duration_suffix(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == (n > 0 && s[n - 1] == 115))
{
  return n > 0U && s[n - 1U] == 115U;
}

/* Which refusal an overflowing duration gets: 2 ("seconds are out of range") past 38 digits, where `i128` itself
 * overflows, else 1 ("duration is out of range"). */
static inline uint8_t femu_ps_duration_overflow(size_t digits)
  _ensures(return == (digits > 38 ? 2 : 1))
{
  return digits > 38U ? 2U : 1U;
}

/* The spare decoder capacity the reference keeps: three bytes per base64 quad of the text, less what was decoded
 * (zero when the decoding is longer, which padded base64 never is). */
static inline uint64_t femu_ps_wire_slack(uint64_t text_len, uint64_t decoded)
  _ensures((_specint)return == ((_specint)decoded <= (_specint)(text_len / 4) * 3 ? (_specint)(text_len / 4) * 3 - (_specint)decoded : 0))
{
  uint64_t capacity = text_len / 4U * 3U;
  return decoded <= capacity ? capacity - decoded : 0U;
}

/* The ack deadline the strict validation reads as `i32`: the seconds, saturated. */
static inline int32_t femu_ps_ack_i32(uint32_t seconds)
  _ensures((_specint)return == (seconds > 2147483647 ? 2147483647 : (_specint)seconds))
{
  return seconds > 2147483647U ? 2147483647 : (int32_t)seconds;
}

/* The dead-letter attempts a policy gets: the requested number, or the minimum of five when none was asked for. */
static inline uint32_t femu_ps_dead_letter_attempts(uint32_t requested)
  _ensures(return == (requested == 0 ? 5 : requested))
{
  return requested == 0U ? 5U : requested;
}

/* Whether a strict subscription without a retention takes its expiration TTL as the retention: when the policy has a
 * TTL shorter than the seven-day default (`ttl_vs_week` is the comparison of the TTL with seven days). */
static inline bool femu_ps_retention_from_ttl(bool has_policy, bool has_ttl, int ttl_vs_week)
  _ensures(return == (has_policy && has_ttl && ttl_vs_week < 0))
{
  return has_policy && has_ttl && ttl_vs_week < 0;
}

/* Whether a policy version fits `u32`. */
static inline bool femu_ps_policy_version_fits(int64_t version)
  _ensures(return == (version >= 0 && version <= 4294967295))
{
  return version >= 0 && version <= 4294967295LL;
}

/* Whether an `options.requestedPolicyVersion` value is one IAM accepts: `0`, `1` or `3`. */
static inline bool femu_ps_requested_policy_version(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == (n == 1 && (s[0] == 48 || s[0] == 49 || s[0] == 51)))
{
  return n == 1U && (s[0] == 48U || s[0] == 49U || s[0] == 51U);
}

/* Whether a request body fits the bound: production's 10 MiB in strict mode, the reader's 11 MiB otherwise. */
static inline bool femu_ps_body_fits(bool strict, uint64_t len)
  _ensures(return == (len <= (strict ? 10485760 : 11534336)))
{
  return len <= (strict ? 10485760U : 11534336U);
}

/* A filter syntax error position that `usize` parses: one to twenty digits each. */
static inline bool femu_ps_filter_position_fits(size_t line_digits, size_t column_digits)
  _ensures(return == (line_digits >= 1 && line_digits <= 20 && column_digits >= 1 && column_digits <= 20))
{
  return line_digits >= 1U && line_digits <= 20U && column_digits >= 1U && column_digits <= 20U;
}

/* --- Queries --- */

/* Whether a query that did not decode holds a malformed percent escape (else it is text that is not UTF-8). */
static inline bool femu_ps_bad_escape(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse(($(return) == (PsRestRules.bad_escape (reveal val_s) (SizeT.v $(n)) 0 = 1))))
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= s._length)
    _invariant((_Bool)_inline_pulse((PsRestRules.bad_escape (reveal val_s) (SizeT.v $(n)) 0 ==
                                     PsRestRules.bad_escape (reveal val_s) (SizeT.v $(n)) (SizeT.v $(i)))))
    _decreases(n - i)
  {
    if (s[i] != 37U) {
      i++;
    } else {
      if (n - i <= 2U) return true;
      uint8_t h1 = s[i + 1U], h2 = s[i + 2U];
      bool hex1 = (h1 >= 48U && h1 <= 57U) || (h1 >= 97U && h1 <= 102U) || (h1 >= 65U && h1 <= 70U);
      bool hex2 = (h2 >= 48U && h2 <= 57U) || (h2 >= 97U && h2 <= 102U) || (h2 >= 65U && h2 <= 70U);
      if (!hex1 || !hex2) return true;
      i += 3U;
    }
  }
  return false;
}

#define FEMU_PS_KEY_OTHER 0U
#define FEMU_PS_KEY_PAGE_SIZE 1U
#define FEMU_PS_KEY_PAGE_TOKEN 2U

#define FEMU_PS_PAGE_SKIP 0U      /* an undecodable pair the emulator passes over */
#define FEMU_PS_PAGE_FAIL 1U      /* the decoding refusal stands */
#define FEMU_PS_PAGE_SIZE 2U      /* the pair sets the page size */
#define FEMU_PS_PAGE_BAD_SIZE 3U  /* strict: "pageSize must be an integer" */
#define FEMU_PS_PAGE_IGNORE 4U    /* the pair changes nothing */
#define FEMU_PS_PAGE_TOKEN 5U     /* the pair sets the page token */

/* What one query pair does to the page parameters: the emulator skips a pair it cannot decode or a size it cannot
 * read, strict refuses both. */
static inline uint8_t femu_ps_page_param_action(bool strict, bool oom, bool decoded, uint8_t key, bool size_ok)
  _ensures(!decoded ==> return == (!strict && !oom ? 0 : 1))
  _ensures((decoded && key == 1) ==> return == (size_ok ? 2 : (strict ? 3 : 4)))
  _ensures((decoded && key == 2) ==> return == 5)
  _ensures((decoded && key != 1 && key != 2) ==> return == 4)
{
  if (!decoded) return !strict && !oom ? FEMU_PS_PAGE_SKIP : FEMU_PS_PAGE_FAIL;
  if (key == FEMU_PS_KEY_PAGE_SIZE) return size_ok ? FEMU_PS_PAGE_SIZE : (strict ? FEMU_PS_PAGE_BAD_SIZE : FEMU_PS_PAGE_IGNORE);
  if (key == FEMU_PS_KEY_PAGE_TOKEN) return FEMU_PS_PAGE_TOKEN;
  return FEMU_PS_PAGE_IGNORE;
}

/* --- JSON text --- */

/* The closing quote of the JSON string whose content starts at `e`, or `n` when the text ends first. */
static inline size_t femu_ps_json_string_end(_array const uint8_t *s, size_t n, size_t e)
  _requires(e <= n && n <= s._length)
  _ensures((_specint)return == (_specint)_inline_pulse(PsRestRules.string_end (reveal val_s) (SizeT.v $(n)) (SizeT.v $(e))))
  _ensures(e <= return && return <= n)
{
  size_t i = e;
  while (i < n)
    _invariant(e <= i && i <= n && n <= s._length)
    _invariant((_specint)_inline_pulse(PsRestRules.string_end (reveal val_s) (SizeT.v $(n)) (SizeT.v $(e))) ==
               (_specint)_inline_pulse(PsRestRules.string_end (reveal val_s) (SizeT.v $(n)) (SizeT.v $(i))))
    _decreases(n - i)
  {
    if (s[i] == 34U) return i;
    if (s[i] == 92U) {
      if (n - i < 2U) return n;
      i += 2U;
    } else {
      i++;
    }
  }
  return i;
}

/* Scanning one JSON value at byte `ch`: 1 when the value ends before it (a top-level `,`, whitespace or unmatched
 * closer), 2 when it ends just after it (the quote that closes a top-level string, the closer of the outer
 * container), 0 when the scan goes on. `ins` is 1 inside a string. */
static inline uint8_t femu_ps_json_stop(uint8_t ch, size_t depth, uint8_t ins)
  _requires(ins <= 1)
  _ensures((_specint)return == (_specint)_inline_pulse(PsRestRules.stop (UInt8.v $(ch)) (SizeT.v $(depth)) (UInt8.v $(ins))))
{
  if (ins == 1U) return ch == 34U && depth == 0U ? 2U : 0U;
  if (ch == 125U || ch == 93U) return depth == 0U ? 1U : (depth == 1U ? 2U : 0U);
  if (depth == 0U && (ch == 44U || ch == 32U || ch == 9U || ch == 10U || ch == 13U)) return 1U;
  return 0U;
}

/* The nesting depth after byte `ch`: a closer outside a string leaves a container, an opener enters one. `limit` only
 * bounds `depth` so that one more fits. */
static inline size_t femu_ps_json_next_depth(uint8_t ch, size_t depth, uint8_t ins, size_t limit)
  _requires(ins <= 1 && depth < limit)
  _ensures((_specint)return == (_specint)_inline_pulse(PsRestRules.next_depth (UInt8.v $(ch)) (SizeT.v $(depth)) (UInt8.v $(ins))))
  _ensures(return <= depth + 1)
{
  (void)limit; /* depth < limit: depth + 1 fits size_t */
  if (ins != 1U && (ch == 125U || ch == 93U) && depth >= 1U) return depth - 1U;
  if (ins != 1U && (ch == 123U || ch == 91U)) return depth + 1U;
  return depth;
}

/* Whether the scan is inside a string after byte `ch` (1) or not (0): a quote toggles it. */
static inline uint8_t femu_ps_json_next_ins(uint8_t ch, uint8_t ins)
  _requires(ins <= 1)
  _ensures((_specint)return == (_specint)_inline_pulse(PsRestRules.next_ins (UInt8.v $(ch)) (UInt8.v $(ins))))
  _ensures(return <= 1)
{
  if (ins == 1U) return ch == 34U ? 0U : 1U;
  return ch == 34U ? 1U : 0U;
}

/* The end of the JSON value that starts at `start`, as `seek_conflicting_target` cuts it: after a top-level string
 * or a closed container, or at a top-level `,`, whitespace or unmatched closer; `n` when the text ends first. */
static inline size_t femu_ps_json_value_end(_array const uint8_t *s, size_t n, size_t start)
  _requires(start <= n && n <= s._length)
  _ensures((_specint)return == (_specint)_inline_pulse(PsRestRules.value_end (reveal val_s) (SizeT.v $(n)) (SizeT.v $(start)) 0 0))
  _ensures(start <= return && return <= n)
{
  size_t j = start;
  size_t depth = 0U;
  uint8_t ins = 0U; /* 1 inside a string */
  while (j < n)
    _invariant(start <= j && j <= n && n <= s._length && depth <= j && ins <= 1)
    _invariant((_specint)_inline_pulse(PsRestRules.value_end (reveal val_s) (SizeT.v $(n)) (SizeT.v $(start)) 0 0) ==
               (_specint)_inline_pulse(PsRestRules.value_end (reveal val_s) (SizeT.v $(n)) (SizeT.v $(j)) (SizeT.v $(depth))
                                       (UInt8.v $(ins))))
    _decreases(n - j)
  {
    _ghost_stmt(PsRestRules.value_end_step (reveal val_s) (SizeT.v $(n)) (SizeT.v $(j)) (SizeT.v $(depth)) (UInt8.v $(ins)));
    uint8_t ch = s[j];
    if (ins == 1U && ch == 92U) {
      if (n - j < 2U) return n;
      j += 2U;
      _assert(j <= n && depth <= j && ins <= 1 && (_specint)_inline_pulse(PsRestRules.value_end (reveal val_s) (SizeT.v $(n)) (SizeT.v $(start)) 0 0) == (_specint)_inline_pulse(PsRestRules.value_end (reveal val_s) (SizeT.v $(n)) (SizeT.v $(j)) (SizeT.v $(depth)) (UInt8.v $(ins))));
    } else {
      uint8_t stop = femu_ps_json_stop(ch, depth, ins);
      if (stop == 1U) return j;
      if (stop == 2U) return j + 1U;
      size_t next = femu_ps_json_next_depth(ch, depth, ins, n);
      ins = femu_ps_json_next_ins(ch, ins);
      depth = next;
      j++;
      _assert(j <= n && depth <= j && ins <= 1 && (_specint)_inline_pulse(PsRestRules.value_end (reveal val_s) (SizeT.v $(n)) (SizeT.v $(start)) 0 0) == (_specint)_inline_pulse(PsRestRules.value_end (reveal val_s) (SizeT.v $(n)) (SizeT.v $(j)) (SizeT.v $(depth)) (UInt8.v $(ins))));
    }
  }
  return j;
}

/* --- Statuses and routes --- */

/* `RestError::from_core`: the HTTP status of a core error class (femu_ps_code_t). */
static inline uint32_t femu_ps_rest_status_of(uint32_t code)
  _ensures(return == (code == 1 ? 400 : code == 2 ? 404 : code == 3 ? 409 : code == 4 ? 400 : code == 5 ? 429 :
                      code == 6 ? 501 : 500))
{
  switch (code) {
    case 1U: return 400U;
    case 2U: return 404U;
    case 3U: return 409U;
    case 4U: return 400U;
    case 5U: return 429U;
    case 6U: return 501U;
    default: return 500U;
  }
}

#define FEMU_PS_HTTP_OTHER 0U
#define FEMU_PS_HTTP_GET 1U
#define FEMU_PS_HTTP_POST 2U
#define FEMU_PS_HTTP_PUT 3U
#define FEMU_PS_HTTP_PATCH 4U
#define FEMU_PS_HTTP_DELETE 5U

#define FEMU_PS_OP_OTHER 0U
#define FEMU_PS_OP_PUBLISH 1U
#define FEMU_PS_OP_PULL 2U
#define FEMU_PS_OP_ACKNOWLEDGE 3U
#define FEMU_PS_OP_MODIFY_ACK_DEADLINE 4U
#define FEMU_PS_OP_MODIFY_PUSH_CONFIG 5U
#define FEMU_PS_OP_SEEK 6U
#define FEMU_PS_OP_GET_IAM_POLICY 7U
#define FEMU_PS_OP_SET_IAM_POLICY 8U

#define FEMU_PS_COLLECTION_TOPICS 1U
#define FEMU_PS_COLLECTION_SUBSCRIPTIONS 2U
#define FEMU_PS_COLLECTION_SNAPSHOTS 3U

#define FEMU_PS_ROUTE_BAD_PATH 0U /* "invalid Pub/Sub REST resource path" */
#define FEMU_PS_ROUTE_IAM 1U
#define FEMU_PS_ROUTE_TOPICS 2U
#define FEMU_PS_ROUTE_SUBSCRIPTIONS 3U
#define FEMU_PS_ROUTE_SNAPSHOTS 4U
#define FEMU_PS_ROUTE_UNKNOWN 5U  /* "unknown Pub/Sub REST resource" */

/* The route of `/v1/<parts>`: `n` segments (`too_many` past the sixteen kept), whether the first is `projects`, the
 * length of the second, the collection named by the third and the operation after the first `:` of the fourth. */
static inline uint8_t femu_ps_rest_route(size_t n, bool too_many, bool projects, size_t project_len, uint8_t collection,
                                         uint8_t op)
  _ensures((n < 3 || !projects || project_len == 0) ==> return == 0)
  _ensures(!(n < 3 || !projects || project_len == 0) ==>
           return == ((n == 4 && !too_many && (collection == 1 || collection == 2) && (op == 7 || op == 8)) ? 1 :
                      collection == 1 ? 2 : collection == 2 ? 3 : collection == 3 ? 4 : 5))
{
  if (n < 3U || !projects || project_len == 0U) return FEMU_PS_ROUTE_BAD_PATH;
  if (n == 4U && !too_many && (collection == FEMU_PS_COLLECTION_TOPICS || collection == FEMU_PS_COLLECTION_SUBSCRIPTIONS) &&
      (op == FEMU_PS_OP_GET_IAM_POLICY || op == FEMU_PS_OP_SET_IAM_POLICY)) {
    return FEMU_PS_ROUTE_IAM;
  }
  if (collection == FEMU_PS_COLLECTION_TOPICS) return FEMU_PS_ROUTE_TOPICS;
  if (collection == FEMU_PS_COLLECTION_SUBSCRIPTIONS) return FEMU_PS_ROUTE_SUBSCRIPTIONS;
  if (collection == FEMU_PS_COLLECTION_SNAPSHOTS) return FEMU_PS_ROUTE_SNAPSHOTS;
  return FEMU_PS_ROUTE_UNKNOWN;
}

/* The segments after the collection: past the sixteen kept, a count that exceeds every route's. */
static inline size_t femu_ps_route_rest(size_t n, bool too_many)
  _requires(n >= 3)
  _ensures(return == (too_many ? 16 : n - 3))
{
  return too_many ? 16U : n - 3U;
}

#define FEMU_PS_COLL_LEAF 0U        /* one segment: a resource, maybe with an operation */
#define FEMU_PS_COLL_LIST 1U        /* the collection itself */
#define FEMU_PS_COLL_METHOD 2U      /* method not allowed */
#define FEMU_PS_COLL_NOT_FOUND 3U   /* "invalid ... resource path" */
#define FEMU_PS_COLL_TOPIC_SUBS 4U  /* GET a topic's subscriptions */
#define FEMU_PS_COLL_TOPIC_SNAPS 5U /* GET a topic's snapshots */

/* The route inside a collection of `n` segments; `second` names the second segment under a topic (1
 * `subscriptions`, 2 `snapshots`, 0 anything else or another collection). */
static inline uint8_t femu_ps_collection_route(uint8_t method, size_t n, uint8_t second)
  _ensures(n == 0 ==> return == (method == 1 ? 1 : 2))
  _ensures((n == 2 && method == 1 && second == 1) ==> return == 4)
  _ensures((n == 2 && method == 1 && second == 2) ==> return == 5)
  _ensures((n != 0 && !(n == 2 && method == 1 && (second == 1 || second == 2))) ==> return == (n == 1 ? 0 : 3))
{
  if (n == 0U) return method == FEMU_PS_HTTP_GET ? FEMU_PS_COLL_LIST : FEMU_PS_COLL_METHOD;
  if (n == 2U && method == FEMU_PS_HTTP_GET && second == 1U) return FEMU_PS_COLL_TOPIC_SUBS;
  if (n == 2U && method == FEMU_PS_HTTP_GET && second == 2U) return FEMU_PS_COLL_TOPIC_SNAPS;
  return n == 1U ? FEMU_PS_COLL_LEAF : FEMU_PS_COLL_NOT_FOUND;
}

#define FEMU_PS_LISTING_EMPTY 0U
#define FEMU_PS_LISTING_READ 1U
#define FEMU_PS_LISTING_NOT_FOUND 2U

/* What listing a topic's subscriptions or snapshots does: strict refuses the subscriptions of a missing topic, the
 * emulator lists nothing for it; strict asks the registry for the snapshots even then. */
static inline uint8_t femu_ps_topic_listing(bool subscriptions, bool exists, bool strict)
  _ensures(subscriptions ==> return == (!exists && strict ? 2 : (exists ? 1 : 0)))
  _ensures(!subscriptions ==> return == (exists || strict ? 1 : 0))
{
  if (subscriptions) {
    if (!exists && strict) return FEMU_PS_LISTING_NOT_FOUND;
    return exists ? FEMU_PS_LISTING_READ : FEMU_PS_LISTING_EMPTY;
  }
  return exists || strict ? FEMU_PS_LISTING_READ : FEMU_PS_LISTING_EMPTY;
}

#define FEMU_PS_ACT_METHOD 0U
#define FEMU_PS_ACT_CREATE 1U
#define FEMU_PS_ACT_UPDATE 2U
#define FEMU_PS_ACT_GET 3U
#define FEMU_PS_ACT_DELETE 4U
#define FEMU_PS_ACT_PUBLISH 5U
#define FEMU_PS_ACT_PULL 6U
#define FEMU_PS_ACT_ACKNOWLEDGE 7U
#define FEMU_PS_ACT_MODIFY_ACK_DEADLINE 8U
#define FEMU_PS_ACT_MODIFY_PUSH_CONFIG 9U
#define FEMU_PS_ACT_SEEK 10U

/* A topic: PUT creates, PATCH updates, GET reads, DELETE deletes, POST `:publish` publishes. */
static inline uint8_t femu_ps_topic_action(uint8_t method, bool has_op, uint8_t op)
  _ensures(!has_op ==> return == (method == 3 ? 1 : method == 4 ? 2 : method == 1 ? 3 : method == 5 ? 4 : 0))
  _ensures(has_op ==> return == (method == 2 && op == 1 ? 5 : 0))
{
  if (!has_op) {
    if (method == FEMU_PS_HTTP_PUT) return FEMU_PS_ACT_CREATE;
    if (method == FEMU_PS_HTTP_PATCH) return FEMU_PS_ACT_UPDATE;
    if (method == FEMU_PS_HTTP_GET) return FEMU_PS_ACT_GET;
    if (method == FEMU_PS_HTTP_DELETE) return FEMU_PS_ACT_DELETE;
    return FEMU_PS_ACT_METHOD;
  }
  return method == FEMU_PS_HTTP_POST && op == FEMU_PS_OP_PUBLISH ? FEMU_PS_ACT_PUBLISH : FEMU_PS_ACT_METHOD;
}

/* A subscription: PUT, GET, PATCH, DELETE, and the POST operations pull, acknowledge, modifyAckDeadline,
 * modifyPushConfig and seek. */
static inline uint8_t femu_ps_subscription_action(uint8_t method, bool has_op, uint8_t op)
  _ensures(!has_op ==> return == (method == 3 ? 1 : method == 1 ? 3 : method == 4 ? 2 : method == 5 ? 4 : 0))
  _ensures(has_op ==> return == (method != 2 ? 0 : op == 2 ? 6 : op == 3 ? 7 : op == 4 ? 8 : op == 5 ? 9 :
                                 op == 6 ? 10 : 0))
{
  if (!has_op) {
    if (method == FEMU_PS_HTTP_PUT) return FEMU_PS_ACT_CREATE;
    if (method == FEMU_PS_HTTP_GET) return FEMU_PS_ACT_GET;
    if (method == FEMU_PS_HTTP_PATCH) return FEMU_PS_ACT_UPDATE;
    if (method == FEMU_PS_HTTP_DELETE) return FEMU_PS_ACT_DELETE;
    return FEMU_PS_ACT_METHOD;
  }
  if (method != FEMU_PS_HTTP_POST) return FEMU_PS_ACT_METHOD;
  switch (op) {
    case FEMU_PS_OP_PULL: return FEMU_PS_ACT_PULL;
    case FEMU_PS_OP_ACKNOWLEDGE: return FEMU_PS_ACT_ACKNOWLEDGE;
    case FEMU_PS_OP_MODIFY_ACK_DEADLINE: return FEMU_PS_ACT_MODIFY_ACK_DEADLINE;
    case FEMU_PS_OP_MODIFY_PUSH_CONFIG: return FEMU_PS_ACT_MODIFY_PUSH_CONFIG;
    case FEMU_PS_OP_SEEK: return FEMU_PS_ACT_SEEK;
    default: return FEMU_PS_ACT_METHOD;
  }
}

/* A snapshot: PUT creates, GET reads, DELETE deletes; no operation is served. */
static inline uint8_t femu_ps_snapshot_action(uint8_t method, bool has_op)
  _ensures(return == (has_op ? 0 : method == 3 ? 1 : method == 1 ? 3 : method == 5 ? 4 : 0))
{
  if (has_op) return FEMU_PS_ACT_METHOD;
  if (method == FEMU_PS_HTTP_PUT) return FEMU_PS_ACT_CREATE;
  if (method == FEMU_PS_HTTP_GET) return FEMU_PS_ACT_GET;
  if (method == FEMU_PS_HTTP_DELETE) return FEMU_PS_ACT_DELETE;
  return FEMU_PS_ACT_METHOD;
}

/* IAM on a resource: 1 GET `:getIamPolicy`, 2 POST `:setIamPolicy`, 0 method not allowed. */
static inline uint8_t femu_ps_policy_action(uint8_t method, uint8_t op)
  _ensures(return == (method == 1 && op == 7 ? 1 : (method == 2 && op == 8 ? 2 : 0)))
{
  if (method == FEMU_PS_HTTP_GET && op == FEMU_PS_OP_GET_IAM_POLICY) return 1U;
  if (method == FEMU_PS_HTTP_POST && op == FEMU_PS_OP_SET_IAM_POLICY) return 2U;
  return 0U;
}

#define FEMU_PS_SEEK_MISSING 0U
#define FEMU_PS_SEEK_CONFLICT 1U        /* the emulator: "seek takes either a time or a snapshot" */
#define FEMU_PS_SEEK_CONFLICT_STRICT 2U /* strict: production's oneof violation */
#define FEMU_PS_SEEK_SNAPSHOT 3U
#define FEMU_PS_SEEK_TIME 4U

/* Which target a seek body names. */
static inline uint8_t femu_ps_seek_target(bool has_snapshot, bool has_time, bool strict)
  _ensures(return == (has_snapshot && has_time ? (strict ? 2 : 1) : has_snapshot ? 3 : has_time ? 4 : 0))
{
  if (has_snapshot && has_time) return strict ? FEMU_PS_SEEK_CONFLICT_STRICT : FEMU_PS_SEEK_CONFLICT;
  if (has_snapshot) return FEMU_PS_SEEK_SNAPSHOT;
  if (has_time) return FEMU_PS_SEEK_TIME;
  return FEMU_PS_SEEK_MISSING;
}

/* Whether a strict pull with no message waits for one. */
static inline bool femu_ps_pull_may_wait(bool strict, bool return_immediately, size_t received)
  _ensures(return == (strict && !return_immediately && received == 0))
{
  return strict && !return_immediately && received == 0U;
}

/* --- Authentication --- */

#define FEMU_PS_AUTH_CODE_ACCEPTED 0U
#define FEMU_PS_AUTH_CODE_MISSING 1U
#define FEMU_PS_AUTH_CODE_INVALID 2U

/* The authentication outcome (femu_ps_auth_t): the emulator accepts everything; strict without any credential is
 * missing when a token is configured, accepted otherwise; a credential is accepted only when it is the one exact
 * bearer token (`matched`, which the caller computes only for a single authorization and no alternate credential). */
static inline uint8_t femu_ps_auth_outcome(bool strict, bool alternate, size_t authorizations, bool has_token, bool matched)
  _ensures(!strict ==> return == 0)
  _ensures((strict && authorizations == 0 && !alternate) ==> return == (has_token ? 1 : 0))
  _ensures((strict && !(authorizations == 0 && !alternate)) ==> return == (matched ? 0 : 2))
{
  if (!strict) return FEMU_PS_AUTH_CODE_ACCEPTED;
  if (authorizations == 0U && !alternate) return has_token ? FEMU_PS_AUTH_CODE_MISSING : FEMU_PS_AUTH_CODE_ACCEPTED;
  return matched ? FEMU_PS_AUTH_CODE_ACCEPTED : FEMU_PS_AUTH_CODE_INVALID;
}

/* The authorization count the check sees: past the eight kept values, two (never the one exact credential). */
static inline size_t femu_ps_auth_count(size_t count)
  _ensures(return == (count > 8 ? 2 : count))
{
  return count > 8U ? 2U : count;
}

/* The production method an unauthenticated topic request records: 1 GetTopic, 2 CreateTopic, 3 Publish, 0 none.
 * `colon` is the first `:` of the topic leaf, `leaf_len` when there is none. */
static inline uint8_t femu_ps_recorded_method(uint8_t method, size_t colon, size_t leaf_len, uint8_t op)
  _ensures(colon == leaf_len ==> return == (method == 1 ? 1 : method == 3 ? 2 : 0))
  _ensures(colon != leaf_len ==> return == (method == 2 && colon > 0 && op == 1 ? 3 : 0))
{
  if (colon == leaf_len) {
    if (method == FEMU_PS_HTTP_GET) return 1U;
    if (method == FEMU_PS_HTTP_PUT) return 2U;
    return 0U;
  }
  return method == FEMU_PS_HTTP_POST && colon > 0U && op == FEMU_PS_OP_PUBLISH ? 3U : 0U;
}

/* Whether a strict GET that missed every route gets production's HTML 404 page. */
static inline bool femu_ps_route_page(bool strict, bool is_get, bool route_missed)
  _ensures(return == (strict && is_get && route_missed))
{
  return strict && is_get && route_missed;
}

/* How the 404 page escapes a path byte: 1 `&amp;`, 2 `&lt;`, 3 `&gt;`, 4 `&quot;`, 5 `&#39;`, 0 as it is. */
static inline uint8_t femu_ps_html_escape(uint8_t ch)
  _ensures(return == (ch == 38 ? 1 : ch == 60 ? 2 : ch == 62 ? 3 : ch == 34 ? 4 : ch == 39 ? 5 : 0))
{
  switch (ch) {
    case 38U: return 1U;
    case 60U: return 2U;
    case 62U: return 3U;
    case 34U: return 4U;
    case 39U: return 5U;
    default: return 0U;
  }
}

/* --- Allocations and optional reply fields --- */

/* The slots of an array with one spare after `count` items: false when that does not fit 64 bits. */
static inline bool femu_ps_slots_plus_one(uint64_t count, _out uint64_t *slots)
  _ensures(return == (count < 18446744073709551615))
  _ensures((_specint)*slots == (return ? (_specint)count + 1 : 0))
{
  *slots = 0U;
  if (count == 18446744073709551615ULL) return false;
  *slots = count + 1U;
  return true;
}

/* The slots of an array of `count` items, at least one so the allocation is never empty. */
static inline uint64_t femu_ps_slots_nonzero(uint64_t count)
  _ensures(return == (count == 0 ? 1 : count))
{
  return count == 0U ? 1U : count;
}

/* The optional fields of a page of names: 1 the items when there are any, 2 `nextPageToken` when it is not empty. */
static inline uint8_t femu_ps_page_fields(uint64_t count, uint64_t token_len)
  _ensures(return == (count > 0 ? 1 : 0) + (token_len > 0 ? 2 : 0))
{
  return (uint8_t)((count > 0U ? 1U : 0U) + (token_len > 0U ? 2U : 0U));
}

/* The optional fields of an IAM policy: 1 `version` when it was set, 2 `bindings` when there are any. */
static inline uint8_t femu_ps_policy_fields(bool has_version, uint64_t bindings)
  _ensures(return == (has_version ? 1 : 0) + (bindings > 0 ? 2 : 0))
{
  return (uint8_t)((has_version ? 1U : 0U) + (bindings > 0U ? 2U : 0U));
}

/* The optional fields of a received message: 1 `data`, 2 `attributes`, 4 `orderingKey` when not empty, 8
 * `deliveryAttempt` when it is reported. */
static inline uint8_t femu_ps_message_fields(uint64_t data_len, uint64_t attributes, uint64_t key_len, bool attempt)
  _ensures(return == (data_len > 0 ? 1 : 0) + (attributes > 0 ? 2 : 0) + (key_len > 0 ? 4 : 0) + (attempt ? 8 : 0))
{
  return (uint8_t)((data_len > 0U ? 1U : 0U) + (attributes > 0U ? 2U : 0U) + (key_len > 0U ? 4U : 0U) + (attempt ? 8U : 0U));
}

/* The optional fields of a topic: 1 `kmsKeyName`, 2 `tags`, 4 `labels` when not empty, 8 `messageStoragePolicy`
 * when it has one, 16 its regions when there are any, 32 `enforceInTransit` when set, 64 `messageRetentionDuration`
 * when it has one. */
static inline uint8_t femu_ps_topic_fields(uint64_t kms_len, uint64_t tags, uint64_t labels, bool has_policy, uint64_t regions,
                                           bool enforce, bool has_retention)
  _ensures(return == (kms_len > 0 ? 1 : 0) + (tags > 0 ? 2 : 0) + (labels > 0 ? 4 : 0) + (has_policy ? 8 : 0) +
                     (has_policy && regions > 0 ? 16 : 0) + (has_policy && enforce ? 32 : 0) + (has_retention ? 64 : 0))
{
  uint32_t bits = (kms_len > 0U ? 1U : 0U) + (tags > 0U ? 2U : 0U) + (labels > 0U ? 4U : 0U) + (has_policy ? 8U : 0U);
  bits += (has_policy && regions > 0U ? 16U : 0U) + (has_policy && enforce ? 32U : 0U) + (has_retention ? 64U : 0U);
  return (uint8_t)bits;
}

/* The optional fields of a subscription: 1 `enableMessageOrdering`, 2 `retainAckedMessages`, 4 its own
 * `messageRetentionDuration`, 8 `labels`, 16 its own `expirationPolicy`, 32 that policy's `ttl`, 64 `pushConfig`
 * with an endpoint, 128 `filter`, 256 `deadLetterPolicy`, 512 `retryPolicy`. */
static inline uint32_t femu_ps_subscription_fields(bool ordering, bool retain, bool has_retention, uint64_t labels,
                                                   bool has_expiration, bool has_ttl, uint64_t push_len,
                                                   uint64_t filter_len, bool has_dead_letter, bool has_retry)
  _ensures(return == (ordering ? 1 : 0) + (retain ? 2 : 0) + (has_retention ? 4 : 0) + (labels > 0 ? 8 : 0) +
                     (has_expiration ? 16 : 0) + (has_expiration && has_ttl ? 32 : 0) + (push_len > 0 ? 64 : 0) +
                     (filter_len > 0 ? 128 : 0) + (has_dead_letter ? 256 : 0) + (has_retry ? 512 : 0))
{
  uint32_t bits = (ordering ? 1U : 0U) + (retain ? 2U : 0U) + (has_retention ? 4U : 0U) + (labels > 0U ? 8U : 0U);
  bits += (has_expiration ? 16U : 0U) + (has_expiration && has_ttl ? 32U : 0U) + (push_len > 0U ? 64U : 0U);
  bits += (filter_len > 0U ? 128U : 0U) + (has_dead_letter ? 256U : 0U) + (has_retry ? 512U : 0U);
  return bits;
}

/* The length of `projects/{p}/{collection}/{id}`: false when it does not fit 64 bits. */
static inline bool femu_ps_full_name_len(uint64_t project, uint64_t collection, uint64_t id, _out uint64_t *len)
  _ensures(return == ((_specint)project + (_specint)collection + (_specint)id + 11 <= 18446744073709551615))
  _ensures((_specint)*len == (return ? (_specint)project + (_specint)collection + (_specint)id + 11 : 0))
{
  *len = 0U;
  uint64_t room = 18446744073709551615ULL - 11U;
  if (project > room) return false;
  room -= project;
  if (collection > room) return false;
  room -= collection;
  if (id > room) return false;
  *len = project + collection + id + 11U;
  return true;
}

#endif
