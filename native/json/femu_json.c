#if !defined(__APPLE__) && !defined(C2PULSE) && (defined(__linux__) || defined(__unix__))
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include "femu_decimal_scan.h"
#include "femu_dec2flt.h"
#include "femu_json.h"
#include "femu_json_attributes.h"

size_t femu_json_skip_ws(_array const uint8_t *buf, size_t len, size_t start)
  _requires(buf._length == len && start <= len)
  _ensures(_forall(size_t j, (start <= j && j < return) ==> FEMU_JSON_IS_WS(buf[j])))
  _ensures(return >= start && return <= len)
  _ensures(return < len ==> !FEMU_JSON_IS_WS(buf[return]))
{
  size_t pos = start;
  while (pos < len)
    _invariant(pos >= start && pos <= len)
    _invariant(_forall(size_t j, (start <= j && j < pos) ==> FEMU_JSON_IS_WS(buf[j])))
    _decreases(len - pos)
  {
    if (!femu_json_is_ws(buf[pos])) {
      return pos;
    }
    pos = pos + 1U;
  }
  return pos;
}

static femu_json_err_t map_escape_status(uint8_t st)
  _ensures(return == (st == 1 ? FEMU_JSON_ERR_EOF : (st == 4 ? FEMU_JSON_ERR_LONE_SURROGATE : FEMU_JSON_ERR_BAD_ESCAPE)))
{
  switch (st) {
    case 1U: return FEMU_JSON_ERR_EOF;
    case 2U: return FEMU_JSON_ERR_BAD_ESCAPE;
    case 3U: return FEMU_JSON_ERR_BAD_ESCAPE;
    case 4U: return FEMU_JSON_ERR_LONE_SURROGATE;
    default: return FEMU_JSON_ERR_BAD_ESCAPE;
  }
}

/* How a string that does not close is refused (the statuses 1 to 3 of json_string_close). */
static femu_json_err_t json_open_string_error(uint8_t st)
  _ensures(return == (st == 1 ? FEMU_JSON_ERR_EOF : (st == 2 ? FEMU_JSON_ERR_CONTROL_CHAR : FEMU_JSON_ERR_BAD_ESCAPE)))
{
  if (st == 1U) return FEMU_JSON_ERR_EOF;
  return st == 2U ? FEMU_JSON_ERR_CONTROL_CHAR : FEMU_JSON_ERR_BAD_ESCAPE;
}

/* How a missing byte is refused: 3 (json_seek and json_after_item) is the end of the input, 2 another byte. */
static femu_json_err_t json_missing_error(uint8_t st)
  _ensures(return == (st == 3 ? FEMU_JSON_ERR_EOF : FEMU_JSON_ERR_SYNTAX))
{
  return st == 3U ? FEMU_JSON_ERR_EOF : FEMU_JSON_ERR_SYNTAX;
}

#include "femu_simd_scan.h"

/* Scan forward from `at` up to the next JSON string special byte (`< 0x20`, `"`, or `\`). */
static size_t scan_json_plain_run(_array const uint8_t *src, size_t len, size_t at)
  _requires(at <= len && len <= src._length)
  _ensures(at <= return && return <= len)
  _ensures(return < len ==> (src[return] < 32 || src[return] == 34 || src[return] == 92))
  _ensures(_forall(size_t j, (at <= j && j < return) ==> (src[j] >= 32 && src[j] != 34 && src[j] != 92)))
{
  size_t p = at;
#ifndef C2PULSE
  /* Outside the PAL proof. verification/smt/verify_simd_equiv.smt2 proves the two steps equal to the loop below. */
  while (len - p >= 16U) {
    if (femu_simd_any_json_special16(src + p)) {
      return p + femu_simd_first_json_special16(src + p);
    }
    p += 16U;
  }
#endif
  while (p < len)
    _invariant(at <= p && p <= len && len <= src._length)
    _invariant(_forall(size_t j, (at <= j && j < p) ==> (src[j] >= 32 && src[j] != 34 && src[j] != 92)))
    _decreases(len - p)
  {
    uint8_t b = src[p];
    if (b < 0x20U || b == 0x22U || b == 0x5CU) {
      return p;
    }
    p += 1U;
  }
  return p;
}

/* --- Grammar steps of the parser and the writer, proved against the specs below --- */

_include_pulse(FemuJsonGrammar,
  module S = FStar.Seq
  let byte (s: S.seq FStar.UInt8.t) (i: nat) : int = if i < S.length s then FStar.UInt8.v (S.index s i) else 256
  let plain (b: int) = b >= 32 && b <> 34 && b <> 92
  let digit (b: int) = b >= 48 && b <= 57
  (* Where the string whose body starts at `i` closes, and how: 0 at the closing quote, 1 end of input, 2 a control
     character, 3 a control character after a backslash. *)
  let rec close (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) : Tot (nat & nat) (decreases (if i < n then n - i else 0)) =
    if i >= n then (n, 1)
    else let b = byte s i in
      if b = 34 then (i, 0)
      else if b < 32 then (i, 2)
      else if b = 92 then (if i + 1 >= n then (n, 1) else if byte s (i + 1) < 32 then (i + 1, 3) else close s n (i + 2))
      else close s n (i + 1)
  let rec close_skips (s: S.seq FStar.UInt8.t) (n i k: nat) : Lemma
    (requires i <= k /\ FStar.SizeT.fits k /\ (forall (j: FStar.SizeT.t). i <= FStar.SizeT.v j /\ FStar.SizeT.v j < k ==> plain (byte s (FStar.SizeT.v j))))
    (ensures close s n i == close s n k) (decreases (k - i)) =
    if i < k then (FStar.Pervasives.assert_spinoff (plain (byte s (FStar.SizeT.v (FStar.SizeT.uint_to_t i)))); close_skips s n (i + 1) k)
  let rec digits_end (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) : Tot nat (decreases (if i < n then n - i else 0)) =
    if i < n && digit (byte s i) then digits_end s n (i + 1) else i
  let rec digits_end_at (s: S.seq FStar.UInt8.t) (n i k: nat) : Lemma
    (requires i <= k /\ k <= n /\ FStar.SizeT.fits k /\ (forall (j: FStar.SizeT.t). i <= FStar.SizeT.v j /\ FStar.SizeT.v j < k ==> digit (byte s (FStar.SizeT.v j))) /\ (k = n \/ not (digit (byte s k))))
    (ensures digits_end s n i == k) (decreases (k - i)) =
    if i < k then (FStar.Pervasives.assert_spinoff (digit (byte s (FStar.SizeT.v (FStar.SizeT.uint_to_t i)))); digits_end_at s n (i + 1) k)
  (* A number from `i`: its status (0 ok, 1 syntax, 2 leading zero), where the parser stands after it, and whether it is
     an integer. *)
  let exponent (s: S.seq FStar.UInt8.t) (n: nat) (f: nat) : (nat & nat) =
    let e0 = f + 1 in
    let e1 = if e0 < n && (byte s e0 = 43 || byte s e0 = 45) then e0 + 1 else e0 in
    let e2 = digits_end s n e1 in
    if e2 = e1 then (1, e1) else (0, e2)
  let number (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) =
    let d0 = if i < n && byte s i = 45 then i + 1 else i in
    let d1 = digits_end s n d0 in
    if d1 = d0 then (1, d0, 1)
    else if d1 - d0 > 1 && byte s d0 = 48 then (2, d0, 1)
    else if d1 < n && byte s d1 = 46 then
      (let f = digits_end s n (d1 + 1) in
       if f = d1 + 1 then (1, f, 0)
       else if f < n && (byte s f = 101 || byte s f = 69) then (let (st, e) = exponent s n f in (st, e, 0))
       else (0, f, 0))
    else if d1 < n && (byte s d1 = 101 || byte s d1 = 69) then (let (st, e) = exponent s n d1 in (st, e, 0))
    else (0, d1, 1)
  (* The value of the digits from `from` up to before `to`. *)
  let rec value (s: S.seq FStar.UInt8.t) (from: nat) (to: nat) : Tot int (decreases (if to > from then to - from else 0)) =
    if to <= from then 0 else value s from (to - 1) * 10 + (byte s (to - 1) - 48)
  let rec value_nonneg (s: S.seq FStar.UInt8.t) (from k to: nat) : Lemma
    (requires from <= k /\ k <= to /\ FStar.SizeT.fits to /\ (forall (j: FStar.SizeT.t). from <= FStar.SizeT.v j /\ FStar.SizeT.v j < to ==> digit (byte s (FStar.SizeT.v j))))
    (ensures value s from k >= 0) (decreases (k - from)) =
    if k > from then (FStar.Pervasives.assert_spinoff (digit (byte s (FStar.SizeT.v (FStar.SizeT.uint_to_t (k - 1))))); value_nonneg s from (k - 1) to)
  let rec value_grows (s: S.seq FStar.UInt8.t) (from k to: nat) : Lemma
    (requires from <= k /\ k <= to /\ FStar.SizeT.fits to /\ (forall (j: FStar.SizeT.t). from <= FStar.SizeT.v j /\ FStar.SizeT.v j < to ==> digit (byte s (FStar.SizeT.v j))))
    (ensures value s from k <= value s from to /\ value s from k >= 0) (decreases (to - k)) =
    value_nonneg s from k to;
    if k < to then (FStar.Pervasives.assert_spinoff (digit (byte s (FStar.SizeT.v (FStar.SizeT.uint_to_t k)))); value_grows s from (k + 1) to)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

#define FEMU_JSON_PAIR(a, b) _inline_pulse(($(a), $(b)))

/* After the backslash at `at`: 0 and the position after the escaped byte, 1 and `len` when the input ends, 3 and the
 * position of a control character that follows. */
static uint8_t json_escape_step(_array const uint8_t *src, size_t len, size_t at, _out size_t *next)
  _requires(at < len && len <= src._length)
  _ensures(return == (at + 1 >= len ? 1 : (src[at + 1] < 32 ? 3 : 0)))
  _ensures(*next == (at + 1 >= len ? len : (src[at + 1] < 32 ? at + 1 : at + 2)))
{
  if (len - at < 2U) {
    *next = len;
    return 1U;
  }
  if (src[at + 1U] < 32U) {
    *next = at + 1U;
    return 3U;
  }
  *next = at + 2U;
  return 0U;
}

/* The plain bytes from `at` (one at least) do not change where the string closes. */
static size_t json_plain_skip(_array const uint8_t *src, size_t len, size_t at)
  _requires(at < len && len <= src._length)
  _requires(src[at] >= 32 && src[at] != 34 && src[at] != 92)
  _ensures(at < return && return <= len)
  _ensures(return < len ==> (src[return] < 32 || src[return] == 34 || src[return] == 92))
  _ensures((_Bool)_inline_pulse(FemuJsonGrammar.close (reveal val_src) (SizeT.v $(len)) (SizeT.v $(at)) ==
                                FemuJsonGrammar.close (reveal val_src) (SizeT.v $(len)) (SizeT.v $(return))))
{
  size_t next = scan_json_plain_run(src, len, at);
  _ghost_stmt(FemuJsonGrammar.close_skips (reveal val_src) (SizeT.v $(len)) (SizeT.v $(at)) (SizeT.v $(next)));
  return next;
}

/* One step of the scan at `at`: 4 and the next place to look, or the final answer (see json_string_close). */
static uint8_t json_close_step(_array const uint8_t *src, size_t len, size_t at, _out size_t *next)
  _requires(at < len && len <= src._length)
  _ensures(return <= 4 && *next <= len)
  _ensures(return == 4 ==> (at < *next && (_Bool)_inline_pulse(FemuJsonGrammar.close (reveal val_src) (SizeT.v $(len)) (SizeT.v $(at)) ==
                                                                FemuJsonGrammar.close (reveal val_src) (SizeT.v $(len)) (SizeT.v $(*next)))))
  _ensures(return != 4 ==> (_Bool)_inline_pulse(FemuJsonGrammar.close (reveal val_src) (SizeT.v $(len)) (SizeT.v $(at)) ==
                                                (SizeT.v $(*next), UInt8.v $(return))))
{
  uint8_t b = src[at];
  if (b == 34U) {
    *next = at;
    return 0U;
  }
  if (b < 32U) {
    *next = at;
    return 2U;
  }
  if (b == 92U) {
    uint8_t status = json_escape_step(src, len, at, next);
    return status == 0U ? 4U : status;
  }
  *next = json_plain_skip(src, len, at);
  return 4U;
}

/* Where the string body from `from` closes (see FemuJsonGrammar.close): 0 at the closing quote `*stop`, 1 the input
 * ends first (`*stop` is `len`), 2 a control character at `*stop`, 3 a control character after a backslash at
 * `*stop`. */
static uint8_t json_string_close(_array const uint8_t *src, size_t len, size_t from, _out size_t *stop)
  _requires(from <= len && len <= src._length)
  _ensures(return <= 3 && *stop <= len)
  _ensures((_Bool)_inline_pulse(FemuJsonGrammar.close (reveal val_src) (SizeT.v $(len)) (SizeT.v $(from)) ==
                                (SizeT.v $(*stop), UInt8.v $(return))))
{
  size_t scan = from;
  *stop = len;
  while (scan < len)
    _invariant(from <= scan && scan <= len && len <= src._length)
    _invariant((_Bool)_inline_pulse(FemuJsonGrammar.close (reveal val_src) (SizeT.v $(len)) (SizeT.v $(from)) ==
                                    FemuJsonGrammar.close (reveal val_src) (SizeT.v $(len)) (SizeT.v $(scan))))
    _decreases(len - scan)
  {
    size_t next = len;
    uint8_t status = json_close_step(src, len, scan, &next);
    if (status != 4U) {
      *stop = next;
      return status;
    }
    scan = next;
  }
  *stop = len;
  return 1U;
}

/* The end of the digits from `start`, as FemuJsonGrammar.digits_end. */
static size_t json_digits_end(_array const uint8_t *src, size_t len, size_t start)
  _requires(start <= len && len <= src._length)
  _ensures(start <= return && return <= len)
  _ensures(_forall(size_t j, (start <= j && j < return) ==> (src[j] >= 48 && src[j] <= 57)))
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == FemuJsonGrammar.digits_end (reveal val_src) (SizeT.v $(len)) (SizeT.v $(start))))
{
  size_t end = femu_decimal_end(src, len, start);
  _ghost_stmt(FemuJsonGrammar.digits_end_at (reveal val_src) (SizeT.v $(len)) (SizeT.v $(start)) (SizeT.v $(end)));
  return end;
}

/* The exponent after the `e` at `at`: 0 and its end, or 1 and where its digits should start. */
static uint8_t json_exponent(_array const uint8_t *src, size_t len, size_t at, _out size_t *end)
  _requires(at < len && len <= src._length)
  _ensures(*end <= len)
  _ensures((_Bool)_inline_pulse(FemuJsonGrammar.exponent (reveal val_src) (SizeT.v $(len)) (SizeT.v $(at)) ==
                                (UInt8.v $(return), SizeT.v $(*end))))
{
  size_t e1 = at + 1U;
  if (e1 < len && (src[e1] == 43U || src[e1] == 45U)) e1 = e1 + 1U;
  size_t e2 = json_digits_end(src, len, e1);
  if (e2 == e1) {
    *end = e1;
    return 1U;
  }
  *end = e2;
  return 0U;
}

static bool json_is_exponent_mark(_array const uint8_t *src, size_t len, size_t at)
  _requires(len <= src._length)
  _ensures(return == (at < len && (src[at] == 101 || src[at] == 69)))
{
  return at < len && (src[at] == 101U || src[at] == 69U);
}

/* A number from `start` (FemuJsonGrammar.number): 0 well formed, 1 a syntax error, 2 a leading zero; `*end` is where
 * the parser stands after it, `*is_int` whether it has neither fraction nor exponent. */
static uint8_t json_number_scan(_array const uint8_t *src, size_t len, size_t start, _out size_t *end, _out bool *is_int)
  _requires(start <= len && len <= src._length)
  _ensures(*end <= len)
  _ensures((_Bool)_inline_pulse(FemuJsonGrammar.number (reveal val_src) (SizeT.v $(len)) (SizeT.v $(start)) ==
                                (UInt8.v $(return), SizeT.v $(*end), (if $(*is_int) then 1 else 0))))
{
  size_t d0 = (start < len && src[start] == 45U) ? start + 1U : start;
  size_t d1 = json_digits_end(src, len, d0);
  *is_int = true;
  if (d1 == d0) {
    *end = d0;
    return 1U;
  }
  if (d1 - d0 > 1U && src[d0] == 48U) {
    *end = d0;
    return 2U;
  }
  if (d1 < len && src[d1] == 46U) {
    *is_int = false;
    size_t f = json_digits_end(src, len, d1 + 1U);
    if (f == d1 + 1U) {
      *end = f;
      return 1U;
    }
    if (json_is_exponent_mark(src, len, f)) return json_exponent(src, len, f, end);
    *end = f;
    return 0U;
  }
  if (json_is_exponent_mark(src, len, d1)) {
    *is_int = false;
    return json_exponent(src, len, d1, end);
  }
  *end = d1;
  return 0U;
}

/* The digits in [from, to) as an integer no greater than `limit`: false when the value exceeds it. */
static bool json_digits_value(_array const uint8_t *src, size_t from, size_t to, uint64_t limit, _out uint64_t *acc)
  _requires(from <= to && to <= src._length && limit >= 9)
  _requires(_forall(size_t j, (from <= j && j < to) ==> (src[j] >= 48 && src[j] <= 57)))
  _ensures(return == (_Bool)_inline_pulse(FemuJsonGrammar.value (reveal val_src) (SizeT.v $(from)) (SizeT.v $(to)) <= UInt64.v $(limit)))
  _ensures(return ==> (_Bool)_inline_pulse(UInt64.v $(*acc) == FemuJsonGrammar.value (reveal val_src) (SizeT.v $(from)) (SizeT.v $(to))))
{
  uint64_t value = 0U;
  size_t i = from;
  *acc = 0U;
  while (i < to)
    _invariant(from <= i && i <= to && to <= src._length)
    _invariant((_Bool)_inline_pulse(UInt64.v $(value) == FemuJsonGrammar.value (reveal val_src) (SizeT.v $(from)) (SizeT.v $(i))))
    _invariant(value <= limit)
    _decreases(to - i)
  {
    uint64_t next = 0U;
    if (!femu_json_decimal_append(value, limit, (uint8_t)(src[i] - 48U), &next)) {
      _ghost_stmt(FemuJsonGrammar.value_grows (reveal val_src) (SizeT.v $(from)) (SizeT.v $(i) + 1) (SizeT.v $(to)));
      *acc = value;
      return false;
    }
    value = next;
    i = i + 1U;
  }
  *acc = value;
  return true;
}

/* The literal that starts with `first` (`null`, `true` or `false`) at `at`. */
static bool json_word_at(_array const uint8_t *src, size_t len, size_t at, uint8_t first)
  _requires(at <= len && len <= src._length && (first == 110 || first == 116 || first == 102))
  _ensures(return == (first == 110 ? (len - at >= 4 && src[at] == 110 && src[at + 1] == 117 && src[at + 2] == 108 && src[at + 3] == 108) :
                      first == 116 ? (len - at >= 4 && src[at] == 116 && src[at + 1] == 114 && src[at + 2] == 117 && src[at + 3] == 101) :
                      (len - at >= 5 && src[at] == 102 && src[at + 1] == 97 && src[at + 2] == 108 && src[at + 3] == 115 && src[at + 4] == 101)))
{
  if (first == 110U) {
    return len - at >= 4U && src[at] == 110U && src[at + 1U] == 117U && src[at + 2U] == 108U && src[at + 3U] == 108U;
  }
  if (first == 116U) {
    return len - at >= 4U && src[at] == 116U && src[at + 1U] == 114U && src[at + 2U] == 117U && src[at + 3U] == 101U;
  }
  return len - at >= 5U && src[at] == 102U && src[at + 1U] == 97U && src[at + 2U] == 108U && src[at + 3U] == 115U &&
         src[at + 4U] == 101U;
}

/* After an item of an array or object: 0 a comma, 1 the closing bracket `close`, 2 anything else. */
static uint8_t json_item_follow(uint8_t b, uint8_t close)
  _ensures(return == (b == 44 ? 0 : (b == close ? 1 : 2)))
{
  if (b == 44U) return 0U;
  return b == close ? 1U : 2U;
}

#define FEMU_JSON_DIGITS(a, b) ((_specint)_inline_pulse(FemuJsonGrammar.value (reveal val_src) (SizeT.v $(a)) (SizeT.v $(b))))
#define FEMU_JSON_ALL_WS(from, to) _forall(size_t j, (from <= j && j < to) ==> FEMU_JSON_IS_WS(src[j]))

/* What the value at `at` starts as: 0 the input has ended, 1 `null`, 2 `true`, 3 `false`, 4 a string, 5 an array, 6 an
 * object, 7 a number, 8 no value. `*next` is the end of one of the three words, or `at`. */
static uint8_t json_value_start(_array const uint8_t *src, size_t len, size_t at, _out size_t *next)
  _requires(at <= len && len <= src._length)
  _ensures(return == (at >= len ? 0 : src[at] == 34 ? 4 : src[at] == 91 ? 5 : src[at] == 123 ? 6 :
                      (src[at] == 45 || (src[at] >= 48 && src[at] <= 57)) ? 7 :
                      (len - at >= 4 && src[at] == 110 && src[at + 1] == 117 && src[at + 2] == 108 && src[at + 3] == 108) ? 1 :
                      (len - at >= 4 && src[at] == 116 && src[at + 1] == 114 && src[at + 2] == 117 && src[at + 3] == 101) ? 2 :
                      (len - at >= 5 && src[at] == 102 && src[at + 1] == 97 && src[at + 2] == 108 && src[at + 3] == 115 && src[at + 4] == 101) ? 3 : 8))
  _ensures(*next == ((return == 1 || return == 2) ? at + 4 : return == 3 ? at + 5 : at))
{
  *next = at;
  if (at >= len) return 0U;
  uint8_t b = src[at];
  if (b == 34U) return 4U;
  if (b == 91U) return 5U;
  if (b == 123U) return 6U;
  if (b == 45U || (b >= 48U && b <= 57U)) return 7U;
  if (b != 110U && b != 116U && b != 102U) return 8U;
  if (!json_word_at(src, len, at, b)) return 8U;
  if (b == 102U) {
    *next = at + 5U;
    return 3U;
  }
  *next = at + 4U;
  return b == 110U ? 1U : 2U;
}

/* The first byte that is not white space from `at`: 1 when it is `want`, 2 when it is another byte, 3 when the input
 * ends first. `*next` is its place, or `len`. */
static uint8_t json_seek(_array const uint8_t *src, size_t len, size_t at, uint8_t want, _out size_t *next)
  _requires(at <= len && src._length == len)
  _ensures(at <= *next && *next <= len && FEMU_JSON_ALL_WS(at, *next))
  _ensures(*next < len ==> !FEMU_JSON_IS_WS(src[*next]))
  _ensures(return == (*next == len ? 3 : src[*next] == want ? 1 : 2))
{
  size_t pos = femu_json_skip_ws(src, len, at);
  *next = pos;
  if (pos >= len) return 3U;
  return src[pos] == want ? 1U : 2U;
}

/* What stands after an item of a list that ends with `close`: 0 a comma, 1 `close`, 2 any other byte, 3 the end of the
 * input. `*next` is past the comma or `close`, at the other byte, or `len`. */
static uint8_t json_after_item(_array const uint8_t *src, size_t len, size_t at, uint8_t close, _out size_t *next)
  _requires(at <= len && src._length == len && close != 44)
  _ensures(return <= 3 && *next <= len)
  _ensures(return <= 1 ==> (at < *next && src[*next - 1] == (return == 0 ? 44 : close) && FEMU_JSON_ALL_WS(at, *next - 1)))
  _ensures(return >= 2 ==> (at <= *next && FEMU_JSON_ALL_WS(at, *next)))
  _ensures(return == 2 ==> (*next < len && !FEMU_JSON_IS_WS(src[*next]) && src[*next] != 44 && src[*next] != close))
  _ensures(return == 3 ==> *next == len)
{
  size_t pos = femu_json_skip_ws(src, len, at);
  *next = pos;
  if (pos >= len) return 3U;
  uint8_t follow = json_item_follow(src[pos], close);
  if (follow != 2U) *next = pos + 1U;
  return follow;
}

/* What the integer of the digits in [from, to), negated when `negative`, is stored as: 0 an int64 (`*value`), 1 an
 * unsigned value past INT64_MAX (`*magnitude`; only with `keep_unsigned`), 2 the double -0.0 (only with
 * `keep_negative_zero`), 3 the nearest double, as it does not fit. */
static uint8_t json_integer_kind(_array const uint8_t *src, size_t from, size_t to, bool negative, bool keep_unsigned,
                                 bool keep_negative_zero, _out uint64_t *magnitude, _out int64_t *value)
  _requires(from <= to && to <= src._length)
  _requires(_forall(size_t j, (from <= j && j < to) ==> (src[j] >= 48 && src[j] <= 57)))
  _ensures(return == (FEMU_JSON_DIGITS(from, to) > (negative ? (_specint)9223372036854775808ULL : keep_unsigned ? 18446744073709551615ULL : 9223372036854775807ULL) ? 3 :
                      (negative && keep_negative_zero && FEMU_JSON_DIGITS(from, to) == 0) ? 2 :
                      (!negative && FEMU_JSON_DIGITS(from, to) > 9223372036854775807) ? 1 : 0))
  _ensures(return == 0 ==> *value == (negative ? 0 - FEMU_JSON_DIGITS(from, to) : FEMU_JSON_DIGITS(from, to)))
  _ensures(return == 1 ==> *magnitude == FEMU_JSON_DIGITS(from, to))
{
  *value = 0;
  uint64_t limit = negative ? 9223372036854775808ULL : keep_unsigned ? 18446744073709551615ULL : 9223372036854775807ULL;
  if (!json_digits_value(src, from, to, limit, magnitude)) return 3U;
  uint64_t m = *magnitude;
  if (!negative) {
    if (m > 9223372036854775807ULL) return 1U;
    *value = (int64_t)m;
    return 0U;
  }
  if (m == 0U) return keep_negative_zero ? 2U : 0U;
  *value = -(int64_t)(m - 1U) - 1;
  return 0U;
}

_include_pulse(FemuJsonDecimal,
  let rec pow10 (n: nat) : Tot pos (decreases n) = if n = 0 then 1 else 10 * pow10 (n - 1)
  let scale (k: int) : pos = if k >= 0 then pow10 k else 1
  let shift (m: nat) (k: nat) : Lemma (ensures m / pow10 k / 10 = m / pow10 (k + 1)) =
    FStar.Math.Lemmas.division_multiplication_lemma m (pow10 k) 10
  (* Digit j of the n digits of m. *)
  let digit (m: nat) (n j: nat) : nat = if j < n then 48 + m / pow10 (n - 1 - j) % 10 else 0
  (* One more digit than `k` when at least ten is left. *)
  let more (m k: nat) : Lemma (requires m / pow10 k >= 10) (ensures m >= pow10 (k + 1)) = shift m k
  let last (m k: nat) : Lemma (requires m / pow10 k < 10) (ensures m < pow10 (k + 1)) =
    FStar.Math.Lemmas.euclidean_division_definition m (pow10 k)
  let bound (k: nat) : Lemma (requires pow10 k <= 18446744073709551615) (ensures k <= 19) =
    assert_norm (pow10 20 = 100000000000000000000);
    let rec mono (a b: nat) : Lemma (requires a <= b) (ensures pow10 a <= pow10 b) (decreases b) = if a < b then mono a (b - 1) in
    if k >= 20 then mono 20 k
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* How many decimal digits `m` has: the least n, at least 1, with m < 10^n. */
static size_t json_decimal_width(uint64_t m)
  _ensures(return >= 1 && return <= 20)
  _ensures((_Bool)_inline_pulse(UInt64.v $(m) < FemuJsonDecimal.pow10 (SizeT.v $(return))))
  _ensures(return > 1 ==> (_Bool)_inline_pulse(UInt64.v $(m) >= FemuJsonDecimal.pow10 (SizeT.v $(return) - 1)))
{
  size_t n = 1U;
  uint64_t rest = m;
  while (rest >= 10U)
    _invariant(n >= 1 && n <= 20)
    _invariant((_Bool)_inline_pulse(UInt64.v $(rest) = UInt64.v $(m) / FemuJsonDecimal.pow10 (SizeT.v $(n) - 1)))
    _invariant(n > 1 ==> (_Bool)_inline_pulse(UInt64.v $(m) >= FemuJsonDecimal.pow10 (SizeT.v $(n) - 1)))
    _decreases(rest)
  {
    _ghost_stmt(FemuJsonDecimal.more (UInt64.v $(m)) (SizeT.v $(n) - 1));
    _ghost_stmt(FemuJsonDecimal.bound (SizeT.v $(n)));
    _ghost_stmt(FemuJsonDecimal.shift (UInt64.v $(m)) (SizeT.v $(n) - 1));
    rest = rest / 10U;
    n += 1U;
  }
  _ghost_stmt(FemuJsonDecimal.last (UInt64.v $(m)) (SizeT.v $(n) - 1));
  return n;
}

/* Write `m` in decimal, after a `-` when `negative`, and answer the length (21 at most). */
static size_t json_integer_text(uint64_t m, bool negative, _array uint8_t *out)
  _requires(out._length == 21)
  _ensures(out._length == 21 && return <= 21 && return > (negative ? 1 : 0))
  _ensures(negative ==> out[0] == 45)
  _ensures((_Bool)_inline_pulse(UInt64.v $(m) < FemuJsonDecimal.scale (SizeT.v $(return) - (if $(negative) then 1 else 0))))
  _ensures(return > (negative ? 2 : 1) ==> (_Bool)_inline_pulse(UInt64.v $(m) >= FemuJsonDecimal.scale (SizeT.v $(return) - (if $(negative) then 2 else 1))))
  _ensures(_forall(size_t j, (j >= (negative ? 1 : 0) && j < return) ==>
                   (_Bool)_inline_pulse(UInt8.v $(out[j]) == 48 + UInt64.v $(m) / FemuJsonDecimal.scale (SizeT.v $(return) - 1 - SizeT.v $(j)) % 10)))
{
  size_t first = negative ? 1U : 0U;
  size_t end = first + json_decimal_width(m);
  size_t at = end;
  uint64_t rest = m;
  while (at > first)
    _invariant(out._length == 21 && first == (negative ? 1 : 0) && first <= at && at <= end && first < end && end <= 21)
    _invariant((_Bool)_inline_pulse(UInt64.v $(m) < FemuJsonDecimal.scale (SizeT.v $(end) - SizeT.v $(first))))
    _invariant(end > first + 1 ==> (_Bool)_inline_pulse(UInt64.v $(m) >= FemuJsonDecimal.scale (SizeT.v $(end) - SizeT.v $(first) - 1)))
    _invariant((_Bool)_inline_pulse(UInt64.v $(rest) = UInt64.v $(m) / FemuJsonDecimal.scale (SizeT.v $(end) - SizeT.v $(at))))
    _invariant(_forall(size_t j, (j >= at && j < end) ==>
                       (_Bool)_inline_pulse(UInt8.v $(out[j]) == 48 + UInt64.v $(m) / FemuJsonDecimal.scale (SizeT.v $(end) - 1 - SizeT.v $(j)) % 10)))
    _decreases(at)
  {
    _ghost_stmt(FemuJsonDecimal.shift (UInt64.v $(m)) (SizeT.v $(end) - SizeT.v $(at)));
    at -= 1U;
    out[at] = (uint8_t)(48U + rest % 10U);
    rest = rest / 10U;
  }
  if (negative) out[0] = 45U;
  return end;
}

/* The UTF-8 encoding of the scalar `cp` in `out`, and its length. */
static size_t encode_utf8_scalar(uint32_t cp, _array uint8_t *out)
  _requires(cp <= 1114111 && out._length >= 4)
  _ensures(out._length >= 4)
  _ensures(return == (cp <= 127 ? 1 : (cp <= 2047 ? 2 : (cp <= 65535 ? 3 : 4))))
  _ensures(return == 1 ==> out[0] == cp)
  _ensures(return == 2 ==> (out[0] == 192 + cp / 64 && out[1] == 128 + cp % 64))
  _ensures(return == 3 ==> (out[0] == 224 + cp / 4096 && out[1] == 128 + (cp / 64) % 64 && out[2] == 128 + cp % 64))
  _ensures(return == 4 ==> (out[0] == 240 + cp / 262144 && out[1] == 128 + (cp / 4096) % 64 &&
                            out[2] == 128 + (cp / 64) % 64 && out[3] == 128 + cp % 64))
{
  if (cp <= 127U) {
    out[0] = (uint8_t)cp;
    return 1U;
  }
  if (cp <= 2047U) {
    out[0] = (uint8_t)(192U + cp / 64U);
    out[1] = (uint8_t)(128U + cp % 64U);
    return 2U;
  }
  if (cp <= 65535U) {
    out[0] = (uint8_t)(224U + cp / 4096U);
    out[1] = (uint8_t)(128U + (cp / 64U) % 64U);
    out[2] = (uint8_t)(128U + cp % 64U);
    return 3U;
  }
  out[0] = (uint8_t)(240U + cp / 262144U);
  out[1] = (uint8_t)(128U + (cp / 4096U) % 64U);
  out[2] = (uint8_t)(128U + (cp / 64U) % 64U);
  out[3] = (uint8_t)(128U + cp % 64U);
  return 4U;
}

/* The letter of the two-byte escape of `b`, or 0 when it takes `\u00XX`. */
static uint8_t json_short_escape(uint8_t b, bool attributes)
  _ensures(return == (b == 34 ? 34 : b == 92 ? 92 : b == 10 ? 110 : b == 13 ? 114 : b == 9 ? 116 :
                      (!attributes && b == 8) ? 98 : (!attributes && b == 12) ? 102 : 0))
{
  if (b == 34U) return 34U;
  if (b == 92U) return 92U;
  if (b == 10U) return 110U;
  if (b == 13U) return 114U;
  if (b == 9U) return 116U;
  if (!attributes && b == 8U) return 98U;
  if (!attributes && b == 12U) return 102U;
  return 0U;
}

/* How the writer escapes the byte `b` of a string (a quote, a backslash or a control character) into `out`, and the
 * length: two bytes for the short escapes, `\u00XX` with lower-case hex digits otherwise. The attributes format writes
 * backspace and form feed as `\u0008` and `\u000c`. */
static size_t json_escape_text(uint8_t b, bool attributes, _array uint8_t *out)
  _requires(out._length >= 6 && (b < 32 || b == 34 || b == 92))
  _ensures(out._length >= 6)
  _ensures(out[0] == 92)
  _ensures(return == ((b == 34 || b == 92 || b == 10 || b == 13 || b == 9 || (!attributes && (b == 8 || b == 12))) ? 2 : 6))
  _ensures(return == 2 ==> out[1] == (b == 34 ? 34 : b == 92 ? 92 : b == 10 ? 110 : b == 13 ? 114 : b == 9 ? 116 : b == 8 ? 98 : 102))
  _ensures(return == 6 ==> (out[1] == 117 && out[2] == 48 && out[3] == 48 && out[4] == 48 + b / 16 &&
                            out[5] == (b % 16 < 10 ? 48 + b % 16 : 87 + b % 16)))
{
  out[0] = 92U;
  uint8_t short_form = json_short_escape(b, attributes);
  if (short_form != 0U) {
    out[1] = short_form;
    return 2U;
  }
  uint8_t low = (uint8_t)(b % 16U);
  out[1] = 117U;
  out[2] = 48U;
  out[3] = 48U;
  out[4] = (uint8_t)(48U + b / 16U);
  out[5] = (uint8_t)(low < 10U ? 48U + low : 87U + low);
  return 6U;
}

_include_pulse(FemuJsonGrow,
  (* The buffer of the writer grows from 128 by doubling until it holds `need`; past half of `max` it takes `need` itself. *)
  let rec grown (c: nat) (need: nat) (max: nat) : Tot nat (decreases (if c >= need || c = 0 then 0 else need - c)) =
    if c >= need || c = 0 then c
    else if c > max / 2 then need
    else grown (c * 2) need max
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* The capacity that holds `len + add` bytes: false when the sum passes `max` (the caller gives SIZE_MAX). */
static bool json_grown_capacity(size_t len, size_t cap, size_t add, size_t max, _out size_t *grown)
  _requires(len <= cap && cap <= max && max >= 128 && add <= max)
  _ensures(return == (len <= max - add))
  _ensures(return ==> (_Bool)_inline_pulse(SizeT.v $(*grown) ==
                                           FemuJsonGrow.grown (if SizeT.v $(cap) = 0 then 128 else SizeT.v $(cap)) (SizeT.v $(len) + SizeT.v $(add)) (SizeT.v $(max))))
  _ensures(return ==> (*grown >= len + add && *grown <= max))
{
  *grown = cap;
  if (len > max - add) return false;
  size_t need = len + add;
  size_t ncap = cap == 0U ? 128U : cap;
  while (ncap < need)
    _invariant(need == len + add && need <= max && ncap >= 1 && ncap <= max)
    _invariant((_Bool)_inline_pulse(FemuJsonGrow.grown (SizeT.v $(ncap)) (SizeT.v $(need)) (SizeT.v $(max)) ==
                                    FemuJsonGrow.grown (if SizeT.v $(cap) = 0 then 128 else SizeT.v $(cap)) (SizeT.v $(need)) (SizeT.v $(max))))
    _decreases(need - ncap)
  {
    if (ncap > max / 2U) {
      ncap = need;
    } else {
      ncap = ncap * 2U;
    }
  }
  *grown = ncap;
  return true;
}

#ifndef C2PULSE

#include "femu_bytes_decide.h"
#include <errno.h>
#include <locale.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(__APPLE__)
#include <xlocale.h>
#elif defined(__linux__) || defined(__unix__)
#include <pthread.h>
static locale_t g_femu_json_c_locale;
static pthread_once_t g_femu_json_c_locale_once = PTHREAD_ONCE_INIT;
static void init_femu_json_c_locale(void) {
  g_femu_json_c_locale = newlocale(LC_NUMERIC_MASK, "C", (locale_t)0);
}
#endif

#include "FemuJsonEscape.h"

_Static_assert(FEMU_JSON_DEFAULT_MAX_DEPTH >= 1U &&
                   FEMU_JSON_DEFAULT_MAX_DEPTH <= FEMU_JSON_HARD_MAX_DEPTH,
               "FEMU_JSON_DEFAULT_MAX_DEPTH must be in [1..FEMU_JSON_HARD_MAX_DEPTH]");

#if !defined(_WIN32) && !defined(__APPLE__) && !defined(__linux__) && !defined(__unix__)
#error "femu_json requires Windows CRT locale functions, Apple xlocale or POSIX.1-2008 newlocale/uselocale for locale-independent float conversion"
#endif

int femu_json_snprintf_e(char *dst, size_t cap, int prec, double dv) {
#if defined(_WIN32)
  _locale_t loc = _create_locale(LC_NUMERIC, "C");
  if (!loc) return -1;
  int n = _snprintf_l(dst, cap, "%.*e", loc, prec, dv);
  _free_locale(loc);
  return n;
#elif defined(__APPLE__)
  return snprintf_l(dst, cap, NULL, "%.*e", prec, dv);
#else
  pthread_once(&g_femu_json_c_locale_once, init_femu_json_c_locale);
  if (g_femu_json_c_locale == (locale_t)0) {
    return -1;
  }
  locale_t prev = uselocale(g_femu_json_c_locale);
  if (prev == (locale_t)0) {
    return -1;
  }
  int n = snprintf(dst, cap, "%.*e", prec, dv);
  if (uselocale(prev) == (locale_t)0) {
    return -1;
  }
  return n;
#endif
}

/* Whether the decimal `digits` (`nd` of them, the point after the first) times 10^`e10` reads
 * back as `v`. */
static bool f64_digits_read_back(const char *digits, size_t nd, long e10, double v) {
  char text[48];
  size_t n = 0U;
  if (signbit(v)) text[n++] = '-';
  text[n++] = digits[0];
  // tmt:ignore[comparison-boundary,integer-threshold] '5.e3' reads as 5e3; two digits run together fail, and the next precision finds them with a 0 that is stripped
  if (nd > 1U) {
    text[n++] = '.';
    memcpy(text + n, digits + 1, nd - 1U);
    n += nd - 1U;
  }
  (void)snprintf(text + n, sizeof(text) - n, "e%ld", e10);
  double back = 0.0;
  return femu_parse_f64((const uint8_t *)text, strlen(text), &back) && back == v;
}

static size_t json_format_f64(double v, char out[FEMU_JSON_F64_MAX_BYTES], bool attributes) {
  out[0] = '\0';
  if (!isfinite(v)) return 0U;
  if (v == 0.0) {
    (void)snprintf(out, FEMU_JSON_F64_MAX_BYTES, "%s", signbit(v) ? "-0.0" : "0.0");
    return strlen(out);
  }
  /* Shortest digits: for each count of significant digits, the correctly rounded one, else the
   * decimal one step above it. At a power of two the interval that reads back as `v` is narrower
   * below than above, so a correctly rounded decimal below `v` can fall outside while the one above
   * is inside. The step below never helps: a correctly rounded decimal above `v` that fails lies
   * beyond the wider half, and the one below it is at least as far on the narrower side. At 17
   * digits the correctly rounded decimal always reads back. */
  char digits[24];
  size_t nd = 0U;
  long e10 = 0L;
  bool found = false;
  // tmt:ignore[integer-threshold] 17 significant digits always read back, so the loop never reaches an 18th
  for (int prec = 0; prec <= 16 && !found; prec++) {
    char sci[48];
    int sn = femu_json_snprintf_e(sci, sizeof(sci), prec, v);
    // tmt:ignore[comparison-boundary,integer-threshold] %.16e of a finite double is at most 24 bytes and does not fail in the C locale
    if (sn <= 0 || (size_t)sn >= sizeof(sci)) return 0U;
    const char *p = sci;
    if (*p == '-') p++;
    nd = 0U;
    while (*p != '\0' && *p != 'e') {
      // tmt:ignore[integer-threshold] %e writes only digits, '.', a sign and 'e', never '/' or ':'
      if (*p >= '0' && *p <= '9') digits[nd++] = *p;
      p++;
    }
    if (*p != 'e' || nd == 0U || nd != (size_t)prec + 1U) return 0U;
    e10 = strtol(p + 1, NULL, 10);
    if (f64_digits_read_back(digits, nd, e10, v)) {
      found = true;
      break;
    }
    /* One step up: add one in the last place, carrying (9.99 becomes 1.000 with the next exponent). */
    char up[24];
    memcpy(up, digits, nd);
    long up_e10 = e10;
    size_t i = nd;
    // tmt:ignore[comparison-boundary,comparison-negation,integer-threshold] the step up is taken only at powers of two, and none of the 2098 needs a carry (checked)
    while (i > 0U && up[i - 1U] == '9') up[--i] = '0';
    if (i == 0U) {
      up[0] = '1';
      up_e10++;
    } else {
      up[i - 1U]++;
    }
    if (f64_digits_read_back(up, nd, up_e10, v)) {
      memcpy(digits, up, nd);
      e10 = up_e10;
      found = true;
    }
  }
  if (!found) return 0U;
  // tmt:ignore[comparison-boundary,comparison-negation,integer-threshold] the digits found never end in 0 (a shorter count would read back first), so nothing is stripped
  while (nd > 1U && digits[nd - 1U] == '0') nd--;
  /* `zmij` layout: the digits d1..dn stand for 0.d1..dn x 10^kk. */
  long length = (long)nd;
  long kk = e10 + 1L;
  long k = kk - length;
  /* Rust Debug rounds an exact tie away from zero. For p = -k > 0, a binary fraction scaled by 10^p is a half-integer exactly when scaling it by 2^p gives a half-integer, since 5^p is odd.
   * The scaled value then ends in 2.5 or 7.5, so ties-to-even needs a correction only for 2.5. The power-of-two scaling is exact. */
  if (femu_attributes_tie_candidate(attributes, k, (uint8_t)digits[nd - 1U])) {
    double whole;
    if (modf(ldexp(fabs(v), (int)-k), &whole) == 0.5) digits[nd - 1U] = '3';
  }
  size_t n = 0U;
  if (signbit(v)) out[n++] = '-';
  if (k >= 0 && kk <= 16) {
    for (long j = 0; j < length; j++) out[n++] = digits[j];
    for (long j = 0; j < k; j++) out[n++] = '0';
    out[n++] = '.';
    out[n++] = '0';
  } else if (kk > 0 && kk <= 16) {
    for (long j = 0; j < length; j++) {
      if (j == kk) out[n++] = '.';
      out[n++] = digits[j];
    }
  } else if (femu_attributes_fixed_fraction(attributes, kk)) {
    out[n++] = '0';
    out[n++] = '.';
    for (long j = 0; j < -kk; j++) out[n++] = '0';
    for (long j = 0; j < length; j++) out[n++] = digits[j];
  } else {
    out[n++] = digits[0];
    if (length > 1) {
      out[n++] = '.';
      for (long j = 1; j < length; j++) out[n++] = digits[j];
    }
    int en = snprintf(out + n, FEMU_JSON_F64_MAX_BYTES - n, !attributes && kk - 1L >= 0 ? "e+%ld" : "e%ld", kk - 1L);
    // tmt:ignore[comparison-boundary,integer-threshold] snprintf of an exponent always writes something
    if (en <= 0) return 0U;
    n += (size_t)en;
  }
  out[n] = '\0';
  return n;
}

size_t femu_json_format_f64(double v, char out[FEMU_JSON_F64_MAX_BYTES]) {
  return json_format_f64(v, out, false);
}

typedef struct {
  const uint8_t *src;
  size_t len;
  size_t pos;
  uint32_t max_depth;
  bool allow_nonfinite_float;
  bool preserve_unsigned;
  bool preserve_negative_zero;
  femu_arena_t *arena;
} json_parser_t;

static femu_json_err_t parse_string_slice(json_parser_t *p, femu_slice_t *out_str) {
  if (p->pos >= p->len || p->src[p->pos] != '"') {
    return FEMU_JSON_ERR_SYNTAX;
  }
  p->pos += 1U;
  size_t start = p->pos;
  /* 1-pass SIMD fast path for plain ASCII strings: skip 16-byte chunks containing neither
   * control bytes, quotes, backslashes, nor non-ASCII bytes (`>= 0x80`). If the closing `"`
   * is reached without seeing any non-ASCII byte, UTF-8 validity is already established. */
  size_t scan = start;
  while (p->len - scan >= 16U && !femu_simd_any_json_ascii_special16(p->src + scan)) {
    scan += 16U;
  }
  while (scan < p->len) {
    uint8_t c = p->src[scan];
    if (c == '"') {
      p->pos = scan + 1U;
      *out_str = femu_slice_from_bytes(p->src + start, scan - start);
      return FEMU_JSON_OK;
    }
    if (c < 0x20U) {
      p->pos = scan;
      return FEMU_JSON_ERR_CONTROL_CHAR;
    }
    if (c == '\\' || c >= 0x80U) break;
    scan++;
  }
  if (scan >= p->len) {
    p->pos = p->len;
    return FEMU_JSON_ERR_EOF;
  }
  size_t hit = (p->src[scan] == '\\') ? scan : scan_json_plain_run(p->src, p->len, scan);
  if (hit >= p->len) {
    p->pos = p->len;
    return FEMU_JSON_ERR_EOF;
  }

  uint8_t stop = p->src[hit];
  if (stop < 0x20U) {
    p->pos = hit;
    return FEMU_JSON_ERR_CONTROL_CHAR;
  }

  /* Fast zero-copy path: no backslash escapes anywhere in the string! */
  if (stop == '"') {
    size_t slen = hit - start;
    if (!femu_utf8_validate(p->src + start, slen)) {
      p->pos = start;
      return FEMU_JSON_ERR_INVALID_UTF8;
    }
    p->pos = hit + 1U;
    *out_str = femu_slice_from_bytes(p->src + start, slen);
    return FEMU_JSON_OK;
  }

  /* Slow path (`stop == '\\'`): first locate closing `"` to bound exact arena buffer size.
     By `FemuJsonEscape.lemma_spec_decode_escape_sound`, decoded UTF-8 length <= raw_len! */
  size_t close_pos = p->len;
  uint8_t closed = json_string_close(p->src, p->len, hit, &close_pos);
  if (closed != 0U) {
    p->pos = close_pos;
    return json_open_string_error(closed);
  }

  size_t raw_len = close_pos - start;
  if (close_pos > (size_t)UINT32_MAX) {
    return FEMU_JSON_ERR_INVALID_INPUT;
  }
  uint8_t *dst = (uint8_t *)femu_arena_alloc_aligned(p->arena, raw_len == 0U ? 1U : raw_len, 1U);
  if (dst == NULL) {
    return FEMU_JSON_ERR_OOM;
  }

  size_t out_len = 0U;
  size_t cur = start;
  while (cur < close_pos) {
    size_t run_end = scan_json_plain_run(p->src, close_pos, cur);
    if (run_end > cur) {
      size_t rlen = run_end - cur;
      if (!femu_utf8_validate(p->src + cur, rlen)) {
        p->pos = cur;
        return FEMU_JSON_ERR_INVALID_UTF8;
      }
      memcpy(dst + out_len, p->src + cur, rlen);
      out_len += rlen;
      cur = run_end;
    }
    if (cur < close_pos) {
      /* Must be `'\\'` since `close_pos` is the first unescaped `'"'` and `< 0x20` was checked */
      uint32_t cp = 0U;
      uint32_t next32 = 0U;
      uint8_t st = FemuJsonEscape_json_decode_escape(
          (uint8_t *)(uintptr_t)p->src,
          (uint32_t)p->len,
          (uint32_t)(cur + 1U),
          (uint32_t)close_pos,
          &cp,
          &next32);
      if (st != 0U) {
        p->pos = cur + 1U;
        return map_escape_status(st);
      }
      uint8_t u8[4];
      size_t ulen = encode_utf8_scalar(cp, u8);
      memcpy(dst + out_len, u8, ulen);
      out_len += ulen;
      cur = (size_t)next32;
    }
  }

  p->pos = close_pos + 1U;
  *out_str = femu_slice_from_bytes(dst, out_len);
  return FEMU_JSON_OK;
}

static femu_json_err_t parse_number_value(json_parser_t *p, femu_json_val_t *out_val) {
  size_t start = p->pos;
  bool neg = p->pos < p->len && p->src[p->pos] == '-';
  size_t digits_start = neg ? p->pos + 1U : p->pos;
  bool is_int = true;
  uint8_t shape = json_number_scan(p->src, p->len, start, &p->pos, &is_int);
  if (shape != 0U) {
    return shape == 2U ? FEMU_JSON_ERR_LEADING_ZERO : FEMU_JSON_ERR_SYNTAX;
  }

  if (is_int) {
    uint64_t magnitude = 0U;
    int64_t value = 0;
    uint8_t kind = json_integer_kind(p->src, digits_start, p->pos, neg, p->preserve_unsigned, p->preserve_negative_zero,
                                     &magnitude, &value);
    switch (kind) {
      case 0U:
        out_val->kind = FEMU_JSON_INT64;
        out_val->u.int64_val = value;
        return FEMU_JSON_OK;
      case 1U:
        out_val->kind = FEMU_JSON_UINT64;
        out_val->u.uint64_val = magnitude;
        return FEMU_JSON_OK;
      case 2U:
        out_val->kind = FEMU_JSON_DOUBLE;
        out_val->u.double_val = -0.0;
        return FEMU_JSON_OK;
      default:
        break;
    }
  }

  /* The grammar above is JSON's, a subset of Rust's float grammar, so the parse reads the whole token. */
  size_t tlen = p->pos - start;
  double dv = 0.0;
  if (!femu_parse_f64(p->src + start, tlen, &dv)) {
    return FEMU_JSON_ERR_SYNTAX;
  }
  if (!isfinite(dv) && !p->allow_nonfinite_float) {
    return FEMU_JSON_ERR_NUMBER_RANGE;
  }
  out_val->kind = FEMU_JSON_DOUBLE;
  out_val->u.double_val = dv;
  return FEMU_JSON_OK;
}

typedef struct json_arr_node {
  struct json_arr_node *next;
  femu_json_val_t val;
} json_arr_node_t;

typedef struct {
  femu_slice_t key;
  femu_json_obj_node_t *node;
  size_t seq_order;
} obj_sort_item_t;

int femu_json_parsed_member_source_cmp(const void *lhs, const void *rhs) {
  const femu_json_member_t *a = lhs;
  const femu_json_member_t *b = rhs;
  const femu_json_obj_node_t *left = (const femu_json_obj_node_t *)a->value;
  const femu_json_obj_node_t *right = (const femu_json_obj_node_t *)b->value;
  return (left->seq_order > right->seq_order) - (left->seq_order < right->seq_order);
}

static int cmp_obj_sort_items(const void *pa, const void *pb) {
  const obj_sort_item_t *a = (const obj_sort_item_t *)pa;
  const obj_sort_item_t *b = (const obj_sort_item_t *)pb;
  int c = femu_slice_cmp(a->key, b->key);
  if (c != 0) {
    return c;
  }
  return a->seq_order < b->seq_order ? -1 : (a->seq_order > b->seq_order ? 1 : 0);
}

femu_json_err_t femu_json_finalize_object(femu_json_obj_node_t *head,
                                          size_t raw_count,
                                          femu_arena_t *arena,
                                          femu_json_val_t *out_val) {
  if (raw_count == 0U) {
    out_val->kind = FEMU_JSON_OBJECT;
    out_val->u.object_val.members = NULL;
    out_val->u.object_val.count = 0U;
    return FEMU_JSON_OK;
  }
  obj_sort_item_t *sorted =
      (obj_sort_item_t *)femu_arena_alloc(arena, raw_count * sizeof(obj_sort_item_t));
  if (sorted == NULL) {
    return FEMU_JSON_ERR_OOM;
  }
  size_t idx = 0U;
  for (femu_json_obj_node_t *n = head; n != NULL; n = n->next) {
    sorted[idx].key = n->key;
    n->repeated = false;
    sorted[idx].node = n;
    sorted[idx].seq_order = n->seq_order;
    idx += 1U;
  }
  if (raw_count <= 16U) {
    for (size_t i = 1U; i < raw_count; i++) {
      obj_sort_item_t cur = sorted[i];
      size_t j = i;
      while (j > 0U && cmp_obj_sort_items(&sorted[j - 1U], &cur) > 0) {
        sorted[j] = sorted[j - 1U];
        j -= 1U;
      }
      sorted[j] = cur;
    }
  } else {
    qsort(sorted, raw_count, sizeof(obj_sort_item_t), cmp_obj_sort_items);
  }

  /* Last-wins deduplication matching `BTreeMap::insert` (`json.rs:392`) */
  size_t unique_count = 0U;
  for (size_t i = 0U; i < raw_count; i++) {
    if (i + 1U < raw_count && femu_bytes_eq(sorted[i].key.ptr, sorted[i].key.len, sorted[i + 1U].key.ptr,
                                            sorted[i + 1U].key.len)) {
      /* Keep the first position of a repeated key and the last value. */
      sorted[i + 1U].node->repeated = true;
      sorted[i + 1U].node->seq_order = sorted[i].node->seq_order;
      continue;
    }
    sorted[unique_count++] = sorted[i];
  }

  femu_json_member_t *members =
      (femu_json_member_t *)femu_arena_alloc(arena, unique_count * sizeof(femu_json_member_t));
  if (members == NULL) {
    return FEMU_JSON_ERR_OOM;
  }
  for (size_t i = 0U; i < unique_count; i++) {
    members[i].key = sorted[i].key;
    members[i].value = &sorted[i].node->val;
  }
  out_val->kind = FEMU_JSON_OBJECT;
  out_val->u.object_val.members = members;
  out_val->u.object_val.count = unique_count;
  return FEMU_JSON_OK;
}

static femu_json_err_t parse_value_rec(json_parser_t *p, uint32_t depth, femu_json_val_t *out_val);

/* The array whose `[` is at the cursor. */
static femu_json_err_t parse_array(json_parser_t *p, uint32_t depth, femu_json_val_t *out_val) {
  json_arr_node_t *head = NULL, **link = &head;
  size_t count = 0U;
  femu_json_val_t *items = NULL;
  uint8_t first = json_seek(p->src, p->len, p->pos + 1U, (uint8_t)']', &p->pos);
  if (first == 3U) return FEMU_JSON_ERR_EOF;
  if (first == 1U) {
    p->pos += 1U;
  } else {
    uint8_t after = 0U;
    do {
      p->pos = femu_json_skip_ws(p->src, p->len, p->pos);
      json_arr_node_t *node = (json_arr_node_t *)femu_arena_calloc(p->arena, 1U, sizeof(json_arr_node_t));
      if (node == NULL) return FEMU_JSON_ERR_OOM;
      femu_json_err_t err = parse_value_rec(p, depth + 1U, &node->val);
      if (err != FEMU_JSON_OK) return err;
      *link = node;
      link = &node->next;
      count += 1U;
      after = json_after_item(p->src, p->len, p->pos, (uint8_t)']', &p->pos);
    } while (after == 0U);
    if (after != 1U) return json_missing_error(after);
    items = (femu_json_val_t *)femu_arena_alloc(p->arena, count * sizeof(femu_json_val_t));
    if (items == NULL) return FEMU_JSON_ERR_OOM;
    size_t idx = 0U;
    for (json_arr_node_t *n = head; n != NULL; n = n->next) items[idx++] = n->val;
  }
  out_val->kind = FEMU_JSON_ARRAY;
  out_val->u.array_val.items = items;
  out_val->u.array_val.count = count;
  return FEMU_JSON_OK;
}

/* The object whose `{` is at the cursor. */
static femu_json_err_t parse_object(json_parser_t *p, uint32_t depth, femu_json_val_t *out_val) {
  femu_json_obj_node_t *head = NULL, **link = &head;
  size_t raw_count = 0U;
  uint8_t first = json_seek(p->src, p->len, p->pos + 1U, (uint8_t)'}', &p->pos);
  if (first == 3U) return FEMU_JSON_ERR_EOF;
  if (first == 1U) {
    p->pos += 1U;
    return femu_json_finalize_object(NULL, 0U, p->arena, out_val);
  }
  uint8_t after = 0U;
  do {
    uint8_t quote = json_seek(p->src, p->len, p->pos, (uint8_t)'"', &p->pos);
    if (quote != 1U) return json_missing_error(quote);
    femu_json_obj_node_t *node = (femu_json_obj_node_t *)femu_arena_calloc(p->arena, 1U, sizeof(femu_json_obj_node_t));
    if (node == NULL) return FEMU_JSON_ERR_OOM;
    femu_json_err_t err = parse_string_slice(p, &node->key);
    if (err != FEMU_JSON_OK) return err;
    uint8_t colon = json_seek(p->src, p->len, p->pos, (uint8_t)':', &p->pos);
    if (colon != 1U) return json_missing_error(colon);
    p->pos = femu_json_skip_ws(p->src, p->len, p->pos + 1U);
    err = parse_value_rec(p, depth + 1U, &node->val);
    if (err != FEMU_JSON_OK) return err;
    node->seq_order = raw_count;
    *link = node;
    link = &node->next;
    raw_count += 1U;
    after = json_after_item(p->src, p->len, p->pos, (uint8_t)'}', &p->pos);
  } while (after == 0U);
  if (after != 1U) return json_missing_error(after);
  return femu_json_finalize_object(head, raw_count, p->arena, out_val);
}

static femu_json_err_t parse_value_rec(json_parser_t *p, uint32_t depth, femu_json_val_t *out_val) {
  if (depth > p->max_depth) return FEMU_JSON_ERR_MAX_DEPTH;
  size_t next = p->pos;
  uint8_t start = json_value_start(p->src, p->len, p->pos, &next);
  switch (start) {
    case 0U:
      return FEMU_JSON_ERR_EOF;
    case 1U:
      p->pos = next;
      out_val->kind = FEMU_JSON_NULL;
      return FEMU_JSON_OK;
    case 2U:
    case 3U:
      p->pos = next;
      out_val->kind = FEMU_JSON_BOOL;
      out_val->u.bool_val = start == 2U;
      return FEMU_JSON_OK;
    case 4U: {
      femu_slice_t text;
      femu_json_err_t err = parse_string_slice(p, &text);
      if (err != FEMU_JSON_OK) return err;
      out_val->kind = FEMU_JSON_STRING;
      out_val->u.str_val = text;
      return FEMU_JSON_OK;
    }
    case 5U:
      return parse_array(p, depth, out_val);
    case 6U:
      return parse_object(p, depth, out_val);
    case 7U:
      return parse_number_value(p, out_val);
    default:
      return FEMU_JSON_ERR_SYNTAX;
  }
}

static femu_json_err_t parse_document(femu_slice_t input,
                                      femu_arena_t *arena,
                                      femu_json_parse_opts_t opts,
                                      bool preserve_unsigned, bool preserve_negative_zero,
                                      femu_json_val_t *out_root,
                                      size_t *out_err_offset) {
  if (out_err_offset != NULL) {
    *out_err_offset = 0U;
  }
  uint32_t eff_max_depth =
      opts.max_depth == 0U ? FEMU_JSON_DEFAULT_MAX_DEPTH : opts.max_depth;
  if (arena == NULL || out_root == NULL || (input.len > 0U && input.ptr == NULL) ||
      input.len > (size_t)UINT32_MAX || eff_max_depth > FEMU_JSON_HARD_MAX_DEPTH) {
    return FEMU_JSON_ERR_INVALID_INPUT;
  }
  if (input.len == 0U) {
    return FEMU_JSON_ERR_EOF;
  }

  json_parser_t p;
  p.src = input.ptr;
  p.len = input.len;
  p.pos = femu_json_skip_ws(input.ptr, input.len, 0U);
  p.max_depth = eff_max_depth;
  p.allow_nonfinite_float = opts.allow_nonfinite_float;
  p.preserve_unsigned = preserve_unsigned;
  p.preserve_negative_zero = preserve_negative_zero;
  p.arena = arena;

  femu_json_err_t err = parse_value_rec(&p, 0U, out_root);
  if (err == FEMU_JSON_OK && json_seek(p.src, p.len, p.pos, 0U, &p.pos) != 3U) err = FEMU_JSON_ERR_TRAILING_BYTES;
  if (err != FEMU_JSON_OK && out_err_offset != NULL) *out_err_offset = p.pos;
  return err;
}

femu_json_err_t femu_json_parse_ex(femu_slice_t input,
                                   femu_arena_t *arena,
                                   femu_json_parse_opts_t opts,
                                   femu_json_val_t *out_root,
                                   size_t *out_err_offset) {
  return parse_document(input, arena, opts, false, false, out_root, out_err_offset);
}

femu_json_err_t femu_json_parse_unsigned(femu_slice_t input, femu_arena_t *arena, femu_json_parse_opts_t opts,
                                         femu_json_val_t *out_root) {
  return parse_document(input, arena, opts, true, false, out_root, NULL);
}

femu_json_err_t femu_json_parse_preserve_number_kinds_ex(femu_slice_t input, femu_arena_t *arena,
                                                       femu_json_parse_opts_t opts, femu_json_val_t *out_root) {
  return parse_document(input, arena, opts, true, true, out_root, NULL);
}

femu_json_err_t femu_json_parse_preserve_number_kinds(femu_slice_t input, femu_arena_t *arena, femu_json_val_t *out_root) {
  const femu_json_parse_opts_t opts = {FEMU_JSON_DEFAULT_MAX_DEPTH, false};
  return parse_document(input, arena, opts, true, true, out_root, NULL);
}

const femu_json_val_t *femu_json_object_get(const femu_json_val_t *obj, femu_slice_t key) {
  if (obj == NULL || obj->kind != FEMU_JSON_OBJECT || (key.len > 0U && key.ptr == NULL)) {
    return NULL;
  }
  size_t lo = 0U;
  size_t hi = obj->u.object_val.count;
  if (hi == 0U) return NULL;
  const femu_json_member_t *members = obj->u.object_val.members;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2U;
    int c = femu_slice_cmp(members[mid].key, key);
    if (c < 0) {
      lo = mid + 1U;
    } else if (c > 0) {
      hi = mid;
    } else {
      return members[mid].value;
    }
  }
  return NULL;
}

bool femu_json_value_eq(const femu_json_val_t *a, const femu_json_val_t *b) {
  if (a == NULL || b == NULL || a->kind != b->kind) {
    return false;
  }
  switch (a->kind) {
    case FEMU_JSON_NULL:
      return true;
    case FEMU_JSON_BOOL:
      return a->u.bool_val == b->u.bool_val;
    case FEMU_JSON_INT64:
      return a->u.int64_val == b->u.int64_val;
    case FEMU_JSON_UINT64:
      return a->u.uint64_val == b->u.uint64_val;
    case FEMU_JSON_DOUBLE:
      return a->u.double_val == b->u.double_val;
    case FEMU_JSON_STRING:
      return femu_bytes_eq(a->u.str_val.ptr, a->u.str_val.len, b->u.str_val.ptr, b->u.str_val.len);
    case FEMU_JSON_ARRAY:
      if (a->u.array_val.count != b->u.array_val.count) return false;
      for (size_t i = 0U; i < a->u.array_val.count; i++) {
        if (!femu_json_value_eq(&a->u.array_val.items[i], &b->u.array_val.items[i])) return false;
      }
      return true;
    case FEMU_JSON_OBJECT:
      if (a->u.object_val.count != b->u.object_val.count) return false;
      for (size_t i = 0U; i < a->u.object_val.count; i++) {
        const femu_json_member_t *x = &a->u.object_val.members[i];
        const femu_json_member_t *y = &b->u.object_val.members[i];
        if (!femu_bytes_eq(x->key.ptr, x->key.len, y->key.ptr, y->key.len) || !femu_json_value_eq(x->value, y->value))
          return false;
      }
      return true;
  }
  return false;
}

/* --- Compact Canonical RFC 8259 JSON Writer --- */

typedef struct {
  uint8_t *buf;
  size_t len;
  size_t cap;
  femu_arena_t *arena;
  bool attributes;
} json_writer_t;

static bool jw_reserve(json_writer_t *w, size_t add) {
  if (add <= w->cap - w->len) {
    return true;
  }
  size_t ncap = w->cap;
  if (!json_grown_capacity(w->len, w->cap, add, SIZE_MAX, &ncap)) {
    return false;
  }
  uint8_t *nbuf = (uint8_t *)femu_arena_alloc_aligned(w->arena, ncap, 1U);
  if (nbuf == NULL) {
    return false;
  }
  if (w->len > 0U) {
    memcpy(nbuf, w->buf, w->len);
  }
  w->buf = nbuf;
  w->cap = ncap;
  return true;
}

static bool jw_put_bytes(json_writer_t *w, const void *src, size_t n) {
  if (n == 0U) return true;
  if (!jw_reserve(w, n)) return false;
  memcpy(w->buf + w->len, src, n);
  w->len += n;
  return true;
}

static bool jw_put_byte(json_writer_t *w, uint8_t b) {
  if (!jw_reserve(w, 1U)) return false;
  w->buf[w->len++] = b;
  return true;
}

static bool jw_write_escaped_str(json_writer_t *w, femu_slice_t s) {
  if (!jw_put_byte(w, '"')) return false;
  size_t cur = 0U;
  while (cur < s.len) {
    size_t run = scan_json_plain_run(s.ptr, s.len, cur);
    if (run > cur) {
      if (!jw_put_bytes(w, s.ptr + cur, run - cur)) return false;
      cur = run;
    }
    if (cur < s.len) {
      uint8_t esc[6];
      size_t esc_len = json_escape_text(s.ptr[cur++], w->attributes, esc);
      if (!jw_put_bytes(w, esc, esc_len)) return false;
    }
  }
  return jw_put_byte(w, '"');
}

static femu_json_err_t jw_write_str(json_writer_t *w, femu_slice_t s) {
  size_t i = 0U;
  bool plain_ascii = true;
  while (s.len - i >= 16U) {
    if (femu_simd_any_json_ascii_special16(s.ptr + i)) {
      plain_ascii = false;
      break;
    }
    i += 16U;
  }
  if (plain_ascii) {
    while (i < s.len) {
      uint8_t b = s.ptr[i];
      if (b < 0x20U || b == 0x22U || b == 0x5CU || b >= 0x80U) {
        plain_ascii = false;
        break;
      }
      i++;
    }
  }
  if (plain_ascii) {
    if (s.len > SIZE_MAX - 2U || !jw_reserve(w, s.len + 2U)) return FEMU_JSON_ERR_OOM;
    w->buf[w->len++] = '"';
    if (s.len > 0U) {
      memcpy(w->buf + w->len, s.ptr, s.len);
      w->len += s.len;
    }
    w->buf[w->len++] = '"';
    return FEMU_JSON_OK;
  }
  if (!femu_utf8_validate(s.ptr, s.len)) return FEMU_JSON_ERR_INVALID_UTF8;
  return jw_write_escaped_str(w, s) ? FEMU_JSON_OK : FEMU_JSON_ERR_OOM;
}

static femu_json_err_t jw_put_integer(json_writer_t *w, uint64_t magnitude, bool negative) {
  uint8_t text[21];
  size_t n = json_integer_text(magnitude, negative, text);
  return jw_put_bytes(w, text, n) ? FEMU_JSON_OK : FEMU_JSON_ERR_OOM;
}

static femu_json_err_t jw_write_val_rec(json_writer_t *w, const femu_json_val_t *v, uint32_t depth) {
  if (depth > FEMU_JSON_HARD_MAX_DEPTH) {
    return FEMU_JSON_ERR_MAX_DEPTH;
  }
  switch (v->kind) {
    case FEMU_JSON_NULL:
      return jw_put_bytes(w, "null", 4U) ? FEMU_JSON_OK : FEMU_JSON_ERR_OOM;
    case FEMU_JSON_BOOL:
      return (v->u.bool_val ? jw_put_bytes(w, "true", 4U) : jw_put_bytes(w, "false", 5U))
                 ? FEMU_JSON_OK
                 : FEMU_JSON_ERR_OOM;
    case FEMU_JSON_INT64: {
      int64_t n = v->u.int64_val;
      return jw_put_integer(w, n < 0 ? 0U - (uint64_t)n : (uint64_t)n, n < 0);
    }
    case FEMU_JSON_UINT64: {
      uint8_t text[21];
      size_t n = json_integer_text(v->u.uint64_val, false, text);
      return jw_put_bytes(w, text, n) ? FEMU_JSON_OK : FEMU_JSON_ERR_OOM;
    }
    case FEMU_JSON_DOUBLE: {
      if (!isfinite(v->u.double_val)) {
      if (w->attributes) return jw_put_bytes(w, "null", 4U) ? FEMU_JSON_OK : FEMU_JSON_ERR_OOM;
        return FEMU_JSON_ERR_NUMBER_RANGE;
      }
      /* As the reference's services write a JSON double (serde_json `to_string`): shortest
       * round-trip digits, `-0.0` included. */
      char tmp[FEMU_JSON_F64_MAX_BYTES];
      size_t n = json_format_f64(v->u.double_val, tmp, w->attributes);
      if (n == 0U) {
        return FEMU_JSON_ERR_OOM;
      }
      return jw_put_bytes(w, tmp, n) ? FEMU_JSON_OK : FEMU_JSON_ERR_OOM;
    }
    case FEMU_JSON_STRING:
      return jw_write_str(w, v->u.str_val);
    case FEMU_JSON_ARRAY: {
      if (!jw_put_byte(w, '[')) return FEMU_JSON_ERR_OOM;
      for (size_t i = 0U; i < v->u.array_val.count; i++) {
        if (i > 0U && !jw_put_byte(w, ',')) return FEMU_JSON_ERR_OOM;
        femu_json_err_t err = jw_write_val_rec(w, &v->u.array_val.items[i], depth + 1U);
        if (err != FEMU_JSON_OK) return err;
      }
      return jw_put_byte(w, ']') ? FEMU_JSON_OK : FEMU_JSON_ERR_OOM;
    }
    case FEMU_JSON_OBJECT: {
      if (!jw_put_byte(w, '{')) return FEMU_JSON_ERR_OOM;
      for (size_t i = 0U; i < v->u.object_val.count; i++) {
        if (i > 0U && !jw_put_byte(w, ',')) return FEMU_JSON_ERR_OOM;
        femu_json_err_t kerr = jw_write_str(w, v->u.object_val.members[i].key);
        if (kerr != FEMU_JSON_OK) return kerr;
        if (!jw_put_byte(w, ':')) return FEMU_JSON_ERR_OOM;
        femu_json_err_t err = jw_write_val_rec(w, v->u.object_val.members[i].value, depth + 1U);
        if (err != FEMU_JSON_OK) return err;
      }
      return jw_put_byte(w, '}') ? FEMU_JSON_OK : FEMU_JSON_ERR_OOM;
    }
    default:
      return FEMU_JSON_ERR_INVALID_INPUT;
  }
}

static femu_json_err_t json_write(const femu_json_val_t *val, femu_arena_t *arena, femu_slice_t *out_json,
                                  bool attributes) {
  if (val == NULL || arena == NULL || out_json == NULL) {
    return FEMU_JSON_ERR_INVALID_INPUT;
  }
  json_writer_t w = {NULL, 0U, 0U, arena, attributes};
  femu_json_err_t err = jw_write_val_rec(&w, val, 0U);
  if (err != FEMU_JSON_OK) {
    return err;
  }
  *out_json = femu_slice_from_bytes(w.buf, w.len);
  return FEMU_JSON_OK;
}

femu_json_err_t femu_json_write(const femu_json_val_t *val, femu_arena_t *arena, femu_slice_t *out_json) {
  return json_write(val, arena, out_json, false);
}

femu_json_err_t femu_json_write_string(femu_slice_t text, femu_arena_t *arena, femu_slice_t *out_json) {
  json_writer_t w = {NULL, 0U, 0U, arena, false};
  femu_json_err_t err = jw_write_str(&w, text);
  if (err == FEMU_JSON_OK) *out_json = femu_slice_from_bytes(w.buf, w.len);
  return err;
}

femu_json_err_t femu_json_write_attributes(const femu_json_val_t *val, femu_arena_t *arena, femu_slice_t *out_json) {
  return json_write(val, arena, out_json, true);
}

#endif /* !C2PULSE */
