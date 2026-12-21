#include "femu_json.h"
#include "femu_serde_json.h"
#include "femu_serde_position.h"
#include "femu_dec2flt.h"

/* --- Scans of the validator, proved against the specs below --- */

_include_pulse(FemuSerdeGrammar,
  module S = FStar.Seq
  let byte (s: S.seq FStar.UInt8.t) (i: nat) : int = if i < S.length s then FStar.UInt8.v (S.index s i) else 256
  let digit (b: int) = b >= 48 && b <= 57
  let hex (c: int) : int = if c >= 48 && c <= 57 then c - 48 else if c >= 97 && c <= 102 then c - 87 else if c >= 65 && c <= 70 then c - 55 else -1
  let hex_at (s: S.seq FStar.UInt8.t) (i: nat) : int = hex (byte s i)
  let hex4_bad (s: S.seq FStar.UInt8.t) (i: nat) = hex_at s i < 0 || hex_at s (i + 1) < 0 || hex_at s (i + 2) < 0 || hex_at s (i + 3) < 0
  let hex4 (s: S.seq FStar.UInt8.t) (i: nat) : int = ((hex_at s i * 16 + hex_at s (i + 1)) * 16 + hex_at s (i + 2)) * 16 + hex_at s (i + 3)
  let rec digits_end (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) : Tot nat (decreases (if i < n then n - i else 0)) =
    if i < n && digit (byte s i) then digits_end s n (i + 1) else i
  (* The end of the fraction digits from `i`, and whether the significand stays zero (1) or not (0). *)
  let rec fraction (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) (zero: nat) : Tot (nat & nat) (decreases (if i < n then n - i else 0)) =
    if i < n && digit (byte s i) then fraction s n (i + 1) (if byte s i = 48 then zero else 0) else (i, zero)
  (* The exponent digits from `i` after the value `e`: 0 and their end, 1 and their end when the exponent passed i32 and
     the number stays in range, or 14 (out of range) and the position after the digit that passed it. *)
  let rec exponent (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) (e: int) (zero: nat) (positive: nat) : Tot (nat & nat) (decreases (if i < n then n - i else 0)) =
    if i < n && digit (byte s i) then
      (let d = byte s i - 48 in
       if e > (2147483647 - d) / 10 then (if zero = 0 && positive = 1 then (14, i + 1) else (1, digits_end s n (i + 1)))
       else exponent s n (i + 1) (e * 10 + d) zero positive)
    else (0, i)
  let peek (i: nat) (n: nat) : nat = if i < n then i + 1 else n
  let after_fraction (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) (zero: nat) : (nat & nat) =
    if i < n && (byte s i = 101 || byte s i = 69) then
      (let e0 = i + 1 in
       let signed = e0 < n && (byte s e0 = 43 || byte s e0 = 45) in
       let positive = if signed && byte s e0 = 45 then 0 else 1 in
       let e1 = if signed then e0 + 1 else e0 in
       if e1 >= n then (5, e1)
       else if not (digit (byte s e1)) then (13, e1 + 1)
       else exponent s n (e1 + 1) (byte s e1 - 48) zero positive)
    else (0, i)
  (* serde_json parse_any_number from `i` (after a minus sign): 0 or 1 as above and the end, or an error code and its
     position (5 EOF while parsing a value, 13 invalid number, 14 out of range). *)
  let number (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) : (nat & nat) =
    if i >= n then (5, i)
    else let c = byte s i in
    if c = 48 && i + 1 < n && digit (byte s (i + 1)) then (13, i + 2)
    else if not (digit c) then (13, i + 1)
    else let i1 = if c = 48 then i + 1 else digits_end s n (i + 1) in
    let z0 = if c = 48 then 1 else 0 in
    if i1 < n && byte s i1 = 46 then
      (let fz = fraction s n (i1 + 1) z0 in
       if fst fz = i1 + 1 then ((if fst fz < n then 13 else 5), peek (fst fz) n)
       else after_fraction s n (fst fz) (snd fz))
    else after_fraction s n i1 z0
  let ident_byte (first: int) (k: nat) : int =
    if first = 110 then (if k = 0 then 117 else 108)
    else if first = 116 then (if k = 0 then 114 else if k = 1 then 117 else 101)
    else (if k = 0 then 97 else if k = 1 then 108 else if k = 2 then 115 else 101)
  let ident_len (first: int) : nat = if first = 102 then 4 else 3
  (* The rest of null, true or false from `i`: 0 and its end, 5 (EOF) and `n`, or 9 (expected ident) and the position
     after the first wrong byte. *)
  let rec ident (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) (first: int) (k: nat) : Tot (nat & nat) (decreases (if k < ident_len first then ident_len first - k else 0)) =
    if k >= ident_len first then (0, i + k)
    else if i + k >= n then (5, n)
    else if byte s (i + k) <> ident_byte first k then (9, i + k + 1)
    else ident s n i first (k + 1)
  let cont (b: int) = b >= 128 && b <= 191
  (* The length of the whole UTF-8 sequence at `i`, or 0. *)
  let width (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) : nat =
    let a = byte s i in
    let b = if i + 1 < n then byte s (i + 1) else 256 in
    if a < 128 then 1
    else if a >= 194 && a <= 223 then (if cont b then 2 else 0)
    else if a >= 224 && a <= 239 then
      (if i + 2 < n && b >= (if a = 224 then 160 else 128) && b <= (if a = 237 then 159 else 191) && cont (byte s (i + 2)) then 3 else 0)
    else if a >= 240 && a <= 244 then
      (if i + 3 < n && b >= (if a = 240 then 144 else 128) && b <= (if a = 244 then 143 else 191) && cont (byte s (i + 2)) && cont (byte s (i + 3)) then 4 else 0)
    else 0
  let rec valid_up_to (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) : Tot nat (decreases (if i < n then n - i else 0)) =
    if i >= n then n else let w = width s n i in if w = 0 then i else valid_up_to s n (i + w)
  let rec newlines (s: S.seq FStar.UInt8.t) (i: nat) : Tot nat (decreases i) =
    if i = 0 then 0 else newlines s (i - 1) + (if byte s (i - 1) = 10 then 1 else 0)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

#define FEMU_SERDE_DIGIT(c) ((c) >= 48 && (c) <= 57)

static int sj_hex(uint8_t ch)
  _ensures((_Bool)_inline_pulse(Int32.v $(return) == FemuSerdeGrammar.hex (UInt8.v $(ch))))
{
  if (ch >= 48U && ch <= 57U) return ch - 48;
  if (ch >= 97U && ch <= 102U) return ch - 87;
  if (ch >= 65U && ch <= 70U) return ch - 55;
  return -1;
}

/* `SliceRead::decode_hex_escape` at `i`: 0 and the value, 1 when fewer than four bytes are left, 2 when one of the four
 * is not a hex digit. */
static uint8_t sj_hex4_value(_array const uint8_t *p, size_t n, size_t i, _out uint32_t *value)
  _requires(i <= n && n <= p._length)
  _ensures(return <= 2)
  _ensures((return == 1) == (n - i < 4))
  _ensures((return == 2) == (n - i >= 4 && (_Bool)_inline_pulse(FemuSerdeGrammar.hex4_bad (reveal val_p) (SizeT.v $(i)))))
  _ensures(return == 0 ==> (_Bool)_inline_pulse(UInt32.v $(*value) == FemuSerdeGrammar.hex4 (reveal val_p) (SizeT.v $(i))))
{
  *value = 0U;
  if (n - i < 4U) return 1U;
  int a = sj_hex(p[i]);
  int b = sj_hex(p[i + 1U]);
  int c = sj_hex(p[i + 2U]);
  int d = sj_hex(p[i + 3U]);
  if (a < 0 || b < 0 || c < 0 || d < 0) return 2U;
  *value = (((uint32_t)a * 16U + (uint32_t)b) * 16U + (uint32_t)c) * 16U + (uint32_t)d;
  return 0U;
}

/* The bytes that follow a backslash without more: `" \ / b f n r t`. */
static bool sj_simple_escape(uint8_t e)
  _ensures(return == (e == 34 || e == 92 || e == 47 || e == 98 || e == 102 || e == 110 || e == 114 || e == 116))
{
  return e == 34U || e == 92U || e == 47U || e == 98U || e == 102U || e == 110U || e == 114U || e == 116U;
}

/* The UTF-8 length of a code unit below U+10000 that is not a surrogate. */
static size_t sj_unit_width(uint32_t v)
  _ensures(return == (v < 128 ? 1 : (v < 2048 ? 2 : 3)))
{
  return v < 128U ? 1U : (v < 2048U ? 2U : 3U);
}

_include_pulse(FemuSerdeEscape,
  module S = FStar.Seq
  module G = FemuSerdeGrammar
  (* The return code, the position after the escape, and the number of bytes appended to the decoded string. *)
  let unicode (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) : (nat & nat & nat) =
    if n < i + 4 then (4, n, 0)
    else if G.hex4_bad s i then (12, i + 4, 0)
    else let v = G.hex4 s i in
    if v >= 56320 && v <= 57343 then (20, i + 4, 0)
    else if v < 55296 || v > 56319 then (0, i + 4, (if v < 128 then 1 else if v < 2048 then 2 else 3))
    else if n = i + 4 then (4, n, 0)
    else if G.byte s (i + 4) <> 92 then (23, i + 5, 0)
    else if n = i + 5 then (4, n, 0)
    else if G.byte s (i + 5) <> 117 then (23, i + 6, 0)
    else if n < i + 10 then (4, n, 0)
    else if G.hex4_bad s (i + 6) then (12, i + 10, 0)
    else let low = G.hex4 s (i + 6) in
    if low < 56320 || low > 57343 then (20, i + 10, 0)
    else (0, i + 10, 4)
  let escape (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) : (nat & nat & nat) =
    if i >= n then (4, n, 0)
    else let c = G.byte s i in
    if c = 117 then unicode s n (i + 1)
    else if c = 34 || c = 92 || c = 47 || c = 98 || c = 102 || c = 110 || c = 114 || c = 116 then (0, i + 1, 1)
    else (12, i + 1, 0)
);

/* Read the four digits following a Unicode escape introducer and any required second escape. A bad digit consumes its entire group, a broken introducer only up to its first wrong byte. */
static uint8_t sj_hex4(_array const uint8_t *p, size_t n, size_t i, _out size_t *end, _out size_t *width)
  _requires(i <= n && n <= p._length)
  _ensures(i <= *end && *end <= n && *width <= *end - i)
  _ensures(return == 0 ==> *width > 0 && *width <= 4)
  _ensures(return != 0 ==> *width == 0)
  _ensures((_Bool)_inline_pulse(FemuSerdeEscape.unicode (reveal val_p) (SizeT.v $(n)) (SizeT.v $(i)) ==
                                (UInt8.v $(return), SizeT.v $(*end), SizeT.v $(*width))))
{
  *width = 0U;
  *end = n;
  uint32_t v = 0U;
  uint8_t status = sj_hex4_value(p, n, i, &v);
  if (status == 1U) return 4U;
  *end = i + 4U;
  if (status == 2U) return 12U;
  if (v >= 0xDC00U && v <= 0xDFFFU) return 20U;
  if (v < 0xD800U || v > 0xDBFFU) {
    *width = sj_unit_width(v);
    return 0U;
  }
  if (n - i == 4U) return 4U;
  *end = i + 5U;
  if (p[i + 4U] != 92U) return 23U;
  if (n - i == 5U) return 4U;
  *end = i + 6U;
  if (p[i + 5U] != 117U) return 23U;
  uint32_t low = 0U;
  uint8_t second = sj_hex4_value(p, n, i + 6U, &low);
  if (second == 1U) {
    *end = n;
    return 4U;
  }
  *end = i + 10U;
  if (second == 2U) return 12U;
  if (low < 0xDC00U || low > 0xDFFFU) return 20U;
  *width = 4U;
  return 0U;
}

/* Read one escape after the backslash, including the byte responsible for the first error. */
static uint8_t sj_escape(_array const uint8_t *p, size_t n, size_t i, _out size_t *end, _out size_t *width)
  _requires(i <= n && n <= p._length)
  _ensures(i <= *end && *end <= n && *width <= *end - i)
  _ensures(return == 0 ==> *width > 0 && *width <= 4)
  _ensures(return != 0 ==> *width == 0)
  _ensures((_Bool)_inline_pulse(FemuSerdeEscape.escape (reveal val_p) (SizeT.v $(n)) (SizeT.v $(i)) ==
                                (UInt8.v $(return), SizeT.v $(*end), SizeT.v $(*width))))
{
  *width = 0U;
  *end = n;
  if (i == n) return 4U;
  uint8_t e = p[i];
  if (e == 117U) return sj_hex4(p, n, i + 1U, end, width);
  *end = i + 1U;
  if (!sj_simple_escape(e)) return 12U;
  *width = 1U;
  return 0U;
}

static uint8_t sj_ident_byte(uint8_t first, size_t k)
  _requires(k < 4)
  _ensures((_Bool)_inline_pulse(UInt8.v $(return) == FemuSerdeGrammar.ident_byte (UInt8.v $(first)) (SizeT.v $(k))))
{
  if (first == 110U) return k == 0U ? 117U : 108U;
  if (first == 116U) return k == 0U ? 114U : (k == 1U ? 117U : 101U);
  return k == 0U ? 97U : (k == 1U ? 108U : (k == 2U ? 115U : 101U));
}

/* The rest of `null`, `true` or `false` after its first byte (FemuSerdeGrammar.ident). */
static uint8_t sj_ident_rest(_array const uint8_t *p, size_t n, size_t i, uint8_t first, _out size_t *end)
  _requires(i <= n && n <= p._length)
  _ensures(*end <= n)
  _ensures((_Bool)_inline_pulse(FemuSerdeGrammar.ident (reveal val_p) (SizeT.v $(n)) (SizeT.v $(i)) (UInt8.v $(first)) 0 ==
                                (UInt8.v $(return), SizeT.v $(*end))))
{
  size_t want = first == 102U ? 4U : 3U;
  size_t k = 0U;
  *end = n;
  while (k < want)
    _invariant(k <= want && want == (first == 102 ? 4 : 3) && i <= n && n <= p._length && i + k <= n)
    _invariant((_Bool)_inline_pulse(FemuSerdeGrammar.ident (reveal val_p) (SizeT.v $(n)) (SizeT.v $(i)) (UInt8.v $(first)) 0 ==
                                    FemuSerdeGrammar.ident (reveal val_p) (SizeT.v $(n)) (SizeT.v $(i)) (UInt8.v $(first)) (SizeT.v $(k))))
    _decreases(want - k)
  {
    if (n - i <= k) {
      *end = n;
      return 5U;
    }
    if (p[i + k] != sj_ident_byte(first, k)) {
      *end = i + k + 1U;
      return 9U;
    }
    k = k + 1U;
  }
  *end = i + want;
  return 0U;
}

/* The whitespace from `i`: space, tab, LF and CR. */
static size_t sj_ws_end(_array const uint8_t *p, size_t n, size_t i)
  _requires(i <= n && n <= p._length)
  _ensures(i <= return && return <= n)
  _ensures(return < n ==> !FEMU_JSON_IS_WS(p[return]))
  _ensures(_forall(size_t j, (i <= j && j < return) ==> FEMU_JSON_IS_WS(p[j])))
{
  size_t k = i;
  while (k < n && FEMU_JSON_IS_WS(p[k]))
    _invariant(i <= k && k <= n && n <= p._length)
    _invariant(_forall(size_t j, (i <= j && j < k) ==> FEMU_JSON_IS_WS(p[j])))
    _decreases(n - k)
  {
    k = k + 1U;
  }
  return k;
}

/* The digits from `i`. */
static size_t sj_digits_end(_array const uint8_t *p, size_t n, size_t i)
  _requires(i <= n && n <= p._length)
  _ensures(i <= return && return <= n)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == FemuSerdeGrammar.digits_end (reveal val_p) (SizeT.v $(n)) (SizeT.v $(i))))
{
  size_t k = i;
  while (k < n && FEMU_SERDE_DIGIT(p[k]))
    _invariant(i <= k && k <= n && n <= p._length)
    _invariant((_Bool)_inline_pulse(FemuSerdeGrammar.digits_end (reveal val_p) (SizeT.v $(n)) (SizeT.v $(i)) ==
                                    FemuSerdeGrammar.digits_end (reveal val_p) (SizeT.v $(n)) (SizeT.v $(k))))
    _decreases(n - k)
  {
    k = k + 1U;
  }
  return k;
}

/* The fraction digits from `i` (FemuSerdeGrammar.fraction): their end, and in `*zero` whether the significand stays 0. */
static size_t sj_fraction(_array const uint8_t *p, size_t n, size_t i, _out bool *zero, bool zero_before)
  _requires(i <= n && n <= p._length)
  _ensures(i <= return && return <= n)
  _ensures((_Bool)_inline_pulse(FemuSerdeGrammar.fraction (reveal val_p) (SizeT.v $(n)) (SizeT.v $(i)) (if $(zero_before) then 1 else 0) ==
                                (SizeT.v $(return), (if $(*zero) then 1 else 0))))
{
  size_t k = i;
  bool z = zero_before;
  while (k < n && FEMU_SERDE_DIGIT(p[k]))
    _invariant(i <= k && k <= n && n <= p._length)
    _invariant((_Bool)_inline_pulse(FemuSerdeGrammar.fraction (reveal val_p) (SizeT.v $(n)) (SizeT.v $(i)) (if $(zero_before) then 1 else 0) ==
                                    FemuSerdeGrammar.fraction (reveal val_p) (SizeT.v $(n)) (SizeT.v $(k)) (if $(z) then 1 else 0)))
    _decreases(n - k)
  {
    if (p[k] != 48U) z = false;
    k = k + 1U;
  }
  *zero = z;
  return k;
}

/* The exponent digits from `i` after the value `e` (FemuSerdeGrammar.exponent). */
static uint8_t sj_exponent_digits(_array const uint8_t *p, size_t n, size_t i, int32_t e, bool zero, bool positive, _out size_t *end)
  _requires(i <= n && n <= p._length && e >= 0)
  _ensures(*end <= n)
  _ensures((_Bool)_inline_pulse(FemuSerdeGrammar.exponent (reveal val_p) (SizeT.v $(n)) (SizeT.v $(i)) (Int32.v $(e)) (if $(zero) then 1 else 0) (if $(positive) then 1 else 0) ==
                                (UInt8.v $(return), SizeT.v $(*end))))
{
  size_t k = i;
  int32_t acc = e;
  *end = n;
  while (k < n && FEMU_SERDE_DIGIT(p[k]))
    _invariant(i <= k && k <= n && n <= p._length && acc >= 0)
    _invariant((_Bool)_inline_pulse(FemuSerdeGrammar.exponent (reveal val_p) (SizeT.v $(n)) (SizeT.v $(i)) (Int32.v $(e)) (if $(zero) then 1 else 0) (if $(positive) then 1 else 0) ==
                                    FemuSerdeGrammar.exponent (reveal val_p) (SizeT.v $(n)) (SizeT.v $(k)) (Int32.v $(acc)) (if $(zero) then 1 else 0) (if $(positive) then 1 else 0)))
    _decreases(n - k)
  {
    int32_t digit = (int32_t)p[k] - 48;
    if (acc > (2147483647 - digit) / 10) {
      if (!zero && positive) {
        *end = k + 1U;
        return 14U;
      }
      *end = sj_digits_end(p, n, k + 1U);
      return 1U;
    }
    acc = acc * 10 + digit;
    k = k + 1U;
  }
  *end = k;
  return 0U;
}

/* What follows the significand at `i` (FemuSerdeGrammar.after_fraction). */
static uint8_t sj_after_fraction(_array const uint8_t *p, size_t n, size_t i, bool zero, _out size_t *end)
  _requires(i <= n && n <= p._length)
  _ensures(*end <= n)
  _ensures((_Bool)_inline_pulse(FemuSerdeGrammar.after_fraction (reveal val_p) (SizeT.v $(n)) (SizeT.v $(i)) (if $(zero) then 1 else 0) ==
                                (UInt8.v $(return), SizeT.v $(*end))))
{
  *end = i;
  if (i >= n || (p[i] != 101U && p[i] != 69U)) return 0U;
  size_t e1 = i + 1U;
  bool positive = true;
  if (e1 < n && (p[e1] == 43U || p[e1] == 45U)) {
    positive = p[e1] == 43U;
    e1 = e1 + 1U;
  }
  if (e1 >= n) {
    *end = e1;
    return 5U;
  }
  if (!FEMU_SERDE_DIGIT(p[e1])) {
    *end = e1 + 1U;
    return 13U;
  }
  return sj_exponent_digits(p, n, e1 + 1U, (int32_t)p[e1] - 48, zero, positive, end);
}

/* serde_json `parse_any_number` from `i`, after a minus sign (FemuSerdeGrammar.number): 0 when the text up to `*end`
 * still needs the f64 range check, 1 when it is in range, or the error code at the position `*end`. */
static uint8_t sj_number_scan(_array const uint8_t *p, size_t n, size_t i, _out size_t *end)
  _requires(i <= n && n <= p._length)
  _ensures(*end <= n)
  _ensures((_Bool)_inline_pulse(FemuSerdeGrammar.number (reveal val_p) (SizeT.v $(n)) (SizeT.v $(i)) == (UInt8.v $(return), SizeT.v $(*end))))
{
  *end = i;
  if (i >= n) return 5U;
  uint8_t c = p[i];
  if (c == 48U && n - i > 1U && FEMU_SERDE_DIGIT(p[i + 1U])) {
    *end = i + 2U;
    return 13U;
  }
  if (!FEMU_SERDE_DIGIT(c)) {
    *end = i + 1U;
    return 13U;
  }
  size_t i1 = c == 48U ? i + 1U : sj_digits_end(p, n, i + 1U);
  if (i1 < n && p[i1] == 46U) {
    bool zero = false;
    size_t f = sj_fraction(p, n, i1 + 1U, &zero, c == 48U);
    if (f == i1 + 1U) {
      *end = f < n ? f + 1U : n;
      return f < n ? 13U : 5U;
    }
    return sj_after_fraction(p, n, f, zero, end);
  }
  return sj_after_fraction(p, n, i1, c == 48U, end);
}

/* `str::from_utf8(..).valid_up_to()` (FemuSerdeGrammar.valid_up_to): the length of the longest prefix that is whole,
 * valid UTF-8 (no overlong forms, no surrogates, nothing above U+10FFFF). */
static size_t sj_utf8_width(_array const uint8_t *p, size_t n, size_t i)
  _requires(i < n && n <= p._length)
  _ensures(return <= n - i)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == FemuSerdeGrammar.width (reveal val_p) (SizeT.v $(n)) (SizeT.v $(i))))
{
  uint8_t a = p[i];
  if (a < 128U) return 1U;
  if (n - i < 2U) return 0U;
  uint8_t b = p[i + 1U];
  if (a >= 194U && a <= 223U) return (b >= 128U && b <= 191U) ? 2U : 0U;
  if (a >= 224U && a <= 239U) {
    uint8_t lo = a == 224U ? 160U : 128U;
    uint8_t hi = a == 237U ? 159U : 191U;
    if (n - i < 3U || b < lo || b > hi || p[i + 2U] < 128U || p[i + 2U] > 191U) return 0U;
    return 3U;
  }
  if (a >= 240U && a <= 244U) {
    uint8_t lo = a == 240U ? 144U : 128U;
    uint8_t hi = a == 244U ? 143U : 191U;
    if (n - i < 4U || b < lo || b > hi || p[i + 2U] < 128U || p[i + 2U] > 191U || p[i + 3U] < 128U || p[i + 3U] > 191U) return 0U;
    return 4U;
  }
  return 0U;
}

static size_t sj_utf8_valid_up_to(_array const uint8_t *p, size_t n)
  _requires(n <= p._length)
  _ensures(return <= n)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == FemuSerdeGrammar.valid_up_to (reveal val_p) (SizeT.v $(n)) 0))
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= p._length)
    _invariant((_Bool)_inline_pulse(FemuSerdeGrammar.valid_up_to (reveal val_p) (SizeT.v $(n)) 0 ==
                                    FemuSerdeGrammar.valid_up_to (reveal val_p) (SizeT.v $(n)) (SizeT.v $(i))))
    _decreases(n - i)
  {
    size_t w = sj_utf8_width(p, n, i);
    if (w == 0U) return i;
    i = i + w;
  }
  return n;
}

/* `position_of_index`: the newlines before the byte at `at`, and where its line starts. */
static size_t sj_newlines_before(_array const uint8_t *p, size_t at, _out size_t *line_start)
  _requires(at <= p._length)
  _ensures(return <= at && *line_start <= at)
  _ensures(*line_start > 0 ==> p[*line_start - 1] == 10)
  _ensures(_forall(size_t j, (*line_start <= j && j < at) ==> p[j] != 10))
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == FemuSerdeGrammar.newlines (reveal val_p) (SizeT.v $(at))))
{
  size_t count = 0U;
  size_t start = 0U;
  size_t k = 0U;
  *line_start = 0U;
  while (k < at)
    _invariant(k <= at && at <= p._length && start <= k && count <= k)
    _invariant(start > 0 ==> p[start - 1] == 10)
    _invariant(_forall(size_t j, (start <= j && j < k) ==> p[j] != 10))
    _invariant((_Bool)_inline_pulse(SizeT.v $(count) == FemuSerdeGrammar.newlines (reveal val_p) (SizeT.v $(k))))
    _decreases(at - k)
  {
    if (p[k] == 10U) {
      count = count + 1U;
      start = k + 1U;
    }
    k = k + 1U;
  }
  *line_start = start;
  return count;
}

/* The start of the line that holds the position `at` (after the last newline before it). */
static size_t sj_line_begin(_array const uint8_t *p, size_t at)
  _requires(at <= p._length)
  _ensures(return <= at)
  _ensures(return > 0 ==> p[return - 1] == 10)
  _ensures(_forall(size_t j, (return <= j && j < at) ==> p[j] != 10))
{
  size_t k = at;
  while (k > 0U && p[k - 1U] != 10U)
    _invariant(k <= at && at <= p._length)
    _invariant(_forall(size_t j, (k <= j && j < at) ==> p[j] != 10))
    _decreases(k)
  {
    k = k - 1U;
  }
  return k;
}

/* The step of a list (array, or object when `keyed`) at the byte `peek` after white space: 0 the list closes (`close`),
 * 1 the first entry starts, 2 a comma before the next entry, 3 neither a comma nor the close, 4 the first entry of an
 * object is not a string key. */
static inline uint8_t sj_list_step(bool first, uint8_t peek, uint8_t close, bool keyed)
  _ensures(return <= 4)
  _ensures(peek == close ==> return == 0)
  _ensures((peek != close && first) ==> return == ((keyed && peek != 34) ? 4 : 1))
  _ensures((peek != close && !first) ==> return == (peek == 44 ? 2 : 3))
{
  if (peek == close) return 0U;
  if (first) {
    if (keyed && peek != 34U) return 4U;
    return 1U;
  }
  if (peek == 44U) return 2U;
  return 3U;
}

/* What follows a comma in a list: 0 an entry, 1 the close (a trailing comma), 2 a non-string key in an object. */
static inline uint8_t sj_after_comma(uint8_t c, uint8_t close, bool keyed)
  _ensures(return == (c == close ? 1 : ((keyed && c != 34) ? 2 : 0)))
{
  if (c == close) return 1U;
  if (keyed && c != 34U) return 2U;
  return 0U;
}

/* Whether an array or object may open at this depth: one level must stay for its members. */
static inline bool sj_nest_room(uint32_t depth)
  _ensures(return == (depth > 1U))
{
  return depth > 1U;
}

#ifndef C2PULSE
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
  const uint8_t *p;
  size_t n;
  size_t i;
  femu_serde_code_t code; /* the first error */
  size_t at;       /* its byte position */
} sj_t;

/* `error`: the position is what was consumed. */
static bool sj_error(sj_t *s, femu_serde_code_t code) {
  s->code = code;
  s->at = s->i;
  return false;
}

/* `peek_error`: the position includes the byte peeked at, if there is one. */
static bool sj_peek_error(sj_t *s, femu_serde_code_t code) {
  s->code = code;
  s->at = femu_serde_peek_position(s->i, s->n);
  return false;
}

static void sj_ws(sj_t *s) { s->i = sj_ws_end(s->p, s->n, s->i); }

_Static_assert(FEMU_SERDE_EOF_WHILE_PARSING_VALUE == 5 && FEMU_SERDE_EXPECTED_SOME_IDENT == 9 && FEMU_SERDE_INVALID_NUMBER == 13 &&
               FEMU_SERDE_NUMBER_OUT_OF_RANGE == 14, "the codes that the proved scans return");

static bool sj_value(sj_t *s, uint32_t depth);

static bool sj_ident(sj_t *s, uint8_t first) {
  size_t end = s->n;
  uint8_t status = sj_ident_rest(s->p, s->n, s->i, first, &end);
  s->i = end;
  return status == 0U || sj_error(s, (femu_serde_code_t)status);
}

/* Whether the number text overflows an f64 (serde_json's NumberOutOfRange). */
static bool sj_out_of_range(const uint8_t *text, size_t len) {
  double v = 0.0;
  return femu_parse_f64(text, len, &v) && isinf(v);
}

/* `parse_any_number` from its first byte (after a `-`). */
static bool sj_number(sj_t *s, size_t start) {
  size_t end = s->i;
  uint8_t status = sj_number_scan(s->p, s->n, s->i, &end);
  s->i = end;
  if (status == 1U) return true;
  if (status != 0U) return sj_error(s, (femu_serde_code_t)status);
  if (sj_out_of_range(s->p + start, s->i - start)) return sj_error(s, FEMU_SERDE_NUMBER_OUT_OF_RANGE);
  return true;
}

_Static_assert(FEMU_SERDE_EOF_WHILE_PARSING_STRING == 4 && FEMU_SERDE_INVALID_ESCAPE == 12 &&
               FEMU_SERDE_LONE_LEADING_SURROGATE_IN_HEX_ESCAPE == 20 && FEMU_SERDE_UNEXPECTED_END_OF_HEX_ESCAPE == 23,
               "the error codes returned by sj_escape");

/* `parse_str` after the opening quote. serde_json copies the raw runs and the decoded escapes into one buffer and checks
 * it as UTF-8 when the string closes; the error points at the first invalid byte by stepping back from the closing
 * quote by the buffer's length after that byte (`as_str`, approximate when escapes follow it). */
static bool sj_string(sj_t *s) {
  size_t run = s->i;     /* the raw run since the last escape */
  size_t decoded = 0U;   /* bytes in serde_json's buffer before `run` */
  size_t bad = SIZE_MAX; /* the buffer offset of the first invalid byte */
  for (;;) {
    if (s->i >= s->n) return sj_error(s, FEMU_SERDE_EOF_WHILE_PARSING_STRING);
    uint8_t ch = s->p[s->i];
    if (ch == '"' || ch == '\\') {
      size_t len = s->i - run;
      if (bad == SIZE_MAX) {
        size_t ok = sj_utf8_valid_up_to(s->p + run, len);
        if (ok < len) bad = decoded + ok;
      }
      decoded += len;
    }
    if (ch == '"') {
      s->i++;
      if (bad == SIZE_MAX) return true;
      sj_error(s, FEMU_SERDE_INVALID_UNICODE_CODE_POINT);
      size_t tail = decoded - bad;
      size_t line_start = sj_line_begin(s->p, s->at);
      s->at = s->at - line_start > tail ? s->at - tail : line_start; /* `column.saturating_sub` */
      return false;
    }
    if (ch == '\\') {
      size_t width;
      uint8_t status = sj_escape(s->p, s->n, s->i + 1U, &s->i, &width);
      if (status != 0U) return sj_error(s, (femu_serde_code_t)status);
      decoded += width;
      run = s->i;
      continue;
    }
    s->i++;
    if (ch < 0x20U) return sj_error(s, FEMU_SERDE_CONTROL_CHARACTER_WHILE_PARSING_STRING);
  }
}

/* `visit_seq` with `has_next_element`. */
static bool sj_array(sj_t *s, uint32_t depth) {
  bool first = true;
  for (;;) {
    sj_ws(s);
    if (s->i >= s->n) return sj_peek_error(s, FEMU_SERDE_EOF_WHILE_PARSING_LIST);
    uint8_t step = sj_list_step(first, s->p[s->i], (uint8_t)']', false);
    if (step == 0U) {
      s->i++;
      return true;
    }
    if (step == 3U) return sj_peek_error(s, FEMU_SERDE_EXPECTED_LIST_COMMA_OR_END);
    first = false;
    if (step == 2U) {
      s->i++;
      sj_ws(s);
      if (s->i >= s->n) return sj_peek_error(s, FEMU_SERDE_EOF_WHILE_PARSING_VALUE);
      if (sj_after_comma(s->p[s->i], (uint8_t)']', false) != 0U) return sj_peek_error(s, FEMU_SERDE_TRAILING_COMMA);
    }
    if (!sj_value(s, depth)) return false;
  }
}

/* `visit_map` with `has_next_key` and `parse_object_colon`. */
static bool sj_object(sj_t *s, uint32_t depth) {
  bool first = true;
  for (;;) {
    sj_ws(s);
    if (s->i >= s->n) return sj_peek_error(s, FEMU_SERDE_EOF_WHILE_PARSING_OBJECT);
    uint8_t step = sj_list_step(first, s->p[s->i], (uint8_t)'}', true);
    if (step == 0U) {
      s->i++;
      return true;
    }
    if (step == 4U) return sj_peek_error(s, FEMU_SERDE_KEY_MUST_BE_A_STRING);
    if (step == 3U) return sj_peek_error(s, FEMU_SERDE_EXPECTED_OBJECT_COMMA_OR_END);
    first = false;
    if (step == 2U) {
      s->i++;
      sj_ws(s);
      if (s->i >= s->n) return sj_peek_error(s, FEMU_SERDE_EOF_WHILE_PARSING_VALUE);
      uint8_t next = sj_after_comma(s->p[s->i], (uint8_t)'}', true);
      if (next == 1U) return sj_peek_error(s, FEMU_SERDE_TRAILING_COMMA);
      if (next == 2U) return sj_peek_error(s, FEMU_SERDE_KEY_MUST_BE_A_STRING);
    }
    s->i++;
    if (!sj_string(s)) return false;
    sj_ws(s);
    if (s->i >= s->n) return sj_peek_error(s, FEMU_SERDE_EOF_WHILE_PARSING_OBJECT);
    if (s->p[s->i] != ':') return sj_peek_error(s, FEMU_SERDE_EXPECTED_COLON);
    s->i++;
    if (!sj_value(s, depth)) return false;
  }
}

/* `deserialize_any`; `depth` is serde_json's `remaining_depth`. */
static bool sj_value(sj_t *s, uint32_t depth) {
  sj_ws(s);
  if (s->i >= s->n) return sj_peek_error(s, FEMU_SERDE_EOF_WHILE_PARSING_VALUE);
  size_t start = s->i;
  uint8_t c = s->p[s->i];
  switch (c) {
    case 'n': s->i++; return sj_ident(s, c);
    case 't': s->i++; return sj_ident(s, c);
    case 'f': s->i++; return sj_ident(s, c);
    case '-': s->i++; return sj_number(s, start);
    case '"': s->i++; return sj_string(s);
    case '[':
    case '{':
      if (!sj_nest_room(depth)) return sj_peek_error(s, FEMU_SERDE_RECURSION_LIMIT_EXCEEDED);
      s->i++;
      return c == '[' ? sj_array(s, depth - 1U) : sj_object(s, depth - 1U);
    default:
      if (c >= '0' && c <= '9') return sj_number(s, start);
      return sj_peek_error(s, FEMU_SERDE_EXPECTED_SOME_VALUE);
  }
}

bool femu_serde_json_validate(femu_slice_t text, femu_serde_diag_t *out) {
  sj_t s = {text.ptr, text.len, 0U, FEMU_SERDE_MESSAGE, 0U};
  bool ok = sj_value(&s, FEMU_SERDE_MAX_DEPTH + 1U);
  if (ok) {
    sj_ws(&s);
    if (s.i < s.n) ok = sj_peek_error(&s, FEMU_SERDE_TRAILING_CHARACTERS);
  }
  if (ok) return true;
  /* `position_of_index`: lines count the newlines before the position; the column is the bytes since the last one. */
  size_t line_start = 0U;
  size_t line = sj_newlines_before(text.ptr, s.at, &line_start) + 1U;
  femu_serde_category_t category = FEMU_SERDE_SYNTAX;
  switch (s.code) {
    case FEMU_SERDE_EOF_WHILE_PARSING_LIST:
    case FEMU_SERDE_EOF_WHILE_PARSING_OBJECT:
    case FEMU_SERDE_EOF_WHILE_PARSING_STRING:
    case FEMU_SERDE_EOF_WHILE_PARSING_VALUE:
      category = FEMU_SERDE_EOF;
      break;
    default: break;
  }
  *out = (femu_serde_diag_t){s.code, category, line, s.at - line_start, s.at, NULL};
  return false;
}

void femu_json_render_serde(const femu_serde_diag_t *d, char *buf, size_t cap) {
  const char *msg;
  switch (d->code) {
    case FEMU_SERDE_MESSAGE:
    case FEMU_SERDE_IO_ERROR:
      msg = d->detail;
      break;
    case FEMU_SERDE_EOF_WHILE_PARSING_LIST: msg = "EOF while parsing a list"; break;
    case FEMU_SERDE_EOF_WHILE_PARSING_OBJECT: msg = "EOF while parsing an object"; break;
    case FEMU_SERDE_EOF_WHILE_PARSING_STRING: msg = "EOF while parsing a string"; break;
    case FEMU_SERDE_EOF_WHILE_PARSING_VALUE: msg = "EOF while parsing a value"; break;
    case FEMU_SERDE_EXPECTED_COLON: msg = "expected `:`"; break;
    case FEMU_SERDE_EXPECTED_LIST_COMMA_OR_END: msg = "expected `,` or `]`"; break;
    case FEMU_SERDE_EXPECTED_OBJECT_COMMA_OR_END: msg = "expected `,` or `}`"; break;
    case FEMU_SERDE_EXPECTED_SOME_IDENT: msg = "expected ident"; break;
    case FEMU_SERDE_EXPECTED_SOME_VALUE: msg = "expected value"; break;
    case FEMU_SERDE_EXPECTED_DOUBLE_QUOTE: msg = "expected `\"`"; break;
    case FEMU_SERDE_INVALID_ESCAPE: msg = "invalid escape"; break;
    case FEMU_SERDE_INVALID_NUMBER: msg = "invalid number"; break;
    case FEMU_SERDE_NUMBER_OUT_OF_RANGE: msg = "number out of range"; break;
    case FEMU_SERDE_INVALID_UNICODE_CODE_POINT: msg = "invalid unicode code point"; break;
    case FEMU_SERDE_CONTROL_CHARACTER_WHILE_PARSING_STRING: msg = "control character (\\u0000-\\u001F) found while parsing a string"; break;
    case FEMU_SERDE_KEY_MUST_BE_A_STRING: msg = "key must be a string"; break;
    case FEMU_SERDE_EXPECTED_NUMERIC_KEY: msg = "invalid value: expected key to be a number in quotes"; break;
    case FEMU_SERDE_FLOAT_KEY_MUST_BE_FINITE: msg = "float key must be finite (got NaN or +/-inf)"; break;
    case FEMU_SERDE_LONE_LEADING_SURROGATE_IN_HEX_ESCAPE: msg = "lone leading surrogate in hex escape"; break;
    case FEMU_SERDE_TRAILING_COMMA: msg = "trailing comma"; break;
    case FEMU_SERDE_TRAILING_CHARACTERS: msg = "trailing characters"; break;
    case FEMU_SERDE_UNEXPECTED_END_OF_HEX_ESCAPE: msg = "unexpected end of hex escape"; break;
    case FEMU_SERDE_RECURSION_LIMIT_EXCEEDED: msg = "recursion limit exceeded"; break;
    case FEMU_SERDE_NESTED_RAW_VALUE: msg = "unsupported nesting of RawValue"; break;
    case FEMU_SERDE_RAW_VALUE_WHITESPACE: msg = "RawValue has leading or trailing whitespace"; break;
    default: msg = ""; break;
  }
  if (d->line == 0U) {
    (void)snprintf(buf, cap, "%s", msg);
  } else {
    (void)snprintf(buf, cap, "%s at line %zu column %zu", msg, d->line, d->column);
  }
}

bool femu_serde_json_check(femu_slice_t text, char message[FEMU_SERDE_MESSAGE_SIZE]) {
  femu_serde_diag_t diag;
  if (femu_serde_json_validate(text, &diag)) return true;
  femu_json_render_serde(&diag, message, FEMU_SERDE_MESSAGE_SIZE);
  return false;
}
#endif /* !C2PULSE */
