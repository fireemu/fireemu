#include "femu_re2.h"
#include "femu_re2_unicode.h"

void femu_re2_bitset256_invert(_array uint64_t *words)
  _requires(words._length == 4)
  _ensures(_forall(uint32_t i, i < 4 ==> words[i] == ~_old(words[i])))
{
  uint32_t i = 0U;
  while (i < 4U)
    _invariant(i <= 4U && words._length == 4)
    _invariant(_forall(uint32_t j, j < i ==> words[j] == ~_old(words[j])))
    _invariant(_forall(uint32_t j, (i <= j && j < 4) ==> words[j] == _old(words[j])))
  {
    words[i] = ~words[i];
    i = i + 1U;
  }
}

static bool is_ascii_punct_cp(uint32_t cp)
  _ensures(return == ((cp >= 33 && cp <= 47) || (cp >= 58 && cp <= 64) ||
                      (cp >= 91 && cp <= 96) || (cp >= 123 && cp <= 126)))
{
  return (cp >= 0x21U && cp <= 0x2FU) ||
         (cp >= 0x3AU && cp <= 0x40U) ||
         (cp >= 0x5BU && cp <= 0x60U) ||
         (cp >= 0x7BU && cp <= 0x7EU);
}

static bool re2_is_pair(uint32_t elem)
  _ensures(return == (elem >= 65536 && elem <= 1114111))
{
  return elem > 0xFFFFU && elem <= 0x10FFFFU;
}

static bool uni_in(_array const femu_re2_uni_range_t *table, uint32_t count, uint32_t cp)
  _requires(table._length == count)
  _requires(_forall(uint32_t i, i < count ==> table[i].lo <= table[i].hi))
  _requires(_forall(uint32_t i, _forall(uint32_t j, (i < j && j < count) ==> table[i].hi < table[j].lo)))
  _ensures(!return == _forall(uint32_t i, i < count ==> (cp < table[i].lo || cp > table[i].hi)))
{
  uint32_t lo = 0U;
  uint32_t hi = count;
  while (lo < hi)
    _invariant(lo <= hi && hi <= count)
    _invariant(_forall(uint32_t i, i < lo ==> table[i].hi < cp))
    _invariant(_forall(uint32_t i, (hi <= i && i < count) ==> cp < table[i].lo))
  {
    uint32_t mid = lo + (hi - lo) / 2U;
    _assert(lo <= mid && mid < hi);
    if (cp < table[mid].lo) {
      _assert(_forall(uint32_t i, (mid <= i && i < count) ==> cp < table[i].lo));
      hi = mid;
    } else if (cp > table[mid].hi) {
      _assert(_forall(uint32_t i, i <= mid ==> table[i].hi < cp));
      lo = mid + 1U;
    } else return true;
  }
  return false;
}

typedef struct {
  uint32_t cp;
  uint32_t next;
} re2_fold_t;

static uint32_t uni_fold_next(_array const re2_fold_t *table, uint32_t count, uint32_t cp)
  _requires(table._length == count)
  _requires(_forall(uint32_t i, _forall(uint32_t j, (i < j && j < count) ==> table[i].cp < table[j].cp)))
  _ensures(_forall(uint32_t i, (i < count && table[i].cp == cp) ==> return == table[i].next))
  _ensures(_forall(uint32_t i, i < count ==> table[i].cp != cp) ==> return == cp)
{
  uint32_t lo = 0U;
  uint32_t hi = count;
  while (lo < hi)
    _invariant(lo <= hi && hi <= count)
    _invariant(_forall(uint32_t i, i < lo ==> table[i].cp < cp))
    _invariant(_forall(uint32_t i, (hi <= i && i < count) ==> cp < table[i].cp))
  {
    uint32_t mid = lo + (hi - lo) / 2U;
    _assert(lo <= mid && mid < hi);
    if (cp < table[mid].cp) {
      _assert(_forall(uint32_t i, (mid <= i && i < count) ==> cp < table[i].cp));
      hi = mid;
    } else if (cp > table[mid].cp) {
      _assert(_forall(uint32_t i, i <= mid ==> table[i].cp < cp));
      lo = mid + 1U;
    } else return table[mid].next;
  }
  return cp;
}

typedef enum {
  RE2_POSIX_ALNUM = 0,
  RE2_POSIX_ALPHA,
  RE2_POSIX_ASCII,
  RE2_POSIX_BLANK,
  RE2_POSIX_CNTRL,
  RE2_POSIX_DIGIT,
  RE2_POSIX_GRAPH,
  RE2_POSIX_LOWER,
  RE2_POSIX_PRINT,
  RE2_POSIX_PUNCT,
  RE2_POSIX_SPACE,
  RE2_POSIX_UPPER,
  RE2_POSIX_WORD,
  RE2_POSIX_XDIGIT
} re2_posix_kind_t;

#ifndef FEMU_UTF8_IS2
#define FEMU_UTF8_CONT(b) ((b) >= 128 && (b) <= 191)
/* The well-formed sequences of two, three and four bytes (RFC 3629, section 4). */
#define FEMU_UTF8_IS2(a, b) ((a) >= 194 && (a) <= 223 && FEMU_UTF8_CONT(b))
#define FEMU_UTF8_IS3(a, b, c) \
  ((a) >= 224 && (a) <= 239 && FEMU_UTF8_CONT(b) && FEMU_UTF8_CONT(c) && ((a) != 224 || (b) >= 160) && ((a) != 237 || (b) <= 159))
#define FEMU_UTF8_IS4(a, b, c, d) \
  ((a) >= 240 && (a) <= 244 && FEMU_UTF8_CONT(b) && FEMU_UTF8_CONT(c) && FEMU_UTF8_CONT(d) && ((a) != 240 || (b) >= 144) && \
   ((a) != 244 || (b) <= 143))
#endif

static uint32_t decode_utf8_cp(_array const uint8_t *p, size_t w)
  _requires(w >= 1 && w <= 4 && w <= p._length)
  _requires(w == 1 ==> p[0] < 128)
  _requires(w == 2 ==> FEMU_UTF8_IS2(p[0], p[1]))
  _requires(w == 3 ==> FEMU_UTF8_IS3(p[0], p[1], p[2]))
  _requires(w == 4 ==> FEMU_UTF8_IS4(p[0], p[1], p[2], p[3]))
  _ensures(w == 1 ==> return == p[0])
  _ensures(w == 2 ==> return == (p[0] - 192) * 64 + (p[1] - 128))
  _ensures(w == 3 ==> return == (p[0] - 224) * 4096 + (p[1] - 128) * 64 + (p[2] - 128))
  _ensures(w == 4 ==> return == (p[0] - 240) * 262144 + (p[1] - 128) * 4096 + (p[2] - 128) * 64 + (p[3] - 128))
{
  if (w == 1U) return p[0];
  if (w == 2U) return ((uint32_t)p[0] - 192U) * 64U + ((uint32_t)p[1] - 128U);
  if (w == 3U) return ((uint32_t)p[0] - 224U) * 4096U + ((uint32_t)p[1] - 128U) * 64U + ((uint32_t)p[2] - 128U);
  return ((uint32_t)p[0] - 240U) * 262144U + ((uint32_t)p[1] - 128U) * 4096U + ((uint32_t)p[2] - 128U) * 64U + ((uint32_t)p[3] - 128U);
}

static size_t encode_utf8_cp(uint32_t cp, _array uint8_t *out)
  _requires(out._length >= 4 && cp <= 1114111 && (cp < 55296 || cp > 57343))
  _ensures(return == (cp < 128 ? 1 : (cp < 2048 ? 2 : (cp < 65536 ? 3 : 4))))
  _ensures(return == 1 ==> out[0] == cp)
  _ensures(return == 2 ==> (out[0] == (192 + (cp / 64)) && out[1] == (128 + (cp % 64))))
  _ensures(return == 3 ==> (out[0] == (224 + (cp / 4096)) && out[1] == (128 + ((cp / 64) % 64)) && out[2] == (128 + (cp % 64))))
  _ensures(return == 4 ==> (out[0] == (240 + (cp / 262144)) && out[1] == (128 + ((cp / 4096) % 64)) && out[2] == (128 + ((cp / 64) % 64)) && out[3] == (128 + (cp % 64))))
{
  if (cp <= 0x7FU) {
    out[0] = (uint8_t)cp;
    return 1U;
  }
  if (cp <= 0x7FFU) {
    out[0] = (uint8_t)(0xC0U + (cp / 64U));
    out[1] = (uint8_t)(0x80U + (cp % 64U));
    return 2U;
  }
  if (cp <= 0xFFFFU) {
    out[0] = (uint8_t)(0xE0U + (cp / 4096U));
    out[1] = (uint8_t)(0x80U + ((cp / 64U) % 64U));
    out[2] = (uint8_t)(0x80U + (cp % 64U));
    return 3U;
  }
  out[0] = (uint8_t)(0xF0U + (cp / 262144U));
  out[1] = (uint8_t)(0x80U + ((cp / 4096U) % 64U));
  out[2] = (uint8_t)(0x80U + ((cp / 64U) % 64U));
  out[3] = (uint8_t)(0x80U + (cp % 64U));
  return 4U;
}

static bool posix_contains_ascii(uint32_t k, uint32_t cp)
  _ensures(k == 0 ==> return == (((cp >= 65 && cp <= 90) || (cp >= 97 && cp <= 122)) || (cp >= 48 && cp <= 57)))
  _ensures(k == 1 ==> return == (((cp >= 65 && cp <= 90) || (cp >= 97 && cp <= 122))))
  _ensures(k == 2 ==> return == (cp <= 127))
  _ensures(k == 3 ==> return == (cp == 32 || cp == 9))
  _ensures(k == 4 ==> return == (cp < 32 || cp == 127))
  _ensures(k == 5 ==> return == ((cp >= 48 && cp <= 57)))
  _ensures(k == 6 ==> return == (cp >= 33 && cp <= 126))
  _ensures(k == 7 ==> return == (cp >= 97 && cp <= 122))
  _ensures(k == 8 ==> return == (cp >= 32 && cp <= 126))
  _ensures(k == 9 ==> return == (cp >= 33 && cp <= 126 && !((cp >= 65 && cp <= 90) || (cp >= 97 && cp <= 122)) && !(cp >= 48 && cp <= 57)))
  _ensures(k == 10 ==> return == (cp == 32 || (cp >= 9 && cp <= 13)))
  _ensures(k == 11 ==> return == (cp >= 65 && cp <= 90))
  _ensures(k == 12 ==> return == (((cp >= 65 && cp <= 90) || (cp >= 97 && cp <= 122)) || (cp >= 48 && cp <= 57) || cp == 95))
  _ensures(k == 13 ==> return == ((cp >= 48 && cp <= 57) || (cp >= 65 && cp <= 70) || (cp >= 97 && cp <= 102)))
  _ensures(k >= 14 ==> !return)
{
  if (cp >= 128U) {
    return false;
  }
  if (k == RE2_POSIX_ALNUM) return (cp >= '0' && cp <= '9') || (cp >= 'A' && cp <= 'Z') || (cp >= 'a' && cp <= 'z');
  if (k == RE2_POSIX_ALPHA) return (cp >= 'A' && cp <= 'Z') || (cp >= 'a' && cp <= 'z');
  if (k == RE2_POSIX_ASCII) return cp <= 127U;
  if (k == RE2_POSIX_BLANK) return cp == ' ' || cp == '\t';
  if (k == RE2_POSIX_CNTRL) return cp <= 0x1FU || cp == 0x7FU;
  if (k == RE2_POSIX_DIGIT) return cp >= '0' && cp <= '9';
  if (k == RE2_POSIX_GRAPH) return cp >= 0x21U && cp <= 0x7EU;
  if (k == RE2_POSIX_LOWER) return cp >= 'a' && cp <= 'z';
  if (k == RE2_POSIX_PRINT) return cp >= 0x20U && cp <= 0x7EU;
  if (k == RE2_POSIX_PUNCT) return is_ascii_punct_cp(cp);
  if (k == RE2_POSIX_SPACE) return cp == ' ' || cp == '\t' || cp == '\n' || cp == '\r' || cp == 0x0BU || cp == 0x0CU;
  if (k == RE2_POSIX_UPPER) return cp >= 'A' && cp <= 'Z';
  if (k == RE2_POSIX_WORD) return cp == '_' || (cp >= '0' && cp <= '9') || (cp >= 'A' && cp <= 'Z') || (cp >= 'a' && cp <= 'z');
  if (k == RE2_POSIX_XDIGIT) return (cp >= '0' && cp <= '9') || (cp >= 'A' && cp <= 'F') || (cp >= 'a' && cp <= 'f');
  return false;
}

static bool parse_hex_digit(uint32_t c, _out uint32_t *out)
  _ensures(return == ((c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102)))
  _ensures(return ==> *out == (c <= 57 ? c - 48 : (c <= 70 ? c - 55 : c - 87)))
{
  if (c >= '0' && c <= '9') { *out = c - '0'; return true; }
  if (c >= 'A' && c <= 'F') { *out = c - 'A' + 10U; return true; }
  if (c >= 'a' && c <= 'f') { *out = c - 'a' + 10U; return true; }
  *out = 0U;
  return false;
}

static uint64_t re2_hex_step(uint64_t value, uint32_t digit)
  _requires(digit <= 15)
  _ensures(return == (value <= 1114111 ? value * 16 + digit : value))
{
  if (value > 0x10FFFFULL) return value;
  return value * 16ULL + digit;
}

static bool re2_scalar(uint64_t value)
  _ensures(return == (value <= 1114111 && (value < 55296 || value > 57343)))
{
  return value <= 0x10FFFFULL && !(value >= 0xD800ULL && value <= 0xDFFFULL);
}

static bool re2_octal_step(uint32_t value, uint32_t c, _out uint32_t *next)
  _requires(value <= 63)
  _ensures(return == (c >= 48 && c <= 55))
  _ensures(*next == (return ? value * 8 + (c - 48) : value))
{
  *next = value;
  if (c < '0' || c > '7') return false;
  *next = value * 8U + (c - '0');
  return true;
}

static size_t re2_digits_end(_array const uint32_t *cps, size_t len, size_t start)
  _requires(cps._length == len && start <= len)
  _ensures(start <= return && return <= len)
  _ensures(_forall(size_t i, (start <= i && i < return) ==> (cps[i] >= 48 && cps[i] <= 57)))
  _ensures(return < len ==> (cps[return] < 48 || cps[return] > 57))
{
  size_t at = start;
  while (at < len && cps[at] >= '0' && cps[at] <= '9')
    _invariant(start <= at && at <= len)
    _invariant(_forall(size_t i, (start <= i && i < at) ==> (cps[i] >= 48 && cps[i] <= 57)))
  {
    at++;
  }
  return at;
}

static bool re2_class_ascii_item(uint32_t cp, bool icase, bool unfolded, bool long_s, bool kelvin, bool complement)
  _ensures(return == (icase && (cp == 383 || cp == 8490) ? unfolded || (cp == 383 ? long_s : kelvin) : complement))
{
  if (icase && cp == 0x017FU) return unfolded || long_s;
  if (icase && cp == 0x212AU) return unfolded || kelvin;
  return complement;
}

static bool re2_lone_unit_at(_array const uint8_t *p, size_t len, size_t at, _out uint16_t *out_unit)
  _requires(p._length == len && at <= len)
  _ensures(return == (len - at >= 3 && p[at] == 237 && p[at + 1] >= 160 && p[at + 1] <= 191 && FEMU_UTF8_CONT(p[at + 2])))
  _ensures(return ==> *out_unit == 55296 + (p[at + 1] - 160) * 64 + (p[at + 2] - 128))
{
  *out_unit = 0U;
  if (len - at < 3U || p[at] != 0xEDU || p[at + 1U] < 0xA0U || p[at + 1U] > 0xBFU ||
      p[at + 2U] < 0x80U || p[at + 2U] > 0xBFU) return false;
  *out_unit = (uint16_t)(0xD800U + ((uint32_t)p[at + 1U] - 160U) * 64U + ((uint32_t)p[at + 2U] - 128U));
  return true;
}

static bool re2_repeat_step(uint64_t value, uint64_t digit, _out uint64_t *next)
  _requires(digit <= 9)
  _ensures(return == ((_specint)value * 10 + (_specint)digit <= 18446744073709551615))
  _ensures((_specint)*next == (return ? (_specint)value * 10 + (_specint)digit : 18446744073709551615))
{
  if (!femu_re2_digit_fits(value, digit)) {
    *next = UINT64_MAX;
    return false;
  }
  *next = value * 10ULL + digit;
  return true;
}

#define RE2_ALNUM(c) (((c) >= 48 && (c) <= 57) || ((c) >= 65 && (c) <= 90) || ((c) >= 97 && (c) <= 122))

static size_t re2_posix_name_end(_array const uint32_t *cps, size_t len, size_t start)
  _requires(cps._length == len && start <= len)
  _ensures(start <= return && return <= len)
  _ensures(_forall(size_t i, (start <= i && i < return) ==> RE2_ALNUM(cps[i])))
  _ensures(return < len ==> !RE2_ALNUM(cps[return]))
{
  size_t at = start;
  while (at < len && RE2_ALNUM(cps[at]))
    _invariant(start <= at && at <= len)
    _invariant(_forall(size_t i, (start <= i && i < at) ==> RE2_ALNUM(cps[i])))
  {
    at++;
  }
  return at;
}

_include_pulse(FemuRe2Posix,
  module S = FStar.Seq
  let cp (s: S.seq FStar.UInt32.t) (i: nat) : int = if i < S.length s then FStar.UInt32.v (S.index s i) else 1114112
  let alnum (c: int) = (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122)
  let rec alnum_end (s: S.seq FStar.UInt32.t) (n: nat) (i: nat) : Tot (r: nat{r >= i}) (decreases (if i < n then n - i else 0)) =
    if i < n && alnum (cp s i) then alnum_end s n (i + 1) else i
  let rec alnum_end_at (s: S.seq FStar.UInt32.t) (n i k: nat) : Lemma
    (requires i <= k /\ k <= n /\ FStar.SizeT.fits k /\ (forall (j: FStar.SizeT.t). i <= FStar.SizeT.v j /\ FStar.SizeT.v j < k ==> alnum (cp s (FStar.SizeT.v j)))
              /\ (k = n \/ not (alnum (cp s k))))
    (ensures alnum_end s n i == k) (decreases (k - i)) =
    if i < k then (FStar.Pervasives.assert_spinoff (alnum (cp s (FStar.SizeT.v (FStar.SizeT.uint_to_t i)))); alnum_end_at s n (i + 1) k)
  (* The width of a POSIX class `[:name:]` or `[:^name:]` at `start`, or 0. *)
  let width (s: S.seq FStar.UInt32.t) (n: nat) (start: nat) : nat =
    if n < start + 4 || cp s start <> 91 || cp s (start + 1) <> 58 then 0
    else let a = (if start + 2 < n && cp s (start + 2) = 94 then start + 3 else start + 2) in
    let e = alnum_end s n a in
    if n < e + 2 || cp s e <> 58 || cp s (e + 1) <> 93 then 0 else e + 2 - start
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* The width of a POSIX class `[:name:]` or `[:^name:]` at `start`, or 0, as FemuRe2Posix.width. */
static size_t posix_class_width_cps(_array const uint32_t *cps, size_t len, size_t start)
  _requires(cps._length == len && start <= len)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == FemuRe2Posix.width (reveal val_cps) (SizeT.v $(len)) (SizeT.v $(start))))
{
  if (len - start < 4U || cps[start] != 91U || cps[start + 1U] != 58U) {
    return 0U;
  }
  size_t idx = start + 2U;
  if (idx < len && cps[idx] == 94U) {
    idx++;
  }
  size_t end = re2_posix_name_end(cps, len, idx);
  _ghost_stmt(FemuRe2Posix.alnum_end_at (reveal val_cps) (SizeT.v $(len)) (SizeT.v $(idx)) (SizeT.v $(end)));
  if (len - end < 2U || cps[end] != 58U || cps[end + 1U] != 93U) {
    return 0U;
  }
  return (end + 2U) - start;
}

_include_pulse(FemuRe2Nest,
  module S = FStar.Seq
  module P = FemuRe2Posix
  (* Whether groups nest deeper than `limit`: escapes skip two code points, character classes hide
     parentheses (POSIX classes inside them and a leading closing bracket are literal), and a stray
     closing parenthesis is ignored. *)
  (* The C boolean constants are macros in this text, so the spec spells them `yes` and `no`. *)
  let yes = (0 = 0)
  let no = (0 = 1)
  let rec too_deep (s: S.seq FStar.UInt32.t) (n: nat) (limit: nat) (i: nat) (depth: nat) in_class first
    : Tot _ (decreases (if i < n then n - i else 0)) =
    if i >= n then no
    else let ch = P.cp s i in
    if ch = 92 then too_deep s n limit (if i + 1 < n then i + 2 else n) depth in_class (if in_class then no else first)
    else if in_class then
      (let pw = P.width s n i in
       if pw > 0 then too_deep s n limit (i + pw) depth in_class no
       else too_deep s n limit (i + 1) depth (not (ch = 93 && not first)) no)
    else if ch = 91 then too_deep s n limit (if i + 1 < n && P.cp s (i + 1) = 94 then i + 2 else i + 1) depth yes yes
    else if ch = 40 then (if depth + 1 > limit then yes else too_deep s n limit (i + 1) (depth + 1) in_class first)
    else if ch = 41 && depth > 0 then too_deep s n limit (i + 1) (depth - 1) in_class first
    else too_deep s n limit (i + 1) depth in_class first
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* Where the items of a character class opened at `at` start: after `[`, or after `[^`. */
static size_t re2_class_body_start(_array const uint32_t *cps, size_t len, size_t at)
  _requires(cps._length == len && at < len)
  _ensures(return == (at + 1 < len && cps[at + 1] == 94 ? at + 2 : at + 1))
{
  if (at + 1U < len && cps[at + 1U] == 94U) return at + 2U;
  return at + 1U;
}

/* One step of the nesting scan at code point `ch`: the next index. `pw` is the POSIX class width there and
 * `open` where a class opened there would start. */
static size_t re2_nest_next(uint32_t ch, size_t pw, size_t open, bool in_class, size_t idx, size_t len)
  _requires(idx < len && idx + pw <= len && open <= len)
  _ensures(return == (ch == 92 ? (idx + 1 < len ? idx + 2 : len) : (in_class ? (pw > 0 ? idx + pw : idx + 1) : (ch == 91 ? open : idx + 1))))
{
  if (ch == 92U) return idx + 1U < len ? idx + 2U : len;
  if (in_class) return pw > 0U ? idx + pw : idx + 1U;
  if (ch == 91U) return open;
  return idx + 1U;
}

/* One step of the nesting scan: the group depth after `ch`, held at `limit` when it would pass it. */
static uint32_t re2_nest_depth(uint32_t ch, bool in_class, uint32_t depth, uint32_t limit)
  _requires(depth <= limit)
  _ensures(return == ((ch == 92 || in_class || ch == 91) ? depth : (ch == 40 ? (depth >= limit ? depth : depth + 1) : ((ch == 41 && depth > 0) ? depth - 1 : depth))))
{
  if (ch == 92U || in_class || ch == 91U) return depth;
  if (ch == 40U) return depth >= limit ? depth : depth + 1U;
  if (ch == 41U && depth > 0U) return depth - 1U;
  return depth;
}

/* One step of the nesting scan: whether `ch` opens a group past `limit`. */
static bool re2_nest_deep(uint32_t ch, bool in_class, uint32_t depth, uint32_t limit)
  _ensures(return == (ch != 92 && !in_class && ch == 40 && depth >= limit))
{
  return ch != 92U && !in_class && ch == 40U && depth >= limit;
}

/* One step of the nesting scan: whether a character class is open after `ch`. */
static bool re2_nest_in_class(uint32_t ch, size_t pw, bool in_class, bool first)
  _ensures(return == (ch == 92 ? in_class : (in_class ? (pw > 0 || !(ch == 93 && !first)) : ch == 91)))
{
  if (ch == 92U) return in_class;
  if (in_class) return pw > 0U || !(ch == 93U && !first);
  return ch == 91U;
}

/* One step of the nesting scan: whether the next code point is the first item of a class. */
static bool re2_nest_first(uint32_t ch, bool in_class, bool first)
  _ensures(return == (ch == 92 ? (first && !in_class) : (in_class ? false : (ch == 91 ? true : first))))
{
  if (ch == 92U) return first && !in_class;
  if (in_class) return false;
  if (ch == 91U) return true;
  return first;
}

/* Whether the groups of a pattern nest deeper than `limit`, as FemuRe2Nest.too_deep. */
static bool re2_nesting_too_deep(_array const uint32_t *cps, size_t len, uint32_t limit)
  _requires(cps._length == len)
  _ensures((_Bool)_inline_pulse($(return) == FemuRe2Nest.too_deep (reveal val_cps) (SizeT.v $(len)) (UInt32.v $(limit)) 0 0 FemuRe2Nest.no FemuRe2Nest.no))
{
  size_t idx = 0U;
  uint32_t depth = 0U;
  bool in_class = false;
  bool class_first = false;
  bool deep = false;
  while (idx < len && !deep)
    _invariant(idx <= len && depth <= limit)
    _invariant((_Bool)_inline_pulse(FemuRe2Nest.too_deep (reveal val_cps) (SizeT.v $(len)) (UInt32.v $(limit)) 0 0 FemuRe2Nest.no FemuRe2Nest.no == (if $(deep) then FemuRe2Nest.yes else FemuRe2Nest.too_deep (reveal val_cps) (SizeT.v $(len)) (UInt32.v $(limit)) (SizeT.v $(idx)) (UInt32.v $(depth)) $(in_class) $(class_first))))
  {
    uint32_t ch = cps[idx];
    size_t pw = posix_class_width_cps(cps, len, idx);
    size_t open = re2_class_body_start(cps, len, idx);
    size_t next = re2_nest_next(ch, pw, open, in_class, idx, len);
    deep = re2_nest_deep(ch, in_class, depth, limit);
    depth = re2_nest_depth(ch, in_class, depth, limit);
    bool next_first = re2_nest_first(ch, in_class, class_first);
    in_class = re2_nest_in_class(ch, pw, in_class, class_first);
    class_first = next_first;
    idx = next;
  }
  return deep;
}

/* --- Parser decisions --- */

/* What the code point after a backslash starts: 1 \d, 2 \D, 3 \w, 4 \W, 5 \s, 6 \S, 7 a control letter
 * (n t r f v a), 8 an octal escape (0), 9 an octal escape or a backreference (1 to 9, the latter refused), 10 \x, 11 \p, 12 \P,
 * 13 an assertion (b B A z), 14 a literal punctuation character or space, 0 an unknown escape. */
static uint32_t re2_escape_kind(uint32_t e)
  _ensures(return == (e == 100 ? 1 : (e == 68 ? 2 : (e == 119 ? 3 : (e == 87 ? 4 : (e == 115 ? 5 : (e == 83 ? 6 :
                     ((e == 110 || e == 116 || e == 114 || e == 102 || e == 118 || e == 97) ? 7 : (e == 48 ? 8 :
                     ((e >= 49 && e <= 57) ? 9 : (e == 120 ? 10 : (e == 112 ? 11 : (e == 80 ? 12 :
                     ((e == 98 || e == 66 || e == 65 || e == 122) ? 13 :
                     (((e >= 33 && e <= 47) || (e >= 58 && e <= 64) || (e >= 91 && e <= 96) || (e >= 123 && e <= 126) || e == 32) ? 14 : 0)))))))))))))))
{
  if (e == 100U) return 1U;
  if (e == 68U) return 2U;
  if (e == 119U) return 3U;
  if (e == 87U) return 4U;
  if (e == 115U) return 5U;
  if (e == 83U) return 6U;
  if (e == 110U || e == 116U || e == 114U || e == 102U || e == 118U || e == 97U) return 7U;
  if (e == 48U) return 8U;
  if (e >= 49U && e <= 57U) return 9U;
  if (e == 120U) return 10U;
  if (e == 112U) return 11U;
  if (e == 80U) return 12U;
  if (e == 98U || e == 66U || e == 65U || e == 122U) return 13U;
  if (is_ascii_punct_cp(e) || e == 32U) return 14U;
  return 0U;
}

/* The character a control-letter escape names: \n 10, \t 9, \r 13, \f 12, \v 11, \a 7. */
static uint32_t re2_escape_control(uint32_t e)
  _ensures(return == (e == 110 ? 10 : (e == 116 ? 9 : (e == 114 ? 13 : (e == 102 ? 12 : (e == 118 ? 11 : (e == 97 ? 7 : 0)))))))
{
  if (e == 110U) return 10U;
  if (e == 116U) return 9U;
  if (e == 114U) return 13U;
  if (e == 102U) return 12U;
  if (e == 118U) return 11U;
  if (e == 97U) return 7U;
  return 0U;
}

/* The assertion an escape names, as femu_re2_assert_kind_t: \b word boundary (4), \B not a word boundary (5),
 * \A text start (0), \z text end (1). */
static uint32_t re2_escape_assert(uint32_t e)
  _ensures(return == (e == 98 ? 4 : (e == 66 ? 5 : (e == 65 ? 0 : 1))))
{
  if (e == 98U) return 4U;
  if (e == 66U) return 5U;
  if (e == 65U) return 0U;
  return 1U;
}

_include_pulse(FemuRe2Count,
  module S = FStar.Seq
  let max64 : nat = 18446744073709551615
  (* The decimal value of the digits from i up to before j. *)
  let rec dec (s: S.seq FStar.UInt32.t) (i j: nat) : Tot nat (decreases (if j > i then j - i else 0)) =
    if j <= i || j > S.length s then 0 else dec s i (j - 1) * 10 + (FStar.UInt32.v (S.index s (j - 1)) - 48 + 0) % 10
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* The repeat count written by the digits from `start` up to before `end`, held at UINT64_MAX once it passes
 * it; the result says whether it did (`bad repeat`). */
static bool re2_count_run(_array const uint32_t *cps, size_t start, size_t end, _out uint64_t *value)
  _requires(start <= end && end <= cps._length)
  _requires(_forall(size_t k, (start <= k && k < end) ==> (cps[k] >= 48 && cps[k] <= 57)))
  _ensures((_Bool)_inline_pulse($(return) == (FemuRe2Count.dec (reveal val_cps) (SizeT.v $(start)) (SizeT.v $(end)) > FemuRe2Count.max64)))
  _ensures((_Bool)_inline_pulse(UInt64.v $(*value) == (if FemuRe2Count.dec (reveal val_cps) (SizeT.v $(start)) (SizeT.v $(end)) > FemuRe2Count.max64 then FemuRe2Count.max64 else FemuRe2Count.dec (reveal val_cps) (SizeT.v $(start)) (SizeT.v $(end)))))
{
  uint64_t v = 0U;
  bool overflow = false;
  size_t k = start;
  while (k < end)
    _invariant(start <= k && k <= end && end <= cps._length)
    _invariant((_Bool)_inline_pulse($(overflow) == (FemuRe2Count.dec (reveal val_cps) (SizeT.v $(start)) (SizeT.v $(k)) > FemuRe2Count.max64)))
    _invariant((_Bool)_inline_pulse(UInt64.v $(v) == (if FemuRe2Count.dec (reveal val_cps) (SizeT.v $(start)) (SizeT.v $(k)) > FemuRe2Count.max64 then FemuRe2Count.max64 else FemuRe2Count.dec (reveal val_cps) (SizeT.v $(start)) (SizeT.v $(k)))))
  {
    uint64_t next = 0U;
    bool fits = re2_repeat_step(v, (uint64_t)(cps[k] - 48U), &next);
    overflow = overflow || !fits;
    v = next;
    k = k + 1U;
  }
  *value = v;
  return overflow;
}

/* A repeat count as the program stores it: at most 10000, which femu_re2_repeat_bounds_valid then refuses. */
static uint32_t re2_repeat_clamp(uint64_t count)
  _ensures(return == (count > 10000 ? 10000 : count))
{
  return count > 10000U ? 10000U : (uint32_t)count;
}

/* What follows `(?`: 0 a non-capturing group (:), 1 a lookaround or an atomic group, which RE2 refuses (= ! < >), 3 a
 * named group (P), 2 flags. */
static uint32_t re2_group_opener(uint32_t c)
  _ensures(return == (c == 58 ? 0 : ((c == 61 || c == 33 || c == 60 || c == 62) ? 1 : (c == 80 ? 3 : 2))))
{
  if (c == 58U) return 0U;
  if (c == 61U || c == 33U || c == 60U || c == 62U) return 1U;
  if (c == 80U) return 3U;
  return 2U;
}

/* A character of `(?flags)` or `(?flags:`: 1 i, 2 s, 3 m, 4 U (accepted, no effect), 5 the negation -,
 * 6 the colon that opens the group, 7 the parenthesis that ends a flag-only group, 8 u (pipeline patterns only),
 * 0 refused. */
static uint32_t re2_flag_kind(uint32_t c)
  _ensures(return == (c == 105 ? 1 : (c == 115 ? 2 : (c == 109 ? 3 : (c == 85 ? 4 : (c == 45 ? 5 : (c == 58 ? 6 : (c == 41 ? 7 : (c == 117 ? 8 : 0)))))))))
{
  if (c == 105U) return 1U;
  if (c == 115U) return 2U;
  if (c == 109U) return 3U;
  if (c == 85U) return 4U;
  if (c == 45U) return 5U;
  if (c == 58U) return 6U;
  if (c == 41U) return 7U;
  if (c == 117U) return 8U;
  return 0U;
}

/* Whether a class item at `pos` is the start of a range: a dash that is not the last item before `]`. */
static bool re2_class_dash(_array const uint32_t *cps, size_t len, size_t pos)
  _requires(cps._length == len)
  _ensures(return == (pos < len && len - pos >= 2 && cps[pos] == 45 && cps[pos + 1] != 93))
{
  return pos < len && len - pos >= 2U && cps[pos] == 45U && cps[pos + 1U] != 93U;
}

/* The names RE2 knows inside `[:...:]`. */
#define RE2_POSIX_NAME_ALNUM (n == 5 && cps[0] == 97 && cps[1] == 108 && cps[2] == 110 && cps[3] == 117 && cps[4] == 109)
#define RE2_POSIX_NAME_ALPHA (n == 5 && cps[0] == 97 && cps[1] == 108 && cps[2] == 112 && cps[3] == 104 && cps[4] == 97)
#define RE2_POSIX_NAME_ASCII (n == 5 && cps[0] == 97 && cps[1] == 115 && cps[2] == 99 && cps[3] == 105 && cps[4] == 105)
#define RE2_POSIX_NAME_BLANK (n == 5 && cps[0] == 98 && cps[1] == 108 && cps[2] == 97 && cps[3] == 110 && cps[4] == 107)
#define RE2_POSIX_NAME_CNTRL (n == 5 && cps[0] == 99 && cps[1] == 110 && cps[2] == 116 && cps[3] == 114 && cps[4] == 108)
#define RE2_POSIX_NAME_DIGIT (n == 5 && cps[0] == 100 && cps[1] == 105 && cps[2] == 103 && cps[3] == 105 && cps[4] == 116)
#define RE2_POSIX_NAME_GRAPH (n == 5 && cps[0] == 103 && cps[1] == 114 && cps[2] == 97 && cps[3] == 112 && cps[4] == 104)
#define RE2_POSIX_NAME_LOWER (n == 5 && cps[0] == 108 && cps[1] == 111 && cps[2] == 119 && cps[3] == 101 && cps[4] == 114)
#define RE2_POSIX_NAME_PRINT (n == 5 && cps[0] == 112 && cps[1] == 114 && cps[2] == 105 && cps[3] == 110 && cps[4] == 116)
#define RE2_POSIX_NAME_PUNCT (n == 5 && cps[0] == 112 && cps[1] == 117 && cps[2] == 110 && cps[3] == 99 && cps[4] == 116)
#define RE2_POSIX_NAME_SPACE (n == 5 && cps[0] == 115 && cps[1] == 112 && cps[2] == 97 && cps[3] == 99 && cps[4] == 101)
#define RE2_POSIX_NAME_UPPER (n == 5 && cps[0] == 117 && cps[1] == 112 && cps[2] == 112 && cps[3] == 101 && cps[4] == 114)
#define RE2_POSIX_NAME_WORD (n == 4 && cps[0] == 119 && cps[1] == 111 && cps[2] == 114 && cps[3] == 100)
#define RE2_POSIX_NAME_XDIGIT (n == 6 && cps[0] == 120 && cps[1] == 100 && cps[2] == 105 && cps[3] == 103 && cps[4] == 105 && cps[5] == 116)

/* The POSIX class a name of `n` code points names, as 1 + its re2_posix_kind_t, or 0 for an unknown name. */
static uint32_t re2_posix_kind(_array const uint32_t *cps, size_t n)
  _requires(n <= cps._length)
  _ensures(return == (RE2_POSIX_NAME_ALNUM ? 1 : (RE2_POSIX_NAME_ALPHA ? 2 : (RE2_POSIX_NAME_ASCII ? 3 : (RE2_POSIX_NAME_BLANK ? 4 : (RE2_POSIX_NAME_CNTRL ? 5 : (RE2_POSIX_NAME_DIGIT ? 6 : (RE2_POSIX_NAME_GRAPH ? 7 : (RE2_POSIX_NAME_LOWER ? 8 : (RE2_POSIX_NAME_PRINT ? 9 : (RE2_POSIX_NAME_PUNCT ? 10 : (RE2_POSIX_NAME_SPACE ? 11 : (RE2_POSIX_NAME_UPPER ? 12 : (RE2_POSIX_NAME_WORD ? 13 : (RE2_POSIX_NAME_XDIGIT ? 14 : 0)))))))))))))))
{
  if (n < 4U || n > 6U) return 0U;
  if (RE2_POSIX_NAME_ALNUM) return 1U;
  if (RE2_POSIX_NAME_ALPHA) return 2U;
  if (RE2_POSIX_NAME_ASCII) return 3U;
  if (RE2_POSIX_NAME_BLANK) return 4U;
  if (RE2_POSIX_NAME_CNTRL) return 5U;
  if (RE2_POSIX_NAME_DIGIT) return 6U;
  if (RE2_POSIX_NAME_GRAPH) return 7U;
  if (RE2_POSIX_NAME_LOWER) return 8U;
  if (RE2_POSIX_NAME_PRINT) return 9U;
  if (RE2_POSIX_NAME_PUNCT) return 10U;
  if (RE2_POSIX_NAME_SPACE) return 11U;
  if (RE2_POSIX_NAME_UPPER) return 12U;
  if (RE2_POSIX_NAME_WORD) return 13U;
  if (RE2_POSIX_NAME_XDIGIT) return 14U;
  return 0U;
}

/* The ASCII half of a finished class: a negated class inverts bits 0..127 and keeps 128..255 clear (a non-ASCII code
 * point applies `found != negated` when it is matched); a class that is not negated keeps its bits. */
static void re2_finish_ascii_bits(_array uint64_t *words, bool negated)
  _requires(words._length == 4)
  _ensures(words._length == 4)
  _ensures(negated ==> (words[0] == ~_old(words[0]) && words[1] == ~_old(words[1]) && words[2] == 0 && words[3] == 0))
  _ensures(!negated ==> (words[0] == _old(words[0]) && words[1] == _old(words[1]) && words[2] == _old(words[2]) &&
                         words[3] == _old(words[3])))
{
  if (negated) {
    words[0] = ~words[0];
    words[1] = ~words[1];
    words[2] = 0ULL;
    words[3] = 0ULL;
  }
}

/* Record lo..hi among the ranges of a class when it can match a non-ASCII code point (with case folding any range can,
 * through U+017F and U+212A). False, with the error set, when the class holds no more ranges. */
static bool re2_class_push_range(femu_re2_class_t *cls, uint32_t lo, uint32_t hi, femu_re2_err_t *err)
  _requires(cls->range_count <= FEMU_RE2_MAX_CLASS_RANGES)
  _ensures(return == (!(hi >= 128 || _old(cls->case_insensitive)) || _old(cls->range_count) < FEMU_RE2_MAX_CLASS_RANGES))
  _ensures(*err == (return ? _old(*err) : FEMU_RE2_ERR_STATE_LIMIT))
  _ensures(cls->range_count == _old(cls->range_count) + ((return && (hi >= 128 || _old(cls->case_insensitive))) ? 1 : 0))
  _ensures((return && (hi >= 128 || _old(cls->case_insensitive))) ==>
           (cls->ranges[_old(cls->range_count)].lo == lo && cls->ranges[_old(cls->range_count)].hi == hi))
  /* Nothing else changes: the other ranges, the ASCII and group bits, and the flags. */
  _ensures(_forall(size_t k, (k < FEMU_RE2_MAX_CLASS_RANGES && !(k == _old(cls->range_count) && cls->range_count != _old(cls->range_count))) ==>
                             (cls->ranges[k].lo == _old(cls->ranges[k].lo) && cls->ranges[k].hi == _old(cls->ranges[k].hi))))
  _ensures(_forall(size_t k, k < 4 ==> cls->ascii_bits[k] == _old(cls->ascii_bits[k])))
  _ensures(cls->properties[0][0] == _old(cls->properties[0][0]) && cls->properties[0][1] == _old(cls->properties[0][1]))
  _ensures(cls->properties[0][2] == _old(cls->properties[0][2]) && cls->properties[0][3] == _old(cls->properties[0][3]))
  _ensures(cls->properties[1][0] == _old(cls->properties[1][0]) && cls->properties[1][1] == _old(cls->properties[1][1]))
  _ensures(cls->properties[1][2] == _old(cls->properties[1][2]) && cls->properties[1][3] == _old(cls->properties[1][3]))
  _ensures(cls->negated == _old(cls->negated) && cls->case_insensitive == _old(cls->case_insensitive))
  _ensures(cls->has_properties == _old(cls->has_properties) && cls->ascii_complement == _old(cls->ascii_complement))
  _ensures(cls->fold_long_s == _old(cls->fold_long_s) && cls->fold_kelvin == _old(cls->fold_kelvin))
  _ensures(cls->unfolded_nonascii == _old(cls->unfolded_nonascii))
{
  if (hi < 128U && !cls->case_insensitive) return true;
  uint16_t count = cls->range_count;
  if (count >= FEMU_RE2_MAX_CLASS_RANGES) {
    *err = FEMU_RE2_ERR_STATE_LIMIT;
    return false;
  }
  cls->ranges[count].lo = lo;
  cls->ranges[count].hi = hi;
  cls->range_count = (uint16_t)(count + 1U);
  return true;
}

/* An ASCII member of Perl `\s`: space, tab, newline, form feed and carriage return, but not `\v` (0x0B), as in the
 * reference (`regex.rs:253 & 1636`). */
static bool re2_perl_space(uint32_t cp)
  _ensures(return == (cp == 32 || cp == 9 || cp == 10 || cp == 12 || cp == 13))
{
  return cp == ' ' || cp == '\t' || cp == '\n' || cp == '\r' || cp == 0x0CU;
}

/* A split part between two positions (a code point index and whether it is in the middle of a surrogate pair): 2 when
 * empty (the same position), 1 when it cuts a pair at either end, 0 otherwise. */
static uint8_t re2_span_kind(size_t from_index, bool from_mid, size_t to_index, bool to_mid)
  _ensures(return == ((from_index == to_index && from_mid == to_mid) ? 2 : ((from_mid || to_mid) ? 1 : 0)))
{
  if (from_index == to_index && from_mid == to_mid) return 2U;
  if (from_mid || to_mid) return 1U;
  return 0U;
}

/* Lone UTF-16 surrogate units (`0xD800..0xDFFF`) are modeled as distinct elements above U+10FFFF
 * (matching `fireemu_core_rules::regex::LONE_ELEMENT_BASE`), so no scalar literal or range names them. */
#define FEMU_RE2_LONE_BASE 0x110000U

_include_pulse(FemuRe2Wtf8,
  module S = FStar.Seq
  let byte (s: S.seq FStar.UInt8.t) (i: nat) = if i < S.length s then FStar.UInt8.v (S.index s i) else 256
  let cont (b: int) = b >= 128 && b <= 191
  (* The width of the WTF-8 character at i, or 0: UTF-8 (RFC 3629), where ED may also be followed by A0..BF (a lone
     surrogate). A missing byte reads as 256, which continues nothing. *)
  let width (s: S.seq FStar.UInt8.t) (i: nat) : nat =
    let a = byte s i in
    let b = byte s (i + 1) in
    if a < 128 then 1
    else if not (cont b) then 0
    else if a >= 194 && a <= 223 then 2
    else if not (cont (byte s (i + 2))) then 0
    else if a >= 224 && a <= 239 && (a <> 224 || b >= 160) then 3
    else if a >= 240 && a <= 244 && (a <> 240 || b >= 144) && (a <> 244 || b <= 143) && cont (byte s (i + 3)) then 4
    else 0
  (* Every character from byte i to the end is well formed. *)
  let rec valid (s: S.seq FStar.UInt8.t) (i: nat) : Tot _ (decreases (if i < S.length s then S.length s - i else 0)) =
    if i >= S.length s then (0 = 0)
    else let w = width s i in
         if w = 0 then (0 = 1) else valid s (i + w)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* The element of WTF-8 text at `at` and its byte width: with `allow_wtf8` a lone surrogate (ED A0..BF xx) becomes
 * FEMU_RE2_LONE_BASE plus its offset from 0xD800; otherwise a UTF-8 scalar decodes as itself. 0 when no element
 * starts at `at`; `*out_elem` is then 0. */
static size_t re2_step_elem(_array const uint8_t *p, size_t len, size_t at, bool allow_wtf8, _out uint32_t *out_elem)
  _requires(p._length == len && at < len)
  _ensures(allow_wtf8 ==> (_Bool)_inline_pulse(SizeT.v $(return) == FemuRe2Wtf8.width (reveal val_p) (SizeT.v $(at))))
  _ensures(return <= 4 && return <= len - at)
  _ensures((return == 1) == (p[at] < 128))
  _ensures(return == 1 ==> *out_elem == p[at])
  _ensures(return == 0 ==> *out_elem == 0)
  _ensures((allow_wtf8 && len - at >= 3 && p[at] == 237 && p[at + 1] >= 160 && p[at + 1] <= 191 && FEMU_UTF8_CONT(p[at + 2]))
           ==> (return == 3 && *out_elem == 1114112 + (p[at + 1] - 160) * 64 + (p[at + 2] - 128)))
  _ensures((len - at >= 2 && FEMU_UTF8_IS2(p[at], p[at + 1])) ==> (return == 2 && *out_elem == (p[at] - 192) * 64 + (p[at + 1] - 128)))
  _ensures((len - at >= 3 && FEMU_UTF8_IS3(p[at], p[at + 1], p[at + 2])) ==>
           (return == 3 && *out_elem == (p[at] - 224) * 4096 + (p[at + 1] - 128) * 64 + (p[at + 2] - 128)))
  _ensures((len - at >= 4 && FEMU_UTF8_IS4(p[at], p[at + 1], p[at + 2], p[at + 3])) ==>
           (return == 4 && *out_elem == (p[at] - 240) * 262144 + (p[at + 1] - 128) * 4096 + (p[at + 2] - 128) * 64 + (p[at + 3] - 128)))
  _ensures((!allow_wtf8 && p[at] >= 128 && !(len - at >= 2 && FEMU_UTF8_IS2(p[at], p[at + 1])) &&
            !(len - at >= 3 && FEMU_UTF8_IS3(p[at], p[at + 1], p[at + 2])) &&
            !(len - at >= 4 && FEMU_UTF8_IS4(p[at], p[at + 1], p[at + 2], p[at + 3]))) ==> return == 0)
{
  *out_elem = 0U;
  if (allow_wtf8) {
    uint16_t lone = 0U;
    if (re2_lone_unit_at(p, len, at, &lone)) {
      *out_elem = FEMU_RE2_LONE_BASE + (uint32_t)(lone - 0xD800U);
      return 3U;
    }
  }
  size_t w = femu_utf8_step(p, len, at);
  if (w == 0U) return 0U;
  *out_elem = decode_utf8_cp(p + at, w);
  return w;
}

/* Whether the whole text is WTF-8: UTF-8 that may hold lone surrogates. */
static bool re2_validate_wtf8(_array const uint8_t *p, size_t len)
  _requires(p._length == len)
  _ensures((_Bool)_inline_pulse($(return) == FemuRe2Wtf8.valid (reveal val_p) 0))
{
  size_t at = 0U;
  while (at < len)
    _invariant(at <= len)
    _invariant((_Bool)_inline_pulse(FemuRe2Wtf8.valid (reveal val_p) 0 == FemuRe2Wtf8.valid (reveal val_p) (SizeT.v $(at))))
    _decreases(len - at)
  {
    uint32_t elem = 0U;
    size_t w = re2_step_elem(p, len, at, true, &elem);
    if (w == 0U) return false;
    at += w;
  }
  return true;
}

/* The bytes of one element: a lone surrogate element as the three WTF-8 bytes of its unit with `allow_wtf8`, else
 * as U+FFFD; a scalar value as UTF-8. Returns the number of bytes written. */
static size_t re2_encode_elem(uint32_t elem, bool allow_wtf8, _array uint8_t *out)
  _requires(out._length >= 4 && elem < 1116160 && (elem < 55296 || elem > 57343))
  _ensures(elem >= 1114112 ==> return == 3)
  _ensures(elem < 1114112 ==> return == (elem < 128 ? 1 : (elem < 2048 ? 2 : (elem < 65536 ? 3 : 4))))
  _ensures((elem >= 1114112 && allow_wtf8) ==> (out[0] == 237 && out[1] == 160 + (elem - 1114112) / 64 && out[2] == 128 + (elem - 1114112) % 64))
  _ensures((elem >= 1114112 && !allow_wtf8) ==> (out[0] == 239 && out[1] == 191 && out[2] == 189))
  _ensures(elem < 128 ==> out[0] == elem)
  _ensures((elem >= 128 && elem < 2048) ==> (out[0] == 192 + elem / 64 && out[1] == 128 + elem % 64))
  _ensures((elem >= 2048 && elem < 65536) ==> (out[0] == 224 + elem / 4096 && out[1] == 128 + (elem / 64) % 64 && out[2] == 128 + elem % 64))
  _ensures((elem >= 65536 && elem < 1114112) ==> (out[0] == 240 + elem / 262144 && out[1] == 128 + (elem / 4096) % 64 &&
                                                  out[2] == 128 + (elem / 64) % 64 && out[3] == 128 + elem % 64))
{
  if (elem >= FEMU_RE2_LONE_BASE) {
    uint32_t cp = allow_wtf8 ? (0xD800U + (elem - FEMU_RE2_LONE_BASE)) : 0xFFFDU;
    /* cp < 0x10000, so these sums are the usual or-ed UTF-8 bytes. */
    out[0] = (uint8_t)(0xE0U + cp / 4096U);
    out[1] = (uint8_t)(0x80U + (cp / 64U) % 64U);
    out[2] = (uint8_t)(0x80U + cp % 64U);
    return 3U;
  }
  return encode_utf8_cp(elem, out);
}

/* The compile error for groups nested deeper than FEMU_RE2_MAX_GROUP_DEPTH, or FEMU_RE2_OK. */
static femu_re2_err_t check_pattern_nesting_cps(_array const uint32_t *cps, size_t len)
  _requires(cps._length == len)
  _ensures(return == FEMU_RE2_OK || return == FEMU_RE2_ERR_NESTING_TOO_DEEP)
  _ensures((return == FEMU_RE2_ERR_NESTING_TOO_DEEP) == (_Bool)_inline_pulse(FemuRe2Nest.too_deep (reveal val_cps) (SizeT.v $(len)) (UInt32.v $(FEMU_RE2_MAX_GROUP_DEPTH)) 0 0 FemuRe2Nest.no FemuRe2Nest.no))
{
  return re2_nesting_too_deep(cps, len, FEMU_RE2_MAX_GROUP_DEPTH) ? FEMU_RE2_ERR_NESTING_TOO_DEEP : FEMU_RE2_OK;
}

/* The POSIX class a bracket name of `n` code points names; false for an unknown name. */
static bool parse_posix_name(_array const uint32_t *cps, size_t n, _out re2_posix_kind_t *out)
  _requires(n <= cps._length)
  _ensures(return == (RE2_POSIX_NAME_ALNUM || RE2_POSIX_NAME_ALPHA || RE2_POSIX_NAME_ASCII || RE2_POSIX_NAME_BLANK ||
                      RE2_POSIX_NAME_CNTRL || RE2_POSIX_NAME_DIGIT || RE2_POSIX_NAME_GRAPH || RE2_POSIX_NAME_LOWER ||
                      RE2_POSIX_NAME_PRINT || RE2_POSIX_NAME_PUNCT || RE2_POSIX_NAME_SPACE || RE2_POSIX_NAME_UPPER ||
                      RE2_POSIX_NAME_WORD || RE2_POSIX_NAME_XDIGIT))
  _ensures(return ==> *out <= 13)
  _ensures(RE2_POSIX_NAME_ALNUM ==> *out == 0)
  _ensures(RE2_POSIX_NAME_XDIGIT ==> *out == 13)
{
  *out = RE2_POSIX_ALNUM;
  uint32_t kind = re2_posix_kind(cps, n);
  if (kind == 0U) return false;
  *out = (re2_posix_kind_t)(kind - 1U);
  return true;
}

/* The UTF-16 surrogate pair of a supplementary code point. */
static void re2_surrogate_halves(uint32_t cp, uint16_t *out_hi, uint16_t *out_lo)
  _requires(cp >= 65536 && cp <= 1114111)
  _ensures(*out_hi == 55296 + (cp - 65536) / 1024 && *out_lo == 56320 + (cp - 65536) % 1024)
{
  uint32_t v = cp - 0x10000U;
  *out_hi = (uint16_t)(0xD800U + v / 1024U);
  *out_lo = (uint16_t)(0xDC00U + v % 1024U);
}

/* The Pike VM's arithmetic. Its explicit stack holds at most `max_stack` entries: `need` more fit above `sp`. */
static bool re2_dfs_room(uint32_t sp, uint32_t need, uint32_t max_stack)
  _requires(sp <= max_stack)
  _ensures(return == (need <= max_stack - sp))
{
  return need <= max_stack - sp;
}

/* Where the capture slots of thread `index` start in a thread list of `count` threads of `num_slots` slots each;
 * they end within the list. A program has at most FEMU_RE2_MAX_STATES (8192) states and FEMU_RE2_MAX_CAPTURE_SLOTS
 * (34) slots. */
static size_t re2_caps_at(uint32_t index, uint32_t num_slots, uint32_t count)
  _requires(index < count && count <= 8192 && num_slots <= 34)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == UInt32.v $(index) * UInt32.v $(num_slots)))
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) + UInt32.v $(num_slots) <= UInt32.v $(count) * UInt32.v $(num_slots)))
{
  (void)count;
  return (size_t)index * (size_t)num_slots;
}

/* Whether a thread list of `count` threads takes one more. */
static bool re2_list_admits(uint32_t count, uint32_t num_states)
  _ensures(return == (count < num_states))
{
  return count < num_states;
}

/* Whether the step at `pos` seeds a thread at the program start: the first position, and every later one while an
 * unanchored search has found no match (an earlier start keeps priority over it). */
static bool re2_seeds(size_t pos, size_t start_pos, bool unanchored, bool matched)
  _ensures(return == (pos == start_pos || (unanchored && !matched)))
{
  return pos == start_pos || (unanchored && !matched);
}

/* Whether the run is over before a step: no thread is left and no start will be seeded. */
static bool re2_run_over(uint32_t count, bool unanchored, bool matched)
  _ensures(return == (count == 0 && (!unanchored || matched)))
{
  return count == 0U && (!unanchored || matched);
}

/* What a thread at MATCH does at `pos`: 0 nothing (a whole-text match is wanted and the text goes on), 1 the run
 * answers it (a whole-text match at the end), 2 it is recorded and the lower-priority threads are dropped. */
static uint32_t re2_match_action(bool require_full_end, size_t pos, size_t cp_len)
  _ensures(return == (require_full_end ? (pos == cp_len ? 1 : 0) : 2))
{
  if (!require_full_end) return 2U;
  return pos == cp_len ? 1U : 0U;
}

/* Whether the reverse filter is built: once the forward scan has passed three times the text and 64 more. */
static bool re2_filter_due(size_t scanned, size_t len)
  _requires(len <= 2147483647)
  _ensures(return == (scanned / 3 > len + 64))
{
  return scanned / 3U > len + 64U;
}

_include_pulse(FemuRe2Width,
  (* 1 when w is a power of two, else 0 (a nat: the C macro for the boolean type would rename it). *)
  let rec pow2_ok (w: nat) : Tot nat (decreases w) =
    if w = 1 then 1 else if w = 0 || w % 2 = 1 then 0 else pow2_ok (w / 2)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* The largest power of two up to `dist`: the width of the aligned interval the filter builds next. */
static size_t re2_filter_width(size_t dist)
  _requires(dist >= 1)
  _ensures(return <= dist && dist / 2 < return)
  _ensures((_Bool)_inline_pulse(FemuRe2Width.pow2_ok (SizeT.v $(return)) = 1))
{
  size_t width = 1U;
  while (width <= dist / 2U)
    _invariant(width >= 1 && width <= dist)
    _invariant((_Bool)_inline_pulse(FemuRe2Width.pow2_ok (SizeT.v $(width)) = 1))
    _decreases(dist - width)
  {
    width = width * 2U;
  }
  return width;
}

#ifndef C2PULSE

#include <stdlib.h>
#include <string.h>

#include "FemuRe2Spec.h"

#define FEMU_RE2_FLAG_ICASE   1U
#define FEMU_RE2_FLAG_DOT_ALL 2U
#define FEMU_RE2_FLAG_ASCII   4U /* FEMU_RE2_FLAG_ICASE folds ASCII letters only (pipeline patterns) */

#include "femu_re2_groups.h"
#include "femu_re2_decide.h"
_Static_assert(FEMU_RE2_ASSERT_TEXT_START == 0 && FEMU_RE2_ASSERT_TEXT_END == 1 && FEMU_RE2_ASSERT_LINE_START == 2 &&
                   FEMU_RE2_ASSERT_LINE_END == 3 && FEMU_RE2_ASSERT_WORD_BOUNDARY == 4 &&
                   FEMU_RE2_ASSERT_NOT_WORD_BOUNDARY == 5,
               "re2_assertion_holds and re2_anchor number the assertions this way");
_Static_assert(FEMU_RE2_OP_CHAR == 1 && FEMU_RE2_OP_ANY == 2 && FEMU_RE2_OP_CLASS == 3 && FEMU_RE2_OP_ASSERT == 7,
               "re2_leaf_op numbers the instructions this way");
_Static_assert(FEMU_RE2_MAX_GROUPS < 32768U, "re2_save_slot needs a slot within 16 bits");
_Static_assert(sizeof(unicode_groups) / sizeof(unicode_groups[0]) <= 256U, "a class keeps its groups in 256 bits");

#define RE2_FOLD_COUNT (sizeof(fold_next) / sizeof(fold_next[0]))

static bool posix_contains_folded(re2_posix_kind_t k, uint32_t cp, bool icase) {
  uint32_t member = cp;
  do {
    if (member < 128U && posix_contains_ascii(k, member)) return true;
    if (!icase) break;
    member = uni_fold_next(fold_next, RE2_FOLD_COUNT, member);
  } while (member != cp);
  return false;
}

static bool named_item_matches(uint16_t group, bool positive, uint32_t cp, bool icase) {
  uint16_t start = icase ? unicode_groups[group].folded_start : unicode_groups[group].start;
  uint16_t count = icase ? unicode_groups[group].folded_count : unicode_groups[group].count;
  return uni_in(group_ranges + start, count, cp) == positive;
}

static bool cp_in_range_folded(uint32_t lo, uint32_t hi, uint32_t cp, bool icase) {
  if (cp >= lo && cp <= hi) return true;
  if (!icase) return false;
  uint32_t member = uni_fold_next(fold_next, RE2_FOLD_COUNT, cp);
  while (member != cp) {
    if (member >= lo && member <= hi) return true;
    member = uni_fold_next(fold_next, RE2_FOLD_COUNT, member);
  }
  return false;
}


/* A literal closes over the same simple fold orbit as a singleton range. */
static bool cp_equals_folded(uint32_t actual, uint32_t expected, bool icase) {
  return cp_in_range_folded(expected, expected, actual, icase);
}

static bool eval_class_match(const femu_re2_class_t *cls, uint32_t cp) {
  if (cp >= FEMU_RE2_LONE_BASE) {
    /* Reference `lone_class_matches`: a lone unit is in no literal, range or positive property;
     * only a complement item (`\D`, `\W`, `\S`, `[:^...]`, `\P{...}`) or a negated class takes it. */
    bool found = cls->ascii_complement;
    for (unsigned i = 0; i < 4; i++) found |= cls->properties[1][i] != 0;
    return found != cls->negated;
  }
  if (cp < 128U) {
    return femu_re2_bitset256_test(cls->ascii_bits, (uint8_t)cp);
  }
  bool found = re2_class_ascii_item(cp, cls->case_insensitive, cls->unfolded_nonascii, cls->fold_long_s, cls->fold_kelvin, cls->ascii_complement);
  for (uint16_t i = 0U; !found && i < cls->range_count; i++) {
    if (cp_in_range_folded(cls->ranges[i].lo, cls->ranges[i].hi, cp, cls->case_insensitive)) {
      found = true;
    }
  }
  if (!found && cls->has_properties) {
    for (unsigned neg = 0; neg < 2; neg++) {
      for (unsigned word = 0; word < 4; word++) {
        uint64_t bits = cls->properties[neg][word];
        while (bits != 0) {
          uint16_t group = (uint16_t)(64 * word + __builtin_ctzll(bits));
          if (named_item_matches(group, !neg, cp, cls->case_insensitive)) return !cls->negated;
          bits &= bits - 1;
        }
      }
    }
  }
  return found != cls->negated;
}

/* --- AST & Pattern Parser --- */

typedef enum {
  RE2_AST_EMPTY = 0,
  RE2_AST_CHAR,
  RE2_AST_ANY,
  RE2_AST_CLASS,
  RE2_AST_ASSERT,
  RE2_AST_GROUP,
  RE2_AST_SEQ,
  RE2_AST_ALT,
  RE2_AST_REPEAT
} re2_ast_kind_t;
_Static_assert(RE2_AST_CHAR == 1 && RE2_AST_ANY == 2 && RE2_AST_CLASS == 3 && RE2_AST_ASSERT == 4,
               "re2_leaf_op numbers the leaf nodes this way");

/* `aux` of an EMPTY node that stands for `(?flags)`. */
#define RE2_EMPTY_FLAGS 1U

typedef struct re2_ast_node re2_ast_node_t;

struct re2_ast_node {
  re2_ast_kind_t kind;
  uint8_t flags;
  uint16_t aux; /* class index, assert kind, group index (`0` = non-capturing), or RE2_EMPTY_FLAGS */
  uint32_t cp;
  uint32_t min_rep;
  uint32_t max_rep;
  bool has_max;
  bool greedy;
  re2_ast_node_t *left;
  re2_ast_node_t *next_sibling;
};

/* The shortest named group is `(?P<a>)`. */
#define RE2_MAX_NAMED_GROUPS (FEMU_RE2_MAX_PATTERN_BYTES / 7U)

/* A group name as a range of the pattern's code points. */
typedef struct {
  uint32_t group;
  uint32_t start;
  uint32_t len;
} re2_name_span_t;

/* What only a pipeline pattern is asked (femu_re2_compile_pipeline). */
typedef struct {
  bool on;
  bool refused;            /* holds `(?m)` or a POSIX class: a syntax error once the rest of the pattern parses */
  bool unobserved;         /* holds a construct no production answer records */
  bool ungreedy;           /* holds `(?U)` */
  bool ungreedy_sensitive; /* holds something `(?U)` could change */
  bool plain_error;        /* the parse failed in a way production answers as a syntax error */
} re2_pipeline_t;

typedef struct {
  const uint32_t *cps;
  size_t len;
  size_t pos;
  uint8_t flags;
  bool multi_line;
  uint32_t groups;
  uint32_t depth;
  femu_re2_err_t err;
  femu_re2_diagnostic_t *detail;
  re2_pipeline_t pipeline;
  re2_name_span_t names[RE2_MAX_NAMED_GROUPS];
  uint32_t name_count;

  femu_re2_class_t *class_buf;
  uint32_t class_cap;
  uint32_t class_count;

  re2_ast_node_t *ast_pool;
  uint32_t ast_count;
  uint32_t ast_cap;
} re2_parser_t;

static re2_ast_node_t *alloc_ast(re2_parser_t *p, re2_ast_kind_t kind) {
  if (p->ast_count >= p->ast_cap) {
    p->err = FEMU_RE2_ERR_STATE_LIMIT;
    return NULL;
  }
  re2_ast_node_t *n = &p->ast_pool[p->ast_count++];
  memset(n, 0, sizeof(*n));
  n->kind = kind;
  return n;
}



static bool parse_named_unicode(const uint32_t *cps, size_t n, uint16_t *out_bit) {
  char buf[32];
  if (!re2_ascii_name_ok(cps, n)) return false;
  for (size_t i = 0U; i < n; i++) buf[i] = (char)cps[i];
  buf[n] = '\0';
  for (uint16_t i = 0; i < sizeof(unicode_groups) / sizeof(unicode_groups[0]); i++) {
    if (strcmp(buf, unicode_groups[i].name) == 0) {
      *out_bit = i;
      return true;
    }
  }
  return false;
}

typedef enum {
  ESC_CHAR = 0,
  ESC_PERL_DIGIT,
  ESC_PERL_WORD,
  ESC_PERL_SPACE,
  ESC_NAMED,
  ESC_ASSERT
} re2_esc_kind_t;

typedef struct {
  re2_esc_kind_t kind;
  bool positive;
  uint32_t val; /* cp, named mask bit, or assert kind */
} re2_esc_item_t;

/* Save expanded characters before the parser releases its decoding buffers. */
static void re2_cause(femu_re2_diagnostic_t *detail, const char *prefix, const uint32_t *chars,
                      size_t count, const char *suffix) {
  if (detail == NULL) return;
  detail->prefix = prefix;
  detail->suffix = suffix;
  for (size_t i = 0; i < count; ++i) {
    uint8_t bytes[4];
    uint32_t width = (uint32_t)re2_encode_elem(chars[i], false, bytes);
    if (!femu_re2_can_emit_states(detail->length, width, FEMU_RE2_MAX_PATTERN_BYTES)) {
      detail->category = "resource";
      return;
    }
    memcpy(detail->argument + detail->length, bytes, width);
    detail->length += width;
  }
}

/* Reads up to `more` further octal digits after an escape whose first digits gave `value`. */
static uint32_t parse_octal_digits(re2_parser_t *p, uint32_t value, uint32_t more) {
  for (uint32_t k = 0U; k < more && p->pos < p->len; k++) {
    if (!re2_octal_step(value, p->cps[p->pos], &value)) break;
    p->pos++;
  }
  return value;
}

static bool parse_escape_item(re2_parser_t *p, bool in_class, re2_esc_item_t *out) {
  if (p->pos >= p->len) {
    p->pipeline.plain_error = true;
    p->err = FEMU_RE2_ERR_SYNTAX;
    if (p->detail != NULL) p->detail->prefix = "dangling escape";
    return false;
  }
  uint32_t e = p->cps[p->pos++];
  memset(out, 0, sizeof(*out));
  switch (re2_escape_kind(e)) {
    case 1U: out->kind = ESC_PERL_DIGIT; out->positive = true; return true;
    case 2U: out->kind = ESC_PERL_DIGIT; out->positive = false; return true;
    case 3U: out->kind = ESC_PERL_WORD;  out->positive = true; return true;
    case 4U: out->kind = ESC_PERL_WORD;  out->positive = false; return true;
    case 5U:
    case 6U:
      out->kind = ESC_PERL_SPACE;
      out->positive = e == 's';
      out->val = p->pipeline.on; /* only a pipeline's \s holds VT */
      return true;
    case 7U:
      p->pipeline.unobserved |= e != 't';
      out->kind = ESC_CHAR;
      out->val = re2_escape_control(e);
      return true;
    case 8U:
      p->pipeline.unobserved = true;
      out->kind = ESC_CHAR;
      out->val = parse_octal_digits(p, 0U, 2U);
      return true;
    case 9U: {
      /* RE2 reads a nonzero digit as octal only when another octal digit follows. */
      uint32_t first = 0U;
      size_t start = p->pos;
      p->pipeline.unobserved = true;
      if (re2_octal_step(0U, e, &first)) out->val = parse_octal_digits(p, first, 2U);
      if (p->pos == start) {
        p->err = FEMU_RE2_ERR_BACKREF_UNSUPPORTED;
        return false;
      }
      out->kind = ESC_CHAR;
      return true;
    }
    case 10U: {
      uint64_t val = 0ULL;
      size_t count = 0U;
      if (p->pos < p->len && p->cps[p->pos] == '{') {
        p->pos++;
        while (p->pos < p->len) {
          uint32_t hv = 0U;
          if (!parse_hex_digit(p->cps[p->pos], &hv)) break;
          p->pos++;
          count++;
          val = re2_hex_step(val, hv);
        }
        if (p->pos >= p->len || p->cps[p->pos] != '}') {
          p->pipeline.plain_error = p->pos >= p->len;
          p->err = FEMU_RE2_ERR_SYNTAX;
          if (p->detail != NULL) p->detail->prefix = "unterminated \\x{...}";
          return false;
        }
        if (count == 0U) {
          p->err = FEMU_RE2_ERR_SYNTAX;
          if (p->detail != NULL) p->detail->prefix = "\\x names no character";
          return false;
        }
        p->pos++;
      } else {
        for (uint32_t k = 0U; k < 2U; k++) {
          uint32_t hv = 0U;
          if (p->pos >= p->len || !parse_hex_digit(p->cps[p->pos], &hv)) {
            p->pipeline.plain_error = p->pos >= p->len;
            p->err = FEMU_RE2_ERR_SYNTAX;
            if (p->detail != NULL) p->detail->prefix = "\\x needs two hex digits";
            return false;
          }
          p->pos++;
          val = re2_hex_step(val, hv);
        }
      }
      if (!re2_scalar(val)) {
        p->err = FEMU_RE2_ERR_SYNTAX;
        if (p->detail != NULL) p->detail->prefix = "\\x names no character";
        return false;
      }
      out->kind = ESC_CHAR;
      out->val = (uint32_t)val;
      return true;
    }
    case 11U:
    case 12U: {
      size_t name_start = p->pos;
      size_t name_len = 0U;
      bool braces = p->pos < p->len && p->cps[p->pos] == '{';
      if (braces) {
        p->pos++;
        name_start = p->pos;
        while (p->pos < p->len && p->cps[p->pos] != '}') {
          p->pos++;
        }
        if (p->pos >= p->len || p->cps[p->pos] != '}') {
          p->pipeline.plain_error = true;
          p->err = FEMU_RE2_ERR_SYNTAX;
          if (p->detail != NULL) p->detail->prefix = "unterminated \\p{...}";
          return false;
        }
        name_len = p->pos - name_start;
        p->pos++;
      } else {
        if (p->pos >= p->len) {
          p->pipeline.plain_error = true;
          p->err = FEMU_RE2_ERR_SYNTAX;
          if (p->detail != NULL) p->detail->prefix = "dangling \\p";
          return false;
        }
        name_start = p->pos;
        name_len = 1U;
        p->pos++;
      }
      uint16_t bit = 0U;
      bool invert = name_len > 0 && p->cps[name_start] == '^';
      if (!parse_named_unicode(&p->cps[name_start + invert], name_len - invert, &bit)) {
        p->err = FEMU_RE2_ERR_SYNTAX;
        re2_cause(p->detail, "unknown class \\p{", p->cps + name_start, name_len, "}");
        return false;
      }
      p->pipeline.unobserved |= in_class || e != 'p' || !re2_property_recorded(p->cps, name_start, name_len, braces);
      out->kind = ESC_NAMED;
      out->positive = (e == 'p') != invert;
      out->val = bit;
      return true;
    }
    case 13U: {
      if (in_class) {
        p->err = FEMU_RE2_ERR_SYNTAX;
        if (p->detail != NULL) p->detail->prefix = "invalid escape in class";
        return false;
      }
      p->pipeline.unobserved |= e == 'A' || e == 'z';
      out->kind = ESC_ASSERT;
      out->val = re2_escape_assert(e);
      return true;
    }
    case 14U:
      p->pipeline.unobserved |= !re2_meta_cp(e);
      out->kind = ESC_CHAR;
      out->val = e;
      return true;
    default:
      p->err = FEMU_RE2_ERR_SYNTAX;
      re2_cause(p->detail, "unknown escape \\", p->cps + p->pos - 1U, 1U, "");
      return false;
  }
}

/* Adds a range. With `ascii_fold` it also holds the other case of its ASCII letters, whose class does not fold. */
static bool add_class_range(femu_re2_class_t *cls, uint32_t lo, uint32_t hi, bool ascii_fold, femu_re2_err_t *err) {
  for (uint32_t b = 0U; b < 128U; b++) {
    bool held = cp_in_range_folded(lo, hi, b, cls->case_insensitive) ||
                (ascii_fold && cp_in_range_folded(lo, hi, re2_ascii_other_case(b), false));
    cls->ascii_bits[b / 64U] |= (uint64_t)held << (b % 64U);
  }
  return re2_class_push_range(cls, lo, hi, err);
}

/* Records whether a POSIX or `\w` item (`positive` false for its complement) holds U+017F and U+212A under `(?i)`,
 * the only non-ASCII members of orbits containing ASCII letters in Unicode 15.1. */
static void class_note_ascii_fold(femu_re2_class_t *cls, re2_posix_kind_t pk, bool positive) {
  cls->fold_long_s |= posix_contains_folded(pk, 0x017FU, true) == positive;
  cls->fold_kelvin |= posix_contains_folded(pk, 0x212AU, true) == positive;
}

static void apply_esc_to_class(femu_re2_class_t *cls, const re2_esc_item_t *esc) {
  switch (esc->kind) {
    case ESC_PERL_DIGIT:
      for (uint32_t b = 0U; b < 128U; b++) {
        bool is_d = posix_contains_ascii(RE2_POSIX_DIGIT, b);
        if (is_d == esc->positive) femu_re2_bitset256_set(cls->ascii_bits, (uint8_t)b);
      }
      if (!esc->positive) {
        cls->ascii_complement = true;
        cls->unfolded_nonascii = true;
      }
      break;
    case ESC_PERL_WORD:
      for (uint32_t b = 0U; b < 128U; b++) {
        bool is_w = posix_contains_folded(RE2_POSIX_WORD, b, cls->case_insensitive);
        if (is_w == esc->positive) femu_re2_bitset256_set(cls->ascii_bits, (uint8_t)b);
      }
      if (!esc->positive) cls->ascii_complement = true;
      class_note_ascii_fold(cls, RE2_POSIX_WORD, esc->positive);
      break;
    case ESC_PERL_SPACE:
      for (uint32_t b = 0U; b < 128U; b++) {
        bool is_s = re2_perl_space(b) || (esc->val != 0U && b == 0x0BU);
        if (is_s == esc->positive) femu_re2_bitset256_set(cls->ascii_bits, (uint8_t)b);
      }
      if (!esc->positive) {
        cls->ascii_complement = true;
        cls->unfolded_nonascii = true;
      }
      break;
    case ESC_NAMED:
      for (uint32_t b = 0U; b < 128U; b++) {
        if (named_item_matches((uint16_t)esc->val, esc->positive, b, cls->case_insensitive)) {
          femu_re2_bitset256_set(cls->ascii_bits, (uint8_t)b);
        }
      }
      femu_re2_bitset256_set(cls->properties[!esc->positive], (uint8_t)esc->val);
      cls->has_properties = true;
      break;
    default:
      break;
  }
}

static void finalize_class(femu_re2_class_t *cls) {
  re2_finish_ascii_bits(cls->ascii_bits, cls->negated);
}

static re2_ast_node_t *parse_alt(re2_parser_t *p);

static re2_ast_node_t *make_single_esc_class(re2_parser_t *p, const re2_esc_item_t *esc) {
  p->pipeline.ungreedy_sensitive = true;
  p->pipeline.unobserved |= re2_folds_when(p->pipeline.on, p->flags);
  if (p->class_count >= p->class_cap) {
    p->err = FEMU_RE2_ERR_STATE_LIMIT;
    return NULL;
  }
  uint32_t idx = p->class_count++;
  femu_re2_class_t *cls = &p->class_buf[idx];
  memset(cls, 0, sizeof(*cls));
  cls->negated = false;
  cls->case_insensitive = re2_folds_when(!p->pipeline.on, p->flags);
  apply_esc_to_class(cls, esc);
  finalize_class(cls);

  re2_ast_node_t *n = alloc_ast(p, RE2_AST_CLASS);
  if (n == NULL) return NULL;
  n->flags = p->flags;
  n->aux = (uint16_t)idx;
  return n;
}

static re2_ast_node_t *parse_bracket_class(re2_parser_t *p) {
  bool ascii_fold = re2_folds_when(p->pipeline.on, p->flags);
  p->pipeline.ungreedy_sensitive = true;
  p->pipeline.unobserved |= ascii_fold;
  if (p->class_count >= p->class_cap) {
    p->err = FEMU_RE2_ERR_STATE_LIMIT;
    return NULL;
  }
  uint32_t idx = p->class_count++;
  femu_re2_class_t *cls = &p->class_buf[idx];
  memset(cls, 0, sizeof(*cls));
  cls->case_insensitive = re2_folds_when(!p->pipeline.on, p->flags);

  if (p->pos < p->len && p->cps[p->pos] == '^') {
    cls->negated = true;
    p->pos++;
  }
  bool first = true;
  for (;;) {
    if (p->pos + 1U < p->len && p->cps[p->pos] == '[' && p->cps[p->pos + 1U] == ':') {
      size_t save = p->pos;
      p->pos += 2U;
      bool neg_item = false;
      if (p->pos < p->len && p->cps[p->pos] == '^') {
        neg_item = true;
        p->pos++;
      }
      size_t name_start = p->pos;
      while (p->pos < p->len) {
        uint32_t c = p->cps[p->pos];
        bool alnum = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
        if (!alnum) break;
        p->pos++;
      }
      size_t name_len = p->pos - name_start;
      if (p->pos + 1U < p->len && p->cps[p->pos] == ':' && p->cps[p->pos + 1U] == ']') {
        p->pos += 2U;
        p->pipeline.refused = true;
        re2_posix_kind_t pk = RE2_POSIX_ALNUM;
        if (!parse_posix_name(&p->cps[name_start], name_len, &pk)) {
          p->err = FEMU_RE2_ERR_SYNTAX;
          re2_cause(p->detail, "unknown POSIX class [:", p->cps + name_start, name_len, ":]");
          return NULL;
        }
        for (uint32_t b = 0U; b < 128U; b++) {
          bool hit = posix_contains_folded(pk, b, cls->case_insensitive);
          if (hit == !neg_item) {
            femu_re2_bitset256_set(cls->ascii_bits, (uint8_t)b);
          }
        }
        if (neg_item) {
          cls->ascii_complement = true;
        }
        class_note_ascii_fold(cls, pk, !neg_item);
        first = false;
        continue;
      }
      p->pos = save;
    }

    if (p->pos >= p->len) {
      p->pipeline.plain_error = true;
      p->err = FEMU_RE2_ERR_SYNTAX;
      if (p->detail != NULL) p->detail->prefix = "unterminated class";
      return NULL;
    }
    /* The reference reads `&&`, `--`, `~~` and a nested `[` as set notation, which no production answer records. */
    p->pipeline.unobserved |= p->cps[p->pos] == '[' || re2_set_operator(p->cps, p->len, p->pos);
    uint32_t c = p->cps[p->pos++];
    if (c == ']' && !first) {
      break;
    }
    first = false;

    uint32_t lo = c;
    if (c == '\\') {
      re2_esc_item_t esc;
      if (!parse_escape_item(p, true, &esc)) return NULL;
      if (esc.kind == ESC_CHAR) {
        lo = esc.val;
      } else {
        apply_esc_to_class(cls, &esc);
        continue;
      }
    } else if (c >= FEMU_RE2_LONE_BASE) {
      /* Reference `reject_lone_in_class`: a lone surrogate cannot be a class member. */
      p->err = FEMU_RE2_ERR_LONE_IN_CLASS;
      return NULL;
    }

    if (re2_class_dash(p->cps, p->len, p->pos)) {
      p->pos++;
      uint32_t hi_c = p->cps[p->pos++];
      uint32_t hi = hi_c;
      if (hi_c == '\\') {
        re2_esc_item_t esc;
        if (!parse_escape_item(p, true, &esc)) return NULL;
        if (esc.kind != ESC_CHAR) {
          p->err = FEMU_RE2_ERR_SYNTAX;
          if (p->detail != NULL) p->detail->prefix = "bad range end";
          return NULL;
        }
        hi = esc.val;
      } else if (hi_c >= FEMU_RE2_LONE_BASE) {
        p->err = FEMU_RE2_ERR_SYNTAX;
        if (p->detail != NULL) {
          p->detail->category = "surrogate";
          p->detail->prefix = "a lone surrogate in a class";
        }
        return NULL;
      }
      if (hi < lo) {
        p->err = FEMU_RE2_ERR_SYNTAX;
        if (p->detail != NULL) p->detail->prefix = "invalid range";
        return NULL;
      }
      if (!add_class_range(cls, lo, hi, ascii_fold, &p->err)) return NULL;
    } else {
      if (!add_class_range(cls, lo, lo, ascii_fold, &p->err)) return NULL;
    }
  }

  finalize_class(cls);
  re2_ast_node_t *n = alloc_ast(p, RE2_AST_CLASS);
  if (n == NULL) return NULL;
  n->flags = p->flags;
  n->aux = (uint16_t)idx;
  return n;
}

/* Reads the name and closing `>` of a named group from `p->pos`, and records it for the group `p` opens next. */
static bool parse_group_name(re2_parser_t *p) {
  size_t start = p->pos;
  size_t end = re2_name_end(p->cps, p->len, start);
  bool ok = end > start && re2_cp_is(p->cps, p->len, end, '>') && p->name_count < RE2_MAX_NAMED_GROUPS;
  if (ok && p->pipeline.on) ok = p->cps[start] < '0' || p->cps[start] > '9';
  for (uint32_t i = 0U; ok && i < p->name_count; i++) {
    ok = p->names[i].len != end - start ||
         memcmp(p->cps + p->names[i].start, p->cps + start, (end - start) * sizeof(uint32_t)) != 0;
  }
  if (!ok) {
    p->err = FEMU_RE2_ERR_SYNTAX;
    if (p->detail != NULL) p->detail->prefix = "bad group name";
    return false;
  }
  p->names[p->name_count++] = (re2_name_span_t){p->groups + 1U, (uint32_t)start, (uint32_t)(end - start)};
  p->pos = end + 1U;
  return true;
}

static re2_ast_node_t *parse_group(re2_parser_t *p) {
  if (p->depth + 1U > FEMU_RE2_MAX_GROUP_DEPTH) {
    p->err = FEMU_RE2_ERR_NESTING_TOO_DEEP;
    return NULL;
  }
  p->depth++;

  uint8_t outer_flags = p->flags;
  bool outer_ml = p->multi_line;
  bool capturing = true;

  if (p->pos < p->len && p->cps[p->pos] == '?') {
    p->pos++;
    capturing = false;
    if (p->pos >= p->len) {
      p->pipeline.plain_error = true;
      p->err = FEMU_RE2_ERR_SYNTAX;
      if (p->detail != NULL) p->detail->prefix = "bad group";
      p->depth--;
      return NULL;
    }
    uint32_t opener = re2_group_opener(p->cps[p->pos]);
    /* Only a pipeline also reads `(?<name>...)`. */
    bool bare_name = p->pipeline.on && p->cps[p->pos] == '<' && !re2_cp_is(p->cps, p->len, p->pos + 1U, '=') &&
                     !re2_cp_is(p->cps, p->len, p->pos + 1U, '!');
    if (opener == 0U) {
      p->pos++;
    } else if (bare_name || (opener == 3U && re2_cp_is(p->cps, p->len, p->pos + 1U, '<'))) {
      p->pipeline.unobserved |= bare_name;
      p->pos += bare_name ? 1U : 2U;
      capturing = true;
      if (!parse_group_name(p)) {
        p->depth--;
        return NULL;
      }
    } else if (opener == 1U || opener == 3U) {
      p->err = FEMU_RE2_ERR_LOOKAROUND_UNSUPPORTED;
      p->depth--;
      return NULL;
    } else {
      bool negate = false;
      uint32_t letters = 0U;
      uint32_t letter = 0U;
      for (;;) {
        if (p->pos >= p->len) {
          p->err = FEMU_RE2_ERR_SYNTAX;
          if (p->detail != NULL) p->detail->prefix = "bad group flags";
          p->depth--;
          return NULL;
        }
        uint32_t flag = re2_flag_kind(p->cps[p->pos++]);
        if (flag >= 6U && flag <= 7U) {
          p->pipeline.unobserved |= !re2_flags_recorded(flag == 7U, letters, negate, letter);
          if (p->pipeline.on && letters == 0U) {
            /* `(?)` lacks its flags, which production answers as a missing repetition operand; `(?-)` and `(?-:` do not. */
            p->pipeline.plain_error = !negate;
            flag = 0U;
          }
        } else if (flag == 5U) {
          letter = 0U;
        } else {
          letters++;
          letter = flag;
        }
        if (flag == 1U) {
          if (negate) p->flags &= (uint8_t)~FEMU_RE2_FLAG_ICASE;
          else p->flags |= FEMU_RE2_FLAG_ICASE;
        } else if (flag == 2U) {
          if (negate) p->flags &= (uint8_t)~FEMU_RE2_FLAG_DOT_ALL;
          else p->flags |= FEMU_RE2_FLAG_DOT_ALL;
        } else if (flag == 3U) {
          p->multi_line = !negate;
          p->pipeline.refused |= !negate;
        } else if (flag == 4U) {
          p->pipeline.ungreedy = true; /* accepted without effect */
        } else if (flag == 8U && p->pipeline.on) {
          /* Production reads \d, \s, \w and \b as ASCII with and without `u`. */
        } else if (flag == 5U) {
          negate = true;
        } else if (flag == 6U) {
          break;
        } else if (flag == 7U) {
          /* Inline `(?flags)` keeps modified flags active in enclosing scope (`regex.rs:614`) */
          p->depth--;
          re2_ast_node_t *flags_only = alloc_ast(p, RE2_AST_EMPTY);
          if (flags_only != NULL) flags_only->aux = RE2_EMPTY_FLAGS;
          return flags_only;
        } else {
          p->err = FEMU_RE2_ERR_SYNTAX;
          if (p->detail != NULL) p->detail->prefix = "bad group flags";
          p->depth--;
          return NULL;
        }
      }
    }
  }

  uint16_t group_idx = 0U;
  if (capturing) {
    p->groups++;
    if (p->groups <= FEMU_RE2_MAX_GROUPS) {
      group_idx = (uint16_t)p->groups;
    }
  }

  re2_ast_node_t *inner = parse_alt(p);
  if (inner == NULL) {
    p->depth--;
    return NULL;
  }
  if (p->pos >= p->len || p->cps[p->pos] != ')') {
    p->pipeline.plain_error = true;
    p->err = FEMU_RE2_ERR_SYNTAX;
    if (p->detail != NULL) p->detail->prefix = "unterminated group";
    p->depth--;
    return NULL;
  }
  p->pos++;
  p->flags = outer_flags;
  p->multi_line = outer_ml;
  p->depth--;

  re2_ast_node_t *g = alloc_ast(p, RE2_AST_GROUP);
  if (g == NULL) return NULL;
  g->aux = group_idx;
  g->left = inner;
  return g;
}

static re2_ast_node_t *parse_atom(re2_parser_t *p) {
  if (p->pos >= p->len) {
    p->err = FEMU_RE2_ERR_SYNTAX;
    return NULL;
  }
  uint32_t c = p->cps[p->pos++];
  if (c == '{' && p->pipeline.on) {
    /* The reference has no literal `{`: one with nothing before it lacks its operand. */
    p->pipeline.plain_error = true;
    p->err = FEMU_RE2_ERR_SYNTAX;
    return NULL;
  }
  switch (re2_atom_kind(c)) {
    case 1U: { /* . */
      p->pipeline.ungreedy_sensitive = true;
      re2_ast_node_t *n = alloc_ast(p, RE2_AST_ANY);
      if (n != NULL) n->flags = p->flags;
      return n;
    }
    case 2U: /* ^ */
    case 3U: { /* $ */
      re2_ast_node_t *n = alloc_ast(p, RE2_AST_ASSERT);
      if (n != NULL) n->aux = re2_anchor(c == '$', p->multi_line);
      return n;
    }
    case 4U: /* ( */
      return parse_group(p);
    case 5U: /* ) * + ? */
      p->pipeline.plain_error = true;
      p->err = FEMU_RE2_ERR_SYNTAX;
      re2_cause(p->detail, "nothing to repeat before ", p->cps + p->pos - 1U, 1U, "");
      return NULL;
    case 6U: /* [ */
      return parse_bracket_class(p);
    case 7U: { /* \ */
      re2_esc_item_t esc;
      if (!parse_escape_item(p, false, &esc)) return NULL;
      if (esc.kind == ESC_CHAR) {
        re2_ast_node_t *n = alloc_ast(p, RE2_AST_CHAR);
        if (n != NULL) {
          n->flags = p->flags;
          n->cp = esc.val;
        }
        return n;
      }
      if (esc.kind == ESC_ASSERT) {
        re2_ast_node_t *n = alloc_ast(p, RE2_AST_ASSERT);
        if (n != NULL) n->aux = (uint16_t)esc.val;
        return n;
      }
      return make_single_esc_class(p, &esc);
    }
    default: {
      re2_ast_node_t *n = alloc_ast(p, RE2_AST_CHAR);
      if (n != NULL) {
        n->flags = p->flags;
        n->cp = c;
      }
      return n;
    }
  }
}

static re2_ast_node_t *parse_quantified(re2_parser_t *p, re2_ast_node_t *atom) {
  if (p->pos >= p->len) return atom;
  uint32_t c = p->cps[p->pos];
  uint32_t min_rep = 0U;
  uint32_t max_rep = 0U;
  bool has_max = false;

  if (c == '*') {
    min_rep = 0U;
    has_max = false;
    p->pos++;
  } else if (c == '+') {
    min_rep = 1U;
    has_max = false;
    p->pos++;
  } else if (c == '?') {
    min_rep = 0U;
    max_rep = 1U;
    has_max = true;
    p->pos++;
  } else if (c == '{') {
    p->pipeline.unobserved = true;
    uint64_t mn = 0ULL;
    size_t start1 = p->pos + 1U;
    size_t end1 = re2_digits_end(p->cps, p->len, start1);
    bool written = re2_count_written(start1, end1, end1 > start1 ? p->cps[start1] : 0U);
    bool overflow = re2_count_run(p->cps, start1, end1, &mn);
    uint64_t mx = mn;
    size_t close = end1;
    has_max = true;
    if (re2_cp_is(p->cps, p->len, end1, ',')) {
      size_t start2 = end1 + 1U;
      close = re2_digits_end(p->cps, p->len, start2);
      has_max = close > start2;
      if (has_max) {
        written = written && re2_count_written(start2, close, p->cps[start2]);
        overflow = re2_count_run(p->cps, start2, close, &mx) || overflow;
      }
    }
    if (!written || !re2_cp_is(p->cps, p->len, close, '}')) {
      /* RE2 reads a `{` that opens no repeat count as a literal, which the next atom takes; a pipeline refuses it. */
      if (!p->pipeline.on) return atom;
      p->err = FEMU_RE2_ERR_SYNTAX;
      return NULL;
    }
    p->pos = close + 1U;
    uint32_t min32 = re2_repeat_clamp(mn);
    uint32_t max32 = re2_repeat_clamp(mx);
    if (!femu_re2_repeat_bounds_valid(min32, max32, has_max)) {
      p->err = FEMU_RE2_ERR_REPEAT_RANGE;
      if (p->detail != NULL) p->detail->prefix = overflow ? "bad repeat" : "repeat out of range";
      return NULL;
    }
    min_rep = min32;
    max_rep = max32;
  } else {
    return atom;
  }

  bool greedy = true;
  if (p->pos < p->len && p->cps[p->pos] == '?') {
    greedy = false;
    p->pos++;
  }
  if (p->pipeline.on && atom->kind == RE2_AST_EMPTY && atom->aux == RE2_EMPTY_FLAGS) {
    p->pipeline.plain_error = true;
    p->err = FEMU_RE2_ERR_SYNTAX;
    return NULL;
  }
  p->pipeline.ungreedy_sensitive |= !greedy || atom->kind != RE2_AST_CHAR;

  re2_ast_node_t *rep = alloc_ast(p, RE2_AST_REPEAT);
  if (rep == NULL) return NULL;
  rep->left = atom;
  rep->min_rep = min_rep;
  rep->max_rep = max_rep;
  rep->has_max = has_max;
  rep->greedy = greedy;
  return rep;
}

static re2_ast_node_t *parse_seq(re2_parser_t *p) {
  re2_ast_node_t *head = NULL;
  re2_ast_node_t *tail = NULL;
  while (!re2_seq_end(p->cps, p->len, p->pos)) {
    re2_ast_node_t *atom = parse_atom(p);
    if (atom == NULL) return NULL;
    re2_ast_node_t *item = parse_quantified(p, atom);
    if (item == NULL) return NULL;
    if (head == NULL) {
      head = item;
      tail = item;
    } else {
      tail->next_sibling = item;
      tail = item;
    }
  }
  if (head == NULL) {
    return alloc_ast(p, RE2_AST_EMPTY);
  }
  if (head->next_sibling == NULL) {
    return head;
  }
  re2_ast_node_t *seq = alloc_ast(p, RE2_AST_SEQ);
  if (seq == NULL) return NULL;
  seq->left = head;
  return seq;
}

/* The alternatives are siblings under one node, so their number does not deepen the recursion. */
static re2_ast_node_t *parse_alt(re2_parser_t *p) {
  re2_ast_node_t *first = parse_seq(p);
  if (first == NULL) return NULL;
  re2_ast_node_t *last = first;
  while (re2_cp_is(p->cps, p->len, p->pos, '|')) {
    p->pos++;
    re2_ast_node_t *next = parse_seq(p);
    if (next == NULL) return NULL;
    last->next_sibling = next;
    last = next;
  }
  if (last == first) return first;
  re2_ast_node_t *alt = alloc_ast(p, RE2_AST_ALT);
  if (alt == NULL) return NULL;
  alt->left = first;
  return alt;
}

/* --- Thompson / PikeVM Bytecode Emitter --- */

typedef struct {
  femu_re2_inst_t *insts;
  uint32_t cap;
  uint32_t count;
  femu_re2_err_t err;
} re2_emitter_t;

static bool emit_alloc(re2_emitter_t *e, uint8_t op, uint32_t *out_pc) {
  if (!femu_re2_can_emit_states(e->count, 1U, e->cap)) {
    e->err = FEMU_RE2_ERR_STATE_LIMIT;
    return false;
  }
  uint32_t pc = e->count++;
  memset(&e->insts[pc], 0, sizeof(e->insts[pc]));
  e->insts[pc].op = op;
  e->insts[pc].out = pc + 1U;
  *out_pc = pc;
  return true;
}

static bool emit_ast(re2_emitter_t *e, const re2_ast_node_t *n) {
  if (n == NULL) return true;
  switch (n->kind) {
    case RE2_AST_EMPTY:
      return true;
    case RE2_AST_CHAR:
    case RE2_AST_ANY:
    case RE2_AST_CLASS:
    case RE2_AST_ASSERT: {
      /* A leaf is one instruction; ASSERT keeps no flags, CHAR its code point, CLASS and ASSERT their aux. */
      uint32_t pc = 0U;
      if (!emit_alloc(e, re2_leaf_op((uint32_t)n->kind), &pc)) return false;
      if (n->kind != RE2_AST_ASSERT) e->insts[pc].flags = n->flags;
      if (n->kind == RE2_AST_CHAR) e->insts[pc].cp = n->cp;
      if (n->kind == RE2_AST_CLASS || n->kind == RE2_AST_ASSERT) e->insts[pc].aux = n->aux;
      return true;
    }
    case RE2_AST_GROUP: {
      if (n->aux > 0U) {
        uint32_t s1 = 0U;
        if (!emit_alloc(e, FEMU_RE2_OP_SAVE, &s1)) return false;
        e->insts[s1].aux = re2_save_slot(n->aux, false);
      }
      if (!emit_ast(e, n->left)) return false;
      if (n->aux > 0U) {
        uint32_t s2 = 0U;
        if (!emit_alloc(e, FEMU_RE2_OP_SAVE, &s2)) return false;
        e->insts[s2].aux = re2_save_slot(n->aux, true);
      }
      return true;
    }
    case RE2_AST_SEQ: {
      for (const re2_ast_node_t *cur = n->left; cur != NULL; cur = cur->next_sibling) {
        if (!emit_ast(e, cur)) return false;
      }
      return true;
    }
    case RE2_AST_ALT: {
      /* Each alternative but the last is SPLIT, body, JMP. The jumps to the end, unknown until the last alternative
       * is emitted, are chained through their own targets. */
      uint32_t chain = UINT32_MAX;
      const re2_ast_node_t *cur = n->left;
      for (; cur->next_sibling != NULL; cur = cur->next_sibling) {
        uint32_t split_pc = 0U;
        uint32_t jmp_pc = 0U;
        if (!emit_alloc(e, FEMU_RE2_OP_SPLIT, &split_pc) || !emit_ast(e, cur) ||
            !emit_alloc(e, FEMU_RE2_OP_JMP, &jmp_pc)) {
          return false;
        }
        e->insts[split_pc].out1 = e->count;
        e->insts[jmp_pc].out = chain;
        chain = jmp_pc;
      }
      if (!emit_ast(e, cur)) return false;
      while (chain != UINT32_MAX) {
        uint32_t next = e->insts[chain].out;
        e->insts[chain].out = e->count;
        chain = next;
      }
      return true;
    }
    case RE2_AST_REPEAT: {
      uint32_t body = e->count;
      for (uint32_t r = 0U; r < n->min_rep; r++) {
        body = e->count;
        if (!emit_ast(e, n->left)) return false;
        if (e->count == body) break; /* further copies of an empty body add nothing */
      }
      if (n->has_max) {
        /* A bounded copy cannot cycle. Let its preferred empty path reach the continuation. */
        for (uint32_t r = n->min_rep; r < n->max_rep; r++) {
          uint32_t split;
          if (!emit_alloc(e, FEMU_RE2_OP_SPLIT, &split)) return false;
          body = e->count;
          if (!emit_ast(e, n->left)) return false;
          e->insts[split].out = re2_split_first(n->greedy, body, e->count);
          e->insts[split].out1 = re2_split_second(n->greedy, body, e->count);
        }
      } else {
        /* Compile x* as (x+)? and x{m,} as m-1 copies followed by x+.
         * The loop split must be fresh when x matches empty. Revisiting the entry split
         * would discard the preferred exit along with the cycle in the sparse set. */
        uint32_t entry = 0U;
        if (n->min_rep == 0U) {
          if (!emit_alloc(e, FEMU_RE2_OP_SPLIT, &entry)) return false;
          body = e->count;
          if (!emit_ast(e, n->left)) return false;
        }
        uint32_t loop;
        if (!emit_alloc(e, FEMU_RE2_OP_SPLIT, &loop)) return false;
        e->insts[loop].out = re2_split_first(n->greedy, body, e->count);
        e->insts[loop].out1 = re2_split_second(n->greedy, body, e->count);
        if (n->min_rep == 0U) e->insts[entry] = e->insts[loop];
      }
      return true;
    }
  }
  return false;
}

/* Copies the group names of the parsed pattern into the program, in one allocation with their (ASCII) texts. */
static bool store_names(const re2_parser_t *p, femu_re2_prog_t *prog) {
  if (p->name_count == 0U) return true;
  size_t bytes = 0U;
  for (uint32_t i = 0U; i < p->name_count; i++) bytes += p->names[i].len;
  femu_re2_group_name_t *names = (femu_re2_group_name_t *)malloc(p->name_count * sizeof(*names) + bytes);
  if (names == NULL) return false;
  uint8_t *text = (uint8_t *)(names + p->name_count);
  for (uint32_t i = 0U; i < p->name_count; i++) {
    const re2_name_span_t *span = &p->names[i];
    names[i] = (femu_re2_group_name_t){span->group, span->len, text};
    re2_copy_name(p->cps + span->start, span->len, text);
    text += span->len;
  }
  prog->names = names;
  prog->num_names = p->name_count;
  return true;
}

/* `pipeline` selects the pipeline syntax and receives what it found. With `keep_names` the caller owns
 * `out_prog->names`. */
static femu_re2_err_t compile_into_mode(femu_slice_t pattern,
                                        bool allow_wtf8, femu_re2_diagnostic_t *detail,
                                        re2_pipeline_t *pipeline, bool keep_names,
                                        femu_re2_inst_t *inst_buf,
                                        uint32_t inst_cap,
                                        femu_re2_class_t *class_buf,
                                        uint32_t class_cap,
                                        femu_re2_prog_t *out_prog) {
  if (out_prog == NULL || inst_buf == NULL || inst_cap == 0U ||
      (pattern.len > 0U && pattern.ptr == NULL)) {
    return FEMU_RE2_ERR_SYNTAX;
  }
  memset(out_prog, 0, sizeof(*out_prog));
  if (pattern.len > FEMU_RE2_MAX_PATTERN_BYTES) {
    return FEMU_RE2_ERR_PATTERN_TOO_LONG;
  }
  if (!allow_wtf8 && pattern.len > 0U && !femu_utf8_validate(pattern.ptr, pattern.len)) {
    return FEMU_RE2_ERR_INVALID_UTF8;
  }

  /* Decode UTF-8/WTF-8 pattern and expand `\Q...\E` quoted literals (at most twice the pattern's code points) */
  uint32_t small_raw_cps[32];
  uint32_t small_exp_cps[66];
  uint32_t *raw_cps = small_raw_cps;
  uint32_t *exp_cps = small_exp_cps;
  bool heap_cps_bufs = false;
  if (pattern.len > 32U) {
    raw_cps = (uint32_t *)malloc(FEMU_RE2_MAX_PATTERN_BYTES * sizeof(uint32_t));
    exp_cps = (uint32_t *)malloc((FEMU_RE2_MAX_PATTERN_BYTES * 2U + 2U) * sizeof(uint32_t));
    if (raw_cps == NULL || exp_cps == NULL) {
      free(raw_cps);
      free(exp_cps);
      return FEMU_RE2_ERR_OOM;
    }
    heap_cps_bufs = true;
  }

  size_t raw_len = 0U;
  size_t at = 0U;
  while (at < pattern.len) {
    uint32_t elem = 0U;
    size_t w = re2_step_elem(pattern.ptr, pattern.len, at, allow_wtf8, &elem);
    if (w == 0U) {
      if (heap_cps_bufs) {
        free(raw_cps);
        free(exp_cps);
      }
      return FEMU_RE2_ERR_INVALID_UTF8;
    }
    raw_cps[raw_len++] = elem;
    at += w;
  }

  size_t exp_len = 0U;
  bool quoting = false;
  bool quoted = false;
  size_t idx = 0U;
  while (idx < raw_len) {
    uint32_t c = raw_cps[idx];
    if (quoting) {
      if (c == '\\' && idx + 1U < raw_len && raw_cps[idx + 1U] == 'E') {
        quoting = false;
        idx += 2U;
        continue;
      }
      if (is_ascii_punct_cp(c)) {
        exp_cps[exp_len++] = '\\';
      }
      exp_cps[exp_len++] = c;
      idx++;
    } else {
      if (c == '\\' && idx + 1U < raw_len) {
        if (raw_cps[idx + 1U] == 'Q') {
          quoting = true;
          quoted = true;
          idx += 2U;
          continue;
        }
        exp_cps[exp_len++] = c;
        exp_cps[exp_len++] = raw_cps[idx + 1U];
        idx += 2U;
        continue;
      }
      exp_cps[exp_len++] = c;
      idx++;
    }
  }

  femu_re2_err_t nest_err = check_pattern_nesting_cps(exp_cps, exp_len);
  if (nest_err != FEMU_RE2_OK) {
    if (heap_cps_bufs) {
      free(raw_cps);
      free(exp_cps);
    }
    return nest_err;
  }

  re2_ast_node_t small_ast_pool[64];
  re2_ast_node_t *ast_pool = small_ast_pool;
  uint32_t ast_cap = 64U;
  bool heap_ast = false;
  if (exp_len > 24U) {
    ast_cap = re2_ast_capacity(exp_len);
    ast_pool = (re2_ast_node_t *)malloc(ast_cap * sizeof(re2_ast_node_t));
    if (ast_pool == NULL) {
      if (heap_cps_bufs) {
        free(raw_cps);
        free(exp_cps);
      }
      return FEMU_RE2_ERR_OOM;
    }
    heap_ast = true;
  }

  re2_parser_t p;
  memset(&p, 0, sizeof(p));
  p.cps = exp_cps;
  p.detail = detail;
  p.len = exp_len;
  p.class_buf = class_buf;
  p.class_cap = class_cap;
  p.ast_pool = ast_pool;
  p.ast_cap = ast_cap;
  if (pipeline != NULL) {
    p.pipeline.on = true;
    p.pipeline.unobserved = quoted;
    p.flags = FEMU_RE2_FLAG_ASCII;
  }

  re2_ast_node_t *root = parse_alt(&p);
  if (pipeline != NULL) {
    *pipeline = p.pipeline;
    if (root != NULL && p.pos < p.len) pipeline->plain_error = true;
  }
  if (root == NULL) {
    if (heap_ast) free(ast_pool);
    if (heap_cps_bufs) {
      free(raw_cps);
      free(exp_cps);
    }
    return p.err != FEMU_RE2_OK ? p.err : FEMU_RE2_ERR_SYNTAX;
  }
  if (p.pos < p.len) {
    if (detail != NULL) detail->prefix = "unexpected )";
    if (heap_ast) free(ast_pool);
    if (heap_cps_bufs) {
      free(raw_cps);
      free(exp_cps);
    }
    return FEMU_RE2_ERR_SYNTAX;
  }
  bool named = !keep_names || store_names(&p, out_prog);
  if (heap_cps_bufs) {
    free(raw_cps);
    free(exp_cps);
  }
  if (!named) {
    if (heap_ast) free(ast_pool);
    return FEMU_RE2_ERR_OOM;
  }

  re2_emitter_t em;
  memset(&em, 0, sizeof(em));
  em.insts = inst_buf;
  em.cap = inst_cap;

  bool ok = emit_ast(&em, root);
  uint32_t match_pc = 0U;
  if (ok) {
    ok = emit_alloc(&em, FEMU_RE2_OP_MATCH, &match_pc);
  }
  if (heap_ast) free(ast_pool);
  if (!ok) {
    free(out_prog->names);
    out_prog->names = NULL;
    out_prog->num_names = 0U;
    return em.err != FEMU_RE2_OK ? em.err : FEMU_RE2_ERR_STATE_LIMIT;
  }
  inst_buf[match_pc].out = match_pc;

  out_prog->num_states = em.count;
  out_prog->start_pc = 0U;
  out_prog->num_groups = p.groups <= FEMU_RE2_MAX_GROUPS ? p.groups : FEMU_RE2_MAX_GROUPS;
  out_prog->group_count = p.groups;
  out_prog->heap_owned = false;
  out_prog->insts = inst_buf;
  out_prog->num_classes = p.class_count;
  out_prog->classes = class_buf;
  return FEMU_RE2_OK;
}

femu_re2_err_t femu_re2_compile_into(femu_slice_t pattern,
                                     femu_re2_inst_t *inst_buf,
                                     uint32_t inst_cap,
                                     femu_re2_class_t *class_buf,
                                     uint32_t class_cap,
                                     femu_re2_prog_t *out_prog) {
  return compile_into_mode(pattern, false, NULL, NULL, false, inst_buf, inst_cap, class_buf, class_cap, out_prog);
}

static femu_re2_err_t compile_mode(femu_slice_t pattern, bool allow_wtf8, femu_re2_prog_t *out_prog,
                                   femu_re2_diagnostic_t *detail, re2_pipeline_t *pipeline) {
  if (out_prog == NULL) return FEMU_RE2_ERR_SYNTAX;
  memset(out_prog, 0, sizeof(*out_prog));

  femu_re2_inst_t *inst_tmp =
      (femu_re2_inst_t *)malloc(FEMU_RE2_MAX_STATES * sizeof(femu_re2_inst_t));
  femu_re2_class_t *cls_tmp =
      (femu_re2_class_t *)malloc(FEMU_RE2_MAX_CLASSES * sizeof(femu_re2_class_t));
  if (inst_tmp == NULL || cls_tmp == NULL) {
    free(inst_tmp);
    free(cls_tmp);
    return FEMU_RE2_ERR_OOM;
  }

  femu_re2_prog_t tmp;
  femu_re2_err_t err = compile_into_mode(
      pattern, allow_wtf8, detail, pipeline, true, inst_tmp, FEMU_RE2_MAX_STATES, cls_tmp, FEMU_RE2_MAX_CLASSES, &tmp);
  if (err != FEMU_RE2_OK) {
    free(inst_tmp);
    free(cls_tmp);
    return err;
  }

  femu_re2_inst_t *shrunk_inst =
      (femu_re2_inst_t *)malloc(tmp.num_states * sizeof(femu_re2_inst_t));
  femu_re2_class_t *shrunk_cls = NULL;
  if (tmp.num_classes > 0U) {
    shrunk_cls = (femu_re2_class_t *)malloc(tmp.num_classes * sizeof(femu_re2_class_t));
  }
  if (!re2_copies_ok(shrunk_inst != NULL, tmp.num_classes, shrunk_cls != NULL)) {
    free(tmp.names);
    free(shrunk_inst);
    free(shrunk_cls);
    free(inst_tmp);
    free(cls_tmp);
    return FEMU_RE2_ERR_OOM;
  }
  memcpy(shrunk_inst, inst_tmp, tmp.num_states * sizeof(femu_re2_inst_t));
  if (tmp.num_classes > 0U) {
    memcpy(shrunk_cls, cls_tmp, tmp.num_classes * sizeof(femu_re2_class_t));
  }
  free(inst_tmp);
  free(cls_tmp);

  *out_prog = tmp;
  out_prog->heap_owned = true;
  out_prog->insts = shrunk_inst;
  out_prog->classes = shrunk_cls;
  return FEMU_RE2_OK;
}

#ifdef FEMU_TEST_ALLOC_COUNTERS
_Thread_local bool femu_test_fail_compile_alloc;
_Thread_local bool femu_test_fail_scratch_alloc;
#endif

femu_re2_err_t femu_re2_compile(femu_slice_t pattern, femu_re2_prog_t *out_prog) {
#ifdef FEMU_TEST_ALLOC_COUNTERS
  if (femu_test_fail_compile_alloc) return FEMU_RE2_ERR_OOM;
#endif
  return compile_mode(pattern, false, out_prog, NULL, NULL);
}

femu_re2_err_t femu_re2_compile_wtf8(femu_slice_t pattern, femu_re2_prog_t *out_prog) {
#ifdef FEMU_TEST_ALLOC_COUNTERS
  if (femu_test_fail_compile_alloc) return FEMU_RE2_ERR_OOM;
#endif
  return compile_mode(pattern, true, out_prog, NULL, NULL);
}

femu_re2_err_t femu_re2_compile_pipeline(femu_slice_t pattern, femu_re2_prog_t *out_prog, bool *out_unobserved) {
  *out_unobserved = false;
#ifdef FEMU_TEST_ALLOC_COUNTERS
  if (femu_test_fail_compile_alloc) return FEMU_RE2_ERR_OOM;
#endif
  re2_pipeline_t pipeline = {0};
  femu_re2_err_t err = compile_mode(pattern, false, out_prog, NULL, &pipeline);
  bool unparsed = err == FEMU_RE2_ERR_SYNTAX || err == FEMU_RE2_ERR_REPEAT_RANGE ||
                  err == FEMU_RE2_ERR_BACKREF_UNSUPPORTED || err == FEMU_RE2_ERR_LOOKAROUND_UNSUPPORTED;
  bool unrecorded = pipeline.unobserved || (pipeline.ungreedy && pipeline.ungreedy_sensitive);
  uint32_t outcome = re2_pipeline_outcome(unparsed, pipeline.plain_error, pipeline.refused, unrecorded);
  *out_unobserved = outcome % 2U == 1U;
  if (outcome < 2U) return err;
  if (err == FEMU_RE2_OK) femu_re2_destroy(out_prog);
  return FEMU_RE2_ERR_SYNTAX;
}

femu_re2_err_t femu_re2_compile_diagnostic(femu_slice_t pattern, bool allow_wtf8,
                                            femu_re2_prog_t *out_prog, femu_re2_diagnostic_t *detail) {
  if (detail == NULL) return compile_mode(pattern, allow_wtf8, out_prog, NULL, NULL);
  detail->category = "syntax";
  detail->prefix = "invalid syntax";
  detail->suffix = "";
  detail->length = 0U;
  femu_re2_err_t err = compile_mode(pattern, allow_wtf8, out_prog, detail, NULL);
  switch (err) {
    case FEMU_RE2_OK: detail->category = "ok"; detail->prefix = ""; break;
    case FEMU_RE2_ERR_PATTERN_TOO_LONG: detail->category = "limit"; detail->prefix = "pattern too long"; break;
    case FEMU_RE2_ERR_NESTING_TOO_DEEP: detail->category = "limit"; detail->prefix = "pattern nesting too deep"; break;
    case FEMU_RE2_ERR_BACKREF_UNSUPPORTED: detail->prefix = "backreferences are not supported"; break;
    case FEMU_RE2_ERR_LOOKAROUND_UNSUPPORTED: detail->prefix = "lookarounds are not supported"; break;
    case FEMU_RE2_ERR_LONE_IN_CLASS:
      detail->category = "surrogate";
      detail->prefix = "a lone surrogate in a class";
      break;
    case FEMU_RE2_ERR_OOM: detail->category = "resource"; detail->prefix = "out of memory"; break;
    case FEMU_RE2_ERR_STATE_LIMIT: detail->category = "resource"; detail->prefix = "state limit"; break;
    case FEMU_RE2_ERR_INVALID_UTF8: detail->category = "encoding"; detail->prefix = "invalid UTF-8"; break;
    default: break;
  }
  return err;
}

void femu_re2_destroy(femu_re2_prog_t *prog) {
  if (prog == NULL) return;
  if (prog->heap_owned) {
    free(prog->insts);
    free(prog->classes);
    free(prog->names);
  }
  memset(prog, 0, sizeof(*prog));
}

/* --- Linear-Time PikeVM / Thompson Sparse-Set Executor --- */

enum {
  DFS_EXPLORE = 0,
  DFS_RESTORE_CAP = 1,
  DFS_RESTORE_EPS = 2
};


/* Iterative DFS epsilon-closure adding consuming states to `out_list` in strict priority order.
 * Uses Pulse-extracted `FemuRe2Spec_re2_sparse_add` so each NFA state is explored at most once
 * per input position `pos` (`O(|N|)` per step). */
static uint32_t add_thread_eps(const femu_re2_prog_t *prog,
                               femu_re2_scratch_t *sc,
                               uint32_t *out_list,
                               uint32_t out_count,
                               int32_t *out_caps,
                               uint32_t num_slots,
                               uint32_t entry_pc,
                               int32_t *working_caps,
                               uint32_t *vis_count_io,
                               uint32_t gen,
                               const uint32_t *cps,
                               size_t cp_len,
                               size_t pos) {
  uint32_t sp = 0U;
  uint32_t max_stack = sc->cap_states * 3U;
  sc->dfs_kind[sp] = DFS_EXPLORE;
  sc->dfs_pc[sp] = entry_pc;
  sp++;

  while (sp > 0U) {
    sp--;
    uint8_t kind = sc->dfs_kind[sp];
    if (kind == DFS_RESTORE_CAP) {
      working_caps[sc->dfs_slot[sp]] = sc->dfs_val[sp];
      continue;
    }
    if (kind == DFS_RESTORE_EPS) {
      sc->eps_blocked[sc->dfs_slot[sp]] = 0U;
      continue;
    }

    uint32_t pc = sc->dfs_pc[sp];
    if (pc >= prog->num_states) continue;

    uint32_t prev_vis = *vis_count_io;
    uint32_t next_vis = FemuRe2Spec_re2_sparse_add(
        sc->visited_dense, sc->visited_sparse, prog->num_states, prev_vis, pc, gen);
    if (next_vis == prev_vis) {
      continue;
    }
    *vis_count_io = next_vis;

    const femu_re2_inst_t *inst = &prog->insts[pc];
    switch (inst->op) {
      case FEMU_RE2_OP_JMP:
        if (re2_dfs_room(sp, 1U, max_stack)) {
          sc->dfs_kind[sp] = DFS_EXPLORE;
          sc->dfs_pc[sp] = inst->out;
          sp++;
        }
        break;
      case FEMU_RE2_OP_SPLIT:
        /* Push `out1` first so `out` (higher priority) is popped and explored first */
        if (re2_dfs_room(sp, 2U, max_stack)) {
          sc->dfs_kind[sp] = DFS_EXPLORE;
          sc->dfs_pc[sp] = inst->out1;
          sp++;
          sc->dfs_kind[sp] = DFS_EXPLORE;
          sc->dfs_pc[sp] = inst->out;
          sp++;
        }
        break;
      case FEMU_RE2_OP_SAVE: {
        uint32_t slot = inst->aux;
        if (slot < num_slots && re2_dfs_room(sp, 2U, max_stack)) {
          sc->dfs_kind[sp] = DFS_RESTORE_CAP;
          sc->dfs_slot[sp] = slot;
          sc->dfs_val[sp] = working_caps[slot];
          sp++;
          working_caps[slot] = (int32_t)pos;
        }
        if (re2_dfs_room(sp, 1U, max_stack)) {
          sc->dfs_kind[sp] = DFS_EXPLORE;
          sc->dfs_pc[sp] = inst->out;
          sp++;
        }
        break;
      }
      case FEMU_RE2_OP_EPS_ENTER: {
        uint32_t gpc = inst->aux;
        if (gpc < prog->num_states && re2_dfs_room(sp, 2U, max_stack)) {
          sc->dfs_kind[sp] = DFS_RESTORE_EPS;
          sc->dfs_slot[sp] = gpc;
          sp++;
          sc->eps_blocked[gpc] = 1U;
          sc->dfs_kind[sp] = DFS_EXPLORE;
          sc->dfs_pc[sp] = inst->out;
          sp++;
        }
        break;
      }
      case FEMU_RE2_OP_EPS_GUARD:
        if (sc->eps_blocked[pc] == 0U && re2_dfs_room(sp, 1U, max_stack)) {
          sc->dfs_kind[sp] = DFS_EXPLORE;
          sc->dfs_pc[sp] = inst->out;
          sp++;
        }
        break;
      case FEMU_RE2_OP_ASSERT:
        if (re2_assertion_holds(inst->aux, cps, cp_len, pos) && re2_dfs_room(sp, 1U, max_stack)) {
          sc->dfs_kind[sp] = DFS_EXPLORE;
          sc->dfs_pc[sp] = inst->out;
          sp++;
        }
        break;
      case FEMU_RE2_OP_CHAR:
      case FEMU_RE2_OP_ANY:
      case FEMU_RE2_OP_CLASS:
      case FEMU_RE2_OP_MATCH:
        if (re2_list_admits(out_count, prog->num_states)) {
          out_list[out_count] = pc;
          if (num_slots > 0U && out_caps != NULL) {
            memcpy(&out_caps[re2_caps_at(out_count, num_slots, prog->num_states)],
                   working_caps,
                   (size_t)num_slots * sizeof(int32_t));
          }
          out_count++;
        }
        break;
      default:
        break;
    }
  }
  return out_count;
}

static bool inst_consumes_cp(const femu_re2_prog_t *prog,
                             const femu_re2_inst_t *inst,
                             uint32_t cp) {
  bool icase = (inst->flags & FEMU_RE2_FLAG_ICASE) != 0U;
  bool dot_all = (inst->flags & FEMU_RE2_FLAG_DOT_ALL) != 0U;
  switch (inst->op) {
    case FEMU_RE2_OP_CHAR:
      if ((inst->flags & FEMU_RE2_FLAG_ASCII) != 0U) {
        return cp == inst->cp || (icase && cp == re2_ascii_other_case(inst->cp));
      }
      return cp_equals_folded(cp, inst->cp, icase);
    case FEMU_RE2_OP_ANY:
      return dot_all || cp != '\n';
    case FEMU_RE2_OP_CLASS:
      return inst->aux < prog->num_classes && eval_class_match(&prog->classes[inst->aux], cp);
    default:
      return false;
  }
}

static bool alloc_heap_scratch(uint32_t num_states, uint32_t num_slots, femu_re2_scratch_t *sc) {
#ifdef FEMU_TEST_ALLOC_COUNTERS
  if (femu_test_fail_scratch_alloc) return false;
#endif
  memset(sc, 0, sizeof(*sc));
  sc->cap_states = num_states;
  sc->visited_dense = (uint32_t *)calloc(num_states, sizeof(uint32_t));
  sc->visited_sparse = (uint32_t *)malloc(num_states * sizeof(uint32_t));
  sc->clist = (uint32_t *)malloc(num_states * sizeof(uint32_t));
  sc->nlist = (uint32_t *)malloc(num_states * sizeof(uint32_t));
  sc->dfs_pc = (uint32_t *)malloc((size_t)num_states * 3U * sizeof(uint32_t));
  sc->dfs_kind = (uint8_t *)malloc((size_t)num_states * 3U * sizeof(uint8_t));
  sc->dfs_slot = (uint32_t *)malloc((size_t)num_states * 3U * sizeof(uint32_t));
  sc->dfs_val = (int32_t *)malloc((size_t)num_states * 3U * sizeof(int32_t));
  sc->eps_blocked = (uint8_t *)calloc(num_states, sizeof(uint8_t));
  if (num_slots > 0U) {
    sc->cur_caps = (int32_t *)malloc((size_t)num_states * num_slots * sizeof(int32_t));
    sc->next_caps = (int32_t *)malloc((size_t)num_states * num_slots * sizeof(int32_t));
  }
  if (sc->visited_dense == NULL || sc->visited_sparse == NULL || sc->clist == NULL ||
      sc->nlist == NULL || sc->dfs_pc == NULL || sc->dfs_kind == NULL || sc->dfs_slot == NULL ||
      sc->dfs_val == NULL || sc->eps_blocked == NULL ||
      (num_slots > 0U && (sc->cur_caps == NULL || sc->next_caps == NULL))) {
    free(sc->visited_dense);
    free(sc->visited_sparse);
    free(sc->clist);
    free(sc->nlist);
    free(sc->dfs_pc);
    free(sc->dfs_kind);
    free(sc->dfs_slot);
    free(sc->dfs_val);
    free(sc->eps_blocked);
    free(sc->cur_caps);
    free(sc->next_caps);
    memset(sc, 0, sizeof(*sc));
    return false;
  }
  return true;
}

static void free_heap_scratch(femu_re2_scratch_t *sc) {
  free(sc->visited_dense);
  free(sc->visited_sparse);
  free(sc->clist);
  free(sc->nlist);
  free(sc->dfs_pc);
  free(sc->dfs_kind);
  free(sc->dfs_slot);
  free(sc->dfs_val);
  free(sc->eps_blocked);
  free(sc->cur_caps);
  free(sc->next_caps);
  memset(sc, 0, sizeof(*sc));
}

/* A short match can follow arbitrarily long failed lookahead (a.*b|a).
 * Once aggregate scanning exceeds a constant pass budget, prune consuming edges
 * whose destination cannot reach MATCH. Reverse epsilon closure computes
 * that predicate without captures, which never affect control flow.
 * Keep one right endpoint per binary subdivision of the position word.
 * Each level scans disjoint intervals, at most 31 levels for signed capture offsets.
 * The forward VM still decides priority and captures. */
#define RE2_LEVELS 32U
typedef struct {
  size_t scanned, boundary[RE2_LEVELS];
  uint32_t depth;
  uint32_t *heads, *links, *queue;
  uint8_t *rows, *tmp;
} re2_filter_t;

static void filter_destroy(re2_filter_t *f) {
  free(f->heads);
  free(f->rows);
}

static void filter_row(re2_filter_t *f, const femu_re2_prog_t *p, const uint32_t *cps,
                       size_t len, size_t pos, const uint8_t *next, uint8_t *row) {
  uint32_t count = 0;
  for (uint32_t pc = 0; pc < p->num_states; ++pc) {
    const femu_re2_inst_t *i = &p->insts[pc];
    row[pc] = i->op == FEMU_RE2_OP_MATCH ||
              (pos < len && inst_consumes_cp(p, i, cps[pos]) && next[i->out]);
    if (row[pc]) f->queue[count++] = pc;
  }
  for (uint32_t k = 0; k < count; ++k) {
    for (uint32_t e = f->heads[f->queue[k]]; e != UINT32_MAX; e = f->links[e]) {
      uint32_t pc = e / 2U;
      const femu_re2_inst_t *i = &p->insts[pc];
      if (row[pc] || (i->op == FEMU_RE2_OP_ASSERT && !re2_assertion_holds(i->aux, cps, len, pos))) continue;
      row[pc] = 1;
      f->queue[count++] = pc;
    }
  }
}

static bool filter_prepare(re2_filter_t *f, const femu_re2_prog_t *p, const uint32_t *cps, size_t len) {
  if (f->rows || !re2_filter_due(f->scanned, len)) return true;
  size_t n = p->num_states;
  f->heads = malloc(4U * n * sizeof(uint32_t));
  f->rows = malloc((RE2_LEVELS + 1U) * n);
  if (!f->heads || !f->rows) {
    filter_destroy(f);
    f->heads = NULL;
    f->rows = NULL;
    return false;
  }
  f->links = f->heads + n;
  f->queue = f->links + 2U * n;
  f->tmp = f->rows + RE2_LEVELS * n;
  memset(f->heads, 0xff, n * sizeof(uint32_t));
  for (uint32_t pc = 0; pc < n; ++pc) {
    const femu_re2_inst_t *i = &p->insts[pc];
    /* Every epsilon edge counts, guarded ones included: over-approximating reachability can only keep threads. */
    if (i->op != FEMU_RE2_OP_JMP && i->op != FEMU_RE2_OP_SAVE && i->op != FEMU_RE2_OP_ASSERT &&
        i->op != FEMU_RE2_OP_SPLIT && i->op != FEMU_RE2_OP_EPS_ENTER && i->op != FEMU_RE2_OP_EPS_GUARD) continue;
    for (uint32_t j = 0; j <= (uint32_t)(i->op == FEMU_RE2_OP_SPLIT); ++j) {
      uint32_t dst = j ? i->out1 : i->out;
      f->links[2U * pc + j] = f->heads[dst];
      f->heads[dst] = 2U * pc + j;
    }
  }
  f->boundary[0] = len;
  filter_row(f, p, cps, len, len, NULL, f->rows);
  return true;
}

/* Requests are nondecreasing. Once a viable transition advances, the
 * eventual winner ends at least that far into the text. */
static const uint8_t *filter_at(re2_filter_t *f, const femu_re2_prog_t *p,
                                const uint32_t *cps, size_t len, size_t want) {
  size_t n = p->num_states;
  while (f->boundary[f->depth] < want) --f->depth;
  while (f->boundary[f->depth] > want) {
    size_t right = f->boundary[f->depth];
    /* Decompose the distance from EOF into powers of two. Each aligned
     * interval is built at most once as requests advance. */
    size_t mid = right - re2_filter_width(right - want);
    uint8_t *src = f->rows + f->depth * n;
    uint8_t *dst = src + n;
    f->boundary[++f->depth] = mid;
    for (size_t k = right; k > mid; --k) {
      uint8_t *out = ((k - mid) & 1U) ? dst : f->tmp;
      filter_row(f, p, cps, len, k - 1U, src, out);
      src = out;
    }
  }
  return f->rows + f->depth * n;
}

static bool run_pikevm(const femu_re2_prog_t *prog,
                          femu_re2_scratch_t *sc,
                          const uint32_t *cps,
                          size_t cp_len,
                          size_t start_pos,
                          bool require_full_end,
                          re2_filter_t *filter, bool unanchored,
                          size_t *out_end,
                          int32_t *out_best_caps,
                          uint32_t num_slots) {
  int32_t init_caps[FEMU_RE2_MAX_CAPTURE_SLOTS];
  for (uint32_t i = 0U; i < num_slots; i++) {
    init_caps[i] = -1;
  }

  memset(sc->visited_dense, 0, (size_t)prog->num_states * sizeof(uint32_t));
  memset(sc->eps_blocked, 0, (size_t)prog->num_states * sizeof(uint8_t));
  uint32_t gen = 1U;

  uint32_t vis_cnt = 0U;
  uint32_t ccount = 0U;
  bool matched = false;
  size_t best_end = start_pos;

  for (size_t pos = start_pos; pos <= cp_len; pos++) {
    /* Earlier starts have priority. Append the fresh start to the same
     * closure so it cannot displace a surviving thread at the same PC. */
    if (re2_seeds(pos, start_pos, unanchored, matched)) {
      init_caps[0] = (int32_t)pos;
      ccount = add_thread_eps(prog, sc, sc->clist, ccount, sc->cur_caps, num_slots,
                              prog->start_pc, init_caps, &vis_cnt, gen, cps, cp_len, pos);
    }
    if (re2_run_over(ccount, unanchored, matched)) break;
    if (filter && !filter->rows && filter->scanned < SIZE_MAX) ++filter->scanned;
    const uint8_t *viable = NULL;
    uint32_t ncount = 0U;
    uint32_t step_vis = 0U;
    uint32_t step_gen = ++gen;

    for (uint32_t ti = 0U; ti < ccount; ti++) {
      uint32_t pc = sc->clist[ti];
      const femu_re2_inst_t *inst = &prog->insts[pc];
      if (inst->op == FEMU_RE2_OP_MATCH) {
        uint32_t action = re2_match_action(require_full_end, pos, cp_len);
        if (action == 0U) continue;
        best_end = pos;
        if (num_slots > 0U && out_best_caps != NULL) {
          memcpy(out_best_caps,
                 &sc->cur_caps[re2_caps_at(ti, num_slots, prog->num_states)],
                 (size_t)num_slots * sizeof(int32_t));
        }
        if (action == 1U) {
          *out_end = best_end;
          return true;
        }
        matched = true;
        /* Cut off all lower-priority threads at `pos`; higher-priority threads `0..ti-1` already advanced */
        break;
      }

      if (pos < cp_len && inst_consumes_cp(prog, inst, cps[pos])) {
        if (filter && filter->rows) {
          if (!viable) viable = filter_at(filter, prog, cps, cp_len, pos + 1U);
          if (!viable[inst->out]) continue;
        }
        int32_t thread_caps[FEMU_RE2_MAX_CAPTURE_SLOTS];
        if (num_slots > 0U) {
          memcpy(thread_caps,
                 &sc->cur_caps[re2_caps_at(ti, num_slots, prog->num_states)],
                 (size_t)num_slots * sizeof(int32_t));
        }
        ncount = add_thread_eps(prog,
                                sc,
                                sc->nlist,
                                ncount,
                                sc->next_caps,
                                num_slots,
                                inst->out,
                                thread_caps,
                                &step_vis,
                                step_gen,
                                cps,
                                cp_len,
                                pos + 1U);
      }
    }

    uint32_t *tmp_list = sc->clist;
    sc->clist = sc->nlist;
    sc->nlist = tmp_list;

    int32_t *tmp_caps = sc->cur_caps;
    sc->cur_caps = sc->next_caps;
    sc->next_caps = tmp_caps;

    vis_cnt = step_vis;
    ccount = ncount;
  }

  *out_end = best_end;
  return matched;
}

static femu_re2_err_t decode_text_cps_mode(femu_slice_t text,
                                           bool allow_wtf8,
                                           uint32_t **out_cps,
                                           size_t **out_byte_offs,
                                           size_t *out_cp_len) {
  if (text.len > INT32_MAX || text.len > SIZE_MAX / sizeof(size_t) - 2U) return FEMU_RE2_ERR_OOM;
  if (!allow_wtf8 && text.len > 0U && !femu_utf8_validate(text.ptr, text.len)) {
    return FEMU_RE2_ERR_INVALID_UTF8;
  }
  uint32_t *cps = (uint32_t *)malloc((text.len + 1U) * sizeof(uint32_t));
  size_t *offs = (size_t *)malloc((text.len + 2U) * sizeof(size_t));
  if (cps == NULL || offs == NULL) {
    free(cps);
    free(offs);
    return FEMU_RE2_ERR_OOM;
  }
  size_t cp_len = 0U;
  size_t at = 0U;
  while (at < text.len) {
    uint32_t elem = 0U;
    size_t w = re2_step_elem(text.ptr, text.len, at, allow_wtf8, &elem);
    if (w == 0U) {
      free(cps);
      free(offs);
      return FEMU_RE2_ERR_INVALID_UTF8;
    }
    offs[cp_len] = at;
    cps[cp_len] = elem;
    cp_len++;
    at += w;
  }
  offs[cp_len] = text.len;
  *out_cps = cps;
  *out_byte_offs = offs;
  *out_cp_len = cp_len;
  return FEMU_RE2_OK;
}

static femu_re2_err_t decode_text_cps(femu_slice_t text,
                                      uint32_t **out_cps,
                                      size_t **out_byte_offs,
                                      size_t *out_cp_len) {
  return decode_text_cps_mode(text, false, out_cps, out_byte_offs, out_cp_len);
}

static femu_re2_err_t is_full_match_with_scratch_mode(const femu_re2_prog_t *prog,
                                                      femu_slice_t text,
                                                      bool allow_wtf8,
                                                      femu_re2_scratch_t *scratch,
                                                      bool *out_matched) {
  if (prog == NULL || scratch == NULL || out_matched == NULL ||
      scratch->cap_states < prog->num_states ||
      (text.len > 0U && text.ptr == NULL)) {
    return FEMU_RE2_ERR_SYNTAX;
  }
  *out_matched = false;
  if (!allow_wtf8 && text.len > 0U && !femu_utf8_validate(text.ptr, text.len)) {
    return FEMU_RE2_ERR_INVALID_UTF8;
  }

#ifndef FEMU_RE2_SMALL_STACK_CPS
#define FEMU_RE2_SMALL_STACK_CPS 64U
#endif
  /* Fast stack path for short strings (including CBMC harnesses — zero heap allocations!) */
  uint32_t stack_cps[FEMU_RE2_SMALL_STACK_CPS] = {0};
  uint32_t *cps = stack_cps;
  bool heap_cps = false;
  if (text.len > FEMU_RE2_SMALL_STACK_CPS) {
    cps = (uint32_t *)malloc((text.len + 1U) * sizeof(uint32_t));
    if (cps == NULL) return FEMU_RE2_ERR_OOM;
    heap_cps = true;
  }
  size_t cp_len = 0U;
  size_t at = 0U;
  while (at < text.len) {
    uint32_t elem = 0U;
    size_t w = re2_step_elem(text.ptr, text.len, at, allow_wtf8, &elem);
    if (w == 0U) {
      if (heap_cps) free(cps);
      return FEMU_RE2_ERR_INVALID_UTF8;
    }
    cps[cp_len++] = elem;
    at += w;
  }

  size_t end_pos = 0U;
  *out_matched =
      run_pikevm(prog, scratch, cps, cp_len, 0U, true, NULL, false, &end_pos, NULL, 0U);
  if (heap_cps) free(cps);
  return FEMU_RE2_OK;
}

femu_re2_err_t femu_re2_is_full_match_with_scratch(const femu_re2_prog_t *prog,
                                                   femu_slice_t text,
                                                   femu_re2_scratch_t *scratch,
                                                   bool *out_matched) {
  return is_full_match_with_scratch_mode(prog, text, false, scratch, out_matched);
}

femu_re2_err_t femu_re2_is_full_match(const femu_re2_prog_t *prog,
                                      femu_slice_t text,
                                      bool *out_matched) {
  if (prog == NULL || out_matched == NULL) return FEMU_RE2_ERR_SYNTAX;
  femu_re2_scratch_t sc;
  if (!alloc_heap_scratch(prog->num_states, 0U, &sc)) {
    return FEMU_RE2_ERR_OOM;
  }
  femu_re2_err_t err = is_full_match_with_scratch_mode(prog, text, false, &sc, out_matched);
  free_heap_scratch(&sc);
  return err;
}

femu_re2_err_t femu_re2_is_full_match_wtf8(const femu_re2_prog_t *prog,
                                           femu_slice_t text,
                                           bool *out_matched) {
  if (prog == NULL || out_matched == NULL) return FEMU_RE2_ERR_SYNTAX;
  femu_re2_scratch_t sc;
  if (!alloc_heap_scratch(prog->num_states, 0U, &sc)) {
    return FEMU_RE2_ERR_OOM;
  }
  femu_re2_err_t err = is_full_match_with_scratch_mode(prog, text, true, &sc, out_matched);
  free_heap_scratch(&sc);
  return err;
}

typedef struct {
  uint8_t *buf;
  size_t len;
  size_t cap;
} re2_dyn_buf_t;

static bool dyn_buf_append(re2_dyn_buf_t *b, const uint8_t *src, size_t n) {
  if (n == 0U) return true;
  if (!re2_append_fits((uint64_t)b->len, (uint64_t)n)) return false;
  size_t need = b->len + n;
  if (need > b->cap) {
    size_t ncap = (size_t)re2_grow_cap((uint64_t)b->cap, (uint64_t)need);
    uint8_t *nbuf = (uint8_t *)realloc(b->buf, ncap);
    if (nbuf == NULL) return false;
    b->buf = nbuf;
    b->cap = ncap;
  }
  memcpy(b->buf + b->len, src, n);
  b->len += n;
  return true;
}

/* One match and what its replacement is written from. */
typedef struct {
  const femu_re2_prog_t *prog;
  femu_slice_t text;
  const size_t *byte_offs;
  size_t start_cp;
  size_t end_cp;
  const int32_t *caps;
} re2_match_ref_t;

/* Appends group `n` of the match; a group that took no part appends nothing. */
static femu_re2_err_t append_group(re2_dyn_buf_t *out, const re2_match_ref_t *m, uint32_t n) {
  uint8_t ref = re2_group_ref(n, m->prog->num_groups, m->prog->group_count);
  if (ref == 2U) return FEMU_RE2_ERR_SYNTAX;
  if (ref == 3U) return FEMU_RE2_ERR_STATE_LIMIT; /* matched but not recorded: refuse rather than drop its text */
  size_t from = m->start_cp;
  size_t to = m->end_cp;
  if (ref == 1U) {
    int32_t c0 = m->caps[2U * n];
    int32_t c1 = m->caps[2U * n + 1U];
    if (!re2_span_ok(c0, c1)) return FEMU_RE2_OK;
    from = (size_t)c0;
    to = (size_t)c1;
  }
  size_t b0 = m->byte_offs[from];
  return dyn_buf_append(out, m->text.ptr + b0, m->byte_offs[to] - b0) ? FEMU_RE2_OK : FEMU_RE2_ERR_OOM;
}

/* Appends the group named by the replacement text after `${`, and moves `*at` past the closing `}`. */
static femu_re2_err_t append_named_group(re2_dyn_buf_t *out, const re2_match_ref_t *m, femu_slice_t rep, size_t *at) {
  const uint8_t *name = rep.ptr + *at;
  const uint8_t *close = (const uint8_t *)memchr(name, '}', rep.len - *at);
  if (close == NULL) return FEMU_RE2_ERR_SYNTAX;
  size_t len = (size_t)(close - name);
  for (uint32_t i = 0U; i < m->prog->num_names; i++) {
    const femu_re2_group_name_t *known = &m->prog->names[i];
    if (known->len == len && memcmp(known->text, name, len) == 0) {
      *at += len + 1U;
      return append_group(out, m, known->group);
    }
  }
  return FEMU_RE2_ERR_SYNTAX;
}

/* Appends the replacement of one match, as RE2/J's `Matcher.appendReplacement` reads it. */
static femu_re2_err_t expand_replacement(re2_dyn_buf_t *out, femu_slice_t rep, const re2_match_ref_t *m) {
  size_t i = 0U;
  while (i < rep.len) {
    uint8_t c = rep.ptr[i];
    uint8_t next = i + 1U < rep.len ? rep.ptr[i + 1U] : 0U;
    femu_re2_err_t err = FEMU_RE2_OK;
    if (c == '$' && next >= '0' && next <= '9') {
      uint32_t n = (uint32_t)next - '0';
      i += 2U;
      while (i < rep.len && rep.ptr[i] >= '0' && rep.ptr[i] <= '9' &&
             re2_ref_extends(n, (uint32_t)rep.ptr[i] - '0', m->prog->group_count)) {
        n = n * 10U + ((uint32_t)rep.ptr[i] - '0');
        i++;
      }
      err = append_group(out, m, n);
    } else if (c == '$' && next == '{') {
      i += 2U;
      err = append_named_group(out, m, rep, &i);
    } else {
      /* A backslash gives way to the character after it; one at the end stands for itself. */
      if (c == '\\' && i + 1U < rep.len) i++;
      if (!dyn_buf_append(out, &rep.ptr[i], 1U)) err = FEMU_RE2_ERR_OOM;
      i++;
    }
    if (err != FEMU_RE2_OK) return err;
  }
  return FEMU_RE2_OK;
}

struct femu_re2_iter {
  const femu_re2_prog_t *prog;
  femu_slice_t text;
  uint32_t *cps;
  size_t *offs, len, pos;
  bool after_nonempty;
  femu_re2_scratch_t sc;
  re2_filter_t filter;
};

void femu_re2_iter_destroy(femu_re2_iter_t *it) {
  if (!it) return;
  filter_destroy(&it->filter);
  free_heap_scratch(&it->sc);
  free(it->offs);
  free(it->cps);
  free(it);
}

#ifdef FEMU_TEST_ALLOC_COUNTERS
_Thread_local bool femu_test_fail_iter_alloc;
#endif

femu_re2_err_t femu_re2_iter_init(const femu_re2_prog_t *prog, femu_slice_t text,
                                  size_t start_byte, femu_re2_iter_t **out) {
  if (!out || !prog || !re2_iter_args_ok(prog->num_groups, FEMU_RE2_MAX_GROUPS, start_byte, text.len) ||
      (text.len && !text.ptr)) return FEMU_RE2_ERR_SYNTAX;
  *out = NULL;
#ifdef FEMU_TEST_ALLOC_COUNTERS
  if (femu_test_fail_iter_alloc) return FEMU_RE2_ERR_OOM;
#endif
  femu_re2_iter_t *it = calloc(1, sizeof(*it));
  if (!it) return FEMU_RE2_ERR_OOM;
  it->prog = prog;
  it->text = text;
  femu_re2_err_t err = decode_text_cps(text, &it->cps, &it->offs, &it->len);
  if (err != FEMU_RE2_OK || !alloc_heap_scratch(prog->num_states, 2U * (prog->num_groups + 1U), &it->sc)) {
    free(it->offs);
    free(it->cps);
    free(it);
    return err == FEMU_RE2_OK ? FEMU_RE2_ERR_OOM : err;
  }
  while (it->offs[it->pos] < start_byte) ++it->pos;
  *out = it;
  return FEMU_RE2_OK;
}

femu_re2_err_t femu_re2_iter_next(femu_re2_iter_t *it, femu_slice_t *groups, bool *found) {
  if (!it || !groups || !found) return FEMU_RE2_ERR_SYNTAX;
  *found = false;
  if (it->pos > it->len) return FEMU_RE2_OK;
  if (!filter_prepare(&it->filter, it->prog, it->cps, it->len)) return FEMU_RE2_ERR_OOM;
  int32_t caps[FEMU_RE2_MAX_CAPTURE_SLOTS];
  size_t end;
  while (it->pos <= it->len) {
    *found = run_pikevm(it->prog, &it->sc, it->cps, it->len, it->pos, false, &it->filter,
                        true, &end, caps, 2U * (it->prog->num_groups + 1U));
    if (!*found) {
      it->pos = it->len + 1U;
      return FEMU_RE2_OK;
    }
    /* Only a nonempty match leaves pos at the previous endpoint. */
    bool empty = end == (size_t)caps[0];
    bool overlap = re2_match_overlaps(it->after_nonempty, end, it->pos);
    it->after_nonempty = !empty;
    it->pos = (size_t)re2_next_pos((uint64_t)end, (uint64_t)(size_t)caps[0]);
    if (!overlap) break;
    *found = false;
  }
  if (!*found) return FEMU_RE2_OK;
  for (uint32_t k = 0; k <= it->prog->num_groups; ++k) {
    int32_t lo = caps[2*k], hi = caps[2*k+1];
    size_t limit = k ? (size_t)hi : end;
    groups[k] = (femu_slice_t){0};
    /* An empty text may have no storage; its empty match still needs a non-null slice. */
    const uint8_t *base = it->text.ptr ? it->text.ptr : (const uint8_t *)"";
    if (re2_group_span_ok(lo, limit, it->len))
      groups[k] = femu_slice_from_bytes(base + it->offs[lo], it->offs[limit] - it->offs[lo]);
  }
  return FEMU_RE2_OK;
}

bool femu_re2_find_from(const femu_re2_prog_t *prog, femu_slice_t text, size_t start_byte,
                        femu_slice_t groups[FEMU_RE2_MAX_GROUPS + 1U]) {
  femu_re2_iter_t *it;
  if (femu_re2_iter_init(prog, text, start_byte, &it) != FEMU_RE2_OK) return false;
  bool found = false;
  femu_re2_iter_next(it, groups, &found);
  femu_re2_iter_destroy(it);
  return found;
}

bool femu_re2_find(const femu_re2_prog_t *prog, femu_slice_t text,
                   femu_slice_t groups[FEMU_RE2_MAX_GROUPS + 1U]) {
  return femu_re2_find_from(prog, text, 0U, groups);
}

static femu_re2_err_t replace_all_mode(const femu_re2_prog_t *prog,
                                       femu_slice_t text,
                                       femu_slice_t replacement,
                                       bool allow_wtf8,
                                       femu_arena_t *arena,
                                       femu_slice_t *out_result) {
  if (prog == NULL || arena == NULL || out_result == NULL ||
      (text.len > 0U && text.ptr == NULL) ||
      (replacement.len > 0U && replacement.ptr == NULL)) {
    return FEMU_RE2_ERR_SYNTAX;
  }
  *out_result = femu_slice_from_bytes(NULL, 0U);
  if (replacement.len > 0U) {
    bool valid_rep = allow_wtf8 ? re2_validate_wtf8(replacement.ptr, replacement.len)
                                : femu_utf8_validate(replacement.ptr, replacement.len);
    if (!valid_rep) return FEMU_RE2_ERR_INVALID_UTF8;
  }

  uint32_t *cps = NULL;
  size_t *offs = NULL;
  size_t cp_len = 0U;
  femu_re2_err_t derr = decode_text_cps_mode(text, allow_wtf8, &cps, &offs, &cp_len);
  if (derr != FEMU_RE2_OK) return derr;

  uint32_t num_slots = 2U * (prog->num_groups + 1U);
  femu_re2_scratch_t sc;
  if (!alloc_heap_scratch(prog->num_states, num_slots, &sc)) {
    free(cps);
    free(offs);
    return FEMU_RE2_ERR_OOM;
  }

  re2_dyn_buf_t out = {NULL, 0U, 0U};
  size_t i = 0U;
  re2_filter_t filter = {0};
  femu_re2_err_t err = FEMU_RE2_OK;

  while (i <= cp_len) {
    int32_t best_caps[FEMU_RE2_MAX_CAPTURE_SLOTS];
    for (uint32_t k = 0U; k < num_slots; k++) best_caps[k] = -1;
    size_t end_cp = i;
    if (!filter_prepare(&filter, prog, cps, cp_len)) { err = FEMU_RE2_ERR_OOM; break; }
    bool found = run_pikevm(prog, &sc, cps, cp_len, i, false, &filter, true,
                            &end_cp, best_caps, num_slots);
    size_t begin = found ? (size_t)best_caps[0] : cp_len;
    if (begin > i && !dyn_buf_append(&out, text.ptr + offs[i], offs[begin] - offs[i])) {
      err = FEMU_RE2_ERR_OOM;
      break;
    }
    if (!found) break;
    re2_match_ref_t match = {prog, text, offs, begin, end_cp, best_caps};
    err = expand_replacement(&out, replacement, &match);
    if (err != FEMU_RE2_OK) break;
    i = end_cp;
    if (begin == end_cp) {
      if (i < cp_len && !dyn_buf_append(&out, text.ptr + offs[i], offs[i+1] - offs[i])) {
        err = FEMU_RE2_ERR_OOM;
        break;
      }
      ++i;
    }
  }

  filter_destroy(&filter);
  free_heap_scratch(&sc);
  free(cps);
  free(offs);

  if (err != FEMU_RE2_OK) {
    free(out.buf);
    return err;
  }

  uint8_t *dst = (uint8_t *)femu_arena_alloc(arena, out.len == 0U ? 1U : out.len);
  if (dst == NULL) {
    free(out.buf);
    return FEMU_RE2_ERR_OOM;
  }
  if (out.len > 0U) {
    memcpy(dst, out.buf, out.len);
  }
  free(out.buf);
  *out_result = femu_slice_from_bytes(dst, out.len);
  return FEMU_RE2_OK;
}

femu_re2_err_t femu_re2_replace_all(const femu_re2_prog_t *prog,
                                    femu_slice_t text,
                                    femu_slice_t replacement,
                                    femu_arena_t *arena,
                                    femu_slice_t *out_result) {
  return replace_all_mode(prog, text, replacement, false, arena, out_result);
}

femu_re2_err_t femu_re2_replace_all_wtf8(const femu_re2_prog_t *prog,
                                         femu_slice_t text,
                                         femu_slice_t replacement,
                                         femu_arena_t *arena,
                                         femu_slice_t *out_result) {
  return replace_all_mode(prog, text, replacement, true, arena, out_result);
}

typedef struct {
  size_t index;
  bool mid;
} re2_split_pos_t;


/* Reference `regex.rs` `match_end_at`: in the middle of a surrogate pair, the pattern sees the
 * high half before it and the low half after it as lone units. */
static bool re2_split_match_end_at(const femu_re2_prog_t *prog,
                                   femu_re2_scratch_t *sc,
                                   uint32_t *elems,
                                   size_t cp_len,
                                   re2_split_pos_t at,
                                   re2_filter_t *filter,
                                   uint32_t **shifted_io,
                                   re2_split_pos_t *out_end,
                                   bool *out_oom) {
  *out_oom = false;
  uint16_t hi = 0U, lo = 0U;
  re2_surrogate_halves(elems[at.index], &hi, &lo);
  uint32_t elem_hi = FEMU_RE2_LONE_BASE + (uint32_t)(hi - 0xD800U);
  uint32_t elem_lo = FEMU_RE2_LONE_BASE + (uint32_t)(lo - 0xD800U);
  if (at.index == 0U) {
    /* `^` matches at element 0, so the high half goes in front of the low one here. */
    if (*shifted_io == NULL) {
      *shifted_io = (uint32_t *)malloc((cp_len + 1U) * sizeof(uint32_t));
      if (*shifted_io == NULL) {
        *out_oom = true;
        return false;
      }
    }
    uint32_t *shifted = *shifted_io;
    shifted[0] = elem_hi;
    shifted[1] = elem_lo;
    if (cp_len > 1U) {
      memcpy(&shifted[2], &elems[1], (cp_len - 1U) * sizeof(uint32_t));
    }
    size_t end_cp = 1U;
    if (!run_pikevm(prog, sc, shifted, cp_len + 1U, 1U, false, NULL, false, &end_cp, NULL, 0U)) {
      return false;
    }
    size_t consumed = end_cp - 1U;
    if (consumed == 0U) {
      out_end->index = 0U;
      out_end->mid = true;
    } else {
      out_end->index = consumed;
      out_end->mid = false;
    }
    return true;
  }
  uint32_t saved_before = elems[at.index - 1U];
  uint32_t saved_whole = elems[at.index];
  elems[at.index - 1U] = elem_hi;
  elems[at.index] = elem_lo;
  size_t end_cp = at.index;
  bool found = run_pikevm(prog, sc, elems, cp_len, at.index, false, filter, false, &end_cp, NULL, 0U);
  elems[at.index - 1U] = saved_before;
  elems[at.index] = saved_whole;
  if (!found) return false;
  size_t consumed = end_cp - at.index;
  if (consumed == 0U) {
    out_end->index = at.index;
    out_end->mid = true;
  } else {
    out_end->index = at.index + consumed;
    out_end->mid = false;
  }
  return true;
}

typedef struct {
  re2_split_pos_t from;
  re2_split_pos_t to;
  bool cut;
  bool empty;
} re2_split_span_t;

static re2_split_span_t make_split_span(re2_split_pos_t from, re2_split_pos_t to) {
  re2_split_span_t sp;
  sp.from = from;
  sp.to = to;
  uint8_t kind = re2_span_kind(from.index, from.mid, to.index, to.mid);
  sp.cut = kind == 1U;
  sp.empty = kind == 2U;
  return sp;
}

static bool materialize_split_span(const uint32_t *elems,
                                   const size_t *offs,
                                   femu_slice_t text,
                                   re2_split_span_t sp,
                                   bool allow_wtf8,
                                   femu_arena_t *arena,
                                   femu_slice_t *out_slice) {
  if (sp.empty) {
    *out_slice = femu_slice_from_bytes((const uint8_t *)"", 0U);
    return true;
  }
  size_t idx = sp.from.index;
  uint8_t lead_buf[4];
  size_t lead_len = 0U;
  if (sp.from.mid) {
    uint16_t hi = 0U, lo = 0U;
    re2_surrogate_halves(elems[idx], &hi, &lo);
    lead_len = re2_encode_elem(FEMU_RE2_LONE_BASE + (uint32_t)(lo - 0xD800U), allow_wtf8, lead_buf);
    idx++;
  }
  size_t mid_b0 = offs[idx];
  size_t mid_b1 = offs[sp.to.index];
  size_t mid_len = mid_b1 - mid_b0;
  uint8_t trail_buf[4];
  size_t trail_len = 0U;
  if (sp.to.mid) {
    uint16_t hi = 0U, lo = 0U;
    re2_surrogate_halves(elems[sp.to.index], &hi, &lo);
    trail_len = re2_encode_elem(FEMU_RE2_LONE_BASE + (uint32_t)(hi - 0xD800U), allow_wtf8, trail_buf);
  }
  size_t total = lead_len + mid_len + trail_len;
  if (total == 0U) {
    *out_slice = femu_slice_from_bytes((const uint8_t *)"", 0U);
    return true;
  }
  uint8_t *dst = (uint8_t *)femu_arena_alloc(arena, total);
  if (dst == NULL) return false;
  size_t pos = 0U;
  if (lead_len > 0U) {
    memcpy(dst + pos, lead_buf, lead_len);
    pos += lead_len;
  }
  if (mid_len > 0U) {
    memcpy(dst + pos, text.ptr + mid_b0, mid_len);
    pos += mid_len;
  }
  if (trail_len > 0U) {
    memcpy(dst + pos, trail_buf, trail_len);
    pos += trail_len;
  }
  *out_slice = femu_slice_from_bytes(dst, total);
  return true;
}

static femu_re2_err_t split_mode(const femu_re2_prog_t *prog,
                                 femu_slice_t text,
                                 bool allow_wtf8,
                                 femu_arena_t *arena,
                                 femu_slice_t **out_parts,
                                 bool **out_part_cuts,
                                 size_t *out_count) {
  if (prog == NULL || arena == NULL || out_parts == NULL || out_count == NULL ||
      (text.len > 0U && text.ptr == NULL)) {
    return FEMU_RE2_ERR_SYNTAX;
  }
  *out_parts = NULL;
  if (out_part_cuts != NULL) *out_part_cuts = NULL;
  *out_count = 0U;

  uint32_t *cps = NULL;
  size_t *offs = NULL;
  size_t cp_len = 0U;
  femu_re2_err_t derr = decode_text_cps_mode(text, allow_wtf8, &cps, &offs, &cp_len);
  if (derr != FEMU_RE2_OK) return derr;

  femu_re2_scratch_t sc;
  if (!alloc_heap_scratch(prog->num_states, 1U, &sc)) {
    free(cps);
    free(offs);
    return FEMU_RE2_ERR_OOM;
  }

  /* At most 2 * cp_len + 2 parts (empty match before and inside every supplementary char). */
  size_t max_parts = 2U * cp_len + 3U;
  re2_split_span_t *spans = (re2_split_span_t *)malloc(max_parts * sizeof(re2_split_span_t));
  if (spans == NULL) {
    free_heap_scratch(&sc);
    free(cps);
    free(offs);
    return FEMU_RE2_ERR_OOM;
  }

  size_t part_count = 0U;
  re2_split_pos_t last = {0U, false};
  re2_split_pos_t at = {0U, false};
  re2_filter_t filter = {0};
  uint32_t *shifted = NULL;
  bool oom = false;

  /* Reference `regex.rs:1151` `split_pieces`: after an empty match just before a supplementary
   * character, advance one UTF-16 unit into the middle of the surrogate pair. */
  while (at.index <= cp_len) {
    re2_split_pos_t end_pos = at;
    if (!filter_prepare(&filter, prog, cps, cp_len)) { oom = true; break; }
    if (at.mid) {
      if (!re2_split_match_end_at(prog, &sc, cps, cp_len, at, &filter, &shifted, &end_pos, &oom)) {
        if (oom) break;
        ++at.index;
        at.mid = false;
        continue;
      }
    } else {
      int32_t begin = 0; /* run_pikevm writes slot 0 whenever it returns true; GCC 12 cannot see it. */
      if (!run_pikevm(prog, &sc, cps, cp_len, at.index, false, &filter, true,
                      &end_pos.index, &begin, 1U)) break;
      at.index = (size_t)begin;
    }
    spans[part_count++] = make_split_span(last, at);
    last = end_pos;
    if (end_pos.index != at.index || end_pos.mid != at.mid) {
      at = end_pos;
    } else if (!at.mid && at.index < cp_len && re2_is_pair(cps[at.index])) {
      at.mid = true;
    } else {
      at.index++;
      at.mid = false;
    }
  }
  filter_destroy(&filter);
  free(shifted);

  if (oom) {
    free(spans);
    free_heap_scratch(&sc);
    free(cps);
    free(offs);
    return FEMU_RE2_ERR_OOM;
  }

  re2_split_pos_t end_of_text = {cp_len, false};
  spans[part_count++] = make_split_span(last, end_of_text);
  while (part_count > 0U && spans[part_count - 1U].empty) {
    part_count--;
  }
  if (part_count == 0U) {
    re2_split_pos_t zero = {0U, false};
    spans[part_count++] = make_split_span(zero, zero);
  }

  femu_slice_t *arena_parts = (femu_slice_t *)femu_arena_alloc(arena, part_count * sizeof(femu_slice_t));
  bool *arena_cuts = NULL;
  if (out_part_cuts != NULL) {
    arena_cuts = (bool *)femu_arena_alloc(arena, part_count * sizeof(bool));
  }
  if (arena_parts == NULL || (out_part_cuts != NULL && arena_cuts == NULL)) {
    free(spans);
    free_heap_scratch(&sc);
    free(cps);
    free(offs);
    return FEMU_RE2_ERR_OOM;
  }
  for (size_t k = 0U; k < part_count; k++) {
    if (!materialize_split_span(cps, offs, text, spans[k], allow_wtf8, arena, &arena_parts[k])) {
      free(spans);
      free_heap_scratch(&sc);
      free(cps);
      free(offs);
      return FEMU_RE2_ERR_OOM;
    }
    if (arena_cuts != NULL) {
      arena_cuts[k] = spans[k].cut;
    }
  }

  free(spans);
  free_heap_scratch(&sc);
  free(cps);
  free(offs);

  *out_parts = arena_parts;
  if (out_part_cuts != NULL) *out_part_cuts = arena_cuts;
  *out_count = part_count;
  return FEMU_RE2_OK;
}

femu_re2_err_t femu_re2_split(const femu_re2_prog_t *prog,
                              femu_slice_t text,
                              femu_arena_t *arena,
                              femu_slice_t **out_parts,
                              size_t *out_count) {
  return split_mode(prog, text, false, arena, out_parts, NULL, out_count);
}

femu_re2_err_t femu_re2_split_wtf8(const femu_re2_prog_t *prog,
                                   femu_slice_t text,
                                   femu_arena_t *arena,
                                   femu_slice_t **out_parts,
                                   bool **out_part_cuts,
                                   size_t *out_count) {
  return split_mode(prog, text, true, arena, out_parts, out_part_cuts, out_count);
}

#endif /* C2PULSE */
