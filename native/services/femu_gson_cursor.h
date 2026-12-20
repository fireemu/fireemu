#ifndef FEMU_GSON_CURSOR_H
#define FEMU_GSON_CURSOR_H

#include "femu_gson_scan.h"

_include_pulse(FemuGsonFrames,
  let rec openings (s: Seq.seq FStar.UInt8.t) (hi: nat) : Tot nat (decreases hi) =
    if hi = 0 || hi > Seq.length s then 0
    else let c = FStar.UInt8.v (Seq.index s (hi - 1)) in
      openings s (hi - 1) + (if c = 91 || c = 123 then 1 else 0)
)

#define FEMU_GSON_OPENINGS(hi) ((_specint)_inline_pulse(FemuGsonFrames.openings (reveal val_text) (SizeT.v $(hi))))

/* Count every possible opening, even in a string or a comment. Include the document and a spare frame. */
static inline size_t femu_gson_frames(_array const uint8_t *text, size_t len)
  _requires(len == text._length && len <= 2048)
  _ensures(return >= 2 && return <= len + 2)
  _ensures((_specint)return == 2 + FEMU_GSON_OPENINGS(len))
{
  size_t count = 2U;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len == text._length && len <= 2048 && 2 <= count && count <= i + 2)
    _invariant((_specint)count == 2 + FEMU_GSON_OPENINGS(i))
    _decreases(len - i)
  {
    if (text[i] == '[' || text[i] == '{') count++;
    i++;
  }
  return count;
}

/* Byte order mark and script guard. Zero means absent. */
static inline size_t femu_gson_origin(_array const uint8_t *text, size_t len)
  _requires(len == text._length)
  _ensures(return == (len >= 3 && text[0] == 239 && text[1] == 187 && text[2] == 191 ? 3 : 0))
  _ensures(return <= len)
{
  if (len >= 3U && text[0] == 0xEFU && text[1] == 0xBBU && text[2] == 0xBFU) return 3U;
  return 0U;
}

static inline size_t gson_skip_guard(_array const uint8_t *text, size_t len, size_t at)
  _requires(len == text._length && at <= len)
  _ensures(return == (len - at >= 5 && text[at] == 41 && text[at + 1] == 93 && text[at + 2] == 125 && text[at + 3] == 39 && text[at + 4] == 10 ? at + 5 : 0))
  _ensures(return != 0 ==> at < return && return <= len && text[return - 1] == 10)
{
  if (len - at < 5U) return 0U;
  if (text[at] == ')' && text[at + 1U] == ']' && text[at + 2U] == '}' && text[at + 3U] == '\'' && text[at + 4U] == '\n') return at + 5U;
  return 0U;
}

/* The guard's LF counts as part of the first line's column and does not begin a new line. */
static inline size_t gson_locate(_array const uint8_t *text, size_t origin, size_t pos, size_t guard)
  _requires(origin <= pos && pos <= text._length && (guard == 0 || (origin < guard && guard <= pos)))
  _ensures(origin <= return && return <= pos)
  _ensures(return == origin || (return != guard && text[return - 1] == 10))
  _ensures(_forall(size_t k, (return <= k && k < pos && k + 1 != guard) ==> text[k] != 10))
{
  size_t start = femu_gson_line_start(text, origin, pos);
  if (guard != 0U && start == guard) return femu_gson_line_start(text, origin, guard - 1U);
  return start;
}

#define FEMU_GSON_CONT(c) ((c) >= 128 && (c) < 192)

/* The final character of an unterminated comment, or the end if the body was empty. */
static inline size_t femu_gson_comment_tail(_array const uint8_t *text, size_t len, size_t body)
  _requires(body <= len && len == text._length)
  _ensures(body <= return && return <= len && (return == len) == (body == len))
  _ensures(return == body || !FEMU_GSON_CONT(text[return]))
  _ensures(_forall(size_t k, (return < k && k < len) ==> FEMU_GSON_CONT(text[k])))
{
  if (body == len) return body;
  size_t i = len - 1U;
  while (i > body && text[i] >= 128U && text[i] < 192U)
    _invariant(body <= i && i < len && len == text._length)
    _invariant(_forall(size_t k, (i < k && k < len) ==> FEMU_GSON_CONT(text[k])))
    _decreases(i)
  {
    i--;
  }
  return i;
}

/* Each complete span is one whitespace byte, a line comment through its first CR or LF, or a block comment through its first closing marker. */
_include_pulse(FemuGsonTrivia,
  let byte (s: Seq.seq FStar.UInt8.t) (i: int) : Tot nat =
    if i < 0 || i >= Seq.length s then 256 else FStar.UInt8.v (Seq.index s i)

  let span (s: Seq.seq FStar.UInt8.t) (a b: nat) : prop =
    let c = byte s a in
    let next = byte s (a + 1) in
    a < b /\ b <= Seq.length s
    /\ ((b == a + 1 /\ (c == 32 \/ c == 9 \/ c == 10 \/ c == 13)) \/
     ((c == 35 \/ (c == 47 /\ next == 47))
      /\ (b == Seq.length s \/ byte s (b - 1) == 10 \/ byte s (b - 1) == 13)
      /\ (forall (k: SizeT.t). a <= SizeT.v k /\ SizeT.v k + 1 < b ==> byte s (SizeT.v k) <> 10 /\ byte s (SizeT.v k) <> 13)) \/
     (c == 47 /\ next == 42 /\ a + 4 <= b /\ byte s (b - 2) == 42 /\ byte s (b - 1) == 47
      /\ (forall (k: SizeT.t). a + 2 <= SizeT.v k /\ SizeT.v k + 2 < b ==> byte s (SizeT.v k) <> 42 \/ byte s (SizeT.v k + 1) <> 47)))

  let rec skipped (s: Seq.seq FStar.UInt8.t) (lo hi: nat) : Tot prop (decreases hi) =
    if hi <= lo then hi == lo
    else exists (a: nat{lo <= a /\ a < hi}). skipped s lo a /\ span s a hi

  let append (s: Seq.seq FStar.UInt8.t) (lo a b: nat)
    : Lemma (requires lo <= a /\ skipped s lo a /\ span s a b)
            (ensures skipped s lo b) =
    FStar.Classical.exists_intro (fun (j: nat{lo <= j /\ j < b}) -> skipped s lo j /\ span s j b) a
)

#define FEMU_GSON_SKIPPED(lo, hi) ((_Bool)_inline_pulse(FemuGsonTrivia.skipped (reveal val_text) (SizeT.v $(lo)) (SizeT.v $(hi))))
#define FEMU_GSON_SPACE(c) ((c) == 32 || (c) == 9 || (c) == 10 || (c) == 13)
#define FEMU_GSON_TRIVIA(s, n, i) (FEMU_GSON_SPACE((s)[i]) || (s)[i] == 35 || ((s)[i] == 47 && (i) + 1 < (n) && ((s)[(i) + 1] == 47 || (s)[(i) + 1] == 42)))

/* Consume one whitespace byte or comment. An unchanged cursor denotes a non-trivia byte. */
static inline size_t femu_gson_trivia_end(_array const uint8_t *text, size_t len, size_t at, _out uint32_t *error)
  _requires(at < len && len == text._length)
  _ensures(at <= return && return <= len)
  _ensures((return > at) == FEMU_GSON_TRIVIA(text, len, at))
  _ensures(*error == 0 && return > at ==> (_Bool)_inline_pulse(FemuGsonTrivia.span (reveal val_text) (SizeT.v $(at)) (SizeT.v $(return))))
  _ensures(*error != 0 ==> *error == (len - return == 4 ? 2 : 1) && return >= at + 2)
  _ensures(*error != 0 ==> text[at] == 47 && text[at + 1] == 42 && (return == at + 2 || !FEMU_GSON_CONT(text[return])))
  _ensures(*error != 0 ==> _forall(size_t j, return < j && j < len ==> FEMU_GSON_CONT(text[j])))
  _ensures(*error != 0 ==> _forall(size_t p, at + 2 <= p && p + 1 < len ==> !(text[p] == 42 && text[p + 1] == 47)))
{
  *error = 0U;
  uint8_t c = text[at];
  if (c == ' ' || c == '\n' || c == '\r' || c == '\t') return at + 1U;
  if (c == '#' || (c == '/' && len - at > 1U && text[at + 1U] == '/')) return femu_gson_line_end(text, len, at);
  if (c != '/' || len - at < 2U || text[at + 1U] != '*') return at;
  size_t body = at + 2U;
  size_t end = femu_gson_comment_end(text, len, body);
  if (end < len) return end + 2U;
  size_t last = femu_gson_comment_tail(text, len, body);
  *error = len - last == 4U ? 2U : 1U;
  return last;
}

/* A nonzero error denotes an unterminated block comment. Its last character costs one UTF-16 unit when it spans four bytes, zero otherwise. */
static inline size_t gson_skip_space(_array const uint8_t *text, size_t len, size_t at, _out uint32_t *error)
  _requires(at <= len && len == text._length)
  _ensures(at <= return && return <= len)
  _ensures((return > at) == (at < len && FEMU_GSON_TRIVIA(text, len, at)))
  _ensures(*error == 0 ==> FEMU_GSON_SKIPPED(at, return))
  _ensures(*error == 0 && return < len ==> !FEMU_GSON_TRIVIA(text, len, return))
  _ensures(*error != 0 ==> *error == (len - return == 4 ? 2 : 1) && return >= at + 2)
  _ensures(*error != 0 ==> _forall(size_t j, return < j && j < len ==> FEMU_GSON_CONT(text[j])))
  _ensures(*error != 0 ==> _exists(size_t k, at <= k && k + 2 <= return && FEMU_GSON_SKIPPED(at, k) && text[k] == 47 && text[k + 1] == 42 &&
           (return == k + 2 || !FEMU_GSON_CONT(text[return])) &&
           _forall(size_t p, k + 2 <= p && p + 1 < len ==> !(text[p] == 42 && text[p + 1] == 47))))
{
  *error = 0U;
  size_t i = at;
  while (i < len)
    _invariant(at <= i && i <= len && len == text._length && *error == 0)
    _invariant(FEMU_GSON_SKIPPED(at, i))
    _invariant(i > at ==> at < len && FEMU_GSON_TRIVIA(text, len, at))
    _decreases(len - i)
  {
    uint32_t status;
    size_t after = femu_gson_trivia_end(text, len, i, &status);
    if (status != 0U) {
      *error = status;
      return after;
    }
    if (after == i) return i;
    _ghost_stmt(FemuGsonTrivia.append (reveal val_text) (SizeT.v $(at)) (SizeT.v $(i)) (SizeT.v $(after)));
    i = after;
  }
  return len;
}

#define GSON_EMPTY_WORD 0U
#define GSON_NUMBER_WORD 4U
#define GSON_STRING_WORD 5U

/* Codes one through three select the lowercase keywords. Quoting a name must preserve even a keyword's original case. */
static inline uint32_t gson_word(_array const uint8_t *word, size_t len, bool name)
  _requires(len == word._length)
  _ensures(return <= 5 && (return == 0) == (len == 0))
  _ensures((return == 1) == (!name && len == 4 && FEMU_GSON_LETTER(word[0], 116) && FEMU_GSON_LETTER(word[1], 114) &&
                             FEMU_GSON_LETTER(word[2], 117) && FEMU_GSON_LETTER(word[3], 101)))
  _ensures((return == 2) == (!name && len == 5 && FEMU_GSON_LETTER(word[0], 102) && FEMU_GSON_LETTER(word[1], 97) &&
                             FEMU_GSON_LETTER(word[2], 108) && FEMU_GSON_LETTER(word[3], 115) && FEMU_GSON_LETTER(word[4], 101)))
  _ensures((return == 3) == (!name && len == 4 && FEMU_GSON_LETTER(word[0], 110) && FEMU_GSON_LETTER(word[1], 117) &&
                             FEMU_GSON_LETTER(word[2], 108) && FEMU_GSON_LETTER(word[3], 108)))
  _ensures((_Bool)_inline_pulse((UInt32.v $(return) == 4) <==> (not $(name) /\ FemuGsonNumber.valid (reveal val_word))))
  _ensures(name && len > 0 ==> return == 5)
{
  if (len == 0U) return GSON_EMPTY_WORD;
  if (name) return GSON_STRING_WORD;
  uint32_t keyword = femu_gson_keyword(word, len);
  if (keyword != 0U) return keyword;
  bool numeric = femu_gson_number(word, len);
  return numeric ? GSON_NUMBER_WORD : GSON_STRING_WORD;
}

/* The separator after an object member name may be a colon, equals sign or arrow. No advance means missing. */
static inline size_t femu_gson_separator(_array const uint8_t *text, size_t len, size_t at)
  _requires(at < len && len == text._length)
  _ensures(return == (text[at] == 58 ? at + 1 : text[at] == 61 ? (len - at > 1 && text[at + 1] == 62 ? at + 2 : at + 1) : at))
  _ensures(at <= return && return <= len)
{
  if (text[at] == ':') return at + 1U;
  if (text[at] != '=') return at;
  if (len - at > 1U && text[at + 1U] == '>') return at + 2U;
  return at + 1U;
}

static inline bool femu_gson_null_document(_array const uint8_t *out, size_t used)
  _requires(used <= out._length)
  _ensures(return == (used == 4 && out[0] == 110 && out[1] == 117 && out[2] == 108 && out[3] == 108))
{
  return used == 4U && out[0] == 'n' && out[1] == 'u' && out[2] == 'l' && out[3] == 'l';
}

/* After a non-null document only JSON whitespace is permitted. */
static inline size_t femu_gson_trailing(_array const uint8_t *text, size_t len, size_t at)
  _requires(at <= len && len == text._length)
  _ensures(at <= return && return <= len && (return < len ==> !FEMU_GSON_SPACE(text[return])))
  _ensures(_forall(size_t k, (at <= k && k < return) ==> FEMU_GSON_SPACE(text[k])))
{
  size_t i = at;
  while (i < len)
    _invariant(at <= i && i <= len && len == text._length)
    _invariant(_forall(size_t k, (at <= k && k < i) ==> FEMU_GSON_SPACE(text[k])))
    _decreases(len - i)
  {
    uint8_t c = text[i];
    if (c != ' ' && c != '\t' && c != '\r' && c != '\n') return i;
    i++;
  }
  return len;
}

#define FEMU_GSON_PLAIN(c, q) ((c) >= 32 && (c) < 128 && (c) != 34 && (c) != 92 && (c) != (q))

/* A quoted ASCII run can be copied verbatim up to a delimiter, escape, control or multibyte character. */
static inline size_t femu_gson_plain_end(_array const uint8_t *text, size_t len, size_t at, uint8_t quote)
  _requires(at <= len && len == text._length)
  _ensures(at <= return && return <= len)
  _ensures(_forall(size_t k, (at <= k && k < return) ==> FEMU_GSON_PLAIN(text[k], quote)))
  _ensures(return < len ==> !FEMU_GSON_PLAIN(text[return], quote))
{
  size_t i = at;
  while (i < len)
    _invariant(at <= i && i <= len && len == text._length)
    _invariant(_forall(size_t k, (at <= k && k < i) ==> FEMU_GSON_PLAIN(text[k], quote)))
    _decreases(len - i)
  {
    uint8_t c = text[i];
    if (c < 32U || c >= 128U || c == '"' || c == '\\' || c == quote) return i;
    i++;
  }
  return len;
}

#define FEMU_GSON_REACHED(lo, hi) ((_Bool)_inline_pulse(FemuGsonCounts.reached (reveal val_text) (SizeT.v $(lo)) (SizeT.v $(hi))))

/* An escape needs four UTF-16 units. The quoted span in a diagnostic always ends on a character boundary. */
static inline size_t femu_gson_escape_end(_array const uint8_t *text, size_t len, size_t from, _out size_t *units)
  _requires(from <= len && len == text._length && len <= 2048)
  _ensures(from <= return && return <= len && (return == from) == (from == len))
  _ensures((_specint)*units == FEMU_GSON_UNITS(from, return))
  _ensures(FEMU_GSON_REACHED(from, return))
  _ensures(*units < 4 ==> return == len)
  _ensures(*units <= 2 * (return - from))
  _ensures(return > from ==> _exists(size_t k, from <= k && k < return && return - k <= 4 && FEMU_GSON_UNITS(from, k) < 4))
{
  size_t end = from;
  size_t count = 0U;
  while (end < len && count < 4U)
    _invariant(from <= end && end <= len && len == text._length && len <= 2048)
    _invariant(FEMU_GSON_REACHED(from, end))
    _invariant((_specint)count == FEMU_GSON_UNITS(from, end) && count <= 2 * (end - from))
    _invariant(end > from ==> _exists(size_t k, from <= k && k < end && end - k <= 4 && FEMU_GSON_UNITS(from, k) < 4))
    _decreases(len - end)
  {
    size_t width = femu_gson_width(text, len, end);
    _ghost_stmt(FemuGsonCounts.take (reveal val_text) (SizeT.v $(from)) (SizeT.v $(end)) (SizeT.v $(end) + SizeT.v $(width)));
    end += width;
    count = femu_gson_units(text, from, end);
  }
  *units = count;
  return end;
}

#define GSON_INVALID_HEX 65536U
#define GSON_SHORT_ESCAPE 65537U
#define GSON_INVALID_ESCAPE 65538U
#define GSON_SPLIT_PAIR 65539U
#define FEMU_GSON_HEX_VALUE(c) ((c) >= 48 && (c) <= 57 ? (c) - 48 : (c) >= 65 && (c) <= 70 ? (c) - 55 : (c) >= 97 && (c) <= 102 ? (c) - 87 : 16)
#define FEMU_GSON_QUAD(t, a) (FEMU_GSON_HEX_VALUE((t)[a]) < 16 && FEMU_GSON_HEX_VALUE((t)[(a) + 1]) < 16 && FEMU_GSON_HEX_VALUE((t)[(a) + 2]) < 16 && FEMU_GSON_HEX_VALUE((t)[(a) + 3]) < 16)

/* Only four ASCII hexadecimal digits can be a UTF-16 escape. The invalid code is outside the range of a unit. */
static inline uint32_t gson_unicode(_array const uint8_t *text, size_t at, size_t end)
  _requires(at <= end && end <= text._length)
  _ensures(return <= 65536)
  _ensures((return != 65536) == (end - at == 4 && FEMU_GSON_QUAD(text, at)))
  _ensures(return != 65536 ==> return == 4096 * FEMU_GSON_HEX_VALUE(text[at]) + 256 * FEMU_GSON_HEX_VALUE(text[at + 1]) +
                                           16 * FEMU_GSON_HEX_VALUE(text[at + 2]) + FEMU_GSON_HEX_VALUE(text[at + 3]))
{
  if (end - at != 4U) return GSON_INVALID_HEX;
  uint32_t a = femu_gson_hex(text[at]);
  uint32_t b = femu_gson_hex(text[at + 1U]);
  uint32_t c = femu_gson_hex(text[at + 2U]);
  uint32_t d = femu_gson_hex(text[at + 3U]);
  if (a == 16U || b == 16U || c == 16U || d == 16U) return GSON_INVALID_HEX;
  return a * 4096U + b * 256U + c * 16U + d;
}

#define FEMU_GSON_SIMPLE(c) ((c) == 10 || (c) == 34 || (c) == 39 || (c) == 47 || (c) == 92 || (c) == 98 || (c) == 102 || (c) == 110 || (c) == 114 || (c) == 116)

#define FEMU_GSON_SIMPLE_VALUE(c) ((c) == 98 ? 8 : (c) == 102 ? 12 : (c) == 110 ? 10 : (c) == 114 ? 13 : (c) == 116 ? 9 : (c))
#define FEMU_GSON_ESCAPE_UNITS(at, next) ((_specint)_inline_pulse(FemuGsonCounts.units (reveal val_text) (SizeT.v $(at) + 1) (SizeT.v $(*next))))

/* Decode at the byte after the backslash. On an error, next bounds the bytes that the diagnostic can quote. */
static inline uint32_t gson_escape(_array const uint8_t *text, size_t len, size_t at, _out size_t *next)
  _requires(at <= len && len == text._length && len <= 2048)
  _ensures(at <= *next && *next <= len && return <= 65539)
  _ensures(at == len ==> return == 65537)
  _ensures(at < len ==> at < *next)
  _ensures((return == 65538) == (at < len && text[at] != 117 && !FEMU_GSON_SIMPLE(text[at])))
  _ensures(at < len && text[at] != 117 ==> *next == at + 1 && (return <= 127 || return == 65538))
  _ensures(at < len && FEMU_GSON_SIMPLE(text[at]) ==> return == FEMU_GSON_SIMPLE_VALUE(text[at]))
  _ensures(at < len && text[at] == 117 ==> (_Bool)_inline_pulse(FemuGsonCounts.reached (reveal val_text) (SizeT.v $(at) + 1) (SizeT.v $(*next))))
  _ensures(at < len && text[at] == 117 ==> (return == 65537) == (FEMU_GSON_ESCAPE_UNITS(at, next) < 4))
  _ensures(at < len && text[at] == 117 ==> (return == 65539) == (FEMU_GSON_ESCAPE_UNITS(at, next) > 4))
  _ensures(at < len && text[at] == 117 && FEMU_GSON_ESCAPE_UNITS(at, next) == 4 ==> (return == 65536) == !(*next == at + 5 && FEMU_GSON_QUAD(text, at + 1)))
  _ensures(at < len && text[at] == 117 && return <= 65535 ==> *next == at + 5 && FEMU_GSON_QUAD(text, at + 1))
  _ensures(at < len && text[at] == 117 && return <= 65535 ==> return == 4096 * FEMU_GSON_HEX_VALUE(text[at + 1]) + 256 * FEMU_GSON_HEX_VALUE(text[at + 2]) +
                                                                                16 * FEMU_GSON_HEX_VALUE(text[at + 3]) + FEMU_GSON_HEX_VALUE(text[at + 4]))
  _ensures((return == 65536 || return == 65539) ==> at < len && text[at] == 117 && *next > at + 1)
  _ensures(return == 65537 ==> *next == len)
{
  if (at == len) {
    *next = at;
    return GSON_SHORT_ESCAPE;
  }
  uint8_t c = text[at];
  if (c != 'u') {
    *next = at + 1U;
    uint8_t value = femu_gson_unescape(c);
    return value == 0U ? GSON_INVALID_ESCAPE : value;
  }
  size_t units;
  size_t end = femu_gson_escape_end(text, len, at + 1U, &units);
  *next = end;
  if (units < 4U) return GSON_SHORT_ESCAPE;
  if (units > 4U) return GSON_SPLIT_PAIR;
  return gson_unicode(text, at + 1U, end);
}

#define FEMU_GSON_SHORT(c) ((c) == 8 || (c) == 9 || (c) == 10 || (c) == 12 || (c) == 13 || (c) == 34 || (c) == 92)
#define FEMU_GSON_SHORT_BYTE(c) ((c) == 8 ? 98 : (c) == 9 ? 116 : (c) == 10 ? 110 : (c) == 12 ? 102 : (c) == 13 ? 114 : (c))
#define FEMU_GSON_LINE(w, a, b, c) ((w) == 3 && (a) == 226 && (b) == 128 && ((c) == 168 || (c) == 169))

/* A zero length keeps the original bytes. Otherwise write the complete JSON escape, including the backslash. */
static inline size_t femu_gson_quote(_array const uint8_t *c, size_t width, _array uint8_t *out)
  _requires(1 <= width && width <= 4 && width <= c._length && out._length == 6)
  _preserves_value(out._length)
  _ensures(return == 0 || return == 2 || return == 6)
  _ensures((return == 2) == (width == 1 && FEMU_GSON_SHORT(c[0])))
  _ensures((return == 6) == ((width == 1 && c[0] < 32 && !FEMU_GSON_SHORT(c[0])) || FEMU_GSON_LINE(width, c[0], c[1], c[2])))
  _ensures(return != 0 ==> out[0] == 92)
  _ensures(return == 2 ==> out[1] == FEMU_GSON_SHORT_BYTE(c[0]))
  _ensures(return == 6 ==> out[1] == 117 && out[3] == 48)
  _ensures(return == 6 && width == 1 ==> out[2] == 48 && out[4] == 48 + c[0] / 16 && out[5] == (c[0] % 16 < 10 ? 48 : 87) + c[0] % 16)
  _ensures(return == 6 && width == 3 ==> out[2] == 50 && out[4] == 50 && out[5] == (c[2] == 168 ? 56 : 57))
{
  if (width == 1U) {
    uint8_t letter = femu_gson_short_escape(c[0]);
    if (letter != 0U) {
      out[0] = '\\';
      out[1] = letter;
      return 2U;
    }
    if (c[0] >= 32U) return 0U;
    out[0] = '\\';
    out[1] = 'u';
    out[2] = '0';
    out[3] = '0';
    out[4] = (uint8_t)(48U + c[0] / 16U);
    uint8_t lo = (uint8_t)(c[0] % 16U);
    out[5] = (uint8_t)((lo < 10U ? 48U : 87U) + lo);
    return 6U;
  }
  if (width != 3U || c[0] != 0xE2U || c[1] != 0x80U || (c[2] != 0xA8U && c[2] != 0xA9U)) return 0U;
  out[0] = '\\';
  out[1] = 'u';
  out[2] = '2';
  out[3] = '0';
  out[4] = '2';
  out[5] = c[2] == 0xA8U ? '8' : '9';
  return 6U;
}

#endif
