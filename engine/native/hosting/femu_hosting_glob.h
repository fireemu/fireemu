#ifndef FEMU_HOSTING_GLOB_H
#define FEMU_HOSTING_GLOB_H
/* Reading the globs, destinations and language lists of Hosting rules, proved with C-with-PAL (scripts/verify-pal.sh). */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_hosting_request_scan.h"

#define HG_NAMEC(c) (((c) >= 48 && (c) <= 57) || ((c) >= 65 && (c) <= 90) || ((c) >= 97 && (c) <= 122) || (c) == 95)
/* The bytes RE2 reads as operators outside a class: . ^ $ + ( ) | \ */
#define HG_OPERATOR(c) ((c) == 46 || (c) == 94 || (c) == 36 || (c) == 43 || (c) == 40 || (c) == 41 || (c) == 124 || (c) == 92)

/* What a glob token becomes in the regular expression. */
#define HG_LITERAL 0U   /* the byte */
#define HG_ESCAPED 1U   /* the byte after a backslash */
#define HG_TAIL 2U      /* a final slash and two stars: the directory itself or anything below it */
#define HG_STAR 3U      /* one star: within a segment */
#define HG_DIRS 4U      /* two stars and a slash: any directories */
#define HG_ANY 5U       /* two stars */
#define HG_QUESTION 6U  /* ? : one byte of a segment */
#define HG_NAME 7U      /* :name : captures a segment */
#define HG_NAME_STAR 8U /* :name* : captures the rest */
#define HG_OPEN 9U      /* { */
#define HG_CLOSE 10U    /* } after a { */
#define HG_OR 11U       /* , after a { */
#define HG_CLASS 12U    /* [...] copied as it is */
#define HG_NOT_CLASS 13U /* [!...] : the text after the '!' goes behind "[^" */

/* The token that starts with `c`, where `c1` and `c2` are the next two bytes (0 past the end) and `left` counts the bytes
 * from `c` on. `first`: `c` starts the pattern. `names`: `:name` captures. `open`: inside a `{`. `closes`: a `]` follows
 * somewhere. HG_NAME stands for both name forms. */
static inline uint32_t hosting_glob_kind(uint8_t c, uint8_t c1, uint8_t c2, size_t left, bool first, bool names,
                                         bool open, bool closes)
  _ensures(return == ((c == 47 && !first && left == 3 && c1 == 42 && c2 == 42) ? 2 :
                      c == 42 ? (c1 != 42 ? 3 : c2 == 47 ? 4 : 5) :
                      c == 63 ? 6 :
                      (c == 58 && names && HG_NAMEC(c1)) ? 7 :
                      c == 123 ? 9 : (c == 125 && open) ? 10 : (c == 44 && open) ? 11 :
                      (c == 91 && closes) ? (c1 == 33 ? 13 : 12) :
                      HG_OPERATOR(c) ? 1 : 0))
{
  if (c == 47U && !first && left == 3U && c1 == 42U && c2 == 42U) return HG_TAIL;
  if (c == 42U) {
    if (c1 != 42U) return HG_STAR;
    if (c2 == 47U) return HG_DIRS;
    return HG_ANY;
  }
  if (c == 63U) return HG_QUESTION;
  if (c == 58U && names && hosting_name_char(c1)) return HG_NAME;
  if (c == 123U) return HG_OPEN;
  if (c == 125U && open) return HG_CLOSE;
  if (c == 44U && open) return HG_OR;
  if (c == 91U && closes) {
    if (c1 == 33U) return HG_NOT_CLASS;
    return HG_CLASS;
  }
  if (c == 46U || c == 94U || c == 36U || c == 43U || c == 40U || c == 41U || c == 124U || c == 92U) return HG_ESCAPED;
  return HG_LITERAL;
}

/* The end of the parameter name that starts at `at`: the first byte that is not a letter, a digit or `_`. */
static inline size_t hosting_name_end(_array const uint8_t *s, size_t len, size_t at)
  _requires(at <= len && len == s._length)
  _ensures(at <= return && return <= len)
  _ensures(return < len ==> !HG_NAMEC(s[return]))
  _ensures(_forall(size_t k, (at <= k && k < return) ==> HG_NAMEC(s[k])))
{
  size_t end = at;
  while (end < len)
    _invariant(at <= end && end <= len && len == s._length)
    _invariant(_forall(size_t k, (at <= k && k < end) ==> HG_NAMEC(s[k])))
    _decreases(len - end)
  {
    if (!hosting_name_char(s[end])) return end;
    end = end + 1U;
  }
  return end;
}

/* The byte at `k`, or 0 past the end. */
static inline uint8_t hosting_byte_or_zero(_array const uint8_t *s, size_t len, size_t k)
  _requires(len == s._length)
  _ensures(return == (k < len ? s[k] : 0))
{
  if (k < len) return s[k];
  return 0U;
}

/* Where the token of kind `kind` at `at` ends, for every kind but a name: the width of a fixed token, or one past the
 * first `]` of a class. `last_close` is the place of some `]` after `at` when the kind is a class. */
static inline size_t hosting_glob_token_end(_array const uint8_t *s, size_t len, size_t at, uint32_t kind,
                                            size_t last_close)
  _requires(at < len && len == s._length && kind <= 13 && kind != 7 && kind != 8)
  _requires((kind == 2 || kind == 4) ==> len - at >= 3)
  _requires(kind == 5 ==> len - at >= 2)
  _requires(kind >= 12 ==> (at < last_close && last_close < len && s[last_close] == 93))
  _ensures(at < return && return <= len)
  _ensures((kind == 2 || kind == 4) ==> return == at + 3)
  _ensures(kind == 5 ==> return == at + 2)
  _ensures((kind < 12 && kind != 2 && kind != 4 && kind != 5) ==> return == at + 1)
  _ensures(kind >= 12 ==> (return >= at + 2 && s[return - 1] == 93 &&
                           _forall(size_t k, (at < k && k < return - 1) ==> s[k] != 93)))
{
  (void)last_close;
  if (kind == HG_TAIL || kind == HG_DIRS) return at + 3U;
  if (kind == HG_ANY) return at + 2U;
  if (kind < HG_CLASS) return at + 1U;
  size_t close = hosting_find_byte(s, at + 1U, len, 93U);
  return close + 1U;
}

/* The bytes of a pattern before its first token: a leading `./` is dropped. */
static inline size_t hosting_glob_prefix(_array const uint8_t *s, size_t len)
  _requires(len == s._length)
  _ensures((len >= 2 && s[0] == 46 && s[1] == 47) ==> return == 2)
  _ensures(!(len >= 2 && s[0] == 46 && s[1] == 47) ==> return == 0)
{
  if (len < 2U) return 0U;
  if (s[0] == 46U && s[1] == 47U) return 2U;
  return 0U;
}

/* Where the bytes of the token [at, end) that are copied as they are start: a literal and a class are copied, a `[!`
 * class from behind the '!', and of every other kind nothing. */
static inline size_t hosting_glob_text_from(uint32_t kind, size_t at, size_t end)
  _requires(at < end && (kind == 13 ==> end - at >= 2))
  _ensures((kind == 0 || kind == 1 || kind == 12) ==> return == at)
  _ensures(kind == 13 ==> return == at + 2)
  _ensures((kind != 0 && kind != 1 && kind != 12 && kind != 13) ==> return == end)
{
  if (kind == HG_LITERAL || kind == HG_ESCAPED || kind == HG_CLASS) return at;
  if (kind == HG_NOT_CLASS) return at + 2U;
  return end;
}

/* Whether a token still fits: the expression built so far (`used` bytes) keeps room for the longest fixed text, a name
 * is the `groups`-th capture at most `max_groups` and shorter than 64 bytes, and a class fits with the closing bytes.
 * `width` counts the bytes of the name or of the class. */
static inline bool hosting_glob_fits(uint32_t kind, size_t width, size_t used, size_t cap, uint32_t groups,
                                     uint32_t max_groups)
  _requires(cap >= 64 && used <= cap)
  _ensures(return == (cap - used > 20 && (kind == 7 ==> (groups < max_groups && width < 64)) &&
                      (kind >= 12 ==> width < cap - used - 2)))
{
  if (cap - used <= 20U) return false;
  if (kind == HG_NAME) return groups < max_groups && width < 64U;
  if (kind >= HG_CLASS) return width < cap - used - 2U;
  return true;
}

_include_pulse(FemuHostingGlob,
  module S = FStar.Seq
  (* `n` bytes of `a` from `i` are those of `b` from `j`. *)
  let same (a: S.seq FStar.UInt8.t) (i: nat) (b: S.seq FStar.UInt8.t) (j: nat) (n: nat) : prop =
    i + n <= S.length a /\ j + n <= S.length b /\ (forall (k: nat). k < n ==> S.index a (i + k) == S.index b (j + k))
); /* (the `;` ends the block for scripts/check-proved-c.py) */
#define HG_SAME(a, i, b, j, n) \
  ((_Bool)_inline_pulse(FemuHostingGlob.same (reveal val_##a) (SizeT.v $(i)) (reveal val_##b) (SizeT.v $(j)) (SizeT.v $(n))))

/* Whether the `n` bytes of `a` from `i` are the `n` bytes of `b` from `j`. */
static inline bool hosting_same_at(_array const uint8_t *a, size_t alen, size_t i, _array const uint8_t *b, size_t blen,
                                   size_t j, size_t n)
  _requires(alen == a._length && blen == b._length && i <= alen && n <= alen - i && j <= blen && n <= blen - j)
  _ensures(return == HG_SAME(a, i, b, j, n))
{
  (void)alen;
  (void)blen;
  size_t k = 0U;
  while (k < n)
    _invariant(k <= n && alen == a._length && blen == b._length)
    _invariant(i <= alen && n <= alen - i && j <= blen && n <= blen - j)
    _invariant(HG_SAME(a, i, b, j, k))
    _decreases(n - k)
  {
    if (a[i + k] != b[j + k]) return false;
    k = k + 1U;
  }
  return true;
}

/* The numbered capture of `$1` to `$9` in a destination: its number when the reference is one such digit and that group
 * took part in the match (`has[i]` is not 0), else 0. */
static inline uint32_t hosting_digit_group(uint8_t c, size_t width, _array const uint8_t *has)
  _requires(has._length == 17)
  _ensures(return == ((width == 1 && c >= 49 && c <= 57 && has[c - 48] != 0) ? c - 48 : 0))
{
  if (width != 1U || c < 49U || c > 57U) return 0U;
  size_t i = (size_t)(c - 48U);
  if (has[i] == 0U) return 0U;
  return (uint32_t)c - 48U;
}

/* Whether group `g` has the name of the `k` bytes of `d` from `from` and took part in the match. */
#define HG_NAMED(g) \
  (k > 0 && has[g] != 0 && width[g] == k && \
   (_Bool)_inline_pulse(FemuHostingGlob.same (reveal val_text) (UInt32.v $(at[g])) (reveal val_d) (SizeT.v $(from)) (SizeT.v $(k))))

/* The group that a reference names, among the groups 1 to `count` whose names stand at `at` in `text`: the last one that
 * took part in the match, or the first one. 0 when there is none. A group without a name has width 0. */
static inline uint32_t hosting_named_group(_array const uint8_t *text, size_t text_len, _array const uint32_t *at,
                                           _array const uint32_t *width, uint32_t count, _array const uint8_t *has,
                                           _array const uint8_t *d, size_t dest_len, size_t from, size_t k, bool last)
  _requires(text_len == text._length && dest_len == d._length && at._length == 17 && width._length == 17 && has._length == 17)
  _requires(count <= 16 && from <= dest_len && k <= dest_len - from)
  _requires(_forall(uint32_t g, (g >= 1 && g <= count) ==> (at[g] <= text_len && width[g] <= text_len - at[g])))
  _ensures(return <= count && (return > 0 ==> HG_NAMED(return)))
  _ensures(_forall(uint32_t g, (g >= 1 && g <= count && (return == 0 || (last ? g > return : g < return))) ==> !HG_NAMED(g)))
{
  uint32_t found = 0U;
  uint32_t i = 1U;
  while (i <= count)
    _invariant(i >= 1 && i <= count + 1 && count <= 16 && found < i)
    _invariant(text_len == text._length && dest_len == d._length && at._length == 17 && width._length == 17 && has._length == 17)
    _invariant(from <= dest_len && k <= dest_len - from)
    _invariant(_forall(uint32_t g, (g >= 1 && g <= count) ==> (at[g] <= text_len && width[g] <= text_len - at[g])))
    _invariant((found > 0 ==> HG_NAMED(found)) && (!last ==> found == 0))
    _invariant(_forall(uint32_t g, (g >= 1 && g < i && g > found) ==> !HG_NAMED(g)))
    _decreases(count + 1 - i)
  {
    if (k > 0U && has[i] != 0U && width[i] == k) {
      if (hosting_same_at(text, text_len, at[i], d, dest_len, from, k)) {
        if (!last) return i;
        found = i;
      }
    }
    i = i + 1U;
  }
  return found;
}

/* The length of the name of the reference at `at` of a destination (`:name` or `$1`): 0 when no reference starts there.
 * Names are letters, digits and `_`. */
static inline size_t hosting_reference_width(_array const uint8_t *s, size_t len, size_t at)
  _requires(at < len && len == s._length)
  _ensures(return < len - at)
  _ensures((s[at] != 58 && s[at] != 36) ==> return == 0)
  _ensures((s[at] == 58 || s[at] == 36) ==>
           (_forall(size_t k, (at < k && k <= at + return) ==> HG_NAMEC(s[k])) &&
            (at + return + 1 < len ==> !HG_NAMEC(s[at + return + 1]))))
{
  if (s[at] != 58U && s[at] != 36U) return 0U;
  size_t start = at + 1U;
  size_t end = hosting_name_end(s, len, start);
  return end - start;
}

/* Whether `len` more bytes and a NUL fit behind `used` bytes of a buffer of `cap`. */
static inline bool hosting_copy_fits(size_t used, size_t len, size_t cap)
  _ensures(return == (used < cap && len < cap - used))
{
  if (used >= cap) return false;
  return len < cap - used;
}

/* One entry of a language list that starts at `at`: it goes on to the next ',' (`comma`, `len` when it is the last), and
 * the language is the text up to `return`: the whole entry of the override cookie, else the part before a '-'. */
static inline size_t hosting_lang_entry(_array const uint8_t *s, size_t len, size_t at, bool override,
                                        _out size_t *comma)
  _requires(at <= len && len == s._length)
  _ensures(at <= return && return <= *comma && *comma <= len)
  _ensures(*comma < len ==> s[*comma] == 44)
  _ensures(_forall(size_t k, (at <= k && k < *comma) ==> s[k] != 44))
  _ensures(override ==> return == *comma)
  _ensures((!override && return < *comma) ==> s[return] == 45)
  _ensures(!override ==> _forall(size_t k, (at <= k && k < return) ==> s[k] != 45))
{
  size_t stop = hosting_find_byte(s, at, len, 44U);
  *comma = stop;
  if (override) return stop;
  return hosting_find_byte(s, at, stop, 45U);
}

/* Prefer the first dot before a negated extension. A second dot makes the suffix distinct
 * from every literal alternative. The lazy quantifier adds one byte to the five-byte star. */
static inline size_t hosting_glob_fragment_width(uint32_t kind, size_t width, uint8_t a, uint8_t b, uint8_t c)
  _requires(width <= 8)
  _ensures(return == ((kind == 3 && a == 46 && b == 33 && c == 40) ? 6 : width))
  _ensures(return <= 8)
{
  if (kind == HG_STAR && a == 46U && b == 33U && c == 40U) return 6U;
  return width;
}

#endif
