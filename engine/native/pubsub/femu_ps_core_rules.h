#ifndef FEMU_PS_CORE_RULES_H
#define FEMU_PS_CORE_RULES_H
/* Decisions of the Pub/Sub core over scalars and bytes: error buffers and texts (femu_ps_error.c), message and
 * attribute limits (femu_ps_message.c), project ids and resource names (femu_ps_name.c), the filter lexer and matcher
 * (femu_ps_filter.c), snapshot tables (femu_ps_snapshot.c), dead-letter times (femu_ps_dead_letter.c), the protobuf
 * resource checks (femu_ps_pb_resource.c) and the differential oracle's hex (femu_ps_*_diff.c), proved with
 * C-with-PAL (scripts/verify-pal.sh). */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "pal.h"

_include_pulse(PsCore,
  module S = FStar.Seq
  let at (s: S.seq FStar.UInt8.t) (i: int) : int = if 0 <= i && i < S.length s then FStar.UInt8.v (S.index s i) else 256
  let cont (b: int) = 128 <= b && b <= 191
  let rec leads (s: S.seq FStar.UInt8.t) (n: nat) : Tot int (decreases n) =
    if n = 0 then 0 else leads s (n - 1) + (if cont (at s (n - 1)) then 0 else 1)
  let rec lines (s: S.seq FStar.UInt8.t) (n: nat) : Tot int (decreases n) =
    if n = 0 then 1 else lines s (n - 1) + (if at s (n - 1) = 10 then 1 else 0)
  let rec column (s: S.seq FStar.UInt8.t) (n: nat) : Tot int (decreases n) =
    if n = 0 then 1 else if at s (n - 1) = 10 then 1 else column s (n - 1) + (if cont (at s (n - 1)) then 0 else 1)
  let rec find (s: S.seq FStar.UInt8.t) (i n: nat) (b: int) : Tot nat (decreases (if i < n then n - i else 0)) =
    if i >= n then n else if at s i = b then i else find s (i + 1) n b
  let projects (s: S.seq FStar.UInt8.t) = at s 0 = 112 && at s 1 = 114 && at s 2 = 111 && at s 3 = 106 && at s 4 = 101 &&
    at s 5 = 99 && at s 6 = 116 && at s 7 = 115 && at s 8 = 47
  let rec same (s: S.seq FStar.UInt8.t) (o: int) (c: S.seq FStar.UInt8.t) (k cn: nat) : Tot int (decreases (if k < cn then cn - k else 0)) =
    if k >= cn then 1 else if at s (o + k) = at c k then same s o c (k + 1) cn else 0
  let split (s: S.seq FStar.UInt8.t) (n: nat) (c: S.seq FStar.UInt8.t) (cn: nat) =
    n >= 9 && projects s && (let p = find s 9 n 47 in
      p < n && p > 9 && n - p - 1 >= cn + 1 && same s (p + 1) c 0 cn = 1 && at s (p + 1 + cn) = 47 &&
      n - p - 2 - cn > 0 && find s (p + 2 + cn) n 47 = n)
)

/* --- Errors and their texts (femu_ps_error.c) --- */

/* The index of `code` in the table of canonical names: the code itself for the seven known codes, 7 for any other. */
static inline uint32_t femu_ps_code_slot(uint32_t code)
  _ensures(return == (code <= 6 ? code : 7))
{
  if (code <= 6U) return code;
  return 7U;
}

/* The capacity a message buffer of `len` bytes in `cap` needs for `extra` more bytes and its terminator: 0 when that
 * passes 2^64 - 1 bytes, `cap` when it is enough, else at least 64 and doubled from `cap` (or exactly the need when
 * doubling would pass 2^63) until it holds them. */
static inline uint64_t femu_ps_buf_target(uint64_t len, uint64_t cap, uint64_t extra)
  _requires(len < 18446744073709551615ULL)
  _ensures(((_specint)len + extra + 1 > 18446744073709551615ULL) == (return == 0))
  _ensures(return != 0 ==> return >= (_specint)len + extra + 1)
  _ensures((return != 0 && (_specint)len + extra + 1 <= cap) ==> return == cap)
  _ensures((return != 0 && (_specint)len + extra + 1 > cap) ==>
           (return == 64 || return == (_specint)len + extra + 1 || (return >= 64 && return < 2 * ((_specint)len + extra + 1))))
{
  if (extra > 18446744073709551614ULL - len) return 0U;
  uint64_t need = len + extra + 1U;
  if (need <= cap) return cap;
  uint64_t grown = cap < 64U ? 64U : cap;
  while (grown < need)
    _invariant(need == (_specint)len + extra + 1 && need > cap && grown >= 64)
    _invariant(grown == 64 || grown < 2 * (_specint)need)
  {
    grown = grown > 9223372036854775807ULL ? need : grown * 2U;
  }
  return grown;
}

/* The letter after the backslash that Rust's `{:?}` of a `str` writes for `c` (`\"`, `\\`, `\n`, `\t`, `\r`, `\0`), or 0
 * when it writes no such escape. */
static inline uint8_t femu_ps_debug_escape(uint32_t c)
  _ensures(return == (c == 34 ? 34 : (c == 92 ? 92 : (c == 10 ? 110 : (c == 9 ? 116 : (c == 13 ? 114 : (c == 0 ? 48 : 0)))))))
{
  if (c == 34U) return 34U;
  if (c == 92U) return 92U;
  if (c == 10U) return 110U;
  if (c == 9U) return 116U;
  if (c == 13U) return 114U;
  if (c == 0U) return 48U;
  return 0U;
}

/* The lower-case hex digit of `v` (below 16). */
static inline uint8_t femu_ps_hex_char(uint32_t v)
  _requires(v < 16)
  _ensures(return == (v < 10 ? 48 + v : 87 + v))
{
  if (v < 10U) return (uint8_t)(48U + v);
  return (uint8_t)(87U + v);
}

/* The number of hex digits of `v` without leading zeros (1 for 0). */
static inline uint32_t femu_ps_hex_width(uint32_t v)
  _ensures(return == (v < 16 ? 1 : (v < 256 ? 2 : (v < 4096 ? 3 : (v < 65536 ? 4 : (v < 1048576 ? 5 :
                      (v < 16777216 ? 6 : (v < 268435456 ? 7 : 8))))))))
{
  if (v < 16U) return 1U;
  if (v < 256U) return 2U;
  if (v < 4096U) return 3U;
  if (v < 65536U) return 4U;
  if (v < 1048576U) return 5U;
  if (v < 16777216U) return 6U;
  if (v < 268435456U) return 7U;
  return 8U;
}

/* The UTF-8 bytes of the scalar `c` in `out[0..return)`. */
static inline uint32_t femu_ps_utf8_put(_array uint8_t *out, uint32_t c)
  _requires(out._length >= 4 && c <= 1114111)
  _ensures(out._length == _old(out._length))
  _ensures(return == (c < 128 ? 1 : (c < 2048 ? 2 : (c < 65536 ? 3 : 4))))
  _ensures(return == 1 ==> out[0] == c)
  _ensures(return == 2 ==> (out[0] == 192 + c / 64 && out[1] == 128 + c % 64))
  _ensures(return == 3 ==> (out[0] == 224 + c / 4096 && out[1] == 128 + c / 64 % 64 && out[2] == 128 + c % 64))
  _ensures(return == 4 ==> (out[0] == 240 + c / 262144 && out[1] == 128 + c / 4096 % 64 && out[2] == 128 + c / 64 % 64 &&
                            out[3] == 128 + c % 64))
{
  if (c < 128U) {
    out[0] = (uint8_t)c;
    return 1U;
  }
  if (c < 2048U) {
    out[0] = (uint8_t)(192U + c / 64U);
    out[1] = (uint8_t)(128U + c % 64U);
    return 2U;
  }
  if (c < 65536U) {
    out[0] = (uint8_t)(224U + c / 4096U);
    out[1] = (uint8_t)(128U + c / 64U % 64U);
    out[2] = (uint8_t)(128U + c % 64U);
    return 3U;
  }
  out[0] = (uint8_t)(240U + c / 262144U);
  out[1] = (uint8_t)(128U + c / 4096U % 64U);
  out[2] = (uint8_t)(128U + c / 64U % 64U);
  out[3] = (uint8_t)(128U + c % 64U);
  return 4U;
}

/* --- Messages and attributes (femu_ps_message.c, message.rs:78-140) --- */

/* Whether `s[0..n)` starts with `goog` (a reserved attribute key). */
static inline bool femu_ps_goog_prefix(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == (n >= 4 && s[0] == 103 && s[1] == 111 && s[2] == 111 && s[3] == 103))
{
  if (n < 4U) return false;
  return s[0] == 103U && s[1] == 111U && s[2] == 111U && s[3] == 103U;
}

/* The first refusal of one attribute (`validate_attribute`): 1 empty key, 2 key not UTF-8, 3 key over 256 bytes, 4 value
 * not UTF-8, 5 value over 1024 bytes, 6 a key starting with `goog`, 7 NUL in the key, 8 NUL in the value, 0 none. */
static inline uint32_t femu_ps_attribute_check(uint64_t key_len, bool key_utf8, uint64_t value_len, bool value_utf8,
                                               bool goog, bool emulator, bool key_nul, bool value_nul)
  _ensures(return == (key_len == 0 ? 1 : (!key_utf8 ? 2 : (key_len > 256 ? 3 : (!value_utf8 ? 4 : (value_len > 1024 ? 5 :
                      (goog && !emulator ? 6 : (key_nul ? 7 : (value_nul ? 8 : 0)))))))))
{
  if (key_len == 0U) return 1U;
  if (!key_utf8) return 2U;
  if (key_len > 256U) return 3U;
  if (!value_utf8) return 4U;
  if (value_len > 1024U) return 5U;
  if (goog && !emulator) return 6U;
  if (key_nul) return 7U;
  if (value_nul) return 8U;
  return 0U;
}

static inline uint32_t femu_ps_attribute_limit(bool forwarding)
  _ensures(return == (forwarding ? 104 : 100))
{
  return forwarding ? 104U : 100U;
}

/* The refusals of a message before its attributes: 1 neither data nor attributes, 2 data over 10000000 bytes, 3 more than
 * the attribute limit (including the four source fields on a dead-letter transfer), 0 none. */
static inline uint32_t femu_ps_message_check(uint64_t data_len, uint64_t attr_count, bool forwarding)
  _ensures(return == (data_len == 0 && attr_count == 0 ? 1 : (data_len > 10000000 ? 2 :
                      (attr_count > (forwarding ? 104 : 100) ? 3 : 0))))
{
  if (data_len == 0U && attr_count == 0U) return 1U;
  if (data_len > 10000000U) return 2U;
  if (attr_count > femu_ps_attribute_limit(forwarding)) return 3U;
  return 0U;
}

/* The refusals of a message after its attributes: 1 data and attributes over 10000000 bytes, 2 an ordering key over
 * 1024 bytes, 3 an ordering key that is not UTF-8, 4 a NUL in the ordering key, 0 none. */
static inline uint32_t femu_ps_message_tail_check(uint64_t total, uint64_t ordering_len, bool ordering_utf8,
                                                  bool ordering_nul)
  _ensures(return == (total > 10000000 ? 1 : (ordering_len > 1024 ? 2 : (!ordering_utf8 ? 3 : (ordering_nul ? 4 : 0)))))
{
  if (total > 10000000U) return 1U;
  if (ordering_len > 1024U) return 2U;
  if (!ordering_utf8) return 3U;
  if (ordering_nul) return 4U;
  return 0U;
}

/* --- Labels (femu_ps_label.c, configuration.rs) --- */

/* Whether a label value admits the scalar `c`, given whether it is a lower-case or other letter or a number
 * (`in_class`): those, `_` and `-`. */
static inline bool femu_ps_label_value_char(uint32_t c, bool in_class)
  _ensures(return == (c == 95 || c == 45 || in_class))
{
  return c == 95U || c == 45U || in_class;
}

/* The number of scalars of the valid UTF-8 `s[0..n)`: its bytes that are not continuation bytes (0x80..0xBF). */
static inline size_t femu_ps_scalar_count(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == PsCore.leads (reveal val_s) (SizeT.v $(n))))
  _ensures(return <= n)
{
  size_t count = 0U;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= s._length && count <= i)
    _invariant((_Bool)_inline_pulse(SizeT.v $(count) == PsCore.leads (reveal val_s) (SizeT.v $(i))))
    _decreases(n - i)
  {
    if (s[i] < 128U || s[i] > 191U) count++;
    i++;
  }
  return count;
}

/* --- Resource names (femu_ps_name.c, names.rs) --- */

/* `char::is_control` of a scalar: U+0000..U+001F and U+007F..U+009F. */
static inline bool femu_ps_is_control(uint32_t c)
  _ensures(return == (c < 32 || (c >= 127 && c <= 159)))
{
  return c < 32U || (c >= 127U && c <= 159U);
}

/* The project id checks before its scalars: 1 empty, 2 over 255 bytes, 3 holding `/`, 0 none (the scalars are checked
 * next, with femu_ps_is_control). */
static inline uint32_t femu_ps_project_shape(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse(UInt32.v $(return) == (if SizeT.v $(n) = 0 then 1 else if SizeT.v $(n) > 255 then 2 else
                                if PsCore.find (reveal val_s) 0 (SizeT.v $(n)) 47 < SizeT.v $(n) then 3 else 0)))
{
  if (n == 0U) return 1U;
  if (n > 255U) return 2U;
#if !defined(C2PULSE) && !defined(FEMU_SCALAR_SCANS)
  /* The libc scan of the loop below (the loop is what is proved). */
  return memchr(s, 47, n) != NULL ? 3U : 0U;
#else
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= s._length)
    _invariant((_Bool)_inline_pulse(PsCore.find (reveal val_s) 0 (SizeT.v $(n)) 47 ==
                                    PsCore.find (reveal val_s) (SizeT.v $(i)) (SizeT.v $(n)) 47))
    _decreases(n - i)
  {
    if (s[i] == 47U) return 3U;
    i++;
  }
  return 0U;
#endif
}

/* The first index in `s[from..n)` that holds `b`, or `n`. */
static inline size_t femu_ps_core_find(_array const uint8_t *s, size_t from, size_t n, uint8_t b)
  _requires(from <= n && n <= s._length)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == PsCore.find (reveal val_s) (SizeT.v $(from)) (SizeT.v $(n)) (UInt8.v $(b))))
  _ensures(from <= return && return <= n)
{
#if !defined(C2PULSE) && !defined(FEMU_SCALAR_SCANS)
  /* The libc scan of the loop below (the loop is what is proved). */
  const uint8_t *hit = from < n ? (const uint8_t *)memchr(s + from, b, n - from) : NULL;
  return hit != NULL ? (size_t)(hit - s) : n;
#else
  size_t i = from;
  while (i < n)
    _invariant(from <= i && i <= n && n <= s._length)
    _invariant((_Bool)_inline_pulse(PsCore.find (reveal val_s) (SizeT.v $(from)) (SizeT.v $(n)) (UInt8.v $(b)) ==
                                    PsCore.find (reveal val_s) (SizeT.v $(i)) (SizeT.v $(n)) (UInt8.v $(b))))
    _decreases(n - i)
  {
    if (s[i] == b) return i;
    i++;
  }
  return n;
#endif
}

/* Split projects/{project}/{collection}/{id} at the first slash after the prefix. A successful split requires a nonempty project and a nonempty id with no slash. The id starts at *project_end + cn + 2. On failure *project_end is zero. */
static inline bool femu_ps_name_split_at(_array const uint8_t *s, size_t n, _array const uint8_t *c, size_t cn,
                                         _out size_t *project_end)
  _requires(n <= s._length && cn <= c._length)
  _ensures((_Bool)_inline_pulse($(return) == PsCore.split (reveal val_s) (SizeT.v $(n)) (reveal val_c) (SizeT.v $(cn))))
  _ensures((_Bool)_inline_pulse($(return) ==> SizeT.v $(*project_end) == PsCore.find (reveal val_s) 9 (SizeT.v $(n)) 47))
  _ensures(return ==> (*project_end > 9 && (_specint)*project_end + cn + 2 < n))
  _ensures(!return ==> *project_end == 0)
{
  *project_end = 0U;
  if (n < 9U) return false;
#if !defined(C2PULSE) && !defined(FEMU_SCALAR_SCANS)
  if (memcmp(s, "projects/", 9U) != 0) return false;
#else
  if (s[0] != 112U || s[1] != 114U || s[2] != 111U || s[3] != 106U || s[4] != 101U || s[5] != 99U || s[6] != 116U ||
      s[7] != 115U || s[8] != 47U) {
    return false;
  }
#endif
  size_t p = femu_ps_core_find(s, 9U, n, 47U);
  if (p == n || p == 9U) return false;
  if (cn >= n - p - 1U) return false;
#if !defined(C2PULSE) && !defined(FEMU_SCALAR_SCANS)
  if (cn != 0U && memcmp(s + p + 1U, c, cn) != 0) return false;
#else
  size_t k = 0U;
  while (k < cn)
    _invariant(k <= cn && cn <= c._length && n <= s._length && p < n && n - p - 1 >= cn + 1)
    _invariant(*project_end == 0)
    _invariant((_Bool)_inline_pulse(SizeT.v $(p) == PsCore.find (reveal val_s) 9 (SizeT.v $(n)) 47 && SizeT.v $(n) >= 9 &&
                                    PsCore.projects (reveal val_s) && SizeT.v $(p) > 9))
    _invariant((_Bool)_inline_pulse(PsCore.same (reveal val_s) (SizeT.v $(p) + 1) (reveal val_c) 0 (SizeT.v $(cn)) ==
                                    PsCore.same (reveal val_s) (SizeT.v $(p) + 1) (reveal val_c) (SizeT.v $(k)) (SizeT.v $(cn))))
    _decreases(cn - k)
  {
    if (s[p + 1U + k] != c[k]) return false;
    k++;
  }
#endif
  if (s[p + 1U + cn] != 47U) return false;
  if (n - p - 2U - cn == 0U) return false;
  size_t q = femu_ps_core_find(s, p + 2U + cn, n, 47U);
  if (q != n) return false;
  *project_end = p;
  return true;
}

/* --- The filter lexer and matcher (femu_ps_filter.c, filter.rs) --- */

/* What the lexer does at byte `b` (`next_eq`: the following byte is `=`): 0 skip blank, 1 a one-byte token, 2 `!=`,
 * 3 refuse a lone `!`, 4 a quoted string, 5 an identifier, 6 refuse the byte. */
static inline uint32_t femu_ps_filter_lex_action(uint8_t b, bool next_eq)
  _ensures(return == (b == 32 || b == 9 || b == 10 || b == 13 ? 0 :
                      (b == 40 || b == 41 || b == 46 || b == 58 || b == 44 || b == 61 ? 1 :
                       (b == 33 ? (next_eq ? 2 : 3) : (b == 34 ? 4 :
                        ((b >= 65 && b <= 90) || (b >= 97 && b <= 122) || b == 95 ? 5 : 6))))))
{
  if (b == 32U || b == 9U || b == 10U || b == 13U) return 0U;
  if (b == 40U || b == 41U || b == 46U || b == 58U || b == 44U || b == 61U) return 1U;
  if (b == 33U) return next_eq ? 2U : 3U;
  if (b == 34U) return 4U;
  if ((b >= 65U && b <= 90U) || (b >= 97U && b <= 122U) || b == 95U) return 5U;
  return 6U;
}

/* The token of a one-byte punctuation `b` (the lexer's tok_kind_t): `(` 7, `)` 8, `.` 3, `:` 4, `,` 9, `=` 5; 0 for any
 * other byte. */
static inline uint32_t femu_ps_filter_punct(uint8_t b)
  _ensures(return == (b == 40 ? 7 : (b == 41 ? 8 : (b == 46 ? 3 : (b == 58 ? 4 : (b == 44 ? 9 : (b == 61 ? 5 : 0)))))))
{
  if (b == 40U) return 7U;
  if (b == 41U) return 8U;
  if (b == 46U) return 3U;
  if (b == 58U) return 4U;
  if (b == 44U) return 9U;
  if (b == 61U) return 5U;
  return 0U;
}

/* Whether `\` followed by `b` is an escape a filter string admits (`\"` and `\\`). */
static inline bool femu_ps_filter_escape_ok(uint8_t b)
  _ensures(return == (b == 34 || b == 92))
{
  return b == 34U || b == 92U;
}

/* Whether the identifier `t[0..tn)` spells the keyword `w[0..wn)`, with its lower-case ASCII letters read as upper case
 * when `fold` is set (`NOT`, `AND`, `OR` are case-insensitive, `hasPrefix` is not). */
static inline bool femu_ps_filter_word_is(_array const uint8_t *t, size_t tn, _array const uint8_t *w, size_t wn,
                                          bool fold)
  _requires(tn <= t._length && wn <= w._length)
  _ensures(return == (tn == wn && _forall(size_t j, j < tn ==> ((fold && t[j] >= 97 && t[j] <= 122) ? t[j] - 32 : t[j]) == w[j])))
{
  if (tn != wn) return false;
  size_t i = 0U;
  while (i < tn)
    _invariant(i <= tn && tn == wn && tn <= t._length && wn <= w._length)
    _invariant(_forall(size_t j, j < i ==> ((fold && t[j] >= 97 && t[j] <= 122) ? t[j] - 32 : t[j]) == w[j]))
  {
    uint8_t ch = t[i];
    if (fold && ch >= 97U && ch <= 122U) ch = (uint8_t)(ch - 32U);
    if (ch != w[i]) return false;
    i++;
  }
  return true;
}

/* Whether a leaf of `kind` (femu_ps_filter_kind_t: 1 has, 2 equal, 3 not equal, 4 has prefix) matches, given whether the
 * attribute is there and, when it is, whether its value equals the leaf's value and whether it starts with it. */
static inline bool femu_ps_filter_leaf_match(uint32_t kind, bool found, bool equal, bool prefixed)
  _ensures(return == (kind == 1 ? found : (kind == 2 ? (found && equal) : (kind == 3 ? (!found || !equal) : (found && prefixed)))))
{
  if (kind == 1U) return found;
  if (kind == 2U) return found && equal;
  if (kind == 3U) return !found || !equal;
  return found && prefixed;
}

/* The line (from 1) of position `stop` in `s`, and its column in `*column` (from 1, counting the scalars of valid UTF-8
 * since the last line feed): where a filter reports a stray `=`. */
static inline size_t femu_ps_filter_line_col(_array const uint8_t *s, size_t stop, _out size_t *column)
  _requires(stop <= s._length && stop < 65536)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == PsCore.lines (reveal val_s) (SizeT.v $(stop))))
  _ensures((_Bool)_inline_pulse(SizeT.v $(*column) == PsCore.column (reveal val_s) (SizeT.v $(stop))))
{
  size_t line = 1U;
  size_t col = 1U;
  size_t i = 0U;
  while (i < stop)
    _invariant(i <= stop && stop <= s._length && stop < 65536 && line <= i + 1 && col <= i + 1)
    _invariant((_Bool)_inline_pulse(SizeT.v $(line) == PsCore.lines (reveal val_s) (SizeT.v $(i))))
    _invariant((_Bool)_inline_pulse(SizeT.v $(col) == PsCore.column (reveal val_s) (SizeT.v $(i))))
  {
    uint8_t b = s[i];
    size_t lead = (b < 128U || b > 191U) ? 1U : 0U;
    if (b == 10U) {
      line = line + 1U;
      col = 1U;
    } else {
      col = col + lead;
    }
    i++;
  }
  *column = col;
  return line;
}

/* --- Snapshots (femu_ps_snapshot.c) --- */

/* Room in an id table of `count` entries in `cap` slots (a power of two, kept at most half full) for `extra` more
 * entries of `slot` bytes: 0 refused (more than 2^62 - 1 entries or a table past 2^64 - 1 bytes), 1 it fits, 2 it grows
 * to `*new_cap` (16 at first, then doubled until at most half full). */
static inline uint32_t femu_ps_id_table_room(uint64_t count, uint64_t cap, uint64_t extra, uint64_t slot,
                                             _out uint64_t *new_cap)
  _requires(slot >= 1 && count <= 4611686018427387903ULL && cap <= 4611686018427387904ULL)
  _ensures(*new_cap >= cap)
  _ensures(extra > 4611686018427387903ULL - (_specint)count ==> return == 0)
  _ensures((extra <= 4611686018427387903ULL - (_specint)count && 2 * ((_specint)count + extra) <= cap) ==> (return == 1 && *new_cap == cap))
  _ensures(return == 2 ==> (*new_cap >= 16 && *new_cap >= 2 * ((_specint)count + extra) && (_specint)*new_cap * slot <= 18446744073709551615ULL &&
                            (*new_cap == 16 || *new_cap == cap || *new_cap < 4 * ((_specint)count + extra))))
  _ensures((extra <= 4611686018427387903ULL - (_specint)count && 2 * ((_specint)count + extra) > cap) ==> return != 1)
{
  *new_cap = cap;
  if (extra > 4611686018427387903ULL - count) return 0U;
  uint64_t wanted = count + extra;
  if (wanted * 2U <= cap) return 1U;
  uint64_t grown = cap < 16U ? 16U : cap;
  while (grown < wanted * 2U)
    _invariant(wanted == (_specint)count + extra && wanted <= 4611686018427387903ULL && grown >= 16 && grown >= cap)
    _invariant(grown == 16 || grown == cap || grown < 4 * (_specint)wanted)
  {
    grown = grown * 2U;
  }
  if (grown > 18446744073709551615ULL / slot) return 0U;
  *new_cap = grown;
  return 2U;
}

/* Room in a capture of `count` messages in `cap` for `extra` more, when at most `limit` (the most pointers that may
 * be asked for twice over) can be held: 0 refused (the count would pass `limit`), 1 it fits, 2 it grows to
 * `*new_cap` (8 at first, then twice the capacity, or exactly the count when that is more). */
static inline uint32_t femu_ps_capture_room(uint64_t count, uint64_t cap, uint64_t extra, uint64_t limit,
                                            _out uint64_t *new_cap)
  _requires(limit <= 9223372036854775807ULL && cap <= limit && count <= cap)
  _ensures(*new_cap >= cap)
  _ensures((extra > (_specint)limit - count) == (return == 0))
  _ensures(return == 0 ==> *new_cap == cap)
  _ensures(return == 1 ==> ((_specint)count + extra <= cap && *new_cap == cap))
  _ensures(return == 2 ==> ((_specint)count + extra > cap &&
                            *new_cap == (((cap < 8 ? 8 : 2 * (_specint)cap) < (_specint)count + extra) ? (_specint)count + extra : (cap < 8 ? 8 : 2 * (_specint)cap))))
{
  *new_cap = cap;
  if (extra > limit - count) return 0U;
  uint64_t wanted = count + extra;
  if (wanted <= cap) return 1U;
  uint64_t grown = cap < 8U ? 8U : cap * 2U;
  if (grown < wanted) grown = wanted;
  *new_cap = grown;
  return 2U;
}

/* --- Dead-letter times (femu_ps_dead_letter.c, state.rs:476) --- */

/* `x` divided by `unit` rounded down (toward negative infinity), with the remainder (0..unit-1) in `*rest`: how a
 * Timestamp splits nanoseconds into seconds and seconds into days. */
static inline int64_t femu_ps_floor_div(int64_t x, int64_t unit, _out int64_t *rest)
  _requires(unit >= 2)
  _ensures(*rest >= 0 && *rest < unit)
  _ensures((_specint)return * unit + *rest == x)
{
  int64_t q = x / unit;
  int64_t r = x % unit;
  if (r < 0) {
    r = r + unit;
    q = q - 1;
  }
  *rest = r;
  return q;
}

/* The fraction of a second `nanos` (below 10^9) cut to its `digits` significant digits (1..9). */
static inline uint32_t femu_ps_fraction_value(uint32_t nanos, uint32_t digits)
  _requires(nanos < 1000000000 && digits >= 1 && digits <= 9)
  _ensures(return == (digits == 9 ? nanos : (digits == 8 ? nanos / 10 : (digits == 7 ? nanos / 100 : (digits == 6 ? nanos / 1000 :
                      (digits == 5 ? nanos / 10000 : (digits == 4 ? nanos / 100000 : (digits == 3 ? nanos / 1000000 :
                      (digits == 2 ? nanos / 10000000 : nanos / 100000000)))))))))
{
  if (digits == 9U) return nanos;
  if (digits == 8U) return nanos / 10U;
  if (digits == 7U) return nanos / 100U;
  if (digits == 6U) return nanos / 1000U;
  if (digits == 5U) return nanos / 10000U;
  if (digits == 4U) return nanos / 100000U;
  if (digits == 3U) return nanos / 1000000U;
  if (digits == 2U) return nanos / 10000000U;
  return nanos / 100000000U;
}

/* --- Protobuf resource checks (femu_ps_pb_resource.c, convert.rs) --- */

/* The first of the subscription fields the emulator refuses that `present` holds (bit k for k = 0 bigquery_config,
 * 1 cloud_storage_config, 2 bigtable_config, 3 detached, 4 enable_exactly_once_delivery, 5
 * topic_message_retention_duration, 6 analytics_hub_subscription_info, 7 message_transforms, 8 tags), or 9 when none
 * is. */
static inline uint32_t femu_ps_subscription_unsupported(uint32_t present)
  _requires(present < 512)
  _ensures(return == (present % 2 == 1 ? 0 : ((present / 2) % 2 == 1 ? 1 : ((present / 4) % 2 == 1 ? 2 : ((present / 8) % 2 == 1 ? 3 : ((present / 16) % 2 == 1 ? 4 : ((present / 32) % 2 == 1 ? 5 : ((present / 64) % 2 == 1 ? 6 : ((present / 128) % 2 == 1 ? 7 : ((present / 256) % 2 == 1 ? 8 : 9))))))))))
{
  if (present % 2U == 1U) return 0U;
  if ((present / 2U) % 2U == 1U) return 1U;
  if ((present / 4U) % 2U == 1U) return 2U;
  if ((present / 8U) % 2U == 1U) return 3U;
  if ((present / 16U) % 2U == 1U) return 4U;
  if ((present / 32U) % 2U == 1U) return 5U;
  if ((present / 64U) % 2U == 1U) return 6U;
  if ((present / 128U) % 2U == 1U) return 7U;
  if ((present / 256U) % 2U == 1U) return 8U;
  return 9U;
}

/* What a Topic update mask path does (convert.rs:340-372), given the kind of its first segment
 * (femu_ps_topic_field_kind), the profile, whether the path has a `.` and whether it is a known member of
 * message_storage_policy: 1 refuse it as unsupported, 2 refuse tags (immutable), 3 refuse it as unknown, 0 admit it. */
static inline uint32_t femu_ps_topic_path_verdict(uint32_t kind, bool strict, bool dotted, bool member)
  _ensures(return == (kind == 2 || (strict && kind >= 3 && kind <= 5) ? 1 : (kind == 5 ? 2 :
                      (kind == 0 || (kind == 3 && dotted && !member) ? 3 : 0))))
{
  if (kind == 2U || (strict && kind >= 3U && kind <= 5U)) return 1U;
  if (kind == 5U) return 2U;
  if (kind == 0U || (kind == 3U && dotted && !member)) return 3U;
  return 0U;
}

/* The first Topic option a create refuses (convert.rs:296-330): bit 0 schema_settings, 1 a kms_key_name, 2
 * message_storage_policy, 3 ingestion_data_source_settings, 4 message_transforms, 5 tags present; kms_key_name,
 * message_storage_policy and tags only under the strict profile. Returns the bit, or 6 when none is refused. */
static inline uint32_t femu_ps_topic_unstored(uint32_t present, bool strict)
  _requires(present < 64)
  _ensures(return == (present % 2 == 1 ? 0 : ((present / 2) % 2 == 1 && strict ? 1 : ((present / 4) % 2 == 1 && strict ? 2 :
                      ((present / 8) % 2 == 1 ? 3 : ((present / 16) % 2 == 1 ? 4 : ((present / 32) % 2 == 1 && strict ? 5 : 6)))))))
{
  if (present % 2U == 1U) return 0U;
  if ((present / 2U) % 2U == 1U && strict) return 1U;
  if ((present / 4U) % 2U == 1U && strict) return 2U;
  if ((present / 8U) % 2U == 1U) return 3U;
  if ((present / 16U) % 2U == 1U) return 4U;
  if ((present / 32U) % 2U == 1U && strict) return 5U;
  return 6U;
}

/* Protobuf JSON defaults for unsupported subscription options. */
static inline bool femu_ps_option_default(bool absent, bool toggle, bool off, bool object, bool empty_object,
                                          bool transforms, bool empty_array)
  _ensures(return == (absent || (toggle && off) || (object && empty_object) || (transforms && empty_array)))
{
  return absent || (toggle && off) || (object && empty_object) || (transforms && empty_array);
}

static inline bool femu_ps_sink_path(bool bigquery, bool storage, bool bigtable, bool transforms)
  _ensures(return == (bigquery || storage || bigtable || transforms))
{
  return bigquery || storage || bigtable || transforms;
}

/* What an update path of a Subscription does, given its kind (femu_ps_subscription_field_kind): 0 admit it (mutable),
 * 1 refuse it as immutable, 2 refuse it as unsupported by the emulator, 3 refuse it as unknown. */
static inline uint32_t femu_ps_subscription_path_verdict(uint32_t kind)
  _ensures(return == (kind == 1 ? 0 : (kind == 2 ? 1 : (kind == 3 ? 2 : 3))))
{
  if (kind == 1U) return 0U;
  if (kind == 2U) return 1U;
  if (kind == 3U) return 2U;
  return 3U;
}

/* --- The differential oracle (femu_ps_*_diff.c) --- */

/* The byte the oracle writes before item `i` of a list of `count` items: `-` for an empty list (asked with i = 0),
 * `sep` between items, nothing (0) before the first. */
static inline uint8_t femu_ps_list_mark(uint64_t i, uint64_t count, uint8_t sep)
  _ensures(return == (count == 0 ? 45 : (i > 0 ? sep : 0)))
{
  if (count == 0U) return 45U;
  if (i > 0U) return sep;
  return 0U;
}

/* The value of the lower-case hex digit `c`, or 16 when it is not one. */
static inline uint32_t femu_ps_hex_digit(uint8_t c)
  _ensures(return == (c >= 48 && c <= 57 ? c - 48 : (c >= 97 && c <= 102 ? c - 87 : 16)))
{
  if (c >= 48U && c <= 57U) return (uint32_t)c - 48U;
  if (c >= 97U && c <= 102U) return (uint32_t)c - 87U;
  return 16U;
}

#endif
