#include "femu_decimal_scan.h"
#include "femu_dec2flt.h"
#include "femu_json_esf.h"
#include "femu_json_text_scan.h"
#include "femu_simd_scan.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

/* Production JsonStreamParser and the official emulator profile (rest/json_syntax.rs). */
static inline bool femu_json_esf_bare_letter(uint8_t byte)
  _ensures(return == ((byte >= 65 && byte <= 90) || (byte >= 97 && byte <= 122) || byte == 95 || byte == 36))
{
  return (byte >= 'A' && byte <= 'Z') || (byte >= 'a' && byte <= 'z') || byte == '_' || byte == '$';
}

static inline bool femu_json_esf_digit(uint8_t byte)
  _ensures(return == (byte >= 48 && byte <= 57))
{
  return byte >= '0' && byte <= '9';
}

static inline size_t femu_json_esf_frontend_ws(_array const uint8_t *body, size_t len, size_t at)
  _requires(body._length == len && at <= len)
  _ensures(return >= at && return <= len)
{
  size_t i = at;
  while (i < len)
    _invariant(body._length == len && i >= at && i <= len)
    _decreases(len - i)
  {
    uint8_t byte = body[i];
    if (byte != ' ' && (byte < 9U || byte > 13U)) break;
    i++;
  }
  return i;
}

static inline size_t femu_json_esf_caret_end(size_t at, size_t len)
  _requires(at <= len)
  _ensures(return >= at && return <= len && return - at <= 20)
  _ensures(((len - at <= 20) == (return == len)))
{
  return len - at > FEMU_JSON_ESF_CARET_CONTEXT ? at + FEMU_JSON_ESF_CARET_CONTEXT : len;
}

/* After femu_utf8_step rejects a scalar, consume the longest prefix that could
 * start a valid scalar. A lead byte that cannot start a scalar consumes one byte. */
static inline size_t femu_json_esf_invalid_utf8_prefix(_array const uint8_t *body, size_t len, size_t at)
  _requires(body._length == len && at < len)
  _ensures(return >= 1 && return <= 3 && return <= len - at)
{
  size_t remaining = len - at;
  uint8_t lead = body[at];
  if (remaining < 2U || lead < 0xE0U || lead > 0xF4U) return 1U;
  uint8_t second = body[at + 1U];
  uint8_t low = lead == 0xE0U ? 0xA0U : (lead == 0xF0U ? 0x90U : 0x80U);
  uint8_t high = lead == 0xEDU ? 0x9FU : (lead == 0xF4U ? 0x8FU : 0xBFU);
  if (second < low || second > high) return 1U;
  if (remaining < 3U || lead < 0xF0U) return 2U;
  uint8_t third = body[at + 2U];
  return third >= 0x80U && third <= 0xBFU ? 3U : 2U;
}

typedef struct {
  femu_arena_t *arena;
  uint8_t *buf;
  size_t len;
  size_t cap;
  bool oom;
} esf_buf_t;

static inline void esf_buf_init(esf_buf_t *b, femu_arena_t *arena, size_t init_cap) {
  memset(b, 0, sizeof(*b));
  b->arena = arena;
  if (init_cap > 0U) {
    b->buf = arena ? femu_arena_alloc_aligned(arena, init_cap, 1U) : malloc(init_cap);
    if (b->buf == NULL) b->oom = true;
    else b->cap = init_cap;
  }
}

static inline void esf_buf_free(esf_buf_t *b) {
  if (!b->arena) free(b->buf);
  b->buf = NULL;
  b->len = 0U;
  b->cap = 0U;
}

static inline bool esf_buf_put(esf_buf_t *b, const void *src, size_t n) {
  if (b->oom) return false;
  if (n == 0U) return true;
  size_t ncap = b->cap;
  if (!femu_text_grown_capacity(b->len, b->cap, n, 256U, SIZE_MAX, &ncap)) {
    b->oom = true;
    return false;
  }
  if (b->len + n > b->cap) {
    uint8_t *nb = b->arena ? femu_arena_realloc(b->arena, b->buf, b->cap, ncap, 1U) : realloc(b->buf, ncap);
    if (nb == NULL) {
      b->oom = true;
      return false;
    }
    b->buf = nb;
    b->cap = ncap;
  }
  memcpy(b->buf + b->len, src, n);
  b->len += n;
  return true;
}

static inline bool esf_buf_puts(esf_buf_t *b, const char *s) {
  return esf_buf_put(b, s, strlen(s));
}

static inline bool esf_buf_put_byte(esf_buf_t *b, uint8_t c) {
  return esf_buf_put(b, &c, 1U);
}

static inline bool esf_buf_finish_arena(esf_buf_t *b, femu_slice_t *out) {
  if (!b->arena || b->oom || b->len == SIZE_MAX) {
    esf_buf_free(b);
    return false;
  }
  uint8_t *dst = b->len < b->cap ? b->buf : femu_arena_realloc(b->arena, b->buf, b->cap, b->len + 1U, 1U);
  if (dst == NULL) {
    esf_buf_free(b);
    return false;
  }
  dst[b->len] = '\0';
  *out = femu_slice_from_bytes(dst, b->len);
  esf_buf_free(b);
  return true;
}

typedef enum {
  FS_JS_TOK_UNKNOWN = 0,
  FS_JS_TOK_STRING,
  FS_JS_TOK_NUMBER,
  FS_JS_TOK_TRUE,
  FS_JS_TOK_FALSE,
  FS_JS_TOK_NULL,
  FS_JS_TOK_BEGIN_OBJECT,
  FS_JS_TOK_END_OBJECT,
  FS_JS_TOK_BEGIN_ARRAY,
  FS_JS_TOK_END_ARRAY,
  FS_JS_TOK_COLON,
  FS_JS_TOK_COMMA,
  FS_JS_TOK_KEY
} fs_js_tok_t;

typedef struct {
  const uint8_t *body;
  size_t len;
  size_t at;
  bool finishing;
  size_t leftover;
  bool official;
  bool preserve_negative_zero;
  femu_arena_t *arena;
  femu_json_esf_error_t *err;
  femu_json_esf_visit_t visit;
  void *ctx;
} fs_js_parser_t;

typedef struct fs_js_arr_node {
  struct fs_js_arr_node *next;
  femu_json_val_t val;
} fs_js_arr_node_t;

static inline bool fs_js_is_alnum(uint8_t byte)
  _ensures(return == ((byte >= 65 && byte <= 90) || (byte >= 97 && byte <= 122) || byte == 95 || byte == 36 || (byte >= 48 && byte <= 57)))
{
  return femu_json_esf_bare_letter(byte) || femu_json_esf_digit(byte);
}

/* --- Scans of the stream parser, proved against the specs below --- */

_include_pulse(FemuEsfGrammar,
  module S = FStar.Seq
  let byte (s: S.seq FStar.UInt8.t) (i: nat) : int = if i < S.length s then FStar.UInt8.v (S.index s i) else 256
  let digit (b: int) = b >= 48 && b <= 57
  let nibble (b: int) : int = if b >= 48 && b <= 57 then b - 48 else if b >= 97 && b <= 102 then b - 87 else if b >= 65 && b <= 70 then b - 55 else 16
  let hex4_ok (s: S.seq FStar.UInt8.t) (i: nat) = nibble (byte s i) < 16 && nibble (byte s (i + 1)) < 16 && nibble (byte s (i + 2)) < 16 && nibble (byte s (i + 3)) < 16
  let hex4 (s: S.seq FStar.UInt8.t) (i: nat) : int = ((nibble (byte s i) * 16 + nibble (byte s (i + 1))) * 16 + nibble (byte s (i + 2))) * 16 + nibble (byte s (i + 3))
  let rec digits_end (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) : Tot nat (decreases (if i < n then n - i else 0)) =
    if i < n && digit (byte s i) then digits_end s n (i + 1) else i
  let sign (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) : nat = if i < n && (byte s i = 43 || byte s i = 45) then i + 1 else i
  let frac_end (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) : nat =
    if i < n && byte s i = 46 then digits_end s n (i + 1) else i
  (* Rust str::parse::<f64> on decimal text: sign, digits, an optional fraction, at least one digit, an optional
     exponent with digits, and nothing after. *)
  let rust_float (s: S.seq FStar.UInt8.t) (n: nat) =
    let i0 = sign s n 0 in
    let i1 = digits_end s n i0 in
    let i2 = frac_end s n i1 in
    let some = i1 > i0 || (i1 < n && byte s i1 = 46 && i2 > i1 + 1) in
    if not some then 0 = 1
    else if i2 < n && (byte s i2 = 101 || byte s i2 = 69) then
      (let e0 = sign s n (i2 + 1) in let e1 = digits_end s n e0 in e1 > e0 && e1 = n)
    else i2 = n
  (* A backslash-u escape at `at`: its status (see fs_js_escape_decode), the bytes it takes and its scalar. *)
  let escape (s: S.seq FStar.UInt8.t) (n: nat) (at: nat) : (nat & nat & int) =
    if n < at + 6 then (1, 0, 0)
    else if not (hex4_ok s (at + 2)) then (2, 0, 0)
    else let c = hex4 s (at + 2) in
    if c >= 55296 && c <= 56319 then
      (if n < at + 12 then (3, 0, 0)
       else if byte s (at + 6) <> 92 || byte s (at + 7) <> 117 then (4, 0, 0)
       else if not (hex4_ok s (at + 8)) then (2, 0, 0)
       else let l = hex4 s (at + 8) in
       if l < 56320 || l > 57343 then (5, 0, 0)
       else (0, 12, (c - 55296) * 1024 + (l - 56320) + 65536))
    else if c >= 56320 && c <= 57343 then (6, 0, 0)
    else (0, 6, c)
  let rec value (s: S.seq FStar.UInt8.t) (to: nat) : Tot int (decreases to) =
    if to = 0 then 0 else value s (to - 1) * 10 + (byte s (to - 1) - 48)
  let rec all_digits (s: S.seq FStar.UInt8.t) (to: nat) : Tot nat (decreases to) =
    if to = 0 then 1 else if digit (byte s (to - 1)) then all_digits s (to - 1) else 0
  let rec digits_stop (s: S.seq FStar.UInt8.t) (i: nat) (to: nat) : Lemma
    (ensures (i < to /\ not (digit (byte s i))) ==> all_digits s to = 0) (decreases to) =
    if to > 0 then digits_stop s i (to - 1)
  let rec value_nonneg (s: S.seq FStar.UInt8.t) (to: nat) : Lemma (ensures all_digits s to = 1 ==> value s to >= 0) (decreases to) =
    if to > 0 then value_nonneg s (to - 1)
  let rec value_stop (s: S.seq FStar.UInt8.t) (k: nat) (to: nat) : Lemma
    (ensures (k <= to /\ all_digits s to = 1) ==> value s k <= value s to) (decreases to) =
    if to > 0 then (value_stop s k (to - 1); value_nonneg s (to - 1))
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* The token after a list entry (fs_js_token_at numbering, `close` 7 for an object and 9 for an array): 0 unknown, 1 the
 * close, 2 a comma, 3 anything else. */
static inline uint8_t fs_js_after_entry(uint8_t tok, uint8_t close)
  _ensures(return == (tok == 0 ? 0 : (tok == close ? 1 : (tok == 11 ? 2 : 3))))
{
  if (tok == 0U) return 0U;
  if (tok == close) return 1U;
  if (tok == 11U) return 2U;
  return 3U;
}

/* Whether the official parser refuses a close right after a comma (`count` entries already read). */
static inline bool fs_js_close_refused(bool official, size_t count)
  _ensures(return == (official && count > 0))
{
  return official && count > 0U;
}

/* The visitor's type letter for a value token: `{` an object (6), `[` an array (8), `v` any other. */
static inline uint8_t fs_js_visit_type(uint8_t tok)
  _ensures(return == (tok == 6 ? 123 : (tok == 8 ? 91 : 118)))
{
  if (tok == 6U) return 123U;
  if (tok == 8U) return 91U;
  return 118U;
}

/* Whether a bare object key is one of the words true, false and null, which may not be keys. */
static inline bool fs_js_reserved_key(_array const uint8_t *k, size_t n)
  _requires(k._length == n)
  _ensures(return == ((n == 4 && k[0] == 116 && k[1] == 114 && k[2] == 117 && k[3] == 101) ||
                      (n == 5 && k[0] == 102 && k[1] == 97 && k[2] == 108 && k[3] == 115 && k[4] == 101) ||
                      (n == 4 && k[0] == 110 && k[1] == 117 && k[2] == 108 && k[3] == 108)))
{
  if (n == 4U && k[0] == 116U && k[1] == 114U && k[2] == 117U && k[3] == 101U) return true;
  if (n == 5U && k[0] == 102U && k[1] == 97U && k[2] == 108U && k[3] == 115U && k[4] == 101U) return true;
  return n == 4U && k[0] == 110U && k[1] == 117U && k[2] == 108U && k[3] == 108U;
}

/* The token that starts at `at` (after the whitespace). */
static uint8_t fs_js_token_at(_array const uint8_t *body, size_t len, size_t at)
  _requires(at <= len && len <= body._length)
  _ensures(return <= 12)
  _ensures(return == (at >= len ? 0 :
                      (body[at] == 34 || body[at] == 39) ? 1 :
                      (body[at] == 45 || (body[at] >= 48 && body[at] <= 57)) ? 2 :
                      (len - at >= 4 && body[at] == 116 && body[at + 1] == 114 && body[at + 2] == 117 && body[at + 3] == 101) ? 3 :
                      (len - at >= 5 && body[at] == 102 && body[at + 1] == 97 && body[at + 2] == 108 && body[at + 3] == 115 && body[at + 4] == 101) ? 4 :
                      (len - at >= 4 && body[at] == 110 && body[at + 1] == 117 && body[at + 2] == 108 && body[at + 3] == 108) ? 5 :
                      body[at] == 123 ? 6 : body[at] == 125 ? 7 : body[at] == 91 ? 8 : body[at] == 93 ? 9 : body[at] == 58 ? 10 : body[at] == 44 ? 11 :
                      ((body[at] >= 65 && body[at] <= 90) || (body[at] >= 97 && body[at] <= 122) || body[at] == 95 || body[at] == 36) ? 12 : 0))
{
  if (at >= len) return 0U;
  uint8_t first = body[at];
  size_t rem = len - at;
  if (first == 34U || first == 39U) return 1U;
  if (first == 45U || femu_json_esf_digit(first)) return 2U;
  if (rem >= 4U && first == 116U && body[at + 1U] == 114U && body[at + 2U] == 117U && body[at + 3U] == 101U) return 3U;
  if (rem >= 5U && first == 102U && body[at + 1U] == 97U && body[at + 2U] == 108U && body[at + 3U] == 115U && body[at + 4U] == 101U) return 4U;
  if (rem >= 4U && first == 110U && body[at + 1U] == 117U && body[at + 2U] == 108U && body[at + 3U] == 108U) return 5U;
  if (first == 123U) return 6U;
  if (first == 125U) return 7U;
  if (first == 91U) return 8U;
  if (first == 93U) return 9U;
  if (first == 58U) return 10U;
  if (first == 44U) return 11U;
  if (femu_json_esf_bare_letter(first)) return 12U;
  return 0U;
}

static uint8_t fs_js_nibble(uint8_t b)
  _ensures((_Bool)_inline_pulse(UInt8.v $(return) == FemuEsfGrammar.nibble (UInt8.v $(b))))
{
  if (b >= 48U && b <= 57U) return (uint8_t)(b - 48U);
  if (b >= 97U && b <= 102U) return (uint8_t)(b - 87U);
  if (b >= 65U && b <= 70U) return (uint8_t)(b - 55U);
  return 16U;
}

/* Four hex digits at `at`: false when fewer are left or one is not a hex digit. */
static bool fs_js_hex4_value(_array const uint8_t *body, size_t len, size_t at, _out uint32_t *out)
  _requires(at <= len && len <= body._length)
  _ensures(return == (len - at >= 4 && (_Bool)_inline_pulse(FemuEsfGrammar.hex4_ok (reveal val_body) (SizeT.v $(at)))))
  _ensures(return ==> (_Bool)_inline_pulse(UInt32.v $(*out) == FemuEsfGrammar.hex4 (reveal val_body) (SizeT.v $(at))))
{
  *out = 0U;
  if (len - at < 4U) return false;
  uint8_t a = fs_js_nibble(body[at]);
  uint8_t b = fs_js_nibble(body[at + 1U]);
  uint8_t c = fs_js_nibble(body[at + 2U]);
  uint8_t d = fs_js_nibble(body[at + 3U]);
  if (a >= 16U || b >= 16U || c >= 16U || d >= 16U) return false;
  *out = (((uint32_t)a * 16U + (uint32_t)b) * 16U + (uint32_t)c) * 16U + (uint32_t)d;
  return true;
}

/* A `\u` escape at `at` (the backslash): 0 with the scalar and the bytes it takes, or what is wrong: 1 fewer than six
 * bytes left, 2 a bad hex digit, 3 a high surrogate with fewer than twelve bytes left, 4 a high surrogate without
 * `\u` after it, 5 a high surrogate before something other than a low one, 6 a lone low surrogate. */
static uint8_t fs_js_escape_decode(_array const uint8_t *body, size_t len, size_t at, _out uint32_t *cp, _out size_t *consumed)
  _requires(at <= len && len <= body._length)
  _ensures(*consumed <= len - at)
  _ensures((_Bool)_inline_pulse(FemuEsfGrammar.escape (reveal val_body) (SizeT.v $(len)) (SizeT.v $(at)) ==
                                (UInt8.v $(return), SizeT.v $(*consumed), UInt32.v $(*cp))))
{
  *cp = 0U;
  *consumed = 0U;
  if (len - at < 6U) return 1U;
  uint32_t code = 0U;
  if (!fs_js_hex4_value(body, len, at + 2U, &code)) return 2U;
  if (code >= 55296U && code <= 56319U) {
    if (len - at < 12U) return 3U;
    if (body[at + 6U] != 92U || body[at + 7U] != 117U) return 4U;
    uint32_t low = 0U;
    if (!fs_js_hex4_value(body, len, at + 8U, &low)) return 2U;
    if (low < 56320U || low > 57343U) return 5U;
    *cp = (code - 55296U) * 1024U + (low - 56320U) + 65536U;
    *consumed = 12U;
    return 0U;
  }
  if (code >= 56320U && code <= 57343U) return 6U;
  *cp = code;
  *consumed = 6U;
  return 0U;
}

/* The UTF-8 encoding of the scalar `cp` in `out`, and its length. */
static size_t fs_js_encode_utf8(uint32_t cp, _array uint8_t *out)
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

/* The byte that the escape `\e` stands for inside a string quoted with `quote`, or 256 when the official profile
 * refuses it. */
static uint32_t fs_js_escape_byte(uint8_t e, uint8_t quote, bool official)
  _ensures(return == (e == 98 ? 8 : e == 102 ? 12 : e == 110 ? 10 : e == 114 ? 13 : e == 116 ? 9 :
                      e == 118 ? (official ? 256 : 11) :
                      (e == 34 || e == 92 || e == 47 || e == quote || !official) ? e : 256))
{
  if (e == 98U) return 8U;
  if (e == 102U) return 12U;
  if (e == 110U) return 10U;
  if (e == 114U) return 13U;
  if (e == 116U) return 9U;
  if (e == 118U) return official ? 256U : 11U;
  if (e == 34U || e == 92U || e == 47U || e == quote || !official) return e;
  return 256U;
}

#define FEMU_ESF_ALNUM(b) (((b) >= 65 && (b) <= 90) || ((b) >= 97 && (b) <= 122) || (b) == 95 || (b) == 36 || ((b) >= 48 && (b) <= 57))

/* The end of a bare key from `at`: letters, digits, `_` and `$`. */
static size_t fs_js_alnum_end(_array const uint8_t *body, size_t len, size_t at)
  _requires(at <= len && len <= body._length)
  _ensures(at <= return && return <= len)
  _ensures(return < len ==> !FEMU_ESF_ALNUM(body[return]))
  _ensures(_forall(size_t j, (at <= j && j < return) ==> FEMU_ESF_ALNUM(body[j])))
{
  size_t i = at;
  while (i < len && fs_js_is_alnum(body[i]))
    _invariant(at <= i && i <= len && len <= body._length)
    _invariant(_forall(size_t j, (at <= j && j < i) ==> FEMU_ESF_ALNUM(body[j])))
    _decreases(len - i)
  {
    i = i + 1U;
  }
  return i;
}

#define FEMU_ESF_NUMBER_BYTE(b) (((b) >= 48 && (b) <= 57) || (b) == 43 || (b) == 45 || (b) == 120 || (b) == 46 || (b) == 101 || (b) == 69)
#define FEMU_ESF_FLOAT_BYTE(b) ((b) == 46 || (b) == 101 || (b) == 69)

/* The end of a number token from `at` (digits, `+ - x . e E`), and whether it holds `.`, `e` or `E`. */
static size_t fs_js_number_end(_array const uint8_t *body, size_t len, size_t at, _out bool *floating)
  _requires(at <= len && len <= body._length)
  _ensures(at <= return && return <= len)
  _ensures(return < len ==> !FEMU_ESF_NUMBER_BYTE(body[return]))
  _ensures(_forall(size_t j, (at <= j && j < return) ==> FEMU_ESF_NUMBER_BYTE(body[j])))
  _ensures(*floating == _exists(size_t j, at <= j && j < return && FEMU_ESF_FLOAT_BYTE(body[j])))
{
  size_t i = at;
  bool any = false;
  while (i < len && FEMU_ESF_NUMBER_BYTE(body[i]))
    _invariant(at <= i && i <= len && len <= body._length)
    _invariant(_forall(size_t j, (at <= j && j < i) ==> FEMU_ESF_NUMBER_BYTE(body[j])))
    _invariant(any == _exists(size_t j, at <= j && j < i && FEMU_ESF_FLOAT_BYTE(body[j])))
    _decreases(len - i)
  {
    any = any || FEMU_ESF_FLOAT_BYTE(body[i]);
    i = i + 1U;
  }
  *floating = any;
  return i;
}

/* The decimal digits of `text` as an integer no greater than `limit`: false when a byte is not a digit, when there is
 * none, or when the value exceeds the limit. */
static bool fs_js_parse_strict_u64(_array const uint8_t *text, size_t len, uint64_t limit, _out uint64_t *out)
  _requires(len <= text._length && limit >= 9)
  _ensures(return == (len > 0 && (_Bool)_inline_pulse(FemuEsfGrammar.all_digits (reveal val_text) (SizeT.v $(len)) == 1 /\ FemuEsfGrammar.value (reveal val_text) (SizeT.v $(len)) <= UInt64.v $(limit))))
  _ensures(return ==> (_Bool)_inline_pulse(UInt64.v $(*out) == FemuEsfGrammar.value (reveal val_text) (SizeT.v $(len))))
{
  *out = 0U;
  if (len == 0U) return false;
  uint64_t acc = 0U;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= text._length && acc <= limit)
    _invariant((_Bool)_inline_pulse(FemuEsfGrammar.all_digits (reveal val_text) (SizeT.v $(i)) == 1 /\ UInt64.v $(acc) == FemuEsfGrammar.value (reveal val_text) (SizeT.v $(i))))
    _decreases(len - i)
  {
    if (!femu_json_esf_digit(text[i])) {
      _ghost_stmt(FemuEsfGrammar.digits_stop (reveal val_text) (SizeT.v $(i)) (SizeT.v $(len)));
      return false;
    }
    uint64_t next = 0U;
    if (!femu_json_decimal_append(acc, limit, (uint8_t)(text[i] - 48U), &next)) {
      _ghost_stmt(FemuEsfGrammar.value_stop (reveal val_text) (SizeT.v $(i) + 1) (SizeT.v $(len)));
      return false;
    }
    acc = next;
    i = i + 1U;
  }
  *out = acc;
  return true;
}

/* What the number token `text` is read as: 0 an integer, 1 a double (a fraction or an exponent, `floating`), 2 refused
 * for a leading zero. `*negative` is whether it starts with `-`. */
static uint8_t fs_js_number_class(_array const uint8_t *text, size_t len, bool floating, bool preserve_negative_zero, _out bool *negative)
  _requires(len <= text._length)
  _ensures(*negative == (len > 0 && text[0] == 45))
  _ensures(return == ((floating || (preserve_negative_zero && *negative && len == 2 && text[1] == 48)) ? 1 : (*negative ? (len >= 3 && text[1] == 48) : (len >= 2 && text[0] == 48)) ? 2 : 0))
{
  bool minus = len > 0U && text[0] == 45U;
  *negative = minus;
  if (floating || (preserve_negative_zero && minus && len == 2U && text[1] == 48U)) return 1U;
  if (minus) return (len >= 3U && text[1] == 48U) ? 2U : 0U;
  return (len >= 2U && text[0] == 48U) ? 2U : 0U;
}

/* The signed value of an integer of `magnitude`: false when it only fits an unsigned one. */
static bool fs_js_signed_value(uint64_t magnitude, bool negative, _out int64_t *value)
  _requires(negative ==> magnitude <= 9223372036854775808ULL)
  _ensures(return == (negative || magnitude <= 9223372036854775807))
  _ensures(return ==> *value == (negative ? 0 - (_specint)magnitude : (_specint)magnitude))
{
  *value = 0;
  if (!negative) {
    if (magnitude > 9223372036854775807ULL) return false;
    *value = (int64_t)magnitude;
    return true;
  }
  if (magnitude > 0U) *value = -(int64_t)(magnitude - 1U) - 1;
  return true;
}

static size_t fs_js_digits_end(_array const uint8_t *text, size_t len, size_t at)
  _requires(at <= len && len <= text._length)
  _ensures(at <= return && return <= len)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == FemuEsfGrammar.digits_end (reveal val_text) (SizeT.v $(len)) (SizeT.v $(at))))
{
  size_t i = at;
  while (i < len && femu_json_esf_digit(text[i]))
    _invariant(at <= i && i <= len && len <= text._length)
    _invariant((_Bool)_inline_pulse(FemuEsfGrammar.digits_end (reveal val_text) (SizeT.v $(len)) (SizeT.v $(at)) ==
                                    FemuEsfGrammar.digits_end (reveal val_text) (SizeT.v $(len)) (SizeT.v $(i))))
    _decreases(len - i)
  {
    i = i + 1U;
  }
  return i;
}

static size_t fs_js_sign_end(_array const uint8_t *text, size_t len, size_t at)
  _requires(at <= len && len <= text._length)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == FemuEsfGrammar.sign (reveal val_text) (SizeT.v $(len)) (SizeT.v $(at))))
  _ensures(at <= return && return <= len)
{
  return (at < len && (text[at] == 43U || text[at] == 45U)) ? at + 1U : at;
}

static size_t fs_js_fraction_end(_array const uint8_t *text, size_t len, size_t at)
  _requires(at <= len && len <= text._length)
  _ensures(at <= return && return <= len)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == FemuEsfGrammar.frac_end (reveal val_text) (SizeT.v $(len)) (SizeT.v $(at))))
{
  if (at < len && text[at] == 46U) return fs_js_digits_end(text, len, at + 1U);
  return at;
}

/* Rust's `str::parse::<f64>()` decimal grammar (FemuEsfGrammar.rust_float) for a token drawn from `[0-9+-x.eE]`. */
static bool fs_js_valid_rust_decimal_float(_array const uint8_t *text, size_t len)
  _requires(len <= text._length)
  _ensures(return == (_Bool)_inline_pulse(FemuEsfGrammar.rust_float (reveal val_text) (SizeT.v $(len))))
{
  size_t i0 = fs_js_sign_end(text, len, 0U);
  size_t i1 = fs_js_digits_end(text, len, i0);
  size_t i2 = fs_js_fraction_end(text, len, i1);
  bool some = i1 > i0 || (i1 < len && text[i1] == 46U && i2 > i1 + 1U);
  if (!some) return false;
  if (i2 < len && (text[i2] == 101U || text[i2] == 69U)) {
    size_t e0 = fs_js_sign_end(text, len, i2 + 1U);
    size_t e1 = fs_js_digits_end(text, len, e0);
    return e1 > e0 && e1 == len;
  }
  return i2 == len;
}

static void fs_js_stop_first_pass(fs_js_parser_t *p, size_t at) {
  if (!p->finishing) {
    p->finishing = true;
    p->leftover = at;
  }
}

/* Append lossy UTF-8 of `body[begin..end]` matching Rust `String::from_utf8_lossy`. */
static void fs_js_put_lossy_utf8(esf_buf_t *b, const uint8_t *body, size_t begin, size_t end) {
  for (size_t i = begin; i < end;) {
    size_t width = femu_utf8_step(body, end, i);
    if (width != 0U) {
      (void)esf_buf_put(b, body + i, width);
      i += width;
    } else {
      (void)esf_buf_puts(b, "\xef\xbf\xbd");
      i += femu_json_esf_invalid_utf8_prefix(body, end, i);
    }
  }
}

static const char *const messages[] = {
  [FEMU_JSON_ESF_HEX] = "Illegal hex string.",
  [FEMU_JSON_ESF_ESCAPE] = "Invalid escape sequence.",
  [FEMU_JSON_ESF_MISSING_LOW] = "Missing low surrogate.",
  [FEMU_JSON_ESF_LOW_SURROGATE] = "Invalid low surrogate.",
  [FEMU_JSON_ESF_CODE_POINT] = "Invalid unicode code point.",
  [FEMU_JSON_ESF_QUOTE] = "Closing quote expected in string.",
  [FEMU_JSON_ESF_UTF8] = "Encountered non UTF-8 code points.",
  [FEMU_JSON_ESF_NUMBER] = "Unable to parse number.",
  [FEMU_JSON_ESF_RANGE] = "Number exceeds the range of double.",
  [FEMU_JSON_ESF_OCTAL] = "Octal/hex numbers are not valid JSON values.",
  [FEMU_JSON_ESF_KEY_OR_END] = "Expected an object key or }.",
  [FEMU_JSON_ESF_KEY] = "Expected an object key.",
  [FEMU_JSON_ESF_COLON] = "Expected : between key:value pair.",
  [FEMU_JSON_ESF_OBJECT_SEPARATOR] = "Expected , or } after key:value pair.",
  [FEMU_JSON_ESF_ARRAY_VALUE] = "Expected a value or ] within an array.",
  [FEMU_JSON_ESF_VALUE] = "Expected a value.",
  [FEMU_JSON_ESF_ARRAY_SEPARATOR] = "Expected , or ] after array value.",
  [FEMU_JSON_ESF_TOKEN] = "Unexpected token.",
  [FEMU_JSON_ESF_TRAILING] = "Parsing terminated before end of input.",
};

bool femu_json_esf_render_storage_eof(femu_slice_t word, femu_arena_t *arena, femu_slice_t *message) {
  esf_buf_t b;
  esf_buf_init(&b, arena, 128U);
  (void)esf_buf_puts(&b, "Parse Error: Unexpected end of string. ");
  (void)esf_buf_puts(&b, messages[word.len ? FEMU_JSON_ESF_COLON : FEMU_JSON_ESF_KEY_OR_END]);
  (void)esf_buf_put_byte(&b, '\n');
  (void)esf_buf_put(&b, word.ptr, word.len);
  (void)esf_buf_put_byte(&b, '\n');
  for (size_t i = 0; i < word.len; ++i) (void)esf_buf_put_byte(&b, ' ');
  (void)esf_buf_put_byte(&b, '^');
  return esf_buf_finish_arena(&b, message);
}

bool femu_json_esf_render(const femu_json_esf_error_t *err, femu_slice_t body,
                          femu_arena_t *arena, femu_slice_t *message) {
  if ((unsigned)err->kind >= sizeof(messages) / sizeof(messages[0])) return false;
  esf_buf_t b;
  esf_buf_init(&b, arena, err->has_position ? 192U : 128U);
  (void)esf_buf_puts(&b, "Invalid JSON payload received. ");
  if (err->kind == FEMU_JSON_ESF_DEPTH) {
    femu_slice_t key = err->depth_key;
    (void)esf_buf_puts(&b, "Message too deep. Max recursion depth reached for key '");
    if (key.len <= FEMU_JSON_ESF_MAX_ECHO) {
      if (key.len > 0U) (void)esf_buf_put(&b, key.ptr, key.len);
    } else {
      size_t cut = femu_utf8_cut(key.ptr, FEMU_JSON_ESF_MAX_ECHO);
      if (cut > 0U) (void)esf_buf_put(&b, key.ptr, cut);
      (void)esf_buf_puts(&b, "...");
    }
    (void)esf_buf_put_byte(&b, '\'');
  } else {
    if (err->eof_prefix) (void)esf_buf_puts(&b, "Unexpected end of string. ");
    (void)esf_buf_puts(&b, messages[err->kind]);
  }
  if (err->has_position) {
    size_t at = err->position < body.len ? err->position : body.len;
    size_t begin = femu_json_esf_caret_begin(at, err->context_start);
    size_t end = femu_json_esf_caret_end(at, body.len);
    (void)esf_buf_put_byte(&b, '\n');
    fs_js_put_lossy_utf8(&b, body.ptr, begin, end);
    (void)esf_buf_put_byte(&b, '\n');
    for (size_t i = begin; i < at; i++) (void)esf_buf_put_byte(&b, ' ');
    (void)esf_buf_put_byte(&b, '^');
  }
  return esf_buf_finish_arena(&b, message);
}

static femu_json_esf_status_t fs_js_fail_pos(fs_js_parser_t *p, bool eof_prefix,
                                            femu_json_esf_kind_t kind, size_t at) {
  if (p->err != NULL) {
    *p->err = (femu_json_esf_error_t){.kind = kind, .has_position = true, .position = at,
                                      .context_start = p->finishing ? p->leftover : 0U,
                                      .eof_prefix = eof_prefix};
  }
  return FEMU_JSON_ESF_ERR_SYNTAX;
}

static femu_json_esf_status_t fs_js_fail_depth(fs_js_parser_t *p, femu_slice_t key) {
  if (p->err != NULL) {
    *p->err = (femu_json_esf_error_t){.kind = FEMU_JSON_ESF_DEPTH, .depth_key = key};
  }
  return FEMU_JSON_ESF_ERR_SYNTAX;
}

static femu_json_esf_status_t fs_js_unknown(fs_js_parser_t *p, femu_json_esf_kind_t kind) {
  fs_js_stop_first_pass(p, p->at);
  return fs_js_fail_pos(p, p->at == p->len, kind, p->at);
}

_Static_assert(FS_JS_TOK_STRING == 1 && FS_JS_TOK_NUMBER == 2 && FS_JS_TOK_TRUE == 3 && FS_JS_TOK_FALSE == 4 && FS_JS_TOK_NULL == 5 &&
               FS_JS_TOK_BEGIN_OBJECT == 6 && FS_JS_TOK_END_OBJECT == 7 && FS_JS_TOK_BEGIN_ARRAY == 8 && FS_JS_TOK_END_ARRAY == 9 &&
               FS_JS_TOK_COLON == 10 && FS_JS_TOK_COMMA == 11 && FS_JS_TOK_KEY == 12, "the tokens that fs_js_token_at returns");

static fs_js_tok_t fs_js_next_token(fs_js_parser_t *p) {
  p->at = femu_json_esf_frontend_ws(p->body, p->len, p->at);
  return (fs_js_tok_t)fs_js_token_at(p->body, p->len, p->at);
}

static femu_json_esf_status_t fs_js_unicode_escape(fs_js_parser_t *p,
                                                         size_t at,
                                                         size_t start,
                                                         uint32_t *out_cp,
                                                         size_t *out_consumed) {
  static const femu_json_esf_kind_t kinds[7] = {FEMU_JSON_ESF_HEX, FEMU_JSON_ESF_HEX, FEMU_JSON_ESF_ESCAPE, FEMU_JSON_ESF_MISSING_LOW,
                                                FEMU_JSON_ESF_MISSING_LOW, FEMU_JSON_ESF_LOW_SURROGATE, FEMU_JSON_ESF_CODE_POINT};
  uint8_t status = fs_js_escape_decode(p->body, p->len, at, out_cp, out_consumed);
  if (status == 0U) return FEMU_JSON_ESF_OK;
  /* Running out of input stops the first pass: more bytes could still complete the escape. */
  if (status == 1U || status == 3U) fs_js_stop_first_pass(p, start);
  return fs_js_fail_pos(p, false, kinds[status], at);
}

static femu_slice_t fs_js_bare_key(fs_js_parser_t *p) {
  size_t start = p->at;
  p->at = fs_js_alnum_end(p->body, p->len, p->at);
  if (p->at == p->len) {
    fs_js_stop_first_pass(p, start);
  }
  return femu_slice_from_bytes(p->body + start, p->at - start);
}

static femu_json_esf_status_t fs_js_string(fs_js_parser_t *p, femu_slice_t *out_str) {
  size_t start = p->at;
  uint8_t quote = p->body[start];
  esf_buf_t out = {0};
  size_t i = start + 1U;
  for (;;) {
    size_t run = i;
    bool ascii = true;
    while (i < p->len) {
      size_t span = p->len - i;
      if (quote == '"' && span >= 16U) {
        if (!femu_simd_any_json_ascii_special16(p->body + i)) {
          i += 16U;
          continue;
        }
        span = 16U;
      }
      /* Consume the whole hit block unless a delimiter ends the run. */
      size_t end = i + span;
      while (i < end && p->body[i] != quote && p->body[i] != '\\') {
        ascii = ascii && p->body[i] < 0x80U;
        i++;
      }
      if (i < end) break;
    }
    if (i == p->len) {
      esf_buf_free(&out);
      fs_js_stop_first_pass(p, p->len);
      return fs_js_fail_pos(p, false, FEMU_JSON_ESF_QUOTE, p->len);
    }
    size_t len = i - run;
    if (run == start + 1U && ascii && p->body[i] == quote) {
      if (!p->arena) return FEMU_JSON_ESF_ERR_OOM;
      uint8_t *dst = femu_arena_alloc_aligned(p->arena, len + 1U, 1U);
      if (!dst) return FEMU_JSON_ESF_ERR_OOM;
      memcpy(dst, p->body + run, len);
      dst[len] = 0U;
      *out_str = femu_slice_from_bytes(dst, len);
      p->at = i + 1U;
      return FEMU_JSON_ESF_OK;
    }
    if (run == start + 1U) esf_buf_init(&out, p->arena, 64U);
    if (!esf_buf_put(&out, p->body + run, len)) {
      esf_buf_free(&out);
      return FEMU_JSON_ESF_ERR_OOM;
    }
    if (p->body[i] == quote) {
      p->at = i + 1U;
      break;
    }
    if (i + 1U >= p->len) {
      esf_buf_free(&out);
      fs_js_stop_first_pass(p, p->len);
      return fs_js_fail_pos(p, false, FEMU_JSON_ESF_QUOTE, p->len);
    }
    uint8_t escaped = p->body[i + 1U];
    if (escaped == 'u') {
      uint32_t cp = 0U;
      size_t consumed = 0U;
      femu_json_esf_status_t st = fs_js_unicode_escape(p, i, start, &cp, &consumed);
      if (st != FEMU_JSON_ESF_OK) {
        esf_buf_free(&out);
        return st;
      }
      uint8_t u8[4];
      size_t ulen = fs_js_encode_utf8(cp, u8);
      if (!esf_buf_put(&out, u8, ulen)) {
        esf_buf_free(&out);
        return FEMU_JSON_ESF_ERR_OOM;
      }
      i += consumed;
      continue;
    }
    uint32_t mapped = fs_js_escape_byte(escaped, quote, p->official);
    if (mapped > 255U) {
      esf_buf_free(&out);
      return fs_js_fail_pos(p, false, FEMU_JSON_ESF_ESCAPE, i);
    }
    if (!esf_buf_put_byte(&out, (uint8_t)mapped)) {
      esf_buf_free(&out);
      return FEMU_JSON_ESF_ERR_OOM;
    }
    i += 2U;
  }

  if (!femu_utf8_validate(out.buf, out.len)) {
    esf_buf_free(&out);
    if (p->err != NULL) p->err->kind = FEMU_JSON_ESF_UTF8;
    return FEMU_JSON_ESF_ERR_SYNTAX;
  }
  if (!esf_buf_finish_arena(&out, out_str)) {
    return FEMU_JSON_ESF_ERR_OOM;
  }
  return FEMU_JSON_ESF_OK;
}

static femu_json_esf_status_t fs_js_double(fs_js_parser_t *p,
                                                 const uint8_t *text,
                                                 size_t tlen,
                                                 size_t start,
                                                 femu_json_val_t *out_val) {
  if (!fs_js_valid_rust_decimal_float(text, tlen)) {
    return fs_js_fail_pos(p, false, FEMU_JSON_ESF_NUMBER, start);
  }
  double dv = 0.0;
  if (!femu_parse_f64(text, tlen, &dv)) {
    return fs_js_fail_pos(p, false, FEMU_JSON_ESF_NUMBER, start);
  }
  if (!isfinite(dv)) {
    return fs_js_fail_pos(p, false, FEMU_JSON_ESF_RANGE, start);
  }
  out_val->kind = FEMU_JSON_DOUBLE;
  out_val->u.double_val = dv;
  return FEMU_JSON_ESF_OK;
}

static femu_json_esf_status_t fs_js_number(fs_js_parser_t *p, femu_json_val_t *out_val) {
  size_t start = p->at;
  bool floating = false;
  size_t end = fs_js_number_end(p->body, p->len, start, &floating);
  if (end == p->len) {
    fs_js_stop_first_pass(p, start);
  }
  const uint8_t *text = p->body + start;
  size_t tlen = end - start;
  bool negative = false;
  uint8_t class = fs_js_number_class(text, tlen, floating, p->preserve_negative_zero, &negative);
  if (class == 2U) return fs_js_fail_pos(p, false, FEMU_JSON_ESF_OCTAL, start);
  size_t sign = negative ? 1U : 0U;
  uint64_t magnitude = 0U;
  if (class == 1U || !fs_js_parse_strict_u64(text + sign, tlen - sign, negative ? 9223372036854775808ULL : UINT64_MAX, &magnitude)) {
    femu_json_esf_status_t st = fs_js_double(p, text, tlen, start, out_val);
    if (st != FEMU_JSON_ESF_OK) return st;
  } else {
    int64_t value = 0;
    if (fs_js_signed_value(magnitude, negative, &value)) {
      out_val->kind = FEMU_JSON_INT64;
      out_val->u.int64_val = value;
    } else {
      out_val->kind = FEMU_JSON_UINT64;
      out_val->u.uint64_val = magnitude;
    }
  }
  p->at = end;
  return FEMU_JSON_ESF_OK;
}

static femu_json_esf_status_t fs_js_value(fs_js_parser_t *p,
                                                size_t depth,
                                                femu_slice_t key,
                                                femu_json_val_t *out_val);

static femu_json_esf_status_t fs_js_object(fs_js_parser_t *p,
                                                 size_t depth,
                                                 femu_json_val_t *out_val) {
  femu_json_obj_node_t *head = NULL;
  femu_json_obj_node_t *tail = NULL;
  size_t raw_count = 0U;
  for (;;) {
    femu_slice_t key = femu_slice_from_bytes(NULL, 0U);
    fs_js_tok_t tok = fs_js_next_token(p);
    switch (tok) {
      case FS_JS_TOK_UNKNOWN:
        return fs_js_unknown(p, FEMU_JSON_ESF_KEY_OR_END);
      case FS_JS_TOK_END_OBJECT:
        if (fs_js_close_refused(p->official, raw_count)) {
          return fs_js_fail_pos(p, false, FEMU_JSON_ESF_KEY, p->at);
        }
        p->at++;
        return femu_json_finalize_object(head, raw_count, p->arena, out_val) == FEMU_JSON_OK
                   ? FEMU_JSON_ESF_OK
                   : FEMU_JSON_ESF_ERR_OOM;
      case FS_JS_TOK_STRING: {
        femu_json_esf_status_t st = fs_js_string(p, &key);
        if (st != FEMU_JSON_ESF_OK) return st;
        break;
      }
      case FS_JS_TOK_KEY:
        key = fs_js_bare_key(p);
        break;
      case FS_JS_TOK_TRUE:
      case FS_JS_TOK_FALSE:
      case FS_JS_TOK_NULL:
        key = fs_js_bare_key(p);
        if (fs_js_reserved_key(key.ptr, key.len)) {
          return fs_js_fail_pos(p, false, FEMU_JSON_ESF_KEY_OR_END, p->at);
        }
        break;
      default:
        return fs_js_fail_pos(p, false, FEMU_JSON_ESF_KEY_OR_END, p->at);
    }

    tok = fs_js_next_token(p);
    if (tok == FS_JS_TOK_UNKNOWN) {
      return fs_js_unknown(p, FEMU_JSON_ESF_COLON);
    }
    if (tok != FS_JS_TOK_COLON) {
      return fs_js_fail_pos(p, false, FEMU_JSON_ESF_COLON, p->at);
    }
    p->at++;

    femu_json_obj_node_t *node =
        (femu_json_obj_node_t *)femu_arena_calloc(p->arena, 1U, sizeof(femu_json_obj_node_t));
    if (node == NULL) return FEMU_JSON_ESF_ERR_OOM;
    node->key = key;
    node->seq_order = raw_count;

    femu_json_esf_status_t vst = fs_js_value(p, depth, key, &node->val);
    if (vst != FEMU_JSON_ESF_OK) return vst;

    if (tail == NULL) {
      head = node;
      tail = node;
    } else {
      tail->next = node;
      tail = node;
    }
    raw_count++;

    uint8_t after = fs_js_after_entry((uint8_t)fs_js_next_token(p), (uint8_t)FS_JS_TOK_END_OBJECT);
    if (after == 0U) {
      return fs_js_unknown(p, FEMU_JSON_ESF_OBJECT_SEPARATOR);
    }
    if (after == 3U) {
      return fs_js_fail_pos(p, false, FEMU_JSON_ESF_OBJECT_SEPARATOR, p->at);
    }
    p->at++;
    if (after == 1U) {
      return femu_json_finalize_object(head, raw_count, p->arena, out_val) == FEMU_JSON_OK
                 ? FEMU_JSON_ESF_OK
                 : FEMU_JSON_ESF_ERR_OOM;
    }
  }
}

static femu_json_esf_status_t fs_js_finish_array(fs_js_arr_node_t *head,
                                                       size_t count,
                                                       femu_arena_t *arena,
                                                       femu_json_val_t *out_val) {
  out_val->kind = FEMU_JSON_ARRAY;
  out_val->u.array_val.count = count;
  if (count == 0U) {
    out_val->u.array_val.items = NULL;
    return FEMU_JSON_ESF_OK;
  }
  femu_json_val_t *items = (femu_json_val_t *)femu_arena_alloc(arena, count * sizeof(femu_json_val_t));
  if (items == NULL) return FEMU_JSON_ESF_ERR_OOM;
  size_t idx = 0U;
  for (fs_js_arr_node_t *n = head; n != NULL; n = n->next) {
    items[idx++] = n->val;
  }
  out_val->u.array_val.items = items;
  return FEMU_JSON_ESF_OK;
}

static femu_json_esf_status_t fs_js_array(fs_js_parser_t *p,
                                                size_t depth,
                                                femu_slice_t key,
                                                femu_json_val_t *out_val) {
  fs_js_arr_node_t *head = NULL;
  fs_js_arr_node_t *tail = NULL;
  size_t count = 0U;
  for (;;) {
    fs_js_tok_t tok = fs_js_next_token(p);
    if (tok == FS_JS_TOK_UNKNOWN) {
      return fs_js_unknown(p, FEMU_JSON_ESF_ARRAY_VALUE);
    }
    if (tok == FS_JS_TOK_END_ARRAY) {
      if (fs_js_close_refused(p->official, count)) {
        return fs_js_fail_pos(p, false, FEMU_JSON_ESF_VALUE, p->at);
      }
      p->at++;
      return fs_js_finish_array(head, count, p->arena, out_val);
    }

    fs_js_arr_node_t *node =
        (fs_js_arr_node_t *)femu_arena_calloc(p->arena, 1U, sizeof(fs_js_arr_node_t));
    if (node == NULL) return FEMU_JSON_ESF_ERR_OOM;
    femu_json_esf_status_t vst = fs_js_value(p, depth, key, &node->val);
    if (vst != FEMU_JSON_ESF_OK) return vst;

    if (tail == NULL) {
      head = node;
      tail = node;
    } else {
      tail->next = node;
      tail = node;
    }
    count++;

    uint8_t after = fs_js_after_entry((uint8_t)fs_js_next_token(p), (uint8_t)FS_JS_TOK_END_ARRAY);
    if (after == 0U) {
      return fs_js_unknown(p, FEMU_JSON_ESF_ARRAY_SEPARATOR);
    }
    if (after == 3U) {
      return fs_js_fail_pos(p, false, FEMU_JSON_ESF_ARRAY_SEPARATOR, p->at);
    }
    p->at++;
    if (after == 1U) {
      return fs_js_finish_array(head, count, p->arena, out_val);
    }
  }
}

static femu_json_esf_status_t fs_js_value(fs_js_parser_t *p,
                                                size_t depth,
                                                femu_slice_t key,
                                                femu_json_val_t *out_val) {
  fs_js_tok_t tok = fs_js_next_token(p);
  if (p->visit != NULL) {
    char type = (char)fs_js_visit_type((uint8_t)tok);
    p->visit(p->ctx, depth, key, type);
  }
  switch (tok) {
    case FS_JS_TOK_UNKNOWN:
      return fs_js_unknown(p, FEMU_JSON_ESF_VALUE);
    case FS_JS_TOK_BEGIN_OBJECT:
      if (depth >= FEMU_JSON_ESF_MAX_DEPTH) {
        return fs_js_fail_depth(p, key);
      }
      p->at++;
      return fs_js_object(p, depth + 1U, out_val);
    case FS_JS_TOK_BEGIN_ARRAY:
      if (depth >= FEMU_JSON_ESF_MAX_DEPTH) {
        return fs_js_fail_depth(p, key);
      }
      p->at++;
      return fs_js_array(p, depth + 1U, key, out_val);
    case FS_JS_TOK_STRING: {
      femu_slice_t s;
      femu_json_esf_status_t st = fs_js_string(p, &s);
      if (st != FEMU_JSON_ESF_OK) return st;
      out_val->kind = FEMU_JSON_STRING;
      out_val->u.str_val = s;
      return FEMU_JSON_ESF_OK;
    }
    case FS_JS_TOK_NUMBER:
      return fs_js_number(p, out_val);
    case FS_JS_TOK_TRUE:
      p->at += 4U;
      out_val->kind = FEMU_JSON_BOOL;
      out_val->u.bool_val = true;
      return FEMU_JSON_ESF_OK;
    case FS_JS_TOK_FALSE:
      p->at += 5U;
      out_val->kind = FEMU_JSON_BOOL;
      out_val->u.bool_val = false;
      return FEMU_JSON_ESF_OK;
    case FS_JS_TOK_NULL:
      p->at += 4U;
      out_val->kind = FEMU_JSON_NULL;
      return FEMU_JSON_ESF_OK;
    case FS_JS_TOK_END_OBJECT:
    case FS_JS_TOK_END_ARRAY:
    case FS_JS_TOK_COLON:
    case FS_JS_TOK_COMMA:
    case FS_JS_TOK_KEY:
      if (p->len - p->at < 5U) {
        fs_js_stop_first_pass(p, p->at);
      }
      return fs_js_fail_pos(p, false, FEMU_JSON_ESF_TOKEN, p->at);
  }
  return fs_js_fail_pos(p, false, FEMU_JSON_ESF_TOKEN, p->at);
}

femu_json_esf_status_t femu_json_esf_parse(femu_slice_t body, bool official, femu_arena_t *arena,
                                          femu_json_val_t *value, femu_json_esf_error_t *err) {
  return femu_json_esf_visit(body, official, arena, value, err, NULL, NULL);
}

femu_json_esf_status_t femu_json_esf_visit(femu_slice_t body, bool official, femu_arena_t *arena,
                                          femu_json_val_t *out_val, femu_json_esf_error_t *out_err,
                                          femu_json_esf_visit_t visit, void *ctx) {
  return femu_json_esf_visit_ex(body, official, false, arena, out_val, out_err, visit, ctx);
}

femu_json_esf_status_t femu_json_esf_visit_ex(femu_slice_t body, bool official, bool preserve_negative_zero, femu_arena_t *arena,
                                          femu_json_val_t *out_val, femu_json_esf_error_t *out_err,
                                          femu_json_esf_visit_t visit, void *ctx) {
  if (out_err != NULL) {
    memset(out_err, 0, sizeof(*out_err));
  }
  memset(out_val, 0, sizeof(*out_val));
  fs_js_parser_t p;
  p.body = body.ptr;
  p.len = body.len;
  p.at = 0U;
  p.finishing = false;
  p.leftover = 0U;
  p.official = official;
  p.preserve_negative_zero = preserve_negative_zero;
  p.arena = arena;
  p.err = out_err;
  p.visit = visit;
  p.ctx = ctx;

  femu_json_esf_status_t st = fs_js_value(&p, 0U, femu_slice_from_cstr(""), out_val);
  if (st != FEMU_JSON_ESF_OK) return st;
  if (!official) {
    p.at = femu_json_esf_frontend_ws(p.body, p.len, p.at);
    if (p.at < p.len) {
      return fs_js_fail_pos(&p, false, FEMU_JSON_ESF_TRAILING, p.at);
    }
  }
  return FEMU_JSON_ESF_OK;
}
