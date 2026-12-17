#include "femu_decimal_scan.h"
#include "femu_rtdb_json.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_json.h"
#include "femu_rtdb_key.h"
#include "femu_slice.h"

/* --- C-with-PAL verified kernels: the layout of Java's `Double.toString` --- */

bool femu_rtdb_java_double_is_plain(int32_t exponent)
  _ensures(return == (exponent >= -3 && exponent <= 6))
{
  return exponent >= -3 && exponent <= 6;
}

uint32_t femu_rtdb_java_double_length(uint32_t digit_count, int32_t exponent)
  _requires(digit_count >= 1 && digit_count <= 17 && exponent >= -400 && exponent <= 400)
  _ensures(return >= 3 && return <= 26)
{
  if (exponent >= 0 && exponent <= 6) {
    /* The digits up to the point (padded with zeros), the point, and at least one digit after it. */
    uint32_t whole = (uint32_t)exponent + 1U;
    if (digit_count > whole) {
      return digit_count + 1U;
    }
    return whole + 2U;
  }
  if (exponent >= -3 && exponent < 0) {
    /* `0.`, the zeros before the first digit, the digits. */
    uint32_t zeros = (uint32_t)(-exponent) - 1U;
    return 2U + zeros + digit_count;
  }
  /* `d.` and the other digits (or one zero), `E`, a sign, the exponent. */
  uint32_t fraction = 1U;
  if (digit_count > 1U) {
    fraction = digit_count - 1U;
  }
  uint32_t magnitude = (uint32_t)exponent;
  uint32_t sign = 0U;
  if (exponent < 0) {
    magnitude = (uint32_t)(-exponent);
    sign = 1U;
  }
  uint32_t exponent_digits = 1U;
  if (magnitude >= 100U) {
    exponent_digits = 3U;
  } else if (magnitude >= 10U) {
    exponent_digits = 2U;
  }
  return 2U + fraction + 1U + sign + exponent_digits;
}

/* Adjacent pairs write to the first half of the run. The odd tail survives unchanged. */
static inline size_t femu_rtdb_union_width(size_t width)
  _requires(width > 1)
  _ensures(return > 0 && return < width)
  _ensures(return == width / 2 + width % 2)
{
  return width / 2U + width % 2U;
}

static int hex_value(uint8_t c)
  _ensures(return == ((c >= 48 && c <= 57) ? c - 48 : ((c >= 97 && c <= 102) ? c - 87 : ((c >= 65 && c <= 70) ? c - 55 : -1))))
{
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

/* --- Keys and integers, proved (the rest of the file uses them) --- */

/* The value of decimal digits, for the contracts below. */
_include_pulse(RtdbJsonDigits,
  module S = FStar.Seq
  let rec value (s: S.seq FStar.UInt8.t) (from: nat) (to: nat) : Tot int (decreases (if to > from then to - from else 0)) =
    if to <= from || to > S.length s then 0
    else value s from (to - 1) * 10 + (FStar.UInt8.v (S.index s (to - 1)) - 48)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

#define FEMU_RTDB_JSON_DIGIT(c) ((c) >= 48 && (c) <= 57)

/* The order of keys by their bytes, as the reference's map holds them: the first byte that differs, else the shorter
 * first. */
static int bytes_cmp(_array const uint8_t *a, size_t a_len, _array const uint8_t *b, size_t b_len)
  _requires(a_len == a._length && b_len == b._length)
  _ensures(return == -1 || return == 0 || return == 1)
  _ensures((return == 0) == (a_len == b_len && _forall(size_t j, j < a_len ==> a[j] == b[j])))
  _ensures((return == -1) == _exists(size_t k, k <= a_len && k <= b_len &&
                                     _forall(size_t j, j < k ==> a[j] == b[j]) &&
                                     ((k < a_len && k < b_len && a[k] < b[k]) || (k == a_len && k < b_len))))
{
  size_t shared = a_len < b_len ? a_len : b_len;
  size_t i = 0U;
  while (i < shared)
    _invariant(i <= shared && shared <= a_len && shared <= b_len && (shared == a_len || shared == b_len))
    _invariant(a_len == a._length && b_len == b._length)
    _invariant(_forall(size_t j, j < i ==> a[j] == b[j]))
    _decreases(shared - i)
  {
    if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    i = i + 1U;
  }
  return a_len == b_len ? 0 : (a_len < b_len ? -1 : 1);
}

/* The integer `text` (an optional `-` and digits) when it fits an i64. */
static bool integer_value(_array const uint8_t *text, size_t len, _out int64_t *out)
  _requires(len == text._length && len >= 1 && !(text[0] == 45 && len == 1))
  _requires(_forall(size_t j, (j < len && !(j == 0 && text[0] == 45)) ==> FEMU_RTDB_JSON_DIGIT(text[j])))
  _ensures(return ==> (text[0] == 45 ?
                       (_Bool)_inline_pulse(RtdbJsonDigits.value (reveal val_text) 1 (SizeT.v $(len)) <= 9223372036854775808) :
                       (_Bool)_inline_pulse(RtdbJsonDigits.value (reveal val_text) 0 (SizeT.v $(len)) <= 9223372036854775807)))
  _ensures(!return ==> _exists(size_t k, k <= len &&
                                (text[0] == 45 ?
                                 (_Bool)_inline_pulse(RtdbJsonDigits.value (reveal val_text) 1 (SizeT.v $(k)) > 9223372036854775808) :
                                 (_Bool)_inline_pulse(RtdbJsonDigits.value (reveal val_text) 0 (SizeT.v $(k)) > 9223372036854775807))))
  _ensures(return ==> (text[0] == 45 ?
                       (_Bool)_inline_pulse(Int64.v $(*out) == 0 - RtdbJsonDigits.value (reveal val_text) 1 (SizeT.v $(len))) :
                       (_Bool)_inline_pulse(Int64.v $(*out) == RtdbJsonDigits.value (reveal val_text) 0 (SizeT.v $(len)))))
{
  *out = 0;
  bool negative = text[0] == '-';
  size_t first = negative ? 1U : 0U;
  /* The value is gathered below zero, where the i64 range reaches one further. */
  int64_t value = 0;
  size_t i = first;
  while (i < len)
    _invariant(first <= i && i <= len && len == text._length && negative == (text[0] == 45) && first == (negative ? 1 : 0))
    _invariant(value <= 0)
    _invariant((_Bool)_inline_pulse(Int64.v $(value) == 0 - RtdbJsonDigits.value (reveal val_text) (SizeT.v $(first)) (SizeT.v $(i))))
    _decreases(len - i)
  {
    int64_t digit = text[i] - '0';
    if (value < INT64_MIN / 10) {
      _assert(_exists(size_t k = i + 1, k <= len &&
                      (text[0] == 45 ?
                       (_Bool)_inline_pulse(RtdbJsonDigits.value (reveal val_text) 1 (SizeT.v $(k)) > 9223372036854775808) :
                       (_Bool)_inline_pulse(RtdbJsonDigits.value (reveal val_text) 0 (SizeT.v $(k)) > 9223372036854775807))));
      return false;
    }
    if (value * 10 < INT64_MIN + digit) {
      _assert(_exists(size_t k = i + 1, k <= len &&
                      (text[0] == 45 ?
                       (_Bool)_inline_pulse(RtdbJsonDigits.value (reveal val_text) 1 (SizeT.v $(k)) > 9223372036854775808) :
                       (_Bool)_inline_pulse(RtdbJsonDigits.value (reveal val_text) 0 (SizeT.v $(k)) > 9223372036854775807))));
      return false;
    }
    value = value * 10 - digit;
    i = i + 1U;
  }
  if (!negative && value == INT64_MIN) {
    _assert(_exists(size_t k = len, k <= len &&
                    (_Bool)_inline_pulse(RtdbJsonDigits.value (reveal val_text) 0 (SizeT.v $(k)) > 9223372036854775807)));
    return false;
  }
  *out = negative ? value : -value;
  return true;
}

/* The index a key stands for when it is a canonical array index (`0`, or digits without a leading zero) below
 * `limit`. */
static bool array_index(_array const uint8_t *key, size_t key_len, uint64_t limit, uint64_t *out)
  _requires(key_len == key._length && limit <= 1152921504606846976)
  _ensures(return ==> (key_len >= 1 && !(key[0] == 48 && key_len > 1) &&
                       _forall(size_t j, j < key_len ==> FEMU_RTDB_JSON_DIGIT(key[j])) &&
                       (_Bool)_inline_pulse(RtdbJsonDigits.value (reveal val_key) 0 (SizeT.v $(key_len)) < UInt64.v $(limit))))
  _ensures((!return && key_len >= 1 && !(key[0] == 48 && key_len > 1) &&
            _forall(size_t j, j < key_len ==> FEMU_RTDB_JSON_DIGIT(key[j]))) ==>
           _exists(size_t k, k <= key_len &&
                   (_Bool)_inline_pulse(RtdbJsonDigits.value (reveal val_key) 0 (SizeT.v $(k)) >= UInt64.v $(limit))))
  _ensures(return ==> (_Bool)_inline_pulse(UInt64.v $(*out) == RtdbJsonDigits.value (reveal val_key) 0 (SizeT.v $(key_len))))
{
  if (key_len == 0U || (key[0] == '0' && key_len > 1U)) {
    return false;
  }
  uint64_t value = 0U;
  size_t i = 0U;
  while (i < key_len)
    _invariant(i <= key_len && key_len == key._length && key_len >= 1 && !(key[0] == 48 && key_len > 1))
    _invariant(_forall(size_t j, j < i ==> FEMU_RTDB_JSON_DIGIT(key[j])))
    _invariant(i > 0 ==> value < limit)
    _invariant((_Bool)_inline_pulse(UInt64.v $(value) == RtdbJsonDigits.value (reveal val_key) 0 (SizeT.v $(i))))
    _decreases(key_len - i)
  {
    if (key[i] < '0' || key[i] > '9') {
      return false;
    }
    value = value * 10U + (uint64_t)(key[i] - '0');
    if (value >= limit) {
      _assert((_Bool)_inline_pulse(UInt64.v $(value) == RtdbJsonDigits.value (reveal val_key) 0 (SizeT.v $(i) + 1)));
      _assert(_exists(size_t k = i + 1, k <= key_len &&
                      (_Bool)_inline_pulse(RtdbJsonDigits.value (reveal val_key) 0 (SizeT.v $(k)) >= UInt64.v $(limit))));
      return false;
    }
    i = i + 1U;
  }
  *out = value;
  return true;
}

#ifndef C2PULSE

size_t femu_rtdb_java_double_layout(bool negative, const char *digits, size_t digit_count, int32_t exponent,
                                    char *out) {
  size_t n = 0U;
  if (negative) {
    out[n++] = '-';
  }
  if (femu_rtdb_java_double_is_plain(exponent) && exponent >= 0) {
    size_t whole = (size_t)exponent + 1U;
    for (size_t i = 0U; i < whole; i++) {
      out[n++] = i < digit_count ? digits[i] : '0';
    }
    out[n++] = '.';
    if (digit_count <= whole) {
      out[n++] = '0';
    }
    for (size_t i = whole; i < digit_count; i++) {
      out[n++] = digits[i];
    }
  } else if (femu_rtdb_java_double_is_plain(exponent)) {
    out[n++] = '0';
    out[n++] = '.';
    for (int32_t zeros = -exponent - 1; zeros > 0; zeros--) {
      out[n++] = '0';
    }
    for (size_t i = 0U; i < digit_count; i++) {
      out[n++] = digits[i];
    }
  } else {
    out[n++] = digits[0];
    out[n++] = '.';
    if (digit_count == 1U) {
      out[n++] = '0';
    }
    for (size_t i = 1U; i < digit_count; i++) {
      out[n++] = digits[i];
    }
    out[n++] = 'E';
    uint32_t magnitude = (uint32_t)exponent;
    if (exponent < 0) {
      out[n++] = '-';
      magnitude = (uint32_t)(-exponent);
    }
    if (magnitude >= 100U) {
      out[n++] = (char)('0' + magnitude / 100U % 10U);
    }
    if (magnitude >= 10U) {
      out[n++] = (char)('0' + magnitude / 10U % 10U);
    }
    out[n++] = (char)('0' + magnitude % 10U);
  }
  out[n] = '\0';
  return n;
}

static size_t copy_text(char *out, const char *text) {
  size_t n = strlen(text);
  memcpy(out, text, n + 1U);
  return n;
}

size_t femu_rtdb_java_double(double value, char out[FEMU_RTDB_JAVA_DOUBLE_MAX_BYTES]) {
  if (isnan(value)) {
    return copy_text(out, "NaN");
  }
  if (isinf(value)) {
    return copy_text(out, value < 0.0 ? "-Infinity" : "Infinity");
  }
  if (value == 0.0) {
    return copy_text(out, signbit(value) ? "-0.0" : "0.0");
  }
  /* The shortest digits come from the serde_json writer, which lays them out its own way: plain digits with a point,
   * or digits and `e<exponent>`. They are read back as a digit string and the exponent of the first digit. */
  char text[FEMU_JSON_F64_MAX_BYTES];
  char digits[FEMU_JSON_F64_MAX_BYTES];
  out[0] = '\0';
  if (femu_json_format_f64(fabs(value), text) == 0U) {
    return 0U;
  }
  size_t count = 0U;
  size_t leading = 0U;
  long point = -1;
  const char *p = text;
  for (; *p != '\0' && *p != 'e'; p++) {
    if (*p == '.') {
      point = (long)(count + leading);
    } else if (count == 0U && *p == '0') {
      leading++;
    } else {
      digits[count++] = *p;
    }
  }
  if (point < 0) {
    point = (long)(count + leading);
  }
  long written_exponent = *p == 'e' ? strtol(p + 1, NULL, 10) : 0L;
  while (count > 1U && digits[count - 1U] == '0') {
    count--;
  }
  int32_t exponent = (int32_t)(point - (long)leading - 1L + written_exponent);
  if (count == 1U) {
    /* Java writes at least two digits, and of the two-digit decimals that read back it takes the nearest: the
     * smallest doubles are far enough apart for that not to be the single digit and a zero (4.9E-324, not 5.0E-324).
     * The reference writes the single digit there. */
    char two[32];
    char reread[32];
    (void)snprintf(two, sizeof(two), "%.1e", fabs(value));
    long two_exponent = strtol(two + 4, NULL, 10);
    (void)snprintf(reread, sizeof(reread), "%c%ce%ld", two[0], two[2], two_exponent - 1L);
    if (two[2] != '0' && strtod(reread, NULL) == fabs(value)) {
      digits[0] = two[0];
      digits[1] = two[2];
      count = 2U;
      exponent = (int32_t)two_exponent;
    }
  }
  return femu_rtdb_java_double_layout(value < 0.0, digits, count, exponent, out);
}

/* --- Shared helpers --- */

static const femu_rtdb_json_t JSON_NULL = {FEMU_RTDB_JSON_NULL, false, {false, 0, 0.0}, NULL, 0U, NULL, NULL, 0U};
static const femu_rtdb_json_t JSON_TRUE = {FEMU_RTDB_JSON_BOOL, true, {false, 0, 0.0}, NULL, 0U, NULL, NULL, 0U};
static const femu_rtdb_json_t JSON_FALSE = {FEMU_RTDB_JSON_BOOL, false, {false, 0, 0.0}, NULL, 0U, NULL, NULL, 0U};

static bool key_is(const uint8_t *key, size_t key_len, const char *name) {
  return key_len == strlen(name) && memcmp(key, name, key_len) == 0;
}

static femu_rtdb_json_t *json_new(femu_arena_t *arena, femu_rtdb_json_kind_t kind) {
  femu_rtdb_json_t *json = (femu_rtdb_json_t *)femu_arena_calloc(arena, 1U, sizeof(*json));
  if (json != NULL) {
    json->kind = kind;
  }
  return json;
}

static bool is_container(const femu_rtdb_json_t *json) {
  return json->kind == FEMU_RTDB_JSON_OBJECT || json->kind == FEMU_RTDB_JSON_ARRAY;
}

const femu_rtdb_json_t *femu_rtdb_json_member(const femu_rtdb_json_t *json, const char *key) {
  if (json->kind != FEMU_RTDB_JSON_OBJECT) {
    return NULL;
  }
  for (size_t i = 0U; i < json->count; i++) {
    if (key_is(json->members[i].key, json->members[i].key_len, key)) {
      return json->members[i].value;
    }
  }
  return NULL;
}

bool femu_rtdb_json_writes_nothing(const femu_rtdb_json_t *json) {
  /* The walk keeps its own stack; a value nested deeper than the reader builds is taken to write something. */
  const femu_rtdb_json_t *stack[FEMU_RTDB_JSON_MAX_NESTING + 2U];
  size_t next[FEMU_RTDB_JSON_MAX_NESTING + 2U];
  size_t depth = 0U;
  stack[0] = json;
  next[0] = 0U;
  for (;;) {
    const femu_rtdb_json_t *top = stack[depth];
    if (top->kind != FEMU_RTDB_JSON_NULL && !is_container(top)) {
      return false;
    }
    if (top->kind == FEMU_RTDB_JSON_NULL || next[depth] >= top->count) {
      if (depth == 0U) {
        return true;
      }
      depth--;
      continue;
    }
    if (depth > FEMU_RTDB_JSON_MAX_NESTING) {
      return false;
    }
    size_t at = next[depth]++;
    stack[depth + 1U] = top->kind == FEMU_RTDB_JSON_OBJECT ? top->members[at].value : top->items[at];
    next[depth + 1U] = 0U;
    depth++;
  }
}

/* --- Reading --- */

/* A value read and not yet placed in its array or object. */
typedef struct {
  const uint8_t *key;
  size_t key_len;
  const femu_rtdb_json_t *value;
  /* Whether the value writes nothing (femu_rtdb_json_writes_nothing), kept as the value is built. */
  bool nothing;
  /* The place among the members of its object, so that sorting by key keeps the order sent. */
  size_t seq;
} entry_t;

typedef struct {
  bool is_key;
  const uint8_t *key;
  size_t key_len;
} step_t;

typedef struct {
  const uint8_t *text;
  size_t len;
  size_t at;
  femu_arena_t *arena;
  femu_rtdb_json_read_opts_t opts;
  bool oom;
  /* The values of the arrays and objects being read, innermost last. */
  entry_t *entries;
  size_t entry_count;
  size_t entry_cap;
  femu_rtdb_json_key_at_t *keys;
  size_t key_count;
  size_t key_cap;
  /* The last position computed: positions are asked for in increasing order. */
  size_t mark_at;
  size_t mark_line;
  size_t mark_column;
  /* The location of the value being read as far as `limit` levels, and the levels deeper than that. */
  step_t path[3];
  size_t path_len;
  size_t skipped;
  size_t limit;
  bool replaced;
  bool irregular;
  bool mixed;
  /* What the last number read can be as an `iat`: -1 before one is read. */
  int last_number_is_iat;
  bool iat_is_number;
  /* Whether the value just read writes nothing. */
  bool nothing;
} parser_t;

static const femu_rtdb_json_t *read_value(parser_t *p, size_t depth);

static bool push_entry(parser_t *p, const entry_t *entry) {
  if (p->entry_count == p->entry_cap) {
    size_t cap = p->entry_cap == 0U ? 16U : p->entry_cap * 2U;
    entry_t *grown = (entry_t *)realloc(p->entries, cap * sizeof(*grown));
    if (grown == NULL) {
      p->oom = true;
      return false;
    }
    p->entries = grown;
    p->entry_cap = cap;
  }
  p->entries[p->entry_count++] = *entry;
  return true;
}

static bool push_key(parser_t *p, const femu_rtdb_json_key_at_t *key) {
  if (p->key_count == p->key_cap) {
    size_t cap = p->key_cap == 0U ? 16U : p->key_cap * 2U;
    femu_rtdb_json_key_at_t *grown = (femu_rtdb_json_key_at_t *)realloc(p->keys, cap * sizeof(*grown));
    if (grown == NULL) {
      p->oom = true;
      return false;
    }
    p->keys = grown;
    p->key_cap = cap;
  }
  p->keys[p->key_count++] = *key;
  return true;
}

static void *parser_alloc(parser_t *p, size_t count, size_t size) {
  void *memory = femu_arena_calloc(p->arena, count + 1U, size);
  if (memory == NULL) {
    p->oom = true;
  }
  return memory;
}

static bool at_end(const parser_t *p) { return p->at >= p->len; }

static bool peek_is(const parser_t *p, uint8_t byte) { return !at_end(p) && p->text[p->at] == byte; }

static bool peek_digit(const parser_t *p) { return !at_end(p) && p->text[p->at] >= '0' && p->text[p->at] <= '9'; }

static void skip_whitespace(parser_t *p) {
  p->at = femu_json_skip_ws(p->text, p->len, p->at);
}

static bool expect(parser_t *p, const char *literal) {
  size_t n = strlen(literal);
  if (p->len - p->at < n || memcmp(p->text + p->at, literal, n) != 0) {
    return false;
  }
  p->at += n;
  return true;
}

static void enter(parser_t *p, bool is_key, const uint8_t *key, size_t key_len) {
  if (p->skipped > 0U || p->path_len >= p->limit) {
    p->skipped++;
  } else {
    p->path[p->path_len].is_key = is_key;
    p->path[p->path_len].key = key;
    p->path[p->path_len].key_len = key_len;
    p->path_len++;
  }
}

static void leave(parser_t *p) {
  if (p->skipped > 0U) {
    p->skipped--;
  } else {
    p->path_len--;
  }
}

static bool path_is(const parser_t *p, const char *last) {
  return p->path_len == 3U && p->path[0].is_key && key_is(p->path[0].key, p->path[0].key_len, "d") &&
         p->path[1].is_key && key_is(p->path[1].key, p->path[1].key_len, "b") && p->path[2].is_key &&
         key_is(p->path[2].key, p->path[2].key_len, last);
}

/* Whether the value being read is the path of a frame (`d.b.p`). */
static bool at_frame_path(const parser_t *p) { return p->skipped == 0U && path_is(p, "p"); }

/* Whether the value or key being read is inside `d.b.authvar` of a frame. */
static bool in_authvar(const parser_t *p) { return path_is(p, "authvar"); }

/* The line and column of the byte at `p->at`. */
static void position(parser_t *p, size_t *line, size_t *column) {
  for (size_t i = p->mark_at; i < p->at; i++) {
    uint8_t byte = p->text[i];
    if (byte == '\n') {
      p->mark_line++;
      p->mark_column = 1U;
    } else if ((byte & 0xC0U) != 0x80U) {
      /* Columns count characters: every byte that starts one. */
      p->mark_column++;
    }
  }
  p->mark_at = p->at;
  *line = p->mark_line;
  *column = p->mark_column;
}

static size_t put_scalar(uint8_t *out, uint32_t cp) {
  if (cp < 0x80U) {
    out[0] = (uint8_t)cp;
    return 1U;
  }
  if (cp < 0x800U) {
    out[0] = (uint8_t)(0xC0U | (cp >> 6));
    out[1] = (uint8_t)(0x80U | (cp & 0x3FU));
    return 2U;
  }
  if (cp < 0x10000U) {
    out[0] = (uint8_t)(0xE0U | (cp >> 12));
    out[1] = (uint8_t)(0x80U | ((cp >> 6) & 0x3FU));
    out[2] = (uint8_t)(0x80U | (cp & 0x3FU));
    return 3U;
  }
  out[0] = (uint8_t)(0xF0U | ((cp >> 18) & 0x07U));
  out[1] = (uint8_t)(0x80U | ((cp >> 12) & 0x3FU));
  out[2] = (uint8_t)(0x80U | ((cp >> 6) & 0x3FU));
  out[3] = (uint8_t)(0x80U | (cp & 0x3FU));
  return 4U;
}

static bool hex4(parser_t *p, uint32_t *out) {
  uint32_t value = 0U;
  if (p->len - p->at < 4U) {
    return false;
  }
  for (size_t i = 0U; i < 4U; i++) {
    int digit = hex_value(p->text[p->at + i]);
    if (digit < 0) {
      return false;
    }
    value = value << 4 | (uint32_t)digit;
  }
  p->at += 4U;
  *out = value;
  return true;
}

typedef enum { ESCAPE_BAD = 0, ESCAPE_CHAR, ESCAPE_LONE } escape_t;

/* What the escape after a backslash stands for. */
static escape_t read_escape(parser_t *p, uint32_t *cp) {
  if (at_end(p)) {
    return ESCAPE_BAD;
  }
  uint8_t c = p->text[p->at++];
  switch (c) {
    case '"':
    case '\\':
    case '/': *cp = c; return ESCAPE_CHAR;
    case 'b': *cp = 0x08U; return ESCAPE_CHAR;
    case 'f': *cp = 0x0CU; return ESCAPE_CHAR;
    case 'n': *cp = 0x0AU; return ESCAPE_CHAR;
    case 'r': *cp = 0x0DU; return ESCAPE_CHAR;
    case 't': *cp = 0x09U; return ESCAPE_CHAR;
    case 'u': break;
    default: return ESCAPE_BAD;
  }
  uint32_t first = 0U;
  if (!hex4(p, &first)) {
    return ESCAPE_BAD;
  }
  if (first >= 0xD800U && first < 0xDC00U) {
    size_t after_first = p->at;
    uint32_t second = 0U;
    if (expect(p, "\\u") && hex4(p, &second) && second >= 0xDC00U && second < 0xE000U) {
      *cp = 0x10000U + ((first - 0xD800U) << 10) + (second - 0xDC00U);
      return ESCAPE_CHAR;
    }
    /* A high surrogate without its low one; what follows is read afresh. */
    p->at = after_first;
    return ESCAPE_LONE;
  }
  if (first >= 0xDC00U && first < 0xE000U) {
    return ESCAPE_LONE;
  }
  *cp = first;
  return ESCAPE_CHAR;
}

/* What a lone surrogate is read as in a key or a value: false when it refuses the text. */
static bool lone_replacement(parser_t *p, bool key, uint32_t *cp) {
  femu_rtdb_json_lone_t lone = p->opts.lone;
  if (lone == FEMU_RTDB_JSON_LONE_FRAME && in_authvar(p)) {
    return false;
  }
  if (lone == FEMU_RTDB_JSON_LONE_REFUSE || (lone == FEMU_RTDB_JSON_LONE_REPLACE && key)) {
    return false;
  }
  if (lone == FEMU_RTDB_JSON_LONE_FRAME) {
    *cp = key || at_frame_path(p) ? 0U : (uint32_t)'?';
  } else {
    *cp = p->opts.lone_with;
  }
  p->replaced = true;
  return true;
}

/* Reads the string at the opening quote into the arena. */
static bool read_string(parser_t *p, bool key, const uint8_t **out, size_t *out_len) {
  /* The decoded text is never longer than the text between the quotes: an escape stands for fewer bytes than it
   * takes. The closing quote is the first one that no backslash precedes. */
  size_t end = p->at + 1U;
  while (end < p->len && p->text[end] != '"') {
    end += p->text[end] == '\\' ? 2U : 1U;
  }
  if (end >= p->len) {
    return false;
  }
  uint8_t *bytes = (uint8_t *)parser_alloc(p, end - p->at, 1U);
  if (bytes == NULL) {
    return false;
  }
  size_t n = 0U;
  p->at++;
  for (;;) {
    if (at_end(p)) {
      return false;
    }
    uint8_t c = p->text[p->at];
    if (c == '"') {
      p->at++;
      *out = bytes;
      *out_len = n;
      return true;
    }
    if (c == '\\') {
      uint32_t cp = 0U;
      p->at++;
      escape_t escape = read_escape(p, &cp);
      if (escape == ESCAPE_BAD || (escape == ESCAPE_LONE && !lone_replacement(p, key, &cp))) {
        return false;
      }
      n += put_scalar(bytes + n, cp);
      continue;
    }
    size_t width = femu_utf8_step(p->text, p->len, p->at);
    if (c < 0x20U || width == 0U) {
      return false;
    }
    memcpy(bytes + n, p->text + p->at, width);
    n += width;
    p->at += width;
  }
}

static void skip_digits(parser_t *p) {
  p->at = femu_decimal_end(p->text, p->len, p->at);
}

/* The significant digits kept of a number's text. A decimal halfway between two doubles has fewer than 800
 * significant digits, so these digits and whether any digit dropped after them is not zero decide the rounding. */
#define DECIMAL_DIGITS_KEPT 800U
#define DECIMAL_EXPONENT_LIMIT 100000

/* The correctly rounded double of the number `text` (JSON number syntax); an infinity beyond the range. */
static double decimal_value(const uint8_t *text, size_t len) {
  char digits[DECIMAL_DIGITS_KEPT + 32U];
  size_t kept = 0U;
  bool dropped_nonzero = false;
  bool fraction = false;
  bool negative = text[0] == '-';
  /* The value is the kept digits, read as an integer, times ten to `shift` plus the written exponent. */
  int64_t shift = 0;
  size_t i = negative ? 1U : 0U;
  for (; i < len && text[i] != 'e' && text[i] != 'E'; i++) {
    uint8_t c = text[i];
    if (c == '.') {
      fraction = true;
    } else if (kept == 0U && c == '0') {
      shift -= fraction ? 1 : 0;
    } else if (kept < DECIMAL_DIGITS_KEPT) {
      digits[kept++] = (char)c;
      shift -= fraction ? 1 : 0;
    } else {
      dropped_nonzero = dropped_nonzero || c != '0';
      shift += fraction ? 0 : 1;
    }
  }
  int64_t exponent = 0;
  if (i < len) {
    i++;
    bool exponent_negative = text[i] == '-';
    if (text[i] == '-' || text[i] == '+') {
      i++;
    }
    for (; i < len; i++) {
      if (exponent < 1000000000000LL) {
        exponent = exponent * 10 + (text[i] - '0');
      }
    }
    if (exponent_negative) {
      exponent = -exponent;
    }
  }
  if (kept == 0U) {
    return negative ? -0.0 : 0.0;
  }
  if (dropped_nonzero) {
    digits[kept++] = '1';
    shift--;
  }
  exponent += shift;
  if (exponent > DECIMAL_EXPONENT_LIMIT) {
    exponent = DECIMAL_EXPONENT_LIMIT;
  }
  if (exponent < -DECIMAL_EXPONENT_LIMIT) {
    exponent = -DECIMAL_EXPONENT_LIMIT;
  }
  /* Digits and an exponent without a point: the conversion does not depend on the locale. */
  (void)snprintf(digits + kept, 32U, "e%lld", (long long)exponent);
  double value = strtod(digits, NULL);
  return negative ? -value : value;
}

static const femu_rtdb_json_t *string_json(parser_t *p, const uint8_t *text, size_t len) {
  femu_rtdb_json_t *json = json_new(p->arena, FEMU_RTDB_JSON_STRING);
  if (json == NULL) {
    p->oom = true;
    return NULL;
  }
  json->text = text;
  json->text_len = len;
  return json;
}

static const femu_rtdb_json_t *read_number(parser_t *p) {
  size_t start = p->at;
  bool integral = true;
  if (peek_is(p, '-')) {
    p->at++;
  }
  if (peek_is(p, '0')) {
    p->at++;
  } else if (peek_digit(p)) {
    skip_digits(p);
  } else {
    return NULL;
  }
  if (peek_is(p, '.')) {
    integral = false;
    p->at++;
    if (!peek_digit(p)) {
      return NULL;
    }
    skip_digits(p);
  }
  if (peek_is(p, 'e') || peek_is(p, 'E')) {
    integral = false;
    p->at++;
    if (peek_is(p, '+') || peek_is(p, '-')) {
      p->at++;
    }
    if (!peek_digit(p)) {
      return NULL;
    }
    skip_digits(p);
  }
  int64_t integer = 0;
  double value = 0.0;
  bool is_integer = integral && integer_value(p->text + start, p->at - start, &integer);
  p->last_number_is_iat = is_integer || !integral ? 1 : 0;
  if (!is_integer) {
    /* Beyond the i64 range an integer is a double, as the server stores it. Beyond the double range the official
     * emulator stores the string "Infinity" or "-Infinity". */
    value = decimal_value(p->text + start, p->at - start);
    if (isinf(value)) {
      return value < 0.0 ? string_json(p, (const uint8_t *)"-Infinity", 9U)
                         : string_json(p, (const uint8_t *)"Infinity", 8U);
    }
  }
  femu_rtdb_json_t *json = json_new(p->arena, FEMU_RTDB_JSON_NUMBER);
  if (json == NULL) {
    p->oom = true;
    return NULL;
  }
  if (is_integer) {
    json->number = femu_rtdb_number_int(integer);
  } else {
    (void)femu_rtdb_number_from_f64(value, &json->number);
  }
  return json;
}

static const femu_rtdb_json_t *read_array(parser_t *p, size_t depth) {
  size_t base = p->entry_count;
  p->at++;
  skip_whitespace(p);
  if (peek_is(p, ']')) {
    p->at++;
  } else {
    for (;;) {
      entry_t entry = {NULL, 0U, NULL, false, 0U};
      skip_whitespace(p);
      enter(p, false, NULL, 0U);
      entry.value = read_value(p, depth + 1U);
      leave(p);
      entry.nothing = p->nothing;
      if (entry.value == NULL || !push_entry(p, &entry)) {
        return NULL;
      }
      skip_whitespace(p);
      if (peek_is(p, ',')) {
        p->at++;
      } else if (peek_is(p, ']')) {
        p->at++;
        break;
      } else {
        return NULL;
      }
    }
  }
  size_t count = p->entry_count - base;
  femu_rtdb_json_t *json = json_new(p->arena, FEMU_RTDB_JSON_ARRAY);
  const femu_rtdb_json_t **items = (const femu_rtdb_json_t **)parser_alloc(p, count, sizeof(*items));
  if (json == NULL || items == NULL) {
    p->oom = true;
    return NULL;
  }
  bool nothing = true;
  for (size_t i = 0U; i < count; i++) {
    items[i] = p->entries[base + i].value;
    nothing = nothing && p->entries[base + i].nothing;
  }
  p->entry_count = base;
  p->nothing = nothing;
  json->items = items;
  json->count = count;
  return json;
}

static int entry_cmp(const void *x, const void *y) {
  const entry_t *a = (const entry_t *)x;
  const entry_t *b = (const entry_t *)y;
  int order = bytes_cmp(a->key, a->key_len, b->key, b->key_len);
  if (order != 0) {
    return order;
  }
  return a->seq < b->seq ? -1 : (a->seq > b->seq ? 1 : 0);
}

static bool same_key(const entry_t *a, const entry_t *b) {
  return bytes_cmp(a->key, a->key_len, b->key, b->key_len) == 0;
}

static const entry_t *find_entry(const entry_t *entries, size_t count, const char *key) {
  for (size_t i = 0U; i < count; i++) {
    if (key_is(entries[i].key, entries[i].key_len, key)) {
      return &entries[i];
    }
  }
  return NULL;
}

/* `Members::Last`: the last value of each key, in byte order of the keys; the count kept. Notes the bodies the
 * official reading can differ on. */
static size_t last_members(parser_t *p, entry_t *entries, size_t count) {
  size_t kept = 0U;
  if (count > 1U) qsort(entries, count, sizeof(*entries), entry_cmp);
  for (size_t i = 0U; i < count; i++) {
    if (i + 1U < count && same_key(&entries[i], &entries[i + 1U])) {
      /* A repeated key keeps its last value. */
      p->irregular = true;
      p->mixed = true;
    } else {
      entries[kept++] = entries[i];
    }
  }
  const entry_t *value = find_entry(entries, kept, FEMU_RTDB_VALUE_KEY);
  size_t leaf_members = (value != NULL ? 1U : 0U) + (find_entry(entries, kept, FEMU_RTDB_SERVER_VALUE_KEY) != NULL ? 1U : 0U);
  size_t others = kept - (find_entry(entries, kept, FEMU_RTDB_PRIORITY_KEY) != NULL ? 1U : 0U);
  if (leaf_members > 0U && others > 1U) {
    p->irregular = true;
    p->mixed = true;
  } else if (value != NULL && value->value->kind == FEMU_RTDB_JSON_NULL) {
    p->irregular = true;
  }
  return kept;
}

/* `may_be_priority`: a null, a number, a string or a server value. */
static bool may_be_priority(const femu_rtdb_json_t *value) {
  switch (value->kind) {
    case FEMU_RTDB_JSON_NULL:
    case FEMU_RTDB_JSON_NUMBER:
    case FEMU_RTDB_JSON_STRING: return true;
    case FEMU_RTDB_JSON_OBJECT: return femu_rtdb_json_member(value, FEMU_RTDB_SERVER_VALUE_KEY) != NULL;
    default: return false;
  }
}

/* `is_placeholder`: `"timestamp"` or `{"increment": <number>}`. */
static bool is_placeholder(const femu_rtdb_json_t *value) {
  if (value->kind == FEMU_RTDB_JSON_STRING) {
    return key_is(value->text, value->text_len, "timestamp");
  }
  if (value->kind != FEMU_RTDB_JSON_OBJECT || value->count != 1U) {
    return false;
  }
  const femu_rtdb_json_t *delta = femu_rtdb_json_member(value, "increment");
  return delta != NULL && delta->kind == FEMU_RTDB_JSON_NUMBER;
}

/* `OfficialObject`: the members as the official emulator's REST parser puts them together, read in the order sent.
 * False when it refuses the object. */
static bool official_members(entry_t *entries, size_t count, size_t *out_kept) {
  entry_t leaf = {NULL, 0U, NULL, false, 0U};
  entry_t priority = {NULL, 0U, NULL, false, 0U};
  bool written = false;
  size_t children = 0U;
  for (size_t i = 0U; i < count; i++) {
    const entry_t *entry = &entries[i];
    if (key_is(entry->key, entry->key_len, FEMU_RTDB_PRIORITY_KEY)) {
      /* A `.priority` that cannot be a priority is refused as it is read, even where a later one would replace it. */
      if (!may_be_priority(entry->value)) {
        return false;
      }
      priority = *entry;
    } else if (key_is(entry->key, entry->key_len, FEMU_RTDB_VALUE_KEY)) {
      if (written || entry->value->kind == FEMU_RTDB_JSON_NULL || is_container(entry->value)) {
        return false;
      }
      leaf = *entry;
    } else if (key_is(entry->key, entry->key_len, FEMU_RTDB_SERVER_VALUE_KEY)) {
      /* A `.sv` that names no server value is refused as it is read, even where a later member would replace it. */
      if (!is_placeholder(entry->value)) {
        return false;
      }
      leaf = *entry;
    } else {
      if (leaf.value != NULL) {
        return false;
      }
      written = written || !entry->nothing;
      entries[children++] = *entry;
    }
  }
  size_t kept = 0U;
  if (leaf.value != NULL) {
    entries[kept++] = leaf;
  } else {
    /* A child that writes nothing does not replace an earlier child of the same key; any other replaces it. */
    if (children > 1U) qsort(entries, children, sizeof(*entries), entry_cmp);
    for (size_t i = 0U; i < children; i++) {
      if (kept > 0U && same_key(&entries[kept - 1U], &entries[i])) {
        if (!entries[i].nothing) {
          entries[kept - 1U] = entries[i];
        }
      } else {
        entries[kept++] = entries[i];
      }
    }
  }
  if (priority.value != NULL) {
    entries[kept++] = priority;
  }
  if (kept > 1U) qsort(entries, kept, sizeof(*entries), entry_cmp);
  *out_kept = kept;
  return true;
}

static const femu_rtdb_json_t *json_union(parser_t *p, const femu_rtdb_json_t *earlier,
                                          const femu_rtdb_json_t *later);

static int member_cmp(const void *x, const void *y) {
  const femu_rtdb_member_t *a = (const femu_rtdb_member_t *)x;
  const femu_rtdb_member_t *b = (const femu_rtdb_member_t *)y;
  return bytes_cmp(a->key, a->key_len, b->key, b->key_len);
}

/* `indexed`: an array as the object of its indexes. */
static const femu_rtdb_json_t *indexed(parser_t *p, const femu_rtdb_json_t *array) {
  femu_rtdb_json_t *object = json_new(p->arena, FEMU_RTDB_JSON_OBJECT);
  femu_rtdb_member_t *members = (femu_rtdb_member_t *)parser_alloc(p, array->count, sizeof(*members));
  if (object == NULL || members == NULL) {
    p->oom = true;
    return NULL;
  }
  for (size_t i = 0U; i < array->count; i++) {
    char text[24];
    int n = snprintf(text, sizeof(text), "%zu", i);
    uint8_t *key = (uint8_t *)parser_alloc(p, (size_t)n, 1U);
    if (key == NULL) {
      return NULL;
    }
    memcpy(key, text, (size_t)n);
    members[i].key = key;
    members[i].key_len = (size_t)n;
    members[i].value = array->items[i];
  }
  if (array->count > 1U) qsort(members, array->count, sizeof(*members), member_cmp);
  object->members = members;
  object->count = array->count;
  return object;
}

static const femu_rtdb_json_t *union_objects(parser_t *p, const femu_rtdb_json_t *earlier,
                                             const femu_rtdb_json_t *later) {
  femu_rtdb_json_t *object = json_new(p->arena, FEMU_RTDB_JSON_OBJECT);
  femu_rtdb_member_t *members =
    (femu_rtdb_member_t *)parser_alloc(p, earlier->count + later->count, sizeof(*members));
  if (object == NULL || members == NULL) {
    p->oom = true;
    return NULL;
  }
  size_t a = 0U, b = 0U, count = 0U;
  bool children = false;
  while (a < earlier->count || b < later->count) {
    int order = a == earlier->count ? 1 : (b == later->count ? -1 : member_cmp(&earlier->members[a], &later->members[b]));
    if (order < 0) {
      members[count] = earlier->members[a++];
    } else if (order > 0) {
      members[count] = later->members[b++];
    } else {
      members[count] = earlier->members[a];
      members[count].value = json_union(p, earlier->members[a++].value, later->members[b++].value);
      if (members[count].value == NULL) {
        return NULL;
      }
    }
    children = children || members[count].key_len == 0U || members[count].key[0] != '.';
    count++;
  }
  if (children) {
    /* A leaf beside children would hide the children from the limit: the children are measured. */
    size_t kept = 0U;
    for (size_t i = 0U; i < count; i++) {
      if (!key_is(members[i].key, members[i].key_len, FEMU_RTDB_VALUE_KEY) &&
          !key_is(members[i].key, members[i].key_len, FEMU_RTDB_SERVER_VALUE_KEY)) {
        members[kept++] = members[i];
      }
    }
    count = kept;
  }
  object->members = members;
  object->count = count;
  return object;
}

static const femu_rtdb_json_t *union_arrays(parser_t *p, const femu_rtdb_json_t *earlier,
                                            const femu_rtdb_json_t *later) {
  size_t count = earlier->count > later->count ? earlier->count : later->count;
  femu_rtdb_json_t *array = json_new(p->arena, FEMU_RTDB_JSON_ARRAY);
  const femu_rtdb_json_t **items = (const femu_rtdb_json_t **)parser_alloc(p, count, sizeof(*items));
  if (array == NULL || items == NULL) {
    p->oom = true;
    return NULL;
  }
  for (size_t i = 0U; i < count; i++) {
    if (i >= later->count) {
      items[i] = earlier->items[i];
    } else if (i >= earlier->count) {
      items[i] = later->items[i];
    } else {
      items[i] = json_union(p, earlier->items[i], later->items[i]);
      if (items[i] == NULL) {
        return NULL;
      }
    }
  }
  array->items = items;
  array->count = count;
  return array;
}

/* `union`: both values a key was given. An object or an array is kept over a leaf; an object and an array are both
 * measured, the array as the object of its indexes. NULL when memory ran out. */
static const femu_rtdb_json_t *json_union(parser_t *p, const femu_rtdb_json_t *earlier,
                                          const femu_rtdb_json_t *later) {
  if (!is_container(later)) {
    return is_container(earlier) ? earlier : later;
  }
  if (!is_container(earlier)) {
    return later;
  }
  if (earlier->kind == FEMU_RTDB_JSON_ARRAY && later->kind == FEMU_RTDB_JSON_ARRAY) {
    return union_arrays(p, earlier, later);
  }
  if (earlier->kind == FEMU_RTDB_JSON_ARRAY) {
    earlier = indexed(p, earlier);
  }
  if (later->kind == FEMU_RTDB_JSON_ARRAY) {
    later = indexed(p, later);
  }
  if (earlier == NULL || later == NULL) {
    return NULL;
  }
  return union_objects(p, earlier, later);
}

/* `Members::Union`: every value a key was given, merged in the order sent. False when memory ran out. */
static bool union_members(parser_t *p, entry_t *entries, size_t count, size_t *out_kept) {
  size_t kept = 0U;
  if (count > 1U) qsort(entries, count, sizeof(*entries), entry_cmp);
  for (size_t i = 0; i < count;) {
    size_t end = i + 1;
    while (end < count && same_key(&entries[i], &entries[end])) ++end;
    /* Merge adjacent pairs in rounds. Each member is copied at most once per round instead of once per later occurrence. */
    size_t width = end - i;
    while (width > 1) {
      size_t next = femu_rtdb_union_width(width);
      for (size_t j = 0; j < next; ++j) {
        size_t k = j * 2;
        const femu_rtdb_json_t *value = entries[i + k].value;
        if (k + 1 < width) value = json_union(p, value, entries[i + k + 1].value);
        if (!value) return false;
        entries[i + j].value = value;
      }
      width = next;
    }
    entries[kept++] = entries[i];
    i = end;
  }
  *out_kept = kept;
  return true;
}

static const femu_rtdb_json_t *read_object(parser_t *p, size_t depth) {
  size_t base = p->entry_count;
  p->at++;
  skip_whitespace(p);
  if (peek_is(p, '}')) {
    p->at++;
  } else {
    for (;;) {
      entry_t entry = {NULL, 0U, NULL, false, p->entry_count - base};
      femu_rtdb_json_key_at_t key_at = {NULL, 0U, 0U, 0U, depth};
      skip_whitespace(p);
      if (!peek_is(p, '"')) {
        return NULL;
      }
      if (p->opts.record_keys) {
        position(p, &key_at.line, &key_at.column);
      }
      if (!read_string(p, true, &entry.key, &entry.key_len)) {
        return NULL;
      }
      key_at.key = entry.key;
      key_at.key_len = entry.key_len;
      if (p->opts.record_keys && !push_key(p, &key_at)) {
        return NULL;
      }
      skip_whitespace(p);
      if (!expect(p, ":")) {
        return NULL;
      }
      skip_whitespace(p);
      bool is_iat = depth == 0U && key_is(entry.key, entry.key_len, "iat");
      if (is_iat) {
        p->last_number_is_iat = -1;
      }
      enter(p, true, entry.key, entry.key_len);
      entry.value = read_value(p, depth + 1U);
      leave(p);
      entry.nothing = p->nothing;
      if (entry.value == NULL || !push_entry(p, &entry)) {
        return NULL;
      }
      if (is_iat) {
        p->iat_is_number = (entry.value->kind == FEMU_RTDB_JSON_NUMBER || entry.value->kind == FEMU_RTDB_JSON_STRING) &&
                           p->last_number_is_iat == 1;
      }
      skip_whitespace(p);
      if (peek_is(p, ',')) {
        p->at++;
      } else if (peek_is(p, '}')) {
        p->at++;
        break;
      } else {
        return NULL;
      }
    }
  }
  entry_t *entries = p->entries + base;
  size_t count = p->entry_count - base;
  if (p->opts.members == FEMU_RTDB_JSON_MEMBERS_OFFICIAL && depth >= p->opts.official_from_depth) {
    if (!official_members(entries, count, &count)) {
      return NULL;
    }
  } else if (p->opts.members == FEMU_RTDB_JSON_MEMBERS_UNION) {
    if (!union_members(p, entries, count, &count)) {
      return NULL;
    }
  } else {
    count = last_members(p, entries, count);
  }
  femu_rtdb_json_t *json = json_new(p->arena, FEMU_RTDB_JSON_OBJECT);
  femu_rtdb_member_t *members = (femu_rtdb_member_t *)parser_alloc(p, count, sizeof(*members));
  if (json == NULL || members == NULL) {
    p->oom = true;
    return NULL;
  }
  bool nothing = true;
  for (size_t i = 0U; i < count; i++) {
    members[i].key = entries[i].key;
    members[i].key_len = entries[i].key_len;
    members[i].value = entries[i].value;
    nothing = nothing && entries[i].nothing;
  }
  p->entry_count = base;
  p->nothing = nothing;
  json->members = members;
  json->count = count;
  return json;
}

/* One value at `p->at`; NULL when the text is refused or memory ran out (`p->oom`). */
static const femu_rtdb_json_t *read_value(parser_t *p, size_t depth) {
  /* The deepest nesting read; deeper bodies are refused rather than exhausting the stack. */
  if (depth > FEMU_RTDB_JSON_MAX_NESTING || at_end(p)) {
    return NULL;
  }
  p->nothing = false;
  uint8_t c = p->text[p->at];
  if (c == 'n') {
    p->nothing = true;
    return expect(p, "null") ? &JSON_NULL : NULL;
  }
  if (c == 't') {
    return expect(p, "true") ? &JSON_TRUE : NULL;
  }
  if (c == 'f') {
    return expect(p, "false") ? &JSON_FALSE : NULL;
  }
  if (c == '"') {
    const uint8_t *text = NULL;
    size_t len = 0U;
    return read_string(p, false, &text, &len) ? string_json(p, text, len) : NULL;
  }
  if (c == '[') {
    return read_array(p, depth);
  }
  if (c == '{') {
    return read_object(p, depth);
  }
  return read_number(p);
}

femu_rtdb_json_read_err_t femu_rtdb_json_read(const uint8_t *text, size_t len, const femu_rtdb_json_read_opts_t *opts,
                                              femu_arena_t *arena, femu_rtdb_json_read_t *out) {
  parser_t p;
  memset(&p, 0, sizeof(p));
  memset(out, 0, sizeof(*out));
  p.text = text;
  p.len = len;
  p.arena = arena;
  if (opts != NULL) {
    p.opts = *opts;
  }
  p.mark_line = 1U;
  p.mark_column = 1U;
  p.last_number_is_iat = -1;
  p.limit = p.opts.lone == FEMU_RTDB_JSON_LONE_FRAME ? 3U : 0U;
  skip_whitespace(&p);
  const femu_rtdb_json_t *json = read_value(&p, 0U);
  if (json != NULL && !p.opts.prefix) {
    skip_whitespace(&p);
    if (!at_end(&p)) {
      json = NULL;
    }
  }
  femu_rtdb_json_key_at_t *keys = NULL;
  if (json != NULL && p.key_count > 0U) {
    keys = (femu_rtdb_json_key_at_t *)parser_alloc(&p, p.key_count, sizeof(*keys));
    if (keys != NULL) {
      if (p.key_count > 0U) memcpy(keys, p.keys, p.key_count * sizeof(*keys));
    }
  }
  free(p.entries);
  free(p.keys);
  if (p.oom) {
    return FEMU_RTDB_JSON_READ_OOM;
  }
  if (json == NULL) {
    return FEMU_RTDB_JSON_READ_SYNTAX;
  }
  out->json = json;
  out->keys = keys;
  out->key_count = p.key_count;
  out->replaced = p.replaced;
  out->irregular = p.irregular;
  out->mixed = p.mixed;
  out->iat_is_number = p.iat_is_number;
  out->consumed = p.at;
  return FEMU_RTDB_JSON_READ_OK;
}

/* --- Rendering --- */

void femu_rtdb_text_free(femu_rtdb_text_t *text) {
  free(text->bytes);
  memset(text, 0, sizeof(*text));
}

bool femu_rtdb_text_append(femu_rtdb_text_t *text, const uint8_t *bytes, size_t len) {
  if (text->cap - text->len < len) {
    size_t cap = text->cap < 128U ? 128U : text->cap;
    while (cap - text->len < len) {
      cap *= 2U;
    }
    uint8_t *grown = (uint8_t *)realloc(text->bytes, cap);
    if (grown == NULL) {
      return false;
    }
    text->bytes = grown;
    text->cap = cap;
  }
  if (len > 0U) {
    memcpy(text->bytes + text->len, bytes, len);
  }
  text->len += len;
  return true;
}

typedef struct {
  femu_rtdb_text_t *out;
  femu_rtdb_json_style_t style;
  /* The members of the objects being written, each object's in the order they are written, innermost last. */
  const femu_rtdb_member_t **sorted;
  size_t sorted_count;
  size_t sorted_cap;
  bool failed;
} renderer_t;

static void put(renderer_t *r, const char *bytes, size_t len) {
  if (!r->failed && !femu_rtdb_text_append(r->out, (const uint8_t *)bytes, len)) {
    r->failed = true;
  }
}

static void puts_text(renderer_t *r, const char *text) { put(r, text, strlen(text)); }

static void put_indent(renderer_t *r, size_t levels) {
  for (size_t i = 0U; i < levels; i++) {
    put(r, "  ", 2U);
  }
}

/* A string as Jackson (and serde_json) escapes it: the quote, the backslash and the control characters, as short
 * escapes where they exist and `\u00XX` otherwise. */
static void put_string(renderer_t *r, const uint8_t *text, size_t len) {
  static const char hex[] = "0123456789abcdef";
  size_t from = 0U;
  put(r, "\"", 1U);
  for (size_t i = 0U; i < len; i++) {
    uint8_t c = text[i];
    char escape[6] = {'\\', 0, '0', '0', 0, 0};
    size_t n = 2U;
    switch (c) {
      case '"': escape[1] = '"'; break;
      case '\\': escape[1] = '\\'; break;
      case 0x08U: escape[1] = 'b'; break;
      case 0x0CU: escape[1] = 'f'; break;
      case 0x0AU: escape[1] = 'n'; break;
      case 0x0DU: escape[1] = 'r'; break;
      case 0x09U: escape[1] = 't'; break;
      default:
        if (c >= 0x20U) {
          continue;
        }
        escape[1] = 'u';
        escape[4] = hex[c >> 4];
        escape[5] = hex[c & 0x0FU];
        n = 6U;
        break;
    }
    put(r, (const char *)text + from, i - from);
    put(r, escape, n);
    from = i + 1U;
  }
  put(r, (const char *)text + from, len - from);
  put(r, "\"", 1U);
}

static void put_number(renderer_t *r, femu_rtdb_number_t number) {
  char text[FEMU_RTDB_JAVA_DOUBLE_MAX_BYTES];
  size_t n = 0U;
  if (number.is_double) {
    n = femu_rtdb_java_double(number.d, text);
    if (n == 0U) {
      r->failed = true;
    }
  } else {
    n = (size_t)snprintf(text, sizeof(text), "%lld", (long long)number.i);
  }
  put(r, text, n);
}

static void object_open(renderer_t *r, size_t count) {
  puts_text(r, r->style == FEMU_RTDB_JSON_PRETTY && count == 0U ? "{ }" : "{");
}

/* What comes before the value of the member at `index`. */
static void member_open(renderer_t *r, size_t index, const uint8_t *key, size_t key_len, size_t objects_above) {
  if (index > 0U) {
    put(r, ",", 1U);
  }
  if (r->style == FEMU_RTDB_JSON_PRETTY) {
    put(r, "\n", 1U);
    put_indent(r, objects_above + 1U);
  }
  put_string(r, key, key_len);
  puts_text(r, r->style == FEMU_RTDB_JSON_PRETTY ? " : " : ":");
}

static void object_close(renderer_t *r, size_t count, size_t objects_above) {
  if (r->style == FEMU_RTDB_JSON_COMPACT) {
    put(r, "}", 1U);
  } else if (count > 0U) {
    put(r, "\n", 1U);
    put_indent(r, objects_above);
    put(r, "}", 1U);
  }
}

static void write_json(renderer_t *r, const femu_rtdb_json_t *json, size_t objects_above, size_t depth);

static void write_array(renderer_t *r, const femu_rtdb_json_t *json, size_t objects_above, size_t depth) {
  bool pretty = r->style == FEMU_RTDB_JSON_PRETTY;
  /* Jackson keeps arrays on one line and does not indent for them. */
  if (json->count == 0U) {
    puts_text(r, pretty ? "[ ]" : "[]");
    return;
  }
  puts_text(r, pretty ? "[ " : "[");
  for (size_t i = 0U; i < json->count && !r->failed; i++) {
    if (i > 0U) {
      puts_text(r, pretty ? ", " : ",");
    }
    write_json(r, json->items[i], objects_above, depth + 1U);
  }
  puts_text(r, pretty ? " ]" : "]");
}

/* The order members are written in: `.value` first, as the server writes a prioritized leaf, then the key order. */
static int written_order(const void *x, const void *y) {
  const femu_rtdb_member_t *a = *(const femu_rtdb_member_t *const *)x;
  const femu_rtdb_member_t *b = *(const femu_rtdb_member_t *const *)y;
  bool a_value = key_is(a->key, a->key_len, FEMU_RTDB_VALUE_KEY);
  bool b_value = key_is(b->key, b->key_len, FEMU_RTDB_VALUE_KEY);
  if (a_value != b_value) {
    return a_value ? -1 : 1;
  }
  return femu_rtdb_name_compare(a->key, a->key_len, b->key, b->key_len);
}

static void write_object(renderer_t *r, const femu_rtdb_json_t *json, size_t objects_above, size_t depth) {
  size_t base = r->sorted_count;
  if (r->sorted_cap - base < json->count) {
    size_t cap = (base + json->count) * 2U;
    const femu_rtdb_member_t **grown = (const femu_rtdb_member_t **)realloc(r->sorted, cap * sizeof(*grown));
    if (grown == NULL) {
      r->failed = true;
      return;
    }
    r->sorted = grown;
    r->sorted_cap = cap;
  }
  for (size_t i = 0U; i < json->count; i++) {
    r->sorted[base + i] = &json->members[i];
  }
  r->sorted_count = base + json->count;
  if (json->count > 1U) {
    qsort(r->sorted + base, json->count, sizeof(*r->sorted), written_order);
  }
  object_open(r, json->count);
  for (size_t i = 0U; i < json->count && !r->failed; i++) {
    /* The inner objects may move `sorted`: the member is read again each time. */
    const femu_rtdb_member_t *member = r->sorted[base + i];
    member_open(r, i, member->key, member->key_len, objects_above);
    write_json(r, member->value, objects_above + 1U, depth + 1U);
  }
  object_close(r, json->count, objects_above);
  r->sorted_count = base;
}

static void write_json(renderer_t *r, const femu_rtdb_json_t *json, size_t objects_above, size_t depth) {
  if (depth > FEMU_RTDB_JSON_MAX_NESTING) {
    r->failed = true;
    return;
  }
  switch (json->kind) {
    case FEMU_RTDB_JSON_NULL: put(r, "null", 4U); break;
    case FEMU_RTDB_JSON_BOOL: puts_text(r, json->boolean ? "true" : "false"); break;
    case FEMU_RTDB_JSON_NUMBER: put_number(r, json->number); break;
    case FEMU_RTDB_JSON_STRING: put_string(r, json->text, json->text_len); break;
    case FEMU_RTDB_JSON_ARRAY: write_array(r, json, objects_above, depth); break;
    case FEMU_RTDB_JSON_OBJECT: write_object(r, json, objects_above, depth); break;
  }
}

static void write_ordered(renderer_t *r, const femu_rtdb_json_ordered_t *json, size_t objects_above, size_t depth) {
  if (json->value != NULL) {
    write_json(r, json->value, objects_above, depth);
    return;
  }
  if (depth > FEMU_RTDB_JSON_MAX_NESTING) {
    r->failed = true;
    return;
  }
  object_open(r, json->count);
  for (size_t i = 0U; i < json->count && !r->failed; i++) {
    member_open(r, i, json->members[i].key, json->members[i].key_len, objects_above);
    write_ordered(r, json->members[i].value, objects_above + 1U, depth + 1U);
  }
  object_close(r, json->count, objects_above);
}

bool femu_rtdb_json_render(const femu_rtdb_json_t *json, femu_rtdb_json_style_t style, femu_rtdb_text_t *out) {
  renderer_t r = {out, style, NULL, 0U, 0U, false};
  write_json(&r, json, 0U, 0U);
  free(r.sorted);
  return !r.failed;
}

bool femu_rtdb_json_render_ordered(const femu_rtdb_json_ordered_t *json, femu_rtdb_json_style_t style,
                                   femu_rtdb_text_t *out) {
  renderer_t r = {out, style, NULL, 0U, 0U, false};
  write_ordered(&r, json, 0U, 0U);
  free(r.sorted);
  return !r.failed;
}

/* --- Answers from the tree --- */

/* `array_length`: the length the children render as an array with, 0 when they stay an object: every key is a
 * canonical index and the largest is below twice the number of children (the rule of the SDK's `val()`). */
static size_t array_length(const femu_rtdb_member_t *members, size_t count) {
  uint64_t max = 0U;
  for (size_t i = 0U; i < count; i++) {
    uint64_t index = 0U;
    if (!array_index(members[i].key, members[i].key_len, 2U * (uint64_t)count, &index)) {
      return 0U;
    }
    max = index > max ? index : max;
  }
  return count == 0U ? 0U : (size_t)max + 1U;
}

/* The export form of a node as the adapters answer it: the priority of a leaf as a double, and, where `arrays`,
 * index-keyed children without a priority of their own as an array. NULL when memory ran out. */
static const femu_rtdb_json_t *answer_json(femu_arena_t *arena, const femu_rtdb_json_t *json, bool arrays) {
  if (json->kind != FEMU_RTDB_JSON_OBJECT) {
    return json;
  }
  bool leaf = femu_rtdb_json_member(json, FEMU_RTDB_VALUE_KEY) != NULL;
  bool prioritized = false;
  femu_rtdb_json_t *answer = json_new(arena, FEMU_RTDB_JSON_OBJECT);
  femu_rtdb_member_t *members = (femu_rtdb_member_t *)femu_arena_calloc(arena, json->count + 1U, sizeof(*members));
  if (answer == NULL || members == NULL) {
    return NULL;
  }
  for (size_t i = 0U; i < json->count; i++) {
    const femu_rtdb_json_t *value = json->members[i].value;
    members[i] = json->members[i];
    if (key_is(members[i].key, members[i].key_len, FEMU_RTDB_PRIORITY_KEY)) {
      prioritized = true;
      if (leaf && value->kind == FEMU_RTDB_JSON_NUMBER && !value->number.is_double) {
        /* The official emulator stores a leaf's priority as a double, so an integer priority reads as one. */
        femu_rtdb_json_t *widened = json_new(arena, FEMU_RTDB_JSON_NUMBER);
        if (widened == NULL) {
          return NULL;
        }
        widened->number = femu_rtdb_number_as_priority(value->number);
        members[i].value = widened;
      }
    } else if (!leaf) {
      members[i].value = answer_json(arena, value, arrays);
      if (members[i].value == NULL) {
        return NULL;
      }
    }
  }
  size_t length = arrays && !leaf && !prioritized ? array_length(members, json->count) : 0U;
  if (length == 0U) {
    answer->members = members;
    answer->count = json->count;
    return answer;
  }
  const femu_rtdb_json_t **items = (const femu_rtdb_json_t **)femu_arena_calloc(arena, length, sizeof(*items));
  if (items == NULL) {
    return NULL;
  }
  for (size_t i = 0U; i < length; i++) {
    items[i] = &JSON_NULL;
  }
  for (size_t i = 0U; i < json->count; i++) {
    uint64_t index = 0U;
    (void)array_index(members[i].key, members[i].key_len, length, &index);
    items[index] = members[i].value;
  }
  answer->kind = FEMU_RTDB_JSON_ARRAY;
  answer->items = items;
  answer->count = length;
  return answer;
}

static femu_rtdb_err_t export_answer(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path, bool arrays,
                                     femu_arena_t *arena, const femu_rtdb_json_t **out) {
  const femu_rtdb_json_t *stored = NULL;
  femu_rtdb_err_t err = femu_rtdb_tree_get_json(tree, path, FEMU_RTDB_FORMAT_EXPORT, arena, &stored);
  if (err != FEMU_RTDB_OK) {
    return err;
  }
  *out = answer_json(arena, stored, arrays);
  return *out != NULL ? FEMU_RTDB_OK : FEMU_RTDB_ERR_OOM;
}

femu_rtdb_err_t femu_rtdb_json_output(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path,
                                      femu_rtdb_format_t format, femu_arena_t *arena, const femu_rtdb_json_t **out) {
  if (format == FEMU_RTDB_FORMAT_PLAIN) {
    return femu_rtdb_tree_get_json(tree, path, format, arena, out);
  }
  return export_answer(tree, path, true, arena, out);
}

femu_rtdb_err_t femu_rtdb_json_wire(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path, femu_arena_t *arena,
                                    const femu_rtdb_json_t **out) {
  return export_answer(tree, path, false, arena, out);
}

femu_rtdb_err_t femu_rtdb_json_written_priority_at(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path,
                                                   femu_arena_t *arena, const femu_rtdb_json_t **out) {
  femu_rtdb_path_t parent;
  femu_rtdb_node_info_t info;
  femu_rtdb_path_root(&parent);
  (void)femu_rtdb_path_parent(path, &parent);
  *out = &JSON_NULL;
  if (!femu_rtdb_tree_get(tree, &parent, &info) || info.priority.kind == FEMU_RTDB_PRIORITY_NONE) {
    return FEMU_RTDB_OK;
  }
  femu_rtdb_json_t *json = json_new(arena, FEMU_RTDB_JSON_NUMBER);
  if (json == NULL) {
    return FEMU_RTDB_ERR_OOM;
  }
  if (info.priority.kind == FEMU_RTDB_PRIORITY_NUMBER) {
    json->number = info.priority.number;
  } else {
    uint8_t *text = (uint8_t *)femu_arena_alloc_aligned(arena, info.priority.text_len + 1U, 1U);
    if (text == NULL) {
      return FEMU_RTDB_ERR_OOM;
    }
    if (info.priority.text_len > 0U) memcpy(text, info.priority.text, info.priority.text_len);
    json->kind = FEMU_RTDB_JSON_STRING;
    json->text = text;
    json->text_len = info.priority.text_len;
  }
  *out = json;
  return FEMU_RTDB_OK;
}

femu_rtdb_err_t femu_rtdb_json_priority_at(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path,
                                           femu_arena_t *arena, const femu_rtdb_json_t **out) {
  femu_rtdb_path_t parent;
  femu_rtdb_node_info_t info;
  femu_rtdb_err_t err = femu_rtdb_json_written_priority_at(tree, path, arena, out);
  femu_rtdb_path_root(&parent);
  (void)femu_rtdb_path_parent(path, &parent);
  if (err != FEMU_RTDB_OK || (*out)->kind != FEMU_RTDB_JSON_NUMBER || (*out)->number.is_double ||
      !femu_rtdb_tree_get(tree, &parent, &info) || info.has_children) {
    return err;
  }
  /* The priority of a leaf reads as a double. */
  femu_rtdb_json_t *widened = json_new(arena, FEMU_RTDB_JSON_NUMBER);
  if (widened == NULL) {
    return FEMU_RTDB_ERR_OOM;
  }
  widened->number = femu_rtdb_number_as_priority((*out)->number);
  *out = widened;
  return FEMU_RTDB_OK;
}

femu_rtdb_err_t femu_rtdb_json_value_at(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path,
                                        femu_arena_t *arena, const femu_rtdb_json_t **out) {
  if (femu_rtdb_path_is_priority(path)) {
    return femu_rtdb_json_written_priority_at(tree, path, arena, out);
  }
  return femu_rtdb_json_wire(tree, path, arena, out);
}

#endif /* !C2PULSE */
