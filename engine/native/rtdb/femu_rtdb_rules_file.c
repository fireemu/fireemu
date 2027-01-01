/* Reading a Realtime Database rules file (`database.rules.json`, or the body of `PUT /.settings/rules.json`) into the
 * rules tree, with the official emulator's error texts and places (fireemu-adapter-database/src/rules_file.rs), and
 * the compile order and diagnostics of fireemu-core-database/src/rules/mod.rs:549-674.
 *
 * Reading recurses once per level of nesting (at most FEMU_RTDB_RULES_MAX_LEVEL_DEPTH) and the expression parser
 * once per level of an expression; both run on a thread with a stack sized for those bounds. */

#include "femu_rtdb_bytes.h"
#include "femu_rtdb_sorted.h"
#include "femu_rtdb_rules.h"
#include "femu_rtdb_rules_read_scan.h"
#include "femu_rtdb_rules_file_scan.h"
#include "femu_rtdb_rules_index_scan.h"
#include "femu_rtdb_rules_state_scan.h"
#include "femu_rtdb_rules_attempt_scan.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* The stack of the thread that reads and checks a rules file (the reference gives its own 256 MiB). */
#define RULES_STACK_BYTES ((size_t)64U * 1024U * 1024U)

/* --- Allocation, with the test hook --- */

#ifndef C2PULSE
#include <stdatomic.h>
static _Atomic size_t g_fail_at;
static _Atomic size_t g_allocs;

void femu_rtdb_rules_debug_fail_at(size_t n) {
  atomic_store_explicit(&g_fail_at, n, memory_order_relaxed);
  atomic_store_explicit(&g_allocs, 0U, memory_order_relaxed);
}

size_t femu_rtdb_rules_debug_allocs(void) { return atomic_load_explicit(&g_allocs, memory_order_relaxed); }

static bool rules_alloc_allowed(void) {
  size_t fail_at = atomic_load_explicit(&g_fail_at, memory_order_relaxed);
  size_t n = atomic_fetch_add_explicit(&g_allocs, 1U, memory_order_relaxed) + 1U;
  return fail_at == 0U || n != fail_at;
}

void *femu_rtdb_rules_alloc(size_t size) { return rules_alloc_allowed() ? malloc(size > 0U ? size : 1U) : NULL; }

void *femu_rtdb_rules_realloc(void *ptr, size_t size) {
  return rules_alloc_allowed() ? realloc(ptr, size > 0U ? size : 1U) : NULL;
}

#endif /* C2PULSE */

/* Everything a loaded file keeps, freed together. */
typedef struct {
  void **blocks;
  size_t count;
  size_t cap;
} owner_t;

/* Hands `block` to the owner; frees it and answers NULL when it cannot be recorded (or is NULL already). */
static void *own(owner_t *owner, void *block) {
  if (block == NULL) return NULL;
  if (owner->count == owner->cap) {
    size_t cap = femu_rtdb_rules_grow(owner->cap, 64U, SIZE_MAX / sizeof(*owner->blocks));
    void **grown = cap == 0U ? NULL : (void **)femu_rtdb_rules_realloc(owner->blocks, cap * sizeof(*grown));
    if (grown == NULL) {
      free(block);
      return NULL;
    }
    owner->blocks = grown;
    owner->cap = cap;
  }
  owner->blocks[owner->count++] = block;
  return block;
}

static void *own_alloc(owner_t *owner, size_t size) { return own(owner, femu_rtdb_rules_alloc(size)); }

static void *own_zeroed(owner_t *owner, size_t size) {
  void *block = own_alloc(owner, size);
  if (block != NULL) memset(block, 0, size);
  return block;
}

/* --- Text --- */

static bool is_continuation(uint8_t b)
  _ensures(return == (b >= 128 && b <= 191))
{
  return b >= 0x80U && b <= 0xBFU;
}

/* `String::from_utf8_lossy` at one place, as functions for the contracts below: the scalar value at `i` and where the
 * next one starts, U+FFFD for a maximal sequence that is not UTF-8. */
_include_pulse(RtdbRulesLossy,
  module S = FStar.Seq
  let ch (s: S.seq FStar.UInt8.t) (j: nat) : int = if j < S.length s then FStar.UInt8.v (S.index s j) else (-1)
  let lead_width (b: int) : nat =
    if 194 <= b && b <= 223 then 2 else if 224 <= b && b <= 239 then 3 else if 240 <= b && b <= 244 then 4 else 0
  let lead_bits (b: int) : int = if 194 <= b && b <= 223 then b % 32 else if 224 <= b && b <= 239 then b % 16 else b % 8
  let second_lo (b: int) : int = if b = 224 then 160 else if b = 240 then 144 else 128
  let second_hi (b: int) : int = if b = 237 then 159 else if b = 244 then 143 else 191
  let byte_ok (s: S.seq FStar.UInt8.t) (i k: nat) =
    let c = ch s (i + k) in
    if k = 1 then second_lo (ch s i) <= c && c <= second_hi (ch s i) else 128 <= c && c <= 191
  let rec tail (s: S.seq FStar.UInt8.t) (len: nat) (i w k: nat) (cp: int) : Tot (int & nat) (decreases (if k < w then w - k else 0)) =
    if k >= w then (cp, i + w)
    else if i + k >= len || not (byte_ok s i k) then (65533, i + k)
    else tail s len i w (k + 1) (cp * 64 + ch s (i + k) % 64)
  let lossy (s: S.seq FStar.UInt8.t) (len: nat) (i: nat) : (int & nat) =
    let b0 = ch s i in
    if b0 < 128 then (b0, i + 1)
    else if lead_width b0 = 0 then (65533, i + 1)
    else tail s len i (lead_width b0) 1 (lead_bits b0)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* The bits a lead byte of `width` bytes holds. */
static uint32_t lossy_lead_bits(uint8_t b0, size_t width)
  _requires(width >= 2 && width <= 4)
  _requires((width == 2) == (b0 >= 194 && b0 <= 223) && (width == 3) == (b0 >= 224 && b0 <= 239) && (width == 4) == (b0 >= 240 && b0 <= 244))
  _ensures((_Bool)_inline_pulse(UInt32.v $(return) = RtdbRulesLossy.lead_bits (UInt8.v $(b0))))
  _ensures(return < 32)
{
  if (width == 2U) return b0 % 32U;
  if (width == 3U) return b0 % 16U;
  return b0 % 8U;
}

/* Whether the byte `k` places after the lead byte at `i` continues its sequence (the second byte has a narrower
 * range after E0, ED, F0 and F4). */
static bool lossy_byte_ok(_array const uint8_t *text, size_t i, size_t k)
  _requires(i < text._length && k >= 1 && k < text._length - i)
  _ensures(return == (_Bool)_inline_pulse(RtdbRulesLossy.byte_ok (reveal val_text) (SizeT.v $(i)) (SizeT.v $(k))))
{
  uint8_t b0 = text[i];
  uint8_t c = text[i + k];
  if (k != 1U) return is_continuation(c);
  uint8_t lo = b0 == 0xE0U ? 0xA0U : (b0 == 0xF0U ? 0x90U : 0x80U);
  uint8_t hi = b0 == 0xEDU ? 0x9FU : (b0 == 0xF4U ? 0x8FU : 0xBFU);
  return c >= lo && c <= hi;
}

/* Decodes one scalar value of `text` at `i`, or U+FFFD for a maximal sequence that is not UTF-8 (as
 * `String::from_utf8_lossy` reads it); `*next` is where the next one starts. */
static uint32_t lossy_scalar_at(_array const uint8_t *text, size_t len, size_t i, _out size_t *next)
  _requires(text._length == len && i < len)
  _ensures((_Bool)_inline_pulse(RtdbRulesLossy.lossy (reveal val_text) (SizeT.v $(len)) (SizeT.v $(i)) = (UInt32.v $(return), SizeT.v $(*next))))
  _ensures(i < *next && *next <= len)
{
  uint8_t b0 = text[i];
  *next = i + 1U;
  if (b0 < 0x80U) return b0;
  size_t width = (b0 >= 0xC2U && b0 <= 0xDFU) ? 2U : ((b0 >= 0xE0U && b0 <= 0xEFU) ? 3U : ((b0 >= 0xF0U && b0 <= 0xF4U) ? 4U : 0U));
  if (width == 0U) return 0xFFFDU;
  uint32_t cp = lossy_lead_bits(b0, width);
  size_t k = 1U;
  while (k < width)
    _invariant(1 <= k && k <= width && width >= 2 && width <= 4 && i < len && text._length == len)
    _invariant(k == 1 || k < len - i + 1)
    _invariant((k == 1 ==> cp < 32) && (k == 2 ==> cp < 2048) && (k == 3 ==> cp < 131072) && (k == 4 ==> cp < 8388608))
    _invariant((_Bool)_inline_pulse(RtdbRulesLossy.lossy (reveal val_text) (SizeT.v $(len)) (SizeT.v $(i)) =
                                    RtdbRulesLossy.tail (reveal val_text) (SizeT.v $(len)) (SizeT.v $(i)) (SizeT.v $(width)) (SizeT.v $(k)) (UInt32.v $(cp))))
    _decreases(width - k)
  {
    if (k >= len - i || !lossy_byte_ok(text, i, k)) {
      *next = i + k;
      return 0xFFFDU;
    }
    cp = cp * 64U + (uint32_t)(text[i + k] % 64U);
    k++;
  }
  *next = i + width;
  return cp;
}

/* Decodes the scalar value (or U+FFFD) at `*at` and moves `*at` past it. */
static uint32_t decode_lossy(_array const uint8_t *text, size_t len, size_t *at)
  _requires(text._length == len && *at < len)
  _ensures((_Bool)_inline_pulse(RtdbRulesLossy.lossy (reveal val_text) (SizeT.v $(len)) (SizeT.v $(_old(*at))) = (UInt32.v $(return), SizeT.v $(*at))))
  _ensures(_old(*at) < *at && *at <= len)
{
  size_t next;
  uint32_t cp = lossy_scalar_at(text, len, *at, &next);
  *at = next;
  return cp;
}

static size_t utf8_len(uint32_t cp)
  _ensures(return == (cp < 128 ? 1 : (cp < 2048 ? 2 : (cp < 65536 ? 3 : 4))))
{
  return cp < 0x80U ? 1U : cp < 0x800U ? 2U : cp < 0x10000U ? 3U : 4U;
}

/* The UTF-8 bytes of `cp` (WTF-8 for a surrogate) into `out`; their count, as utf8_len counts them. */
static size_t utf8_put(_array uint8_t *out, uint32_t cp)
  _requires(out._length >= (cp < 128 ? 1 : (cp < 2048 ? 2 : (cp < 65536 ? 3 : 4))) && cp <= 1114111)
  _ensures(out._length == _old(out._length))
  _ensures(return == (cp < 128 ? 1 : (cp < 2048 ? 2 : (cp < 65536 ? 3 : 4))))
  _ensures(return == 1 ==> out[0] == cp)
  _ensures(return == 2 ==> (out[0] == 192 + cp / 64 && out[1] == 128 + cp % 64))
  _ensures(return == 3 ==> (out[0] == 224 + cp / 4096 && out[1] == 128 + (cp / 64) % 64 && out[2] == 128 + cp % 64))
  _ensures(return == 4 ==> (out[0] == 240 + cp / 262144 && out[1] == 128 + (cp / 4096) % 64 && out[2] == 128 + (cp / 64) % 64 && out[3] == 128 + cp % 64))
  _ensures(_forall(size_t j, (j >= return && j < out._length) ==> out[j] == _old(out[j])))
{
  /* Arithmetic in place of shifts and masks: the same bytes, in a form the prover reads. */
  if (cp < 0x80U) {
    out[0] = (uint8_t)cp;
    return 1U;
  }
  if (cp < 0x800U) {
    out[0] = (uint8_t)(0xC0U + cp / 64U);
    out[1] = (uint8_t)(0x80U + cp % 64U);
    return 2U;
  }
  if (cp < 0x10000U) {
    out[0] = (uint8_t)(0xE0U + cp / 4096U);
    out[1] = (uint8_t)(0x80U + (cp / 64U) % 64U);
    out[2] = (uint8_t)(0x80U + cp % 64U);
    return 3U;
  }
  out[0] = (uint8_t)(0xF0U + cp / 262144U);
  out[1] = (uint8_t)(0x80U + (cp / 4096U) % 64U);
  out[2] = (uint8_t)(0x80U + (cp / 64U) % 64U);
  out[3] = (uint8_t)(0x80U + cp % 64U);
  return 4U;
}

/* `char::is_whitespace`: the Unicode White_Space property. */
static bool is_whitespace(uint32_t c)
  _ensures(return == ((c >= 9 && c <= 13) || c == 32 || c == 133 || c == 160 || c == 5760 || (c >= 8192 && c <= 8202) || c == 8232 || c == 8233 || c == 8239 || c == 8287 || c == 12288))
{
  return (c >= 0x09U && c <= 0x0DU) || c == 0x20U || c == 0x85U || c == 0xA0U || c == 0x1680U ||
         (c >= 0x2000U && c <= 0x200AU) || c == 0x2028U || c == 0x2029U || c == 0x202FU || c == 0x205FU ||
         c == 0x3000U;
}

static bool is_ascii_control(uint32_t c)
  _ensures(return == (c < 32 || c == 127))
{
  return c < 0x20U || c == 0x7FU;
}

/* --- Reader --- */

typedef struct {
  size_t index;
  uint32_t unit;
} lone_surrogate_t;

/* A JSON string read from the rules file. */
typedef struct {
  uint32_t *text; /* the decoded text, U+FFFD for a surrogate written alone */
  size_t len;
  size_t cap;
  femu_rtdb_rules_place_t *places; /* the place of each character of `text`, and of the closing quote */
  size_t place_cap;
  femu_rtdb_rules_second_unit_t *second_units;
  size_t second_count;
  size_t second_cap;
  lone_surrogate_t *lone; /* the index in `text` and the UTF-16 unit of each surrogate written alone */
  size_t lone_count;
  size_t lone_cap;
} json_string_t;

typedef struct {
  _array const uint32_t *chars;
  size_t n;
  size_t at;
  size_t line;
  size_t column;
  size_t units; /* the UTF-16 units read so far */
  size_t depth; /* how many levels the one being read is nested in */
  owner_t *owner;
  uint64_t seed; /* of the sibling sets */
  bool failed;
  bool oom;
  femu_rtdb_rules_error_t *error;
} reader_t;

static uint32_t clamp_u32(size_t value)
  _ensures(value > 4294967295 ==> return == 4294967295)
  _ensures(value <= 4294967295 ==> return == value)
{
  return value > UINT32_MAX ? UINT32_MAX : (uint32_t)value;
}

static femu_rtdb_rules_error_t *new_error(owner_t *owner, size_t line, size_t column, const char *message,
                                          size_t len) {
  femu_rtdb_rules_error_t *error = (femu_rtdb_rules_error_t *)own_zeroed(owner, sizeof(*error));
  size_t cap = femu_rtdb_rules_terminated(0U, len, SIZE_MAX);
  char *text = cap == 0U ? NULL : (char *)own_alloc(owner, cap);
  if (error == NULL || text == NULL) return NULL;
  if (len > 0U) memcpy(text, message, len);
  text[len] = '\0';
  error->line = clamp_u32(line);
  error->column = clamp_u32(column);
  error->message = text;
  error->message_len = len;
  return error;
}

static void fail_oom(reader_t *r)
  _ensures(r->failed && r->oom)
{
  r->failed = true;
  r->oom = true;
}

/* Refuses the file at `line`:`column`. Always false. */
static bool fail_bytes(reader_t *r, size_t line, size_t column, const char *message, size_t len) {
  if (r->failed) return false;
  r->failed = true;
  r->error = new_error(r->owner, line, column, message, len);
  if (r->error == NULL) r->oom = true;
  return false;
}

static bool fail_at(reader_t *r, size_t line, size_t column, const char *message) {
  return fail_bytes(r, line, column, message, strlen(message));
}

static bool fail_here(reader_t *r, const char *message) { return fail_at(r, r->line, r->column, message); }

static bool has(const reader_t *r)
  _ensures(return == (r->at < r->n))
{
  return r->at < r->n;
}

/* Whether the character at the reader's place is `c`. */
static bool at_char(const reader_t *r, uint32_t c)
  _requires(r->chars._length == r->n)
  _ensures(return == (r->at < r->n && r->chars[r->at] == c))
{
  return r->at < r->n && r->chars[r->at] == c;
}

/* Reads the next character, if any (the proved femu_rtdb_rules_read_char over the reader's fields). */
#define READER_PLACE(r) (r)->chars, (r)->n, &(r)->at, &(r)->line, &(r)->column, &(r)->units
#define BUMP(r) femu_rtdb_rules_read_char(READER_PLACE(r))

/* Skips white space and comments. */
static bool skip_space(reader_t *r) {
  while (has(r)) {
    uint8_t action = femu_rtdb_file_trivia(r->chars, r->n, r->at, is_whitespace(r->chars[r->at]));
    if (action == FEMU_RTDB_FILE_STOP) return true;
    BUMP(r);
    if (action == FEMU_RTDB_FILE_SPACE) continue;
    if (action == FEMU_RTDB_FILE_BAD_SLASH) return fail_here(r, "Expected '/' or '*'.");
    BUMP(r);
    bool block = action == FEMU_RTDB_FILE_BLOCK;
    size_t end = femu_rtdb_file_comment_end(r->chars, r->n, r->at, block);
    while (r->at < end) BUMP(r);
    if (block) {
      if (!has(r)) return fail_here(r, "Unexpected EOF.");
      BUMP(r);
      BUMP(r);
    }
  }
  return true;
}

/* At the start of a file that is not an object: a word must spell `true`, `false` or `null` (by its first letter),
 * or it is refused where it stops matching; the place stays at the start for what follows. */
static bool check_literal(reader_t *r) {
  if (!has(r)) return true;
  uint32_t first = r->chars[r->at];
  size_t end = femu_rtdb_file_literal_end(r->chars, r->n, r->at);
  size_t matched = end - r->at;
  uint8_t status = femu_rtdb_file_word_status(first, matched, end == r->n, false);
  if (status == FEMU_RTDB_FILE_WORD_OK) return true;
  return fail_at(r, r->line, r->column + matched, status == FEMU_RTDB_FILE_WORD_EOF ? "Unexpected EOF." : "Parse error.");
}

static bool read_colon(reader_t *r) {
  if (!skip_space(r)) return false;
  if (!at_char(r, ':')) return fail_here(r, "Expected ':'.");
  BUMP(r);
  return skip_space(r);
}

static void string_free(json_string_t *s) {
  free(s->text);
  free(s->places);
  free(s->second_units);
  free(s->lone);
  memset(s, 0, sizeof(*s));
}

/* Grows the array `*items` of `size`-byte entries to hold one more than `count`. */
static bool grow(reader_t *r, void **items, size_t *cap, size_t count, size_t size) {
  if (count < *cap) return true;
  size_t wanted = femu_rtdb_rules_grow(*cap, 16U, SIZE_MAX / size);
  void *grown = wanted == 0U ? NULL : femu_rtdb_rules_realloc(*items, wanted * size);
  if (grown == NULL) {
    fail_oom(r);
    return false;
  }
  *items = grown;
  *cap = wanted;
  return true;
}

static bool string_push(reader_t *r, json_string_t *s, uint32_t c, femu_rtdb_rules_place_t place) {
  size_t next = femu_rtdb_rules_terminated(s->len, 0U, SIZE_MAX);
  if (next == 0U) {
    fail_oom(r);
    return false;
  }
  if (!grow(r, (void **)&s->text, &s->cap, s->len, sizeof(*s->text)) ||
      !grow(r, (void **)&s->places, &s->place_cap, next, sizeof(*s->places))) {
    return false;
  }
  s->text[s->len] = c;
  s->places[s->len] = place;
  s->len = next;
  return true;
}

/* The PAL scanner always reports the stopping position. Only a required escape records the diagnostic. The bounded reader harness checks both outcomes, including a failed allocation. */
static bool read_unit_escape(reader_t *r, bool quiet, uint32_t *value) {
  if (femu_rtdb_rules_unit_escape(READER_PLACE(r), value)) return true;
  if (quiet) return false;
  return fail_here(r, "Parse error.");
}

/* A JSON string, with the place of each decoded character (and of the closing quote).
 *
 * The places count along the line the string starts on, whatever the string holds: the official emulator places a
 * character of an expression by its distance from the start of the string in the file, so a raw line terminator
 * inside the string is one more column and does not start a line. */
static bool read_string(reader_t *r, json_string_t *s) {
  memset(s, 0, sizeof(*s));
  BUMP(r);
  size_t line0 = r->line, column0 = r->column, units0 = r->units;
#define FLAT_PLACE(reader) \
  ((femu_rtdb_rules_place_t){clamp_u32(line0), femu_rtdb_file_flat_column(column0, units0, (reader)->units)})
  for (;;) {
    femu_rtdb_rules_place_t place = FLAT_PLACE(r);
    if (!has(r)) return fail_here(r, "Unexpected EOF.");
    uint32_t c = r->chars[r->at];
    if (c == '"') {
      if (!grow(r, (void **)&s->places, &s->place_cap, s->len, sizeof(*s->places))) return false;
      s->places[s->len] = place;
      BUMP(r);
      return true;
    }
    if (c != '\\') {
      BUMP(r);
      if (!string_push(r, s, c, place)) return false;
      continue;
    }
    BUMP(r);
    /* An escaped character is placed where its escape ends. */
    place = FLAT_PLACE(r);
    if (!has(r)) return fail_here(r, "Unexpected EOF.");
    uint32_t decoded = r->chars[r->at];
    if (decoded != 'u') {
      decoded = femu_rtdb_file_escape(decoded);
    } else {
      uint32_t high;
      if (!read_unit_escape(r, false, &high)) return false;
      place = FLAT_PLACE(r);
      decoded = high;
      if (femu_rtdb_file_unit_kind(high) == FEMU_RTDB_FILE_HIGH) {
        /* A high surrogate escape followed by a low one is one character (two UTF-16 units, as Java reads them);
         * its second unit is placed where the second escape ends. */
        size_t saved_at = r->at, saved_line = r->line, saved_column = r->column, saved_units = r->units;
        uint32_t low = 0U;
        bool paired = false;
        BUMP(r);
        if (femu_rtdb_file_unit_prefix(r->chars, r->n, r->at)) {
          BUMP(r);
          paired = read_unit_escape(r, true, &low) && femu_rtdb_file_unit_kind(low) == FEMU_RTDB_FILE_LOW;
        }
        if (paired) {
          if (!grow(r, (void **)&s->second_units, &s->second_cap, s->second_count, sizeof(*s->second_units))) {
            return false;
          }
          s->second_units[s->second_count].index = clamp_u32(s->len);
          s->second_units[s->second_count].place = FLAT_PLACE(r);
          s->second_count++;
          decoded = femu_rtdb_rules_surrogate_pair(high, low);
        } else {
          r->at = saved_at;
          r->line = saved_line;
          r->column = saved_column;
          r->units = saved_units;
        }
      }
      if (femu_rtdb_file_unit_kind(decoded) != FEMU_RTDB_FILE_SCALAR) {
        /* A string of scalar values cannot hold a surrogate: U+FFFD stands in, and the unit is kept to tell it from
         * the others. */
        if (!grow(r, (void **)&s->lone, &s->lone_cap, s->lone_count, sizeof(*s->lone))) return false;
        s->lone[s->lone_count].index = s->len;
        s->lone[s->lone_count].unit = decoded;
        s->lone_count++;
        decoded = 0xFFFDU;
      }
    }
    BUMP(r);
    if (!string_push(r, s, decoded, place)) return false;
  }
#undef FLAT_PLACE
}

/* The UTF-8 of `len` scalar values, NUL-terminated and owned by the file; with `lone`, each surrogate written alone
 * is spelled as itself (three bytes), which tells two keys apart that both read as U+FFFD. */
static uint8_t *encode_text(reader_t *r, const uint32_t *text, size_t len, const lone_surrogate_t *lone,
                            size_t lone_count, size_t extra, size_t *out_len) {
  size_t bytes = 0U;
  for (size_t i = 0U; i < len; i++) {
    size_t need = femu_rtdb_rules_terminated(bytes, utf8_len(text[i]), SIZE_MAX);
    if (need == 0U) {
      fail_oom(r);
      return NULL;
    }
    bytes = need - 1U;
  }
  size_t cap = femu_rtdb_rules_terminated(bytes, extra, SIZE_MAX);
  uint8_t *out = cap == 0U ? NULL : (uint8_t *)own_alloc(r->owner, cap);
  if (out == NULL) {
    fail_oom(r);
    return NULL;
  }
  size_t at = 0U, next_lone = 0U;
  for (size_t i = 0U; i < len; i++) {
    uint32_t cp = text[i];
    if (next_lone < lone_count && lone[next_lone].index == i) cp = lone[next_lone++].unit;
    at += utf8_put(out + at, cp);
  }
  out[at] = 0U;
  *out_len = at;
  return out;
}

/* Refuses with `prefix`, the bytes of `name` and `suffix`. Always false. */
static bool fail_named(reader_t *r, size_t line, size_t column, const char *prefix, const uint8_t *name, size_t len,
                       const char *suffix) {
  size_t prefix_len = strlen(prefix), suffix_len = strlen(suffix);
  size_t room = femu_rtdb_rules_terminated(prefix_len, len, SIZE_MAX);
  size_t cap = room == 0U ? 0U : femu_rtdb_rules_terminated(room - 1U, suffix_len, SIZE_MAX);
  char *message = cap == 0U ? NULL : (char *)femu_rtdb_rules_alloc(cap);
  if (message == NULL) {
    fail_oom(r);
    return false;
  }
  memcpy(message, prefix, prefix_len);
  if (len > 0U) memcpy(message + prefix_len, name, len);
  memcpy(message + prefix_len + len, suffix, suffix_len);
  (void)fail_bytes(r, line, column, message, cap - 1U);
  free(message);
  return false;
}

/* --- Rules --- */

/* The place of the expression error `error` in the rules file (rules/mod.rs:53). */
static femu_rtdb_rules_place_t locate(const femu_rtdb_rules_rule_t *rule, const femu_rtdb_rules_expr_error_t *error) {
  femu_rtdb_rules_place_t place = rule->places[error->at <= rule->text_len ? error->at : rule->text_len];
  if (!error->second_unit) return place;
  if (rule->second_unit_count != 0U) {
    uint32_t i = femu_rtdb_file_find_second(rule->second_units, rule->second_unit_count, error->at);
    if (i != rule->second_unit_count) return rule->second_units[i].place;
  }
  place.column = femu_rtdb_rules_column_advance(place.column, 1U);
  return place;
}

/* Makes the rule of an expression the file spells as `text` (taken over), and parses it: the official emulator parses
 * each expression as it reads it, so the first syntax error in the file is the only one it reports. */
static femu_rtdb_rules_rule_t *make_rule(reader_t *r, femu_rtdb_rules_kind_t kind, json_string_t *s,
                                         femu_rtdb_rules_place_t anchor) {
  femu_rtdb_rules_rule_t *rule = (femu_rtdb_rules_rule_t *)own_zeroed(r->owner, sizeof(*rule));
  /* (An empty expression still has a text to point at.) */
  uint32_t *text = s->text != NULL ? s->text : (uint32_t *)femu_rtdb_rules_alloc(sizeof(*text));
  s->text = NULL;
  text = (uint32_t *)own(r->owner, text);
  femu_rtdb_rules_place_t *places = (femu_rtdb_rules_place_t *)own(r->owner, s->places);
  s->places = NULL;
  femu_rtdb_rules_second_unit_t *second = s->second_units;
  s->second_units = NULL;
  if (second != NULL) second = (femu_rtdb_rules_second_unit_t *)own(r->owner, second);
  if (rule == NULL || text == NULL || places == NULL || (second == NULL && s->second_count != 0U)) {
    fail_oom(r);
    return NULL;
  }
  rule->kind = (uint8_t)kind;
  rule->text = text;
  rule->text_len = clamp_u32(s->len);
  rule->places = places;
  rule->second_units = second;
  rule->second_unit_count = clamp_u32(s->second_count);
  rule->anchor = anchor;
  rule->root = FEMU_RTDB_RULES_NONE;
  femu_rtdb_rules_parsed_t parsed;
  femu_rtdb_rules_parse(rule->text, rule->text_len, &parsed);
  if (parsed.status != FEMU_RTDB_OK) {
    fail_oom(r);
    return NULL;
  }
  if (parsed.error.message != NULL) {
    femu_rtdb_rules_place_t place = locate(rule, &parsed.error);
    (void)fail_bytes(r, place.line, place.column, parsed.error.message, parsed.error.message_len);
    free(parsed.error.message);
    return NULL;
  }
  /* (`own` frees what it cannot record, so each block is handed over exactly once.) */
  rule->nodes = (femu_rtdb_rules_expr_t *)own(r->owner, parsed.nodes);
  rule->pool = parsed.pool != NULL ? (uint8_t *)own(r->owner, parsed.pool) : (uint8_t *)own_alloc(r->owner, 1U);
  if (rule->nodes == NULL || rule->pool == NULL) {
    fail_oom(r);
    return NULL;
  }
  rule->node_count = parsed.node_count;
  rule->root = parsed.root;
  rule->pool_len = parsed.pool_len;
  return rule;
}

#define INVALID_RULE "Invalid rule expression.  Expected 'true', 'false', or an expression string."

/* A rule value: `true`, `false` or an expression string. Anything else is refused at its start, without reading it;
 * a word is refused where it stops spelling `true`, `false` or `null`. */
static femu_rtdb_rules_rule_t *read_rule_value(reader_t *r, femu_rtdb_rules_kind_t kind) {
  size_t line = r->line, column = r->column;
  json_string_t s;
  memset(&s, 0, sizeof(s));
  if (!has(r)) {
    fail_here(r, "Unexpected EOF.");
    return NULL;
  }
  uint32_t c = r->chars[r->at];
  if (c == '"') {
    femu_rtdb_rules_rule_t *rule = NULL;
    if (read_string(r, &s)) {
      rule = make_rule(r, kind, &s, (femu_rtdb_rules_place_t){clamp_u32(line), clamp_u32(column + 1U)});
    }
    string_free(&s);
    return rule;
  }
  size_t start = r->at;
  size_t end = femu_rtdb_file_literal_end(r->chars, r->n, start);
  size_t len = end - start;
  uint8_t status = femu_rtdb_file_word_status(c, len, end == r->n, true);
  while (r->at < end) BUMP(r);
  if (status != FEMU_RTDB_FILE_WORD_OK) {
    if (status == FEMU_RTDB_FILE_WORD_EOF) fail_here(r, "Unexpected EOF.");
    else if (status == FEMU_RTDB_FILE_WORD_PARSE) fail_here(r, "Parse error.");
    else if (status == FEMU_RTDB_FILE_WORD_MISSING) fail_here(r, "Missing value.");
    else fail_at(r, line, column, INVALID_RULE);
    return NULL;
  }
  femu_rtdb_rules_place_t anchor = {clamp_u32(line), clamp_u32(column)};
  for (size_t i = 0U; i < len; i++) {
    femu_rtdb_rules_place_t place = {anchor.line, clamp_u32(column + i)};
    if (!string_push(r, &s, r->chars[start + i], place)) {
      string_free(&s);
      return NULL;
    }
  }
  s.places[len] = (femu_rtdb_rules_place_t){anchor.line, clamp_u32(column + len)};
  femu_rtdb_rules_rule_t *rule = make_rule(r, kind, &s, anchor);
  string_free(&s);
  return rule;
}

/* --- `.indexOn` --- */

#define bytes_equal(a, a_len, b) femu_rtdb_bytes_is((a), (a_len), FEMU_RTDB_LIT(b))

static bool index_segment_forbidden(uint8_t b)
  _ensures(return == (b == 46 || b == 36 || b == 35 || b == 91 || b == 93 || b < 32 || b == 127))
{
  return b == '.' || b == '$' || b == '#' || b == '[' || b == ']' || b < 0x20U || b == 0x7FU;
}

/* Where the parts of an `.indexOn` name are, as functions for the contracts below: the end of its last segment that
 * is not empty (trailing `/` dropped), that segment's start, and how far the bytes are checked (to the start of a final
 * `.priority`, else to the end). */
_include_pulse(RtdbIndexName,
  module S = FStar.Seq
  let ch (s: S.seq FStar.UInt8.t) (j: nat) : int = if j < S.length s then FStar.UInt8.v (S.index s j) else (-1)
  let rec trimmed_end (s: S.seq FStar.UInt8.t) (e: nat) : Tot nat (decreases e) =
    if e > 0 && ch s (e - 1) = 47 then trimmed_end s (e - 1) else e
  let rec segment_start (s: S.seq FStar.UInt8.t) (e: nat) : Tot nat (decreases e) =
    if e > 0 && ch s (e - 1) <> 47 then segment_start s (e - 1) else e
  let is_priority (s: S.seq FStar.UInt8.t) (st e: nat) =
    e = st + 9 && ch s st = 46 && ch s (st + 1) = 112 && ch s (st + 2) = 114 && ch s (st + 3) = 105 &&
    ch s (st + 4) = 111 && ch s (st + 5) = 114 && ch s (st + 6) = 105 && ch s (st + 7) = 116 && ch s (st + 8) = 121
  let check_end (s: S.seq FStar.UInt8.t) (len: nat) : nat =
    let e = trimmed_end s len in let st = segment_start s e in if is_priority s st e then st else len
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* `.value` or `.key`. */
#define INDEX_NAME_VALUE(n, len)                                                                                   \
  ((len) == 6 && (n)[0] == 46 && (n)[1] == 118 && (n)[2] == 97 && (n)[3] == 108 && (n)[4] == 117 && (n)[5] == 101)
#define INDEX_NAME_KEY(n, len) ((len) == 4 && (n)[0] == 46 && (n)[1] == 107 && (n)[2] == 101 && (n)[3] == 121)
#define INDEX_NAME_CHECK_END(n, len) (_specint)_inline_pulse(RtdbIndexName.check_end (reveal val_name) (SizeT.v $(len)))

/* The end of `name[0..end)` without its trailing `/`. */
static size_t index_name_trimmed_end(_array const uint8_t *name, size_t end)
  _requires(end <= name._length)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) = RtdbIndexName.trimmed_end (reveal val_name) (SizeT.v $(end))))
  _ensures(return <= end)
{
  size_t e = end;
  while (e > 0U && name[e - 1U] == '/')
    _invariant(e <= end && end <= name._length)
    _invariant((_Bool)_inline_pulse(RtdbIndexName.trimmed_end (reveal val_name) (SizeT.v $(end)) =
                                    RtdbIndexName.trimmed_end (reveal val_name) (SizeT.v $(e))))
    _decreases(e)
  {
    e--;
  }
  return e;
}

/* The start of the segment that ends at `end`: just after the `/` before it, or 0. */
static size_t index_name_segment_start(_array const uint8_t *name, size_t end)
  _requires(end <= name._length)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) = RtdbIndexName.segment_start (reveal val_name) (SizeT.v $(end))))
  _ensures(return <= end)
{
  size_t st = end;
  while (st > 0U && name[st - 1U] != '/')
    _invariant(st <= end && end <= name._length)
    _invariant((_Bool)_inline_pulse(RtdbIndexName.segment_start (reveal val_name) (SizeT.v $(end)) =
                                    RtdbIndexName.segment_start (reveal val_name) (SizeT.v $(st))))
    _decreases(st)
  {
    st--;
  }
  return st;
}

/* Whether `name[st..e)` is `.priority`. */
static bool index_name_is_priority(_array const uint8_t *name, size_t st, size_t e)
  _requires(st <= e && e <= name._length)
  _ensures(return == (_Bool)_inline_pulse(RtdbIndexName.is_priority (reveal val_name) (SizeT.v $(st)) (SizeT.v $(e))))
{
  if (e - st != 9U) return false;
  return name[st] == '.' && name[st + 1U] == 'p' && name[st + 2U] == 'r' && name[st + 3U] == 'i' &&
         name[st + 4U] == 'o' && name[st + 5U] == 'r' && name[st + 6U] == 'i' && name[st + 7U] == 't' &&
         name[st + 8U] == 'y';
}

/* Whether the official emulator takes `name` in `.indexOn`: `.value` and `.key`, or a path whose segments are keys
 * (none of `.$#[]` or an ASCII control character), the last of which may be `.priority`; empty segments are
 * dropped. */
static bool valid_index_name(_array const uint8_t *name, size_t len)
  _requires(name._length == len)
  _ensures(return == (INDEX_NAME_VALUE(name, len) || INDEX_NAME_KEY(name, len) ||
                      _forall(size_t i, i < INDEX_NAME_CHECK_END(name, len) ==>
                                        !(name[i] == 46 || name[i] == 36 || name[i] == 35 || name[i] == 91 ||
                                          name[i] == 93 || name[i] < 32 || name[i] == 127))))
{
  if (INDEX_NAME_VALUE(name, len) || INDEX_NAME_KEY(name, len)) return true;
  size_t last_end = index_name_trimmed_end(name, len);
  size_t last_start = index_name_segment_start(name, last_end);
  size_t check_end = index_name_is_priority(name, last_start, last_end) ? last_start : len;
  size_t i = 0U;
  while (i < check_end)
    _invariant(i <= check_end && check_end <= len && name._length == len)
    _invariant((_specint)check_end == INDEX_NAME_CHECK_END(name, len))
    _invariant(_forall(size_t j, j < i ==> !(name[j] == 46 || name[j] == 36 || name[j] == 35 || name[j] == 91 ||
                                           name[j] == 93 || name[j] < 32 || name[j] == 127)))
    _decreases(check_end - i)
  {
    if (index_segment_forbidden(name[i])) return false;
    i++;
  }
  return true;
}

/* An index name of `.indexOn`, refused where its string starts unless the official emulator takes it. */
static bool read_index_name(reader_t *r, femu_rtdb_rules_name_t *out) {
  size_t line = r->line, column = r->column;
  json_string_t s;
  if (!read_string(r, &s)) {
    string_free(&s);
    return false;
  }
  out->text = encode_text(r, s.text, s.len, NULL, 0U, 0U, &out->len);
  /* (A surrogate written alone cannot be encoded in the path, so the name is refused.) */
  bool valid = out->text != NULL && s.lone_count == 0U && valid_index_name(out->text, out->len);
  string_free(&s);
  if (out->text == NULL) return false;
  if (valid) return true;
  return fail_named(r, line, column, "Invalid key: ", out->text, out->len,
                    ". Index must be either .value or declared on a valid path");
}

static bool index_push(reader_t *r, femu_rtdb_rules_name_t **names, size_t *count, size_t *cap) {
  if (!grow(r, (void **)names, cap, *count, sizeof(**names))) return false;
  if (!read_index_name(r, &(*names)[*count])) return false;
  (*count)++;
  return true;
}

/* `.indexOn`: a string, or an array of strings. */
static bool read_index_on(reader_t *r, femu_rtdb_rules_level_t *level) {
  femu_rtdb_rules_name_t *names = NULL;
  size_t count = 0U, cap = 0U;
  bool ok = false;
  uint8_t form = femu_rtdb_file_index_form(r->chars, r->n, r->at);
  if (form == FEMU_RTDB_FILE_NAME) {
    ok = index_push(r, &names, &count, &cap);
  } else if (form == FEMU_RTDB_FILE_OPEN) {
    BUMP(r);
    for (;;) {
      if (!skip_space(r)) break;
      uint8_t item = femu_rtdb_file_next_item(r->chars, r->n, r->at, true);
      if (item == FEMU_RTDB_FILE_EOF) {
        fail_here(r, "Unexpected EOF.");
        break;
      }
      if (item == FEMU_RTDB_FILE_CLOSE) {
        BUMP(r);
        ok = true;
        break;
      }
      if (item == FEMU_RTDB_FILE_SKIP) {
        BUMP(r);
      } else if (item == FEMU_RTDB_FILE_NAME) {
        if (!index_push(r, &names, &count, &cap)) break;
      } else {
        fail_here(r, "Invalid indexOn expression. Expected ']'");
        break;
      }
    }
  } else {
    fail_here(r, "Invalid indexOn expression. Must be either a string or an array of strings");
  }
  if (!ok) {
    free(names);
    return false;
  }
  level->index_on = names != NULL ? (femu_rtdb_rules_name_t *)own(r->owner, names) : NULL;
  if (names != NULL && level->index_on == NULL) {
    fail_oom(r);
    return false;
  }
  level->index_on_count = count;
  return true;
}

/* --- Levels --- */

/* The characters a rules key may not hold: `.#$/[]` and the ASCII control characters. */
#define FEMU_RTDB_RULES_KEY_REFUSED(c) \
  ((c) == 46 || (c) == 35 || (c) == 36 || (c) == 47 || (c) == 91 || (c) == 93 || (c) < 32 || (c) == 127)

#define INVALID_KEY "String can't contain \".\", \"#\", \"$\", \"/\", \"[\", or \"]\""

/* Whether `key` may name a rules child: not empty, none of `.#$/[]`, and no ASCII control character. */
static bool valid_key(_array const uint32_t *key, size_t len)
  _requires(key._length == len)
  _ensures(return == (len > 0 && _forall(size_t j, j < len ==> !FEMU_RTDB_RULES_KEY_REFUSED(key[j]))))
{
  if (len == 0U) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len == key._length)
    _invariant(_forall(size_t j, j < i ==> !FEMU_RTDB_RULES_KEY_REFUSED(key[j])))
    _decreases(len - i)
  {
    uint32_t c = key[i];
    if (c == '.' || c == '#' || c == '$' || c == '/' || c == '[' || c == ']' || is_ascii_control(c)) return false;
    i++;
  }
  return true;
}

/* A child being collected: what tells it apart in Java (`identity`: the key with its lone surrogates). */
typedef struct {
  uint8_t *identity;
  size_t identity_len;
  femu_rtdb_rules_child_t child;
} sibling_t;

/* The children of a level read so far. `slots` is an open-addressing set of indices into `items` (0 is empty). */
typedef struct {
  sibling_t *items;
  size_t count;
  size_t cap;
  uint32_t *slots;
  size_t slot_count;
  bool has_wildcard;
  size_t wildcard;
} siblings_t;

/* FNV-1a over `bytes` from the state `h`, as the machine computes it (wrapping multiplication), for the contract of
 * hash_bytes. */
_include_pulse(RtdbRulesFnv,
  module S = FStar.Seq
  let rec fnv (h: FStar.UInt64.t) (s: S.seq FStar.UInt8.t) (i: nat) : Tot FStar.UInt64.t (decreases (if i < S.length s then S.length s - i else 0)) =
    if i >= S.length s then h
    else fnv (Pulse.Lib.C.UInt64.mul_wrap (FStar.UInt64.logxor h (FStar.Int.Cast.uint8_to_uint64 (S.index s i))) 1099511628211uL) s (i + 1)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* FNV-1a of `bytes` with the offset basis xored with `seed`, its high half folded into the low half. */
static uint64_t hash_bytes(uint64_t seed, _array const uint8_t *bytes, size_t len)
  _requires(bytes._length == len)
  _ensures((_Bool)_inline_pulse($(return) == (let h = RtdbRulesFnv.fnv (FStar.UInt64.logxor 14695981039346656037uL $(seed)) (reveal val_bytes) 0 in FStar.UInt64.logxor h (FStar.UInt64.shift_right h 32ul))))
{
  uint64_t h = 0xCBF29CE484222325ULL ^ seed;
  for (size_t i = 0U; i < len; i++)
    _invariant(i <= len && bytes._length == len)
    _invariant((_Bool)_inline_pulse(RtdbRulesFnv.fnv $(h) (reveal val_bytes) (SizeT.v $(i)) == RtdbRulesFnv.fnv (FStar.UInt64.logxor 14695981039346656037uL $(seed)) (reveal val_bytes) 0))
  {
    h ^= bytes[i];
    h *= 0x100000001B3ULL;
  }
  h ^= h >> 32;
  return h;
}

/* Where the probe for an identity starts in the slots of `set`. */
#define SIBLING_SLOT(set, seed, identity, len) ((size_t)hash_bytes((seed), (identity), (len)) & ((set)->slot_count - 1U))

/* Whether a sibling with this identity was read already. */
static bool siblings_seen(const siblings_t *set, uint64_t seed, const uint8_t *identity, size_t len) {
  if (set->slot_count == 0U) return false;
  size_t mask = set->slot_count - 1U;
  size_t slot = (size_t)hash_bytes(seed, identity, len) & mask;
  while (set->slots[slot] != 0U) {
    const sibling_t *other = &set->items[set->slots[slot] - 1U];
    if (femu_rtdb_bytes_is(other->identity, other->identity_len, identity, len)) return true;
    slot = femu_rtdb_file_next_slot(slot, set->slot_count);
  }
  return false;
}

static bool siblings_insert(reader_t *r, siblings_t *set, const sibling_t *item) {
  if (!grow(r, (void **)&set->items, &set->cap, set->count, sizeof(*set->items))) return false;
  size_t wanted = femu_rtdb_file_slots(set->count, set->slot_count, SIZE_MAX / sizeof(*set->slots));
  if (wanted == 0U) {
    fail_oom(r);
    return false;
  }
  if (wanted != set->slot_count) {
    uint32_t *slots = (uint32_t *)femu_rtdb_rules_alloc(wanted * sizeof(*slots));
    if (slots == NULL) {
      fail_oom(r);
      return false;
    }
    memset(slots, 0, wanted * sizeof(*slots));
    free(set->slots);
    set->slots = slots;
    set->slot_count = wanted;
    for (size_t i = 0U; i < set->count; i++) {
      const sibling_t *placed = &set->items[i];
      (void)femu_rtdb_rules_slot_take(set->slots, set->slot_count,
                                      SIBLING_SLOT(set, r->seed, placed->identity, placed->identity_len), (uint32_t)(i + 1U));
    }
  }
  set->items[set->count] = *item;
  (void)femu_rtdb_rules_slot_take(set->slots, set->slot_count, SIBLING_SLOT(set, r->seed, item->identity, item->identity_len),
                                  (uint32_t)(set->count + 1U));
  set->count++;
  return true;
}

/* Adds the child `key` of the level, read up to `end_line`:`end_column` (its closing brace, where its key is
 * checked). */
static bool siblings_add(reader_t *r, siblings_t *set, const json_string_t *key, femu_rtdb_rules_level_t *level,
                         size_t end_line, size_t end_column) {
  bool wildcard = key->len > 0U && key->text[0] == '$';
  sibling_t item;
  memset(&item, 0, sizeof(item));
  /* (Room for the suffix of a key that holds a lone surrogate: a NUL and a number.) */
  item.child.key = encode_text(r, key->text, key->len, NULL, 0U, 24U, &item.child.key_len);
  if (item.child.key == NULL) return false;
  bool valid = wildcard ? valid_key(key->text + 1U, key->len - 1U) : valid_key(key->text, key->len);
  uint8_t action = femu_rtdb_file_sibling(valid, wildcard, set->has_wildcard, key->lone_count);
  if (action == FEMU_RTDB_FILE_SIBLING_INVALID) return fail_at(r, end_line, end_column, INVALID_KEY);
  if (action == FEMU_RTDB_FILE_SIBLING_DEFAULT) {
    const femu_rtdb_rules_child_t *other = &set->items[set->wildcard].child;
    size_t len = femu_rtdb_file_pair_cap(other->key_len, item.child.key_len, SIZE_MAX);
    uint8_t *names = len == 0U ? NULL : (uint8_t *)femu_rtdb_rules_alloc(len);
    if (names == NULL) {
      fail_oom(r);
      return false;
    }
    memcpy(names, other->key, other->key_len);
    memcpy(names + other->key_len, "' and '", 7U);
    memcpy(names + other->key_len + 7U, item.child.key, item.child.key_len);
    (void)fail_named(r, end_line, end_column, "Cannot have multiple default rules ('", names,
                     len - 1U, "').");
    free(names);
    return false;
  }
  item.identity = encode_text(r, key->text, key->len, key->lone, key->lone_count, 0U, &item.identity_len);
  if (item.identity == NULL) return false;
  if (siblings_seen(set, r->seed, item.identity, item.identity_len)) {
    return fail_named(r, end_line, end_column, "'", item.child.key, item.child.key_len, "' occurs multiple times.");
  }
  item.child.wildcard = wildcard;
  item.child.level = level;
  if (action == FEMU_RTDB_FILE_SIBLING_UNMATCHABLE) {
    /* A named child with a lone surrogate in its key matches no path (a path holds no surrogate on its own); it is
     * kept under a key no path can spell, so its rules are still read and checked, and two of them stay two. */
    item.child.unmatchable = true;
    int written = snprintf((char *)item.child.key + item.child.key_len + 1U, 23U, "%zu", set->count);
    size_t end = femu_rtdb_file_suffix_end(item.child.key_len, written, SIZE_MAX);
    if (end == 0U) {
      fail_oom(r);
      return false;
    }
    item.child.key_len = end;
  }
  if (wildcard) {
    set->has_wildcard = true;
    set->wildcard = set->count;
  }
  return siblings_insert(r, set, &item);
}

static int compare_children(const void *a, const void *b) {
  const femu_rtdb_rules_child_t *x = (const femu_rtdb_rules_child_t *)a;
  const femu_rtdb_rules_child_t *y = (const femu_rtdb_rules_child_t *)b;
  size_t shared = femu_rtdb_sorted_common(x->key_len, y->key_len);
  return femu_rtdb_sorted_then(shared == 0U ? 0 : memcmp(x->key, y->key, shared), x->key_len, y->key_len);
}

/* Moves the collected children into the level, in the order of their keys' bytes (the reference keeps them in a
 * `BTreeMap<String, _>`). */
static bool siblings_finish(reader_t *r, siblings_t *set, femu_rtdb_rules_level_t *level) {
  level->wildcard_index = SIZE_MAX;
  if (set->count == 0U) return true;
  size_t bytes = femu_rtdb_file_array_bytes(set->count, sizeof(femu_rtdb_rules_child_t), SIZE_MAX);
  femu_rtdb_rules_child_t *children = bytes == 0U ? NULL : (femu_rtdb_rules_child_t *)own_alloc(r->owner, bytes);
  if (children == NULL) {
    fail_oom(r);
    return false;
  }
  for (size_t i = 0U; i < set->count; i++) children[i] = set->items[i].child;
  qsort(children, set->count, sizeof(*children), compare_children);
  for (size_t i = 0U; i < set->count; i++) {
    if (children[i].wildcard) level->wildcard_index = i;
  }
  level->children = children;
  level->child_count = set->count;
  return true;
}

static femu_rtdb_rules_level_t *read_level(reader_t *r);

static bool read_level_body(reader_t *r, femu_rtdb_rules_level_t *level, siblings_t *set) {
  if (!at_char(r, '{')) return fail_here(r, has(r) ? "Expected '{'." : "Unexpected EOF.");
  BUMP(r);
  bool index_on = false;
  for (;;) {
    if (!skip_space(r)) return false;
    uint8_t item = femu_rtdb_file_next_item(r->chars, r->n, r->at, false);
    if (item == FEMU_RTDB_FILE_EOF) return fail_here(r, "Unexpected EOF.");
    if (item == FEMU_RTDB_FILE_CLOSE) {
      BUMP(r);
      return true;
    }
    if (item == FEMU_RTDB_FILE_SKIP) {
      BUMP(r);
      continue;
    }
    if (item != FEMU_RTDB_FILE_NAME) return fail_here(r, "Parse error.");
    size_t key_line = r->line, key_column = r->column;
    json_string_t key;
    bool ok = read_string(r, &key);
    if (ok && key.len == 0U) ok = fail_at(r, key_line, key_column, "Unexpected empty string.");
    size_t name_len = 0U;
    uint8_t *name = ok ? encode_text(r, key.text, key.len, NULL, 0U, 0U, &name_len) : NULL;
    ok = ok && name != NULL;
    uint8_t kind = ok ? femu_rtdb_file_key_kind(name, name_len) : FEMU_RTDB_FILE_CHILD;
    /* A repeated rule or index is refused where its key starts. */
    if (ok && femu_rtdb_file_duplicate(kind, level->read != NULL, level->write != NULL, level->validate != NULL, index_on)) {
      if (kind == FEMU_RTDB_FILE_INDEX) ok = fail_at(r, key_line, key_column, "Cannot have multiple '.indexOn' keys.");
      else ok = fail_named(r, key_line, key_column, "Cannot have multiple '", name, name_len, "' rules.");
    }
    if (kind == FEMU_RTDB_FILE_INDEX) index_on = true;
    ok = ok && read_colon(r);
    if (ok && kind == FEMU_RTDB_FILE_READ) {
      ok = (level->read = read_rule_value(r, FEMU_RTDB_RULES_KIND_READ)) != NULL;
    } else if (ok && kind == FEMU_RTDB_FILE_WRITE) {
      ok = (level->write = read_rule_value(r, FEMU_RTDB_RULES_KIND_WRITE)) != NULL;
    } else if (ok && kind == FEMU_RTDB_FILE_VALIDATE) {
      ok = (level->validate = read_rule_value(r, FEMU_RTDB_RULES_KIND_VALIDATE)) != NULL;
    } else if (ok && kind == FEMU_RTDB_FILE_INDEX) {
      ok = read_index_on(r, level);
    } else if (ok) {
      femu_rtdb_rules_level_t *child = read_level(r);
      /* The key is checked once its level is read, at its closing brace. */
      ok = child != NULL && siblings_add(r, set, &key, child, r->line, r->column - 1U);
    }
    string_free(&key);
    if (!ok) return false;
    /* A member is followed by a comma or the closing brace. */
    if (!skip_space(r)) return false;
    uint8_t separator = femu_rtdb_file_separator(r->chars, r->n, r->at);
    if (separator == FEMU_RTDB_FILE_EOF) return fail_here(r, "Unexpected EOF.");
    if (separator == FEMU_RTDB_FILE_BAD) return fail_here(r, "Expected ',' or '}'.");
  }
}

/* One level of the rules: an object. Past the depth bound the file is refused, so a deep file never exhausts the
 * stack (the text is the reference's, provisional there). */
static femu_rtdb_rules_level_t *read_level(reader_t *r) {
  femu_rtdb_rules_level_t *level = (femu_rtdb_rules_level_t *)own_zeroed(r->owner, sizeof(*level));
  if (level == NULL) {
    fail_oom(r);
    return NULL;
  }
  level->wildcard_index = SIZE_MAX;
  siblings_t set;
  memset(&set, 0, sizeof(set));
  size_t parent = r->depth;
  r->depth = femu_rtdb_file_enter(parent, FEMU_RTDB_RULES_MAX_LEVEL_DEPTH);
  bool ok = r->depth == 0U ? fail_here(r, "Parse error.") : read_level_body(r, level, &set);
  r->depth = parent;
  ok = ok && siblings_finish(r, &set, level);
  free(set.items);
  free(set.slots);
  return ok ? level : NULL;
}

/* `read` (rules_file.rs:55): the whole file into its tree, every expression parsed. */
static femu_rtdb_rules_level_t *read_file(reader_t *r) {
  if (!skip_space(r)) return NULL;
  if (!at_char(r, '{')) {
    if (check_literal(r)) fail_here(r, "Expected '{'.");
    return NULL;
  }
  BUMP(r);
  if (!skip_space(r)) return NULL;
  size_t key_line = r->line, key_column = r->column;
  bool is_rules = false;
  if (at_char(r, '"')) {
    json_string_t key;
    bool ok = read_string(r, &key);
    is_rules = ok && key.len != 0U && femu_rtdb_file_root_key(key.text, key.len);
    string_free(&key);
    if (!ok) return NULL;
  }
  if (!is_rules) {
    fail_at(r, key_line, key_column, "Expected 'rules' property.");
    return NULL;
  }
  if (!read_colon(r)) return NULL;
  femu_rtdb_rules_level_t *root = read_level(r);
  if (root == NULL || !skip_space(r)) return NULL;
  uint8_t separator = femu_rtdb_file_separator(r->chars, r->n, r->at);
  if (separator == FEMU_RTDB_FILE_EOF) {
    fail_here(r, "Unexpected EOF.");
    return NULL;
  }
  if (separator == FEMU_RTDB_FILE_SKIP) {
    BUMP(r);
    if (!skip_space(r)) return NULL;
    if (!at_char(r, '}')) {
      fail_here(r, "Expected '}'.");
      return NULL;
    }
  } else if (separator != FEMU_RTDB_FILE_CLOSE) {
    fail_here(r, "Expected '}'.");
    return NULL;
  }
  BUMP(r);
  if (!skip_space(r)) return NULL;
  if (has(r)) {
    fail_here(r, "Parse error.");
    return NULL;
  }
  return root;
}

/* --- Compile and diagnostics --- */

typedef struct {
  owner_t *owner;
  femu_rtdb_rules_name_t *wildcards; /* the `$names` in scope, outermost first */
  size_t wildcard_count;
  femu_rtdb_rules_error_t *first; /* the first check error in compile order */
  bool oom;
} compiler_t;

static void compile_rule(compiler_t *c, femu_rtdb_rules_rule_t *rule) {
  if (rule == NULL || c->oom) return;
  femu_rtdb_rules_expr_error_t error;
  if (femu_rtdb_rules_check(rule, c->wildcards, c->wildcard_count, &error) != FEMU_RTDB_OK) {
    c->oom = true;
    return;
  }
  if (error.message == NULL) return;
  femu_rtdb_rules_place_t place = locate(rule, &error);
  rule->check_error = new_error(c->owner, place.line, place.column, error.message, error.message_len);
  free(error.message);
  uint8_t result = femu_rtdb_file_check_result(c->first != NULL, rule->check_error != NULL);
  if (result == FEMU_RTDB_FILE_ERROR_OOM) c->oom = true;
  else if (result == FEMU_RTDB_FILE_ERROR_FIRST) c->first = rule->check_error;
}

/* Checks every rule below `level` in the reference's compile order: a level's read, write and validate, then its
 * children by key, a wildcard's name in scope below it (rules/mod.rs:585-604). */
static void compile_level(compiler_t *c, femu_rtdb_rules_level_t *level) {
  compile_rule(c, level->read);
  compile_rule(c, level->write);
  compile_rule(c, level->validate);
  for (size_t i = 0U; i < level->child_count && !c->oom; i++) {
    const femu_rtdb_rules_child_t *child = &level->children[i];
    size_t parent = c->wildcard_count;
    size_t next = femu_rtdb_file_scope(parent, FEMU_RTDB_RULES_MAX_LEVEL_DEPTH + 1U, child->wildcard);
    if (child->wildcard) {
      if (next == parent) {
        c->oom = true;
        return;
      }
      c->wildcards[parent].text = child->key;
      c->wildcards[parent].len = child->key_len;
      c->wildcard_count = next;
    }
    compile_level(c, child->level);
    c->wildcard_count = parent;
  }
}

typedef struct {
  femu_rtdb_rules_error_t **items;
  size_t count;
  size_t cap;
} error_list_t;

/* How much of a rules tree the diagnostics have covered, against their bounds. */
typedef struct {
  size_t checked;
  size_t visited;
  size_t found;
  bool oom;
} diagnostic_counts_t;

static bool list_push(error_list_t *list, femu_rtdb_rules_error_t *error, diagnostic_counts_t *counts) {
  if (list->count == list->cap) {
    size_t cap = femu_rtdb_rules_grow(list->cap, 8U, SIZE_MAX / sizeof(*list->items));
    femu_rtdb_rules_error_t **grown = cap == 0U ? NULL :
        (femu_rtdb_rules_error_t **)femu_rtdb_rules_realloc(list->items, cap * sizeof(*grown));
    if (grown == NULL) {
      counts->oom = true;
      return false;
    }
    list->items = grown;
    list->cap = cap;
  }
  list->items[list->count++] = error;
  return true;
}

static bool place_before(const femu_rtdb_rules_error_t *a, const femu_rtdb_rules_error_t *b)
  _ensures(return == (a->line < b->line || (a->line == b->line && a->column < b->column)))
{
  return a->line < b->line || (a->line == b->line && a->column < b->column);
}

/* Collects the errors of every expression below `level` into `errors`, in the official emulator's order: a level's
 * `.read`, `.write` and `.validate`, then its named children in the order the file gives them, then its wildcard
 * child. Answers whether a bound stopped it (rules/mod.rs:620-674). */
static bool collect_diagnostics(const femu_rtdb_rules_level_t *level, error_list_t *errors,
                                diagnostic_counts_t *counts) {
  if (counts->visited == FEMU_RTDB_RULES_DIAG_MAX_NODES) return true;
  counts->visited++;
  const femu_rtdb_rules_rule_t *rules[3] = {level->read, level->write, level->validate};
  for (size_t i = 0U; i < 3U; i++) {
    if (rules[i] == NULL) continue;
    if (femu_rtdb_file_diagnostic_stop(counts->checked, counts->found)) return true;
    counts->checked++;
    if (rules[i]->check_error != NULL) {
      if (!list_push(errors, rules[i]->check_error, counts)) return true;
      counts->found++;
    }
  }
  /* The tree keeps its children by key; a child's errors all lie within its own text, so any of them places it among
   * its siblings in the file. At most FEMU_RTDB_RULES_DIAG_MAX_ERRORS groups hold an error. */
  error_list_t named[FEMU_RTDB_RULES_DIAG_MAX_ERRORS + 1U];
  size_t named_count = 0U;
  error_list_t wildcard = {NULL, 0U, 0U};
  bool truncated = false;
  for (size_t i = 0U; i < level->child_count && !counts->oom; i++) {
    error_list_t found = {NULL, 0U, 0U};
    truncated = collect_diagnostics(level->children[i].level, &found, counts);
    uint8_t group = femu_rtdb_file_diag_group(level->children[i].wildcard, found.count, named_count);
    if (group == FEMU_RTDB_FILE_GROUP_WILDCARD) {
      free(wildcard.items);
      wildcard = found;
    } else if (group == FEMU_RTDB_FILE_GROUP_NAMED) {
      /* Kept sorted by the place of the first error, a later group after an equal earlier one. */
      size_t at = named_count++;
      while (at > 0U && place_before(found.items[0], named[at - 1U].items[0])) {
        named[at] = named[at - 1U];
        at--;
      }
      named[at] = found;
    } else {
      free(found.items);
    }
    if (truncated) break;
  }
  for (size_t g = 0U; g < named_count; g++) {
    for (size_t i = 0U; i < named[g].count && !counts->oom; i++) (void)list_push(errors, named[g].items[i], counts);
    free(named[g].items);
  }
  for (size_t i = 0U; i < wildcard.count && !counts->oom; i++) (void)list_push(errors, wildcard.items[i], counts);
  free(wildcard.items);
  return truncated || counts->oom;
}

/* --- The public surface --- */

typedef struct {
  const uint8_t *text;
  size_t len;
  femu_rtdb_rules_t *rules;
} load_job_t;

static void set_oom(femu_rtdb_rules_t *rules) {
  rules->status = FEMU_RTDB_ERR_OOM;
  rules->ok = false;
  rules->root = NULL;
  rules->error = NULL;
  rules->diagnostics = NULL;
  rules->diagnostic_count = 0U;
  rules->diagnostics_truncated = false;
}

static uint64_t sibling_seed(void) {
  /* Unpredictable enough that a file cannot be built to collide in the sibling sets: the address space layout and
   * the clock. The seed never changes what is accepted. */
  uint64_t seed = (uint64_t)(uintptr_t)&seed;
  uint64_t ticks = (uint64_t)clock();
  uint64_t seconds = (uint64_t)time(NULL);
  return femu_rtdb_file_seed(seed, ticks, seconds);
}

static void load_on_this_stack(load_job_t *job) {
  femu_rtdb_rules_t *rules = job->rules;
  owner_t *owner = (owner_t *)rules->owner;
  femu_rtdb_rules_regex_begin_load();
  if (job->len > FEMU_RTDB_RULES_MAX_BYTES) {
    rules->error = new_error(owner, 1U, 1U, FEMU_RTDB_RULES_TOO_LARGE_TEXT, strlen(FEMU_RTDB_RULES_TOO_LARGE_TEXT));
    if (rules->error == NULL) set_oom(rules);
    return;
  }
  size_t slots = femu_rtdb_rules_terminated(job->len, 0U, SIZE_MAX / sizeof(uint32_t));
  uint32_t *chars = slots == 0U ? NULL : (uint32_t *)femu_rtdb_rules_alloc(slots * sizeof(*chars));
  if (chars == NULL) {
    set_oom(rules);
    return;
  }
  size_t n = 0U;
  for (size_t at = 0U; at < job->len;) chars[n++] = decode_lossy(job->text, job->len, &at);
  reader_t reader;
  memset(&reader, 0, sizeof(reader));
  reader.chars = chars;
  reader.n = n;
  reader.line = 1U;
  reader.column = 1U;
  reader.owner = owner;
  reader.seed = sibling_seed();
  femu_rtdb_rules_level_t *root = read_file(&reader);
  free(chars);
  uint8_t result = femu_rtdb_file_read_result(reader.oom, root != NULL, reader.error != NULL);
  if (result == FEMU_RTDB_FILE_OOM) {
    set_oom(rules);
    return;
  }
  if (result == FEMU_RTDB_FILE_REJECT) {
    rules->error = reader.error;
    return;
  }
  rules->root = root;
  compiler_t compiler;
  memset(&compiler, 0, sizeof(compiler));
  compiler.owner = owner;
  compiler.wildcards = (femu_rtdb_rules_name_t *)femu_rtdb_rules_alloc((FEMU_RTDB_RULES_MAX_LEVEL_DEPTH + 1U) *
                                                                        sizeof(*compiler.wildcards));
  if (compiler.wildcards == NULL) {
    set_oom(rules);
    return;
  }
  compile_level(&compiler, root);
  free(compiler.wildcards);
  if (compiler.oom) {
    set_oom(rules);
    return;
  }
  if (compiler.first == NULL) {
    rules->ok = true;
    return;
  }
  rules->error = compiler.first;
  error_list_t errors = {NULL, 0U, 0U};
  diagnostic_counts_t counts = {0U, 0U, 0U, false};
  bool truncated = collect_diagnostics(root, &errors, &counts);
  if (counts.oom) {
    free(errors.items);
    set_oom(rules);
    return;
  }
  if (errors.items != NULL && own(owner, errors.items) == NULL) {
    set_oom(rules);
    return;
  }
  rules->diagnostics = errors.items;
  rules->diagnostic_count = errors.count;
  rules->diagnostics_truncated = truncated;
}

static void *load_thread(void *arg) {
  load_on_this_stack((load_job_t *)arg);
  return NULL;
}

femu_rtdb_rules_t *femu_rtdb_rules_load(const uint8_t *text, size_t len) {
  femu_rtdb_rules_t *rules = (femu_rtdb_rules_t *)femu_rtdb_rules_alloc(sizeof(*rules));
  owner_t *owner = (owner_t *)femu_rtdb_rules_alloc(sizeof(*owner));
  if (!femu_rtdb_file_load_ready(rules != NULL, owner != NULL)) {
    free(rules);
    free(owner);
    return NULL;
  }
  memset(rules, 0, sizeof(*rules));
  memset(owner, 0, sizeof(*owner));
  rules->owner = owner;
  load_job_t job = {text, len, rules};
  pthread_attr_t attr;
  pthread_t thread;
  bool started = false;
  if (pthread_attr_init(&attr) == 0) {
    if (pthread_attr_setstacksize(&attr, RULES_STACK_BYTES) == 0 &&
        pthread_create(&thread, &attr, load_thread, &job) == 0) {
      started = pthread_join(thread, NULL) == 0;
    }
    pthread_attr_destroy(&attr);
  }
  /* A file that could not be read on its own stack is refused, never read on the caller's. */
  if (!started) set_oom(rules);
  return rules;
}

void femu_rtdb_rules_free(femu_rtdb_rules_t *rules) {
  if (rules == NULL) return;
  owner_t *owner = (owner_t *)rules->owner;
  for (size_t i = 0U; i < owner->count; i++) free(owner->blocks[i]);
  free(owner->blocks);
  free(owner);
  free(rules);
}

static size_t detail_put(char *out, size_t at, const femu_rtdb_rules_error_t *error) {
  char place[32];
  int place_len = snprintf(place, sizeof(place), "%u:%u: ", (unsigned)error->line, (unsigned)error->column);
  size_t end = femu_rtdb_file_detail_end(at, place_len, error->message_len, SIZE_MAX);
  if (end == 0U) return 0U;
  if (out != NULL) {
    memcpy(out + at, place, (size_t)place_len);
    memcpy(out + at + (size_t)place_len, error->message, error->message_len);
    out[end - 1U] = '\n';
  }
  return end;
}

bool femu_rtdb_rules_error_detail(const femu_rtdb_rules_t *rules, char **out, size_t *out_len) {
  static const char kTruncated[] = "Additional diagnostics were truncated.\n";
  *out = NULL;
  *out_len = 0U;
  if (rules == NULL) return false;
  uint8_t mode = femu_rtdb_file_detail_mode(rules->status == FEMU_RTDB_OK, rules->ok, rules->error != NULL, rules->diagnostic_count);
  if (mode == FEMU_RTDB_FILE_DETAIL_NONE) return false;
  char *text = NULL;
  size_t len = 0U;
  /* Sized first, then written. */
  for (int pass = 0; pass < 2; pass++) {
    size_t at = 0U;
    size_t count = mode == FEMU_RTDB_FILE_DETAIL_FIRST ? 1U : rules->diagnostic_count;
    for (size_t i = 0U; i < count; i++) {
      const femu_rtdb_rules_error_t *error = mode == FEMU_RTDB_FILE_DETAIL_FIRST ? rules->error : rules->diagnostics[i];
      at = detail_put(text, at, error);
      if (at == 0U) {
        free(text);
        return false;
      }
    }
    size_t extra = rules->diagnostics_truncated ? sizeof(kTruncated) - 1U : 0U;
    size_t cap = femu_rtdb_rules_terminated(at, extra, SIZE_MAX);
    if (cap == 0U) {
      free(text);
      return false;
    }
    if (text != NULL && extra != 0U) memcpy(text + at, kTruncated, extra);
    if (pass == 0) {
      len = cap - 1U;
      text = (char *)femu_rtdb_rules_alloc(cap);
      if (text == NULL) return false;
    }
  }
  text[len] = '\0';
  *out = text;
  *out_len = len;
  return true;
}

const femu_rtdb_rules_level_t *femu_rtdb_rules_descend(const femu_rtdb_rules_level_t *level, const uint8_t *key,
                                                       size_t key_len, const femu_rtdb_rules_child_t **out_wildcard) {
  if (out_wildcard != NULL) *out_wildcard = NULL;
  if (level == NULL) return NULL;
  size_t lo = 0U, hi = level->child_count;
  femu_rtdb_rules_child_t wanted;
  memset(&wanted, 0, sizeof(wanted));
  wanted.key = (uint8_t *)(uintptr_t)key;
  wanted.key_len = key_len;
  while (lo < hi) {
    size_t mid = femu_rtdb_bisect_mid(lo, hi);
    const femu_rtdb_rules_child_t *candidate = &level->children[mid];
    int order = compare_children(candidate, &wanted);
    uint8_t action = femu_rtdb_file_search(order, candidate->wildcard, candidate->unmatchable);
    if (action == FEMU_RTDB_FILE_SEARCH_RIGHT) lo = femu_rtdb_bisect_lo(lo, hi, order);
    else if (action == FEMU_RTDB_FILE_SEARCH_LEFT) hi = femu_rtdb_bisect_hi(lo, hi, order);
    else if (action == FEMU_RTDB_FILE_SEARCH_HIT) return candidate->level;
    else break;
  }
  if (level->wildcard_index == SIZE_MAX) return NULL;
  if (out_wildcard != NULL) *out_wildcard = &level->children[level->wildcard_index];
  return level->children[level->wildcard_index].level;
}
