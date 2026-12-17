/* Request bodies of the Realtime Database REST surface: the bytes as the official emulator decodes them
 * (fireemu-adapter-database/src/body_text.rs) and the value a write takes from them (rest.rs `parse_body`, `body`,
 * `push_fits`).
 *
 * The official emulator decodes a body with Java's UTF-8 decoder, replacing each malformed sequence with one U+FFFD,
 * before it reads the JSON (measured against firebase-database-emulator v4.11.2): a sequence inside a string is
 * stored as U+FFFD, one anywhere else breaks the JSON, and every limit is measured on the decoded text. */

#include <stdio.h>
#include <string.h>

#include "femu_rtdb_json.h"
#include "femu_rtdb_key.h"
#include "femu_slice.h"

static bool is_continuation(uint8_t b)
  _ensures(return == (b >= 128 && b <= 191))
{
  return b >= 0x80U && b <= 0xBFU;
}

size_t femu_rtdb_body_malformed_len(_array const uint8_t *bytes, size_t len) {
  if (len == 0U || femu_utf8_step(bytes, len, 0U) > 0U) {
    return 0U;
  }
  uint8_t lead = bytes[0];
  if (lead < 0xC2U || lead > 0xF4U) {
    return 1U;
  }
  if (len < 2U) {
    /* Cut by the end. */
    return 1U;
  }
  uint8_t second = bytes[1];
  if (lead == 0xEDU && second >= 0xA0U && second <= 0xBFU) {
    /* A surrogate code point in three bytes is one sequence for Java. */
    if (len >= 3U && is_continuation(bytes[2])) return 3U;
    return 2U;
  }
  /* The second byte the lead accepts. */
  uint8_t low = lead == 0xE0U ? 0xA0U : (lead == 0xF0U ? 0x90U : 0x80U);
  uint8_t high = lead == 0xEDU ? 0x9FU : (lead == 0xF4U ? 0x8FU : 0xBFU);
  if (second < low || second > high) {
    return 1U;
  }
  /* The sequence is not well formed, so a two-byte one never gets here, and a later byte is missing or wrong. */
  if (len < 3U || !is_continuation(bytes[2])) {
    return 2U;
  }
  return 3U;
}

bool femu_rtdb_body_decode(const uint8_t *bytes, size_t len, femu_arena_t *arena, const uint8_t **text,
                           size_t *text_len, bool *utf8) {
  size_t decoded = 0U;
  size_t malformed = 0U;
  for (size_t at = 0U; at < len;) {
    size_t skip = femu_rtdb_body_malformed_len(bytes + at, len - at);
    if (skip == 0U) {
      skip = femu_utf8_step(bytes, len, at);
      decoded += skip;
    } else {
      decoded += 3U;
      malformed++;
    }
    at += skip;
  }
  *utf8 = malformed == 0U;
  *text = bytes;
  *text_len = len;
  if (malformed == 0U) {
    return true;
  }
  uint8_t *out = (uint8_t *)femu_arena_alloc_aligned(arena, decoded + 1U, 1U);
  if (out == NULL) {
    return false;
  }
  size_t n = 0U;
  for (size_t at = 0U; at < len;) {
    size_t skip = femu_rtdb_body_malformed_len(bytes + at, len - at);
    if (skip == 0U) {
      skip = femu_utf8_step(bytes, len, at);
      memcpy(out + n, bytes + at, skip);
      n += skip;
    } else {
      /* U+FFFD */
      out[n++] = 0xEFU;
      out[n++] = 0xBFU;
      out[n++] = 0xBDU;
    }
    at += skip;
  }
  *text = out;
  *text_len = n;
  return true;
}

static bool body_key_is(const uint8_t *key, size_t key_len, const char *name) {
  return key_len == strlen(name) && memcmp(key, name, key_len) == 0;
}

/* `first_refused_key`: the first key that is not `.priority`, `.value` or `.sv` and is not a valid key. */
femu_rtdb_json_diag_t femu_rtdb_json_key_diag(const femu_rtdb_json_key_at_t *keys, size_t count) {
  for (size_t i = 0U; i < count; i++) {
    const femu_rtdb_json_key_at_t *at = &keys[i];
    bool special = body_key_is(at->key, at->key_len, FEMU_RTDB_PRIORITY_KEY) ||
                   body_key_is(at->key, at->key_len, FEMU_RTDB_VALUE_KEY) ||
                   body_key_is(at->key, at->key_len, FEMU_RTDB_SERVER_VALUE_KEY);
    if (!special && femu_rtdb_validate_key(at->key, at->key_len) != FEMU_RTDB_OK) {
      return (femu_rtdb_json_diag_t){FEMU_RTDB_DIAG_KEY, at->line, at->column};
    }
  }
  return (femu_rtdb_json_diag_t){FEMU_RTDB_DIAG_NONE, 0U, 0U};
}

const char *femu_rtdb_json_render_diag(femu_rtdb_json_diag_t diag, char *text) {
  switch (diag.kind) {
    case FEMU_RTDB_DIAG_SYNTAX:
      return "Invalid data; couldn't parse JSON object, array, or value.";
    case FEMU_RTDB_DIAG_PATCH:
      return "Invalid data; couldn't parse JSON object. Are you sending a JSON object with valid key names?";
    case FEMU_RTDB_DIAG_KEY:
      (void)snprintf(text, FEMU_RTDB_JSON_DIAG_BYTES,
                     "Invalid data; couldn't parse key beginning at %zu:%zu. Key value can't be empty or contain $ # [ ] / or .",
                     diag.line, diag.column);
      return text;
    default:
      return "";
  }
}

femu_rtdb_body_err_t femu_rtdb_body_read(const uint8_t *bytes, size_t len, femu_rtdb_body_method_t method,
                                         bool strict, femu_arena_t *arena, femu_rtdb_body_t *out) {
  const uint8_t *text = NULL;
  size_t text_len = 0U;
  memset(out, 0, sizeof(*out));
  if (len == 0U) {
    return FEMU_RTDB_BODY_EMPTY;
  }
  if (!femu_rtdb_body_decode(bytes, len, arena, &text, &text_len, &out->utf8)) {
    return FEMU_RTDB_BODY_OOM;
  }
  if (strict && !out->utf8) {
    return FEMU_RTDB_BODY_NOT_UTF8;
  }
  /* Keys are recorded for the order of a PATCH's members and the position of a refused key. */
  femu_rtdb_json_read_opts_t opts = {FEMU_RTDB_JSON_LONE_REPLACE, (uint32_t)'?', FEMU_RTDB_JSON_MEMBERS_LAST, 0U,
                                     true, false};
  femu_rtdb_json_read_t read;
  femu_rtdb_json_read_err_t err = femu_rtdb_json_read(text, text_len, &opts, arena, &read);
  if (err == FEMU_RTDB_JSON_READ_OOM) {
    return FEMU_RTDB_BODY_OOM;
  }
  if (err != FEMU_RTDB_JSON_READ_OK) {
    return FEMU_RTDB_BODY_OK;
  }
  out->replaced_lone_surrogate = read.replaced;
  femu_rtdb_json_diag_t refused = femu_rtdb_json_key_diag(read.keys, read.key_count);
  out->has_refused_key = refused.kind == FEMU_RTDB_DIAG_KEY;
  out->refused_line = refused.line;
  out->refused_column = refused.column;
  femu_rtdb_json_key_at_t *order =
    (femu_rtdb_json_key_at_t *)femu_arena_calloc(arena, read.key_count + 1U, sizeof(*order));
  if (order == NULL) {
    return FEMU_RTDB_BODY_OOM;
  }
  for (size_t i = 0U; i < read.key_count; i++) {
    if (read.keys[i].depth == 0U) {
      order[out->order_count++] = read.keys[i];
    }
  }
  out->order = order;
  if (strict && read.replaced) {
    /* Production has not answered a value holding a lone surrogate escape: the strict profile refuses it. */
    return FEMU_RTDB_BODY_OK;
  }
  out->json = read.json;
  /* Both profiles use official member order, including rejection of a lone null .value. */
  if (!read.irregular) {
    return FEMU_RTDB_BODY_OK;
  }
  femu_rtdb_json_read_t official;
  opts.record_keys = false;
  if (method == FEMU_RTDB_BODY_POST) {
    /* The union of repeated members is computed only where it is measured. */
    opts.members = FEMU_RTDB_JSON_MEMBERS_UNION;
    if (femu_rtdb_json_read(text, text_len, &opts, arena, &official) != FEMU_RTDB_JSON_READ_OK) {
      return FEMU_RTDB_BODY_OOM;
    }
    out->measured = official.json;
  }
  opts.members = FEMU_RTDB_JSON_MEMBERS_OFFICIAL;
  opts.official_from_depth = method == FEMU_RTDB_BODY_PATCH ? 1U : 0U;
  err = femu_rtdb_json_read(text, text_len, &opts, arena, &official);
  if (err == FEMU_RTDB_JSON_READ_OOM) {
    return FEMU_RTDB_BODY_OOM;
  }
  out->json = official.json;
  return FEMU_RTDB_BODY_OK;
}

_include_pulse(RtdbBodyDigits,
  let rec digits (v: nat) : Tot pos (decreases v) = if v < 10 then 1 else 1 + digits (v / 10)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* How many decimal digits `value` is written with. */
static size_t decimal_digits(size_t value)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) = RtdbBodyDigits.digits (SizeT.v $(value))))
{
  size_t digits = 1U;
  size_t rest = value;
  while (rest >= 10U)
    _invariant(digits >= 1 && (_specint)digits + rest <= (_specint)value + 1)
    _invariant((_Bool)_inline_pulse(RtdbBodyDigits.digits (SizeT.v $(value)) = SizeT.v $(digits) - 1 + RtdbBodyDigits.digits (SizeT.v $(rest))))
    _decreases(rest)
  {
    rest = rest / 10U;
    digits = digits + 1U;
  }
  return digits;
}

bool femu_rtdb_body_extra_key_bytes(const femu_rtdb_json_t *json, size_t *out) {
  size_t deepest = 0U;
  size_t longest = 0U;
  bool writes = false;
  *out = 0U;
  if (json->kind == FEMU_RTDB_JSON_NULL) {
    return false;
  }
  if (json->kind == FEMU_RTDB_JSON_ARRAY) {
    for (size_t i = 0U; i < json->count; i++) {
      size_t below = 0U;
      if (femu_rtdb_body_extra_key_bytes(json->items[i], &below)) {
        writes = true;
        deepest = below > deepest ? below : deepest;
      }
    }
    *out = writes ? decimal_digits(json->count) + deepest : 0U;
    return writes;
  }
  if (json->kind != FEMU_RTDB_JSON_OBJECT || femu_rtdb_json_member(json, FEMU_RTDB_SERVER_VALUE_KEY) != NULL ||
      femu_rtdb_json_member(json, FEMU_RTDB_VALUE_KEY) != NULL) {
    return true;
  }
  for (size_t i = 0U; i < json->count; i++) {
    const femu_rtdb_member_t *member = &json->members[i];
    size_t below = 0U;
    if (body_key_is(member->key, member->key_len, FEMU_RTDB_PRIORITY_KEY)) {
      /* `.priority` counts as a key when present, even null. */
      longest = sizeof(FEMU_RTDB_PRIORITY_KEY) - 1U > longest ? sizeof(FEMU_RTDB_PRIORITY_KEY) - 1U : longest;
    } else if (femu_rtdb_body_extra_key_bytes(member->value, &below)) {
      /* The two maxima are taken separately, even when they come from different children. */
      writes = true;
      deepest = below > deepest ? below : deepest;
      longest = member->key_len > longest ? member->key_len : longest;
    }
  }
  *out = writes ? longest + deepest : 0U;
  return writes;
}

bool femu_rtdb_body_push_fits(const femu_rtdb_json_t *value, const femu_rtdb_path_t *parent, size_t child_key_len,
                              const femu_rtdb_limits_t *limits) {
  size_t depth = femu_rtdb_path_depth(parent);
  size_t separators = depth > 0U ? depth - 1U : 0U;
  size_t key_bytes = femu_rtdb_path_byte_len(parent) - separators + child_key_len;
  size_t child_bytes = femu_rtdb_path_byte_len(parent) + (depth > 0U ? 1U : 0U) + child_key_len;
  size_t extra = 0U;
  (void)femu_rtdb_body_extra_key_bytes(value, &extra);
  if (key_bytes + extra > limits->max_path_bytes) {
    return false;
  }
  return value->kind == FEMU_RTDB_JSON_NULL ||
         femu_rtdb_json_within_path_limit(value, depth + 1U, child_bytes, limits);
}
