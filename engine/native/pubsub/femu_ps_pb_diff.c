#define _POSIX_C_SOURCE 200809L
/* The protobuf commands of the Pub/Sub differential oracle (femu_ps_diff.h):
 *
 *   PBGEN <type> <seed> <exact>   builds a random message of <type> with the builder API and encodes it -> OK <hex>.
 *                                 <exact> = 1 keeps every map at one entry at most, so prost must produce the very
 *                                 same bytes (with more entries prost's HashMap order is random).
 *   PBDEC <type> <hex>            decodes and re-encodes -> OK <hex> | ERR <hex of prost's DecodeError text> | RES
 */
#include "femu_ps_diff.h"
#include "femu_ps_diff_rules.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "femu_arena.h"
#include "femu_ps_error.h"
#include "generated/femu_ps_pb_schema.h"

#define PB_DIFF_ARENA_BOUND ((size_t)256U * 1024U * 1024U)

static uint64_t rng_next(uint64_t *state) {
  *state += 0x9E3779B97F4A7C15ULL;
  uint64_t z = *state;
  z = (z ^ (z >> 30U)) * 0xBF58476D1CE4E5B9ULL;
  z = (z ^ (z >> 27U)) * 0x94D049BB133111EBULL;
  return z ^ (z >> 31U);
}

static uint32_t rng_below(uint64_t *state, uint32_t n) {
  return femu_ps_diff_below(rng_next(state), n);
}

static const char kLong[] =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

typedef struct {
  const char *ptr;
  size_t len;
} text_t;

/* Valid UTF-8, including NUL, controls and non-ASCII. */
static const text_t kTexts[] = {
    {"", 0U},
    {"a", 1U},
    {"projects/p/topics/t", 19U},
    {"labels", 6U},
    {"x-goog-version", 14U},
    {"\0", 1U},
    {"a\0b", 3U},
    {"\x01\x7f\t\n", 4U},
    {"\xc3\xa9", 2U},
    {"\xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e", 9U},
    {"\xf0\x9f\x94\xa5", 4U},
    {"\xef\xbf\xbf", 3U},
    {kLong, 127U},
    {kLong, 128U},
    {kLong, 224U},
};
/* Bytes fields also take ill-formed UTF-8. */
static const text_t kBlobs[] = {{"\xff\xfe", 2U}, {"\xc0\x80", 2U}, {"\xed\xa0\x80", 3U}, {"\x80", 1U}};

static femu_slice_t gen_text(uint64_t *rng, bool bytes) {
  if (bytes && rng_below(rng, 3U) == 0U) {
    const text_t *t = &kBlobs[rng_below(rng, (uint32_t)(sizeof(kBlobs) / sizeof(kBlobs[0])))];
    return femu_slice_from_bytes((const uint8_t *)t->ptr, t->len);
  }
  const text_t *t = &kTexts[rng_below(rng, (uint32_t)(sizeof(kTexts) / sizeof(kTexts[0])))];
  return femu_slice_from_bytes((const uint8_t *)t->ptr, t->len);
}

static int64_t gen_number(uint64_t *rng, uint8_t kind) {
  static const int64_t kInt32[] = {0, 1, -1, 2147483647LL, -2147483648LL, 10, 600, 127, 128, 16384};
  static const int64_t kInt64[] = {0, 1, -1, INT64_MAX, INT64_MIN, 604800, 4294967296LL, 127, 128};
  static const uint64_t kDouble[] = {0ULL, 0x8000000000000000ULL, 0x3FF0000000000000ULL, 0x7FF8000000000000ULL,
                                     0xFFF0000000000000ULL, 0x0000000000000001ULL};
  switch (kind) {
    case FEMU_PS_PB_KIND_BOOL:
      return (int64_t)femu_ps_diff_below(rng_next(rng), 2U);
    case FEMU_PS_PB_KIND_INT64:
      return femu_ps_diff_below(rng_next(rng), 4U) == 0U ? (int64_t)rng_next(rng) : kInt64[femu_ps_diff_below(rng_next(rng), 9U)];
    case FEMU_PS_PB_KIND_DOUBLE:
      return (int64_t)(femu_ps_diff_below(rng_next(rng), 4U) == 0U ? rng_next(rng) : kDouble[femu_ps_diff_below(rng_next(rng), 6U)]);
    case FEMU_PS_PB_KIND_ENUM:
      return femu_ps_diff_below(rng_next(rng), 4U) == 0U ? kInt32[femu_ps_diff_below(rng_next(rng), 10U)] : (int64_t)femu_ps_diff_below(rng_next(rng), 4U);
    default:
      return femu_ps_diff_below(rng_next(rng), 4U) == 0U ? (int64_t)(int32_t)(uint32_t)rng_next(rng) : kInt32[femu_ps_diff_below(rng_next(rng), 10U)];
  }
}

static bool kind_is_text(uint8_t kind) {
  return kind == FEMU_PS_PB_KIND_STRING || kind == FEMU_PS_PB_KIND_BYTES;
}

static bool gen_fill(femu_arena_t *arena, femu_ps_pb_msg_t *msg, uint64_t *rng, uint32_t depth, bool exact);

static bool gen_field(femu_arena_t *arena, femu_ps_pb_msg_t *msg, uint32_t index, uint64_t *rng, uint32_t depth,
                      bool exact) {
  const femu_ps_pb_field_t *field = &msg->desc->fields[index];
  bool is_message = field->kind == FEMU_PS_PB_KIND_MESSAGE;
  _Static_assert(FEMU_PS_PB_CARD_MAP == 3 && FEMU_PS_PB_CARD_REPEATED == 2, "femu_ps_diff_gen_plan's cardinalities");
  uint32_t plan = femu_ps_diff_gen_plan(is_message, depth, (uint32_t)field->card);
  if (plan == 0U) return true;
  if (plan == 1U) {
    uint32_t n = exact ? rng_below(rng, 2U) : rng_below(rng, 5U);
    for (uint32_t k = 0U; k < n; k++) {
      femu_slice_t key = gen_text(rng, false);
      if (is_message) {
        femu_ps_pb_msg_t *value = femu_ps_pb_map_put_sub(arena, msg, index, key);
        if (value == NULL || !gen_fill(arena, value, rng, depth - 1U, exact)) return false;
      } else if (!femu_ps_pb_map_put_str(arena, msg, index, key, gen_text(rng, false))) {
        return false;
      }
    }
    return true;
  }
  if (plan == 2U) {
    uint32_t n = rng_below(rng, 4U);
    for (uint32_t k = 0U; k < n; k++) {
      if (is_message) {
        femu_ps_pb_msg_t *item = femu_ps_pb_add_sub(arena, msg, index);
        if (item == NULL || !gen_fill(arena, item, rng, depth - 1U, exact)) return false;
      } else if (kind_is_text(field->kind)) {
        if (!femu_ps_pb_add_str(arena, msg, index, gen_text(rng, field->kind == FEMU_PS_PB_KIND_BYTES))) return false;
      } else if (!femu_ps_pb_add_i64(arena, msg, index, gen_number(rng, field->kind))) {
        return false;
      }
    }
    return true;
  }
  if (plan == 3U) {
    femu_ps_pb_msg_t *sub = femu_ps_pb_mut_sub(arena, msg, index);
    return sub != NULL && gen_fill(arena, sub, rng, depth - 1U, exact);
  }
  if (kind_is_text(field->kind)) {
    return femu_ps_pb_set_str(msg, index, gen_text(rng, field->kind == FEMU_PS_PB_KIND_BYTES));
  }
  return femu_ps_pb_set_i64(msg, index, gen_number(rng, field->kind));
}

static bool gen_fill(femu_arena_t *arena, femu_ps_pb_msg_t *msg, uint64_t *rng, uint32_t depth, bool exact) {
  uint32_t density = 1U + rng_below(rng, 3U);
  for (uint32_t i = 0U; i < msg->desc->field_count; i++) {
    if (rng_below(rng, 4U) >= density) continue;
    if (!gen_field(arena, msg, i, rng, depth, exact)) return false;
  }
  return true;
}

static void put_hex(FILE *out, const void *data, size_t len) {
  static const char kDigits[] = "0123456789abcdef";
  const uint8_t *p = data;
  for (size_t i = 0U; i < len; i++) {
    fputc(kDigits[p[i] >> 4U], out);
    fputc(kDigits[p[i] & 15U], out);
  }
}

static bool answer_encoded(FILE *out, femu_ps_pb_msg_t *msg) {
  femu_ps_buf_t b;
  femu_ps_buf_init(&b);
  bool ok = femu_ps_pb_encode(msg, &b) && femu_ps_pb_encoded_len(msg) == (uint64_t)b.len;
  if (ok) {
    fputs("OK\t", out);
    put_hex(out, b.ptr, b.len);
    fputc('\n', out);
  } else {
    fputs("BADLEN\n", out);
  }
  femu_ps_buf_free(&b);
  return true;
}

bool femu_ps_pb_diff_handle(FILE *out, char **f, size_t nf) {
  bool gen = femu_ps_diff_route(femu_ps_text_equals(FEMU_PS_DIFF_WORD(f[0], "PBGEN")), nf, 4U);
  bool dec = femu_ps_diff_route(femu_ps_text_equals(FEMU_PS_DIFF_WORD(f[0], "PBDEC")), nf, 3U);
  if (!gen && !dec) return false;
  const femu_ps_pb_desc_t *desc = femu_ps_pb_desc_by_name(femu_slice_from_bytes((const uint8_t *)f[1], strlen(f[1])));
  if (desc == NULL) return false;
  femu_arena_t arena;
  if (!femu_arena_init_bounded(&arena, 4096U, PB_DIFF_ARENA_BOUND)) return false;
  bool understood = true;
  if (gen) {
    uint64_t rng = strtoull(f[2], NULL, 10);
    femu_ps_pb_msg_t *msg = femu_ps_pb_new(&arena, desc);
    understood = msg != NULL && gen_fill(&arena, msg, &rng, 5U, f[3][0] == '1') && answer_encoded(out, msg);
  } else {
    size_t n = strlen(f[2]);
    uint8_t *bytes = malloc(n / 2U + 1U);
    understood = bytes != NULL && femu_ps_diff_unhex((const uint8_t *)f[2], n, false, bytes);
    if (understood) {
      femu_ps_pb_error_t err;
      femu_ps_pb_msg_t *msg = femu_ps_pb_decode(&arena, desc, bytes, n / 2U, &err);
      if (msg != NULL) {
        answer_encoded(out, msg);
      } else if (err.status == FEMU_PS_PB_ERR_RESOURCE) {
        fputs("RES\n", out);
      } else {
        femu_ps_buf_t b;
        femu_ps_buf_init(&b);
        femu_ps_pb_error_format(&err, &b);
        fputs("ERR\t", out);
        put_hex(out, b.ptr, b.len);
        fputc('\n', out);
        femu_ps_buf_free(&b);
      }
    }
    free(bytes);
  }
  femu_arena_destroy(&arena);
  return understood;
}
