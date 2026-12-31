/* PS-2: the `google.pubsub.v1` wire codec and the resource-side conversions (native/pubsub/femu_ps_pb_wire.c,
   femu_ps_pb_resource.c; reference: prost 0.13 over crates/fireemu-proto-pubsub, and
   crates/fireemu-adapter-pubsub/src/convert.rs). test/test_main.c includes this file; each suite here is listed in
   FEMU_TEST_SUITES_PS_2 and in test/suites/121-ps-2.suite. The byte vectors are what prost writes and the error
   texts are prost's `DecodeError` display; the differential oracle (tools/diff-oracle/src/pubsub_pb.rs) checks both
   against the reference for every message type. */

#include "femu_ps_pb_resource.h"
#include "femu_ps_pb_wire.h"
#include "generated/femu_ps_pb_schema.h"

#define FEMU_TEST_SUITES_PS_2(X)          \
  X(test_ps_2_kernels)                    \
  X(test_ps_2_wire_pict)                  \
  X(test_ps_2_decode_errors)              \
  X(test_ps_2_decode_strings)             \
  X(test_ps_2_merge_semantics)            \
  X(test_ps_2_recursion_budget)           \
  X(test_ps_2_memory_bound)               \
  X(test_ps_2_encode_vectors)             \
  X(test_ps_2_accessors)                  \
  X(test_ps_2_schema_tables)              \
  X(test_ps_2_subscription_options)       \
  X(test_ps_2_topic_options)              \
  X(test_ps_2_update_masks)               \
  X(test_ps_2_time)                       \
  X(test_ps_2_wire_error_message)         \
  X(test_ps_2_builders)                   \
  X(test_ps_2_synthetic_schema)           \
  X(test_ps_2_map_order)                  \
  X(test_ps_2_index_bounds)

/* --- Shared helpers --- */

#define PS2_BYTES(...) ((const uint8_t[]){__VA_ARGS__}), sizeof((const uint8_t[]){__VA_ARGS__})

static femu_arena_t ps2_arena;

static void ps2_begin(void) {
  CHECK(femu_arena_init_bounded(&ps2_arena, 4096U, (size_t)64U * 1024U * 1024U));
}

static void ps2_end(void) {
  femu_arena_destroy(&ps2_arena);
}

static femu_slice_t ps2_s(const char *s) {
  return femu_slice_from_bytes((const uint8_t *)s, strlen(s));
}

static bool ps2_slice_is(femu_slice_t s, const char *expected) {
  return s.len == strlen(expected) && memcmp(s.ptr, expected, s.len) == 0;
}

static femu_ps_pb_msg_t *ps2_decode(const femu_ps_pb_desc_t *desc, const uint8_t *bytes, size_t n) {
  femu_ps_pb_error_t err;
  femu_ps_pb_msg_t *msg = femu_ps_pb_decode(&ps2_arena, desc, bytes, n, &err);
  if (msg == NULL) {
    femu_ps_buf_t b;
    femu_ps_buf_init(&b);
    femu_ps_pb_error_format(&err, &b);
    fprintf(stderr, "ps2: unexpected refusal: %.*s\n", (int)b.len, b.ptr);
    femu_ps_buf_free(&b);
  } else {
    CHECK(err.status == FEMU_PS_PB_OK && err.stack_len == 0U && err.description[0] == '\0');
  }
  return msg;
}

/* The input is refused with exactly prost's text ("failed to decode Protobuf message: " + `tail`). */
static bool ps2_refused(const femu_ps_pb_desc_t *desc, const uint8_t *bytes, size_t n, const char *tail) {
  femu_ps_pb_error_t err;
  if (femu_ps_pb_decode(&ps2_arena, desc, bytes, n, &err) != NULL) {
    fprintf(stderr, "ps2: accepted, expected [%s]\n", tail);
    return false;
  }
  if (err.status != FEMU_PS_PB_ERR_DECODE) return false;
  femu_ps_buf_t b;
  femu_ps_buf_init(&b);
  femu_ps_pb_error_format(&err, &b);
  static const char kPrefix[] = "failed to decode Protobuf message: ";
  size_t prefix = sizeof(kPrefix) - 1U;
  bool ok = !b.failed && b.len == prefix + strlen(tail) && memcmp(b.ptr, kPrefix, prefix) == 0 &&
            memcmp(b.ptr + prefix, tail, strlen(tail)) == 0;
  if (!ok) fprintf(stderr, "ps2: expected [%s%s]\n          got [%.*s]\n", kPrefix, tail, (int)b.len, b.ptr);
  femu_ps_buf_free(&b);
  return ok;
}

/* The message encodes to exactly `bytes`, and `encoded_len` agrees. */
static bool ps2_encodes(femu_ps_pb_msg_t *msg, const uint8_t *bytes, size_t n) {
  femu_ps_buf_t b;
  femu_ps_buf_init(&b);
  bool ok = femu_ps_pb_encode(msg, &b) && b.len == n && (n == 0U || memcmp(b.ptr, bytes, n) == 0) &&
            femu_ps_pb_encoded_len(msg) == (uint64_t)n;
  if (!ok) {
    fprintf(stderr, "ps2: encoded %zu bytes (encoded_len %llu), expected %zu:", b.len,
            (unsigned long long)femu_ps_pb_encoded_len(msg), n);
    for (size_t i = 0U; i < b.len; i++) fprintf(stderr, " %02x", (uint8_t)b.ptr[i]);
    fprintf(stderr, "\n");
  }
  femu_ps_buf_free(&b);
  return ok;
}

/* Decodes `in` and checks it re-encodes to `out`. */
static bool ps2_recodes(const femu_ps_pb_desc_t *desc, const uint8_t *in, size_t in_len, const uint8_t *out,
                        size_t out_len) {
  femu_ps_pb_msg_t *msg = ps2_decode(desc, in, in_len);
  return msg != NULL && ps2_encodes(msg, out, out_len);
}

/* Wraps the buffer's content `levels` times in a length-delimited field numbered by `numbers` (cycled, the outermost
   level taking numbers[0]). */
static void ps2_nest(femu_ps_buf_t *body, const uint8_t *numbers, size_t number_count, size_t levels) {
  for (size_t i = 0U; i < levels; i++) {
    uint8_t head[11];
    head[0] = (uint8_t)((numbers[(levels - 1U - i) % number_count] << 3U) | 2U);
    uint32_t n = femu_ps_pb_varint_put(body->len, head + 1U);
    femu_ps_buf_t outer;
    femu_ps_buf_init(&outer);
    femu_ps_buf_bytes(&outer, head, 1U + n);
    femu_ps_buf_bytes(&outer, body->ptr, body->len);
    femu_ps_buf_free(body);
    *body = outer;
  }
  CHECK(!body->failed);
}

/* --- C-with-PAL kernels --- */

static FEMU_TEST_NOINLINE void test_ps_2_kernels(void) {
  uint32_t tag = 99U;
  uint8_t wire = 99U;
  CHECK(femu_ps_pb_key_split(0x0aU, &tag, &wire) == 0U && tag == 1U && wire == 2U);
  CHECK(femu_ps_pb_key_split(0x08U, &tag, &wire) == 0U && tag == 1U && wire == 0U);
  CHECK(femu_ps_pb_key_split(0x0dU, &tag, &wire) == 0U && tag == 1U && wire == 5U);
  CHECK(femu_ps_pb_key_split(0xFFFFFFFDULL, &tag, &wire) == 0U && tag == 0x1FFFFFFFU && wire == 5U);
  CHECK(femu_ps_pb_key_split(0xFFFFFFFFULL, &tag, &wire) == 2U && tag == 0U && wire == 0U);
  CHECK(femu_ps_pb_key_split(0x100000000ULL, &tag, &wire) == 1U);
  CHECK(femu_ps_pb_key_split(0x10000000aULL, &tag, &wire) == 1U);
  CHECK(femu_ps_pb_key_split(UINT64_MAX, &tag, &wire) == 1U);
  CHECK(femu_ps_pb_key_split(0x0eU, &tag, &wire) == 2U);
  CHECK(femu_ps_pb_key_split(0x0fU, &tag, &wire) == 2U);
  CHECK(femu_ps_pb_key_split(0x06U, &tag, &wire) == 2U); /* the wire type is judged before the field number */
  CHECK(femu_ps_pb_key_split(0x00U, &tag, &wire) == 3U);
  CHECK(femu_ps_pb_key_split(0x05U, &tag, &wire) == 3U);
  CHECK(femu_ps_pb_key_split(0x07U, &tag, &wire) == 2U);

  static const struct {
    uint64_t value;
    uint32_t len;
  } kLens[] = {{0U, 1U},
               {1U, 1U},
               {127U, 1U},
               {128U, 2U},
               {16383U, 2U},
               {16384U, 3U},
               {(1ULL << 21U) - 1U, 3U},
               {1ULL << 21U, 4U},
               {(1ULL << 28U) - 1U, 4U},
               {1ULL << 28U, 5U},
               {(1ULL << 35U) - 1U, 5U},
               {1ULL << 35U, 6U},
               {(1ULL << 42U) - 1U, 6U},
               {1ULL << 42U, 7U},
               {(1ULL << 49U) - 1U, 7U},
               {1ULL << 49U, 8U},
               {(1ULL << 56U) - 1U, 8U},
               {1ULL << 56U, 9U},
               {(1ULL << 63U) - 1U, 9U},
               {1ULL << 63U, 10U},
               {UINT64_MAX, 10U}};
  for (size_t i = 0U; i < sizeof(kLens) / sizeof(kLens[0]); i++) {
    uint8_t out[10];
    memset(out, 0xAA, sizeof(out));
    CHECK(femu_ps_pb_varint_len(kLens[i].value) == kLens[i].len);
    uint32_t n = femu_ps_pb_varint_put(kLens[i].value, out);
    CHECK(n == kLens[i].len);
    /* Decodes back to the value: continuation bits on all but the last byte. */
    uint64_t back = 0U;
    for (uint32_t k = 0U; k < n; k++) {
      CHECK(((out[k] & 0x80U) != 0U) == (k + 1U < n));
      back |= (uint64_t)(out[k] & 0x7FU) << (7U * k);
    }
    CHECK(back == kLens[i].value);
    for (uint32_t k = n; k < 10U; k++) CHECK(out[k] == 0xAAU);
  }
  uint8_t out[10];
  CHECK(femu_ps_pb_varint_put(300U, out) == 2U && out[0] == 0xACU && out[1] == 0x02U);
  CHECK(femu_ps_pb_varint_put(UINT64_MAX, out) == 10U && out[8] == 0xFFU && out[9] == 0x01U);

  CHECK(femu_ps_pb_len_fits(0U, 0U, 0U));
  CHECK(!femu_ps_pb_len_fits(1U, 0U, 0U));
  CHECK(femu_ps_pb_len_fits(5U, 3U, 8U));
  CHECK(!femu_ps_pb_len_fits(6U, 3U, 8U));
  CHECK(femu_ps_pb_len_fits(0U, 8U, 8U));
  CHECK(!femu_ps_pb_len_fits(UINT64_MAX, 0U, UINT32_MAX));
  CHECK(!femu_ps_pb_len_fits(0x100000000ULL, 0U, 5U)); /* not truncated to 32 bits */
  CHECK(femu_ps_pb_len_fits(UINT32_MAX, 0U, UINT32_MAX));

  CHECK(femu_ps_pb_int32_from_varint(0U) == 0);
  CHECK(femu_ps_pb_int32_from_varint(0x7FFFFFFFULL) == 2147483647LL);
  CHECK(femu_ps_pb_int32_from_varint(0x80000000ULL) == -2147483648LL);
  CHECK(femu_ps_pb_int32_from_varint(0xFFFFFFFFULL) == -1);
  CHECK(femu_ps_pb_int32_from_varint(UINT64_MAX) == -1);
  CHECK(femu_ps_pb_int32_from_varint(0x100000005ULL) == 5); /* the high 32 bits are dropped */
  CHECK(femu_ps_pb_int32_from_varint(0xFFFFFFFF7FFFFFFFULL) == 2147483647LL);
}

/* --- PICT: field kind x cardinality x wire type x occurrences x payload x neighbour --- */

typedef struct {
  const char *name;
  const femu_ps_pb_desc_t *desc;
  uint32_t field;
} ps2_pict_field_t;

static const ps2_pict_field_t *ps2_pict_field(const char *name) {
  static ps2_pict_field_t table[18];
  static bool ready = false;
  if (!ready) {
    ps2_pict_field_t init[18] = {
        {"int32_singular", FEMU_PS_PB_DESC_SUBSCRIPTION, FEMU_PS_PB_SUBSCRIPTION__ACK_DEADLINE_SECONDS},
        {"int32_repeated", FEMU_PS_PB_DESC_STREAMING_PULL_REQUEST,
         FEMU_PS_PB_STREAMING_PULL_REQUEST__MODIFY_DEADLINE_SECONDS},
        {"int64_singular", FEMU_PS_PB_DESC_TIMESTAMP, FEMU_PS_PB_TIMESTAMP__SECONDS},
        {"bool_singular", FEMU_PS_PB_DESC_SUBSCRIPTION, FEMU_PS_PB_SUBSCRIPTION__DETACHED},
        {"enum_singular", FEMU_PS_PB_DESC_TOPIC, FEMU_PS_PB_TOPIC__STATE},
        {"double_oneof", FEMU_PS_PB_DESC_VALUE, FEMU_PS_PB_VALUE__NUMBER_VALUE},
        {"string_singular", FEMU_PS_PB_DESC_TOPIC, FEMU_PS_PB_TOPIC__NAME},
        {"string_optional", FEMU_PS_PB_DESC_INGESTION_DATA_SOURCE_SETTINGS_CLOUD_STORAGE_TEXT_FORMAT,
         FEMU_PS_PB_INGESTION_DATA_SOURCE_SETTINGS_CLOUD_STORAGE_TEXT_FORMAT__DELIMITER},
        {"string_repeated", FEMU_PS_PB_DESC_FIELD_MASK, FEMU_PS_PB_FIELD_MASK__PATHS},
        {"string_map", FEMU_PS_PB_DESC_TOPIC, FEMU_PS_PB_TOPIC__LABELS},
        {"string_oneof", FEMU_PS_PB_DESC_VALUE, FEMU_PS_PB_VALUE__STRING_VALUE},
        {"bytes_singular", FEMU_PS_PB_DESC_PUBSUB_MESSAGE, FEMU_PS_PB_PUBSUB_MESSAGE__DATA},
        {"message_optional", FEMU_PS_PB_DESC_TOPIC, FEMU_PS_PB_TOPIC__MESSAGE_STORAGE_POLICY},
        {"message_repeated", FEMU_PS_PB_DESC_PUBLISH_REQUEST, FEMU_PS_PB_PUBLISH_REQUEST__MESSAGES},
        {"message_map", FEMU_PS_PB_DESC_STRUCT, FEMU_PS_PB_STRUCT__FIELDS},
        {"message_oneof", FEMU_PS_PB_DESC_PUSH_CONFIG, FEMU_PS_PB_PUSH_CONFIG__OIDC_TOKEN},
        {"bool_oneof", FEMU_PS_PB_DESC_VALUE, FEMU_PS_PB_VALUE__BOOL_VALUE},
        {"enum_oneof", FEMU_PS_PB_DESC_VALUE, FEMU_PS_PB_VALUE__NULL_VALUE},
    };
    memcpy(table, init, sizeof(table));
    ready = true;
  }
  for (size_t i = 0U; i < 18U; i++) {
    if (strcmp(table[i].name, name) == 0) return &table[i];
  }
  return NULL;
}

static size_t ps2_split_tabs(char *line, char **fields, size_t max) {
  size_t n = 0U;
  char *at = line;
  while (n < max) {
    fields[n++] = at;
    char *tab = strchr(at, '\t');
    if (tab == NULL) break;
    *tab = '\0';
    at = tab + 1;
  }
  return n;
}

static bool ps2_kind_is_varint(uint8_t kind) {
  return kind == FEMU_PS_PB_KIND_INT32 || kind == FEMU_PS_PB_KIND_INT64 || kind == FEMU_PS_PB_KIND_BOOL ||
         kind == FEMU_PS_PB_KIND_ENUM;
}

/* Appends one occurrence of the field with the given wire type. */
static void ps2_pict_occurrence(femu_ps_buf_t *in, const femu_ps_pb_field_t *field, uint8_t wire, bool truncated) {
  uint8_t key[10];
  uint32_t n = femu_ps_pb_varint_put(((uint64_t)field->number << 3U) | wire, key);
  femu_ps_buf_bytes(in, key, n);
  switch (wire) {
    case 0U:
      femu_ps_buf_bytes(in, truncated ? "\x85" : "\x05", 1U);
      break;
    case 1U:
      femu_ps_buf_bytes(in, "\x01\x00\x00\x00\x00\x00\xf0\x3f", truncated ? 3U : 8U);
      break;
    case 5U:
      femu_ps_buf_bytes(in, "\x01\x00\x00\x00", truncated ? 2U : 4U);
      break;
    case 3U: /* an empty group */
      n = femu_ps_pb_varint_put(((uint64_t)field->number << 3U) | 4U, key);
      femu_ps_buf_bytes(in, key, n);
      break;
    default:
      if (truncated) {
        femu_ps_buf_bytes(in, "\x05x", 2U);
      } else if (field->card == FEMU_PS_PB_CARD_MAP && field->kind == FEMU_PS_PB_KIND_MESSAGE) {
        femu_ps_buf_bytes(in, "\x03\x0a\x01k", 4U);
      } else if (field->card == FEMU_PS_PB_CARD_MAP) {
        femu_ps_buf_bytes(in, "\x06\x0a\x01k\x12\x01v", 7U);
      } else if (field->kind == FEMU_PS_PB_KIND_MESSAGE) {
        femu_ps_buf_bytes(in, "\x00", 1U);
      } else if (ps2_kind_is_varint(field->kind)) {
        femu_ps_buf_bytes(in, "\x02\x05\x06", 3U); /* two packed values */
      } else {
        femu_ps_buf_bytes(in, "\x01x", 2U);
      }
      break;
  }
}

static FEMU_TEST_NOINLINE void test_ps_2_wire_pict(void) {
  static const char *const kWireNames[] = {"varint", "fixed64", "len", "group", "", "fixed32"};
  static const char *const kWireDebug[] = {"Varint", "SixtyFourBit", "LengthDelimited", "StartGroup", "", "ThirtyTwoBit"};
  FILE *fp = fopen("verification/pict/pubsub-pb-wire.tsv", "r");
  CHECK(fp != NULL);
  char line[256];
  CHECK(fgets(line, sizeof(line), fp) != NULL);
  CHECK(strcmp(line, "Field\tWire\tOccurs\tPayload\tNeighbour\n") == 0);
  size_t rows = 0U;
  size_t accepted = 0U;
  while (fgets(line, sizeof(line), fp) != NULL) {
    line[strcspn(line, "\n")] = '\0';
    char *c[6];
    CHECK(ps2_split_tabs(line, c, 6U) == 5U);
    const ps2_pict_field_t *pick = ps2_pict_field(c[0]);
    CHECK(pick != NULL);
    const femu_ps_pb_field_t *field = &pick->desc->fields[pick->field];
    uint8_t wire = 99U;
    for (uint8_t w = 0U; w < 6U; w++) {
      if (strcmp(kWireNames[w], c[1]) == 0) wire = w;
    }
    CHECK(wire != 99U);
    uint32_t occurs = strcmp(c[2], "absent") == 0 ? 0U : (strcmp(c[2], "once") == 0 ? 1U : 2U);
    CHECK(occurs != 2U || strcmp(c[2], "twice") == 0);
    bool truncated = strcmp(c[3], "truncated") == 0;
    CHECK(truncated || strcmp(c[3], "complete") == 0);
    bool before = strcmp(c[4], "before") == 0;
    bool after = strcmp(c[4], "after") == 0;
    CHECK(before || after || strcmp(c[4], "none") == 0);

    femu_ps_buf_t in;
    femu_ps_buf_init(&in);
    if (before) femu_ps_buf_bytes(&in, "\xc0\x3e\x01", 3U); /* unknown field 1000, varint 1 */
    for (uint32_t k = 0U; k < occurs; k++) ps2_pict_occurrence(&in, field, wire, truncated && k + 1U == occurs);
    if (after) femu_ps_buf_bytes(&in, "\xc0\x3e\x01", 3U);
    CHECK(!in.failed);

    uint8_t expected_wire = ps2_kind_is_varint(field->kind) ? 0U : (field->kind == FEMU_PS_PB_KIND_DOUBLE ? 1U : 2U);
    bool packed_form = field->card == FEMU_PS_PB_CARD_REPEATED && ps2_kind_is_varint(field->kind) && wire == 2U;
    char expected[160];
    expected[0] = '\0';
    if (occurs > 0U && wire != expected_wire && !packed_form) {
      snprintf(expected, sizeof(expected), "%s.%s: invalid wire type: %s (expected %s)", pick->desc->rust_name,
               field->rust_name, kWireDebug[wire], kWireDebug[expected_wire]);
    } else if (occurs > 0U && truncated) {
      snprintf(expected, sizeof(expected), "%s.%s: %s", pick->desc->rust_name, field->rust_name,
               wire == 0U ? "invalid varint" : "buffer underflow");
    }
    ps2_begin();
    if (expected[0] != '\0') {
      if (!ps2_refused(pick->desc, (const uint8_t *)in.ptr, in.len, expected)) {
        fprintf(stderr, "ps2 pict row: %s %s %s %s %s\n", c[0], c[1], c[2], c[3], c[4]);
        CHECK(false);
      }
    } else {
      femu_ps_pb_msg_t *msg = ps2_decode(pick->desc, (const uint8_t *)in.ptr, in.len);
      CHECK(msg != NULL);
      accepted++;
      switch (field->card) {
        case FEMU_PS_PB_CARD_REPEATED:
          CHECK(femu_ps_pb_count(msg, pick->field) == occurs * (packed_form ? 2U : 1U));
          break;
        case FEMU_PS_PB_CARD_MAP:
          CHECK(femu_ps_pb_count(msg, pick->field) == (occurs > 0U ? 1U : 0U)); /* the same key twice */
          break;
        case FEMU_PS_PB_CARD_SINGULAR:
          CHECK(!femu_ps_pb_has(msg, pick->field) || occurs > 0U);
          CHECK(femu_ps_pb_is_default(msg) == (occurs == 0U));
          break;
        default:
          CHECK(femu_ps_pb_has(msg, pick->field) == (occurs > 0U));
          CHECK(femu_ps_pb_is_default(msg) == (occurs == 0U));
          break;
      }
      /* The encoding is stable: decoding it and encoding again gives the same bytes, without the unknown field. */
      femu_ps_buf_t first;
      femu_ps_buf_init(&first);
      CHECK(femu_ps_pb_encode(msg, &first));
      CHECK((first.len == 0U) == (occurs == 0U));
      femu_ps_pb_msg_t *again = ps2_decode(pick->desc, (const uint8_t *)first.ptr, first.len);
      CHECK(again != NULL && ps2_encodes(again, (const uint8_t *)first.ptr, first.len));
      femu_ps_buf_free(&first);
    }
    ps2_end();
    femu_ps_buf_free(&in);
    rows++;
  }
  fclose(fp);
  CHECK(rows == 89U);
  CHECK(accepted >= 20U && accepted < rows);
}

/* --- Refusals, with prost's texts --- */

static FEMU_TEST_NOINLINE void test_ps_2_decode_errors(void) {
  ps2_begin();
  const femu_ps_pb_desc_t *topic = FEMU_PS_PB_DESC_TOPIC;
  /* Keys. */
  CHECK(ps2_refused(topic, PS2_BYTES(0x00), "invalid tag value: 0"));
  CHECK(ps2_refused(topic, PS2_BYTES(0x05), "invalid tag value: 0"));
  CHECK(ps2_refused(topic, PS2_BYTES(0x06), "invalid wire type value: 6"));
  CHECK(ps2_refused(topic, PS2_BYTES(0x0f), "invalid wire type value: 7"));
  CHECK(ps2_refused(topic, PS2_BYTES(0xff, 0xff, 0xff, 0xff, 0x1f), "invalid key value: 8589934591"));
  CHECK(ps2_refused(topic, PS2_BYTES(0x80, 0x80, 0x80, 0x80, 0x10), "invalid key value: 4294967296"));
  CHECK(ps2_refused(topic, PS2_BYTES(0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01),
                    "invalid key value: 18446744073709551615"));
  CHECK(ps2_refused(topic, PS2_BYTES(0x80), "invalid varint"));
  CHECK(ps2_refused(topic, PS2_BYTES(0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02), "invalid varint"));
  CHECK(ps2_refused(topic, PS2_BYTES(0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80), "invalid varint"));
  /* The largest key (field 2^29-1) is an unknown field and is skipped. */
  CHECK(ps2_decode(topic, PS2_BYTES(0xf8, 0xff, 0xff, 0xff, 0x0f, 0x01)) != NULL);
  /* A non-canonical (over-long) varint is still a varint. */
  CHECK(ps2_decode(topic, PS2_BYTES(0x8a, 0x80, 0x00, 0x81, 0x00, 0x61)) != NULL);

  /* Known fields. */
  CHECK(ps2_refused(topic, PS2_BYTES(0x08, 0x01), "Topic.name: invalid wire type: Varint (expected LengthDelimited)"));
  CHECK(ps2_refused(topic, PS2_BYTES(0x09), "Topic.name: invalid wire type: SixtyFourBit (expected LengthDelimited)"));
  CHECK(ps2_refused(topic, PS2_BYTES(0x0b), "Topic.name: invalid wire type: StartGroup (expected LengthDelimited)"));
  CHECK(ps2_refused(topic, PS2_BYTES(0x0c), "Topic.name: invalid wire type: EndGroup (expected LengthDelimited)"));
  CHECK(ps2_refused(topic, PS2_BYTES(0x0d), "Topic.name: invalid wire type: ThirtyTwoBit (expected LengthDelimited)"));
  CHECK(ps2_refused(topic, PS2_BYTES(0x4a, 0x00), "Topic.state: invalid wire type: LengthDelimited (expected Varint)"));
  CHECK(ps2_refused(FEMU_PS_PB_DESC_VALUE, PS2_BYTES(0x10, 0x00),
                    "Value.kind: invalid wire type: Varint (expected SixtyFourBit)"));
  CHECK(ps2_refused(FEMU_PS_PB_DESC_VALUE, PS2_BYTES(0x11, 1, 2, 3, 4, 5, 6, 7), "Value.kind: buffer underflow"));
  CHECK(ps2_decode(FEMU_PS_PB_DESC_VALUE, PS2_BYTES(0x11, 1, 2, 3, 4, 5, 6, 7, 8)) != NULL);
  CHECK(ps2_refused(topic, PS2_BYTES(0x0a), "Topic.name: invalid varint"));
  CHECK(ps2_refused(topic, PS2_BYTES(0x0a, 0x05, 0x61), "Topic.name: buffer underflow"));
  CHECK(ps2_refused(topic, PS2_BYTES(0x0a, 0x02, 0x61), "Topic.name: buffer underflow"));
  CHECK(ps2_decode(topic, PS2_BYTES(0x0a, 0x01, 0x61)) != NULL);
  /* A length that claims almost 2^64 bytes, and one whose tenth byte overflows. */
  CHECK(ps2_refused(topic, PS2_BYTES(0x0a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01),
                    "Topic.name: buffer underflow"));
  CHECK(ps2_refused(topic, PS2_BYTES(0x0a, 0x80, 0x80, 0x80, 0x80, 0x10, 0x61), "Topic.name: buffer underflow"));
  CHECK(ps2_refused(topic, PS2_BYTES(0x0a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02),
                    "Topic.name: invalid varint"));
  CHECK(ps2_refused(topic, PS2_BYTES(0x48, 0x80), "Topic.state: invalid varint"));

  /* Unknown fields: every wire type is skipped with its own length rule. */
  CHECK(ps2_decode(topic, PS2_BYTES(0xc0, 0x3e, 0x01)) != NULL);
  CHECK(ps2_refused(topic, PS2_BYTES(0xc0, 0x3e), "invalid varint"));
  CHECK(ps2_decode(topic, PS2_BYTES(0xc1, 0x3e, 1, 2, 3, 4, 5, 6, 7, 8)) != NULL);
  CHECK(ps2_refused(topic, PS2_BYTES(0xc1, 0x3e, 1, 2, 3, 4, 5, 6, 7), "buffer underflow"));
  CHECK(ps2_decode(topic, PS2_BYTES(0xc5, 0x3e, 1, 2, 3, 4)) != NULL);
  CHECK(ps2_refused(topic, PS2_BYTES(0xc5, 0x3e, 1, 2, 3), "buffer underflow"));
  CHECK(ps2_decode(topic, PS2_BYTES(0xc2, 0x3e, 0x02, 0xff, 0xff)) != NULL); /* unknown bytes need not be UTF-8 */
  CHECK(ps2_refused(topic, PS2_BYTES(0xc2, 0x3e, 0x03, 0xff, 0xff), "buffer underflow"));
  CHECK(ps2_refused(topic, PS2_BYTES(0xc2, 0x3e), "invalid varint"));
  /* Groups: skipped when they close with their own number. */
  CHECK(ps2_decode(topic, PS2_BYTES(0xc3, 0x3e, 0xc4, 0x3e)) != NULL);
  CHECK(ps2_decode(topic, PS2_BYTES(0xc3, 0x3e, 0x08, 0x01, 0x12, 0x01, 0xff, 0xc4, 0x3e)) != NULL);
  CHECK(ps2_refused(topic, PS2_BYTES(0xc3, 0x3e, 0xcc, 0x3e), "unexpected end group tag"));
  CHECK(ps2_refused(topic, PS2_BYTES(0xc4, 0x3e), "unexpected end group tag"));
  CHECK(ps2_refused(topic, PS2_BYTES(0xc3, 0x3e), "invalid varint"));
  CHECK(ps2_refused(topic, PS2_BYTES(0xc3, 0x3e, 0x0e), "invalid wire type value: 6"));
  CHECK(ps2_refused(topic, PS2_BYTES(0xc3, 0x3e, 0x04), "invalid tag value: 0"));

  /* Nested messages: the innermost pair is reported first. */
  CHECK(ps2_refused(topic, PS2_BYTES(0x1a, 0x03, 0x0a, 0x01, 0xff),
                    "MessageStoragePolicy.allowed_persistence_regions: Topic.message_storage_policy: invalid string "
                    "value: data is not UTF-8 encoded"));
  CHECK(ps2_refused(FEMU_PS_PB_DESC_INGESTION_DATA_SOURCE_SETTINGS, PS2_BYTES(0x32, 0x03, 0x22, 0x01, 0xff),
                    "ConfluentCloud.topic: IngestionDataSourceSettings.source: invalid string value: data is not "
                    "UTF-8 encoded"));
  CHECK(ps2_refused(FEMU_PS_PB_DESC_PUBLISH_REQUEST, PS2_BYTES(0x12, 0x04, 0x22, 0x02, 0x09, 0x00),
                    "Timestamp.seconds: PubsubMessage.publish_time: PublishRequest.messages: invalid wire type: "
                    "SixtyFourBit (expected Varint)"));
  /* A nested field may read past its parent's end (prost bounds it by the whole input); the parent then fails. */
  CHECK(ps2_refused(topic, PS2_BYTES(0x1a, 0x01, 0x0a, 0x01, 0x61),
                    "Topic.message_storage_policy: delimited length exceeded"));
  CHECK(ps2_refused(topic, PS2_BYTES(0x12, 0x01, 0x0a, 0x01, 0x6b), "Topic.labels: delimited length exceeded"));
  CHECK(ps2_refused(FEMU_PS_PB_DESC_STREAMING_PULL_REQUEST, PS2_BYTES(0x1a, 0x01, 0x80, 0x01),
                    "StreamingPullRequest.modify_deadline_seconds: delimited length exceeded"));
  CHECK(ps2_refused(topic, PS2_BYTES(0x1a, 0x02, 0x0a), "Topic.message_storage_policy: buffer underflow"));
  CHECK(ps2_refused(topic, PS2_BYTES(0x1a, 0x01, 0x0a),
                    "MessageStoragePolicy.allowed_persistence_regions: Topic.message_storage_policy: invalid varint"));
  /* Map entries: key and value are checked like fields; the map field's own wire type is not. */
  CHECK(ps2_refused(topic, PS2_BYTES(0x12, 0x02, 0x08, 0x01),
                    "Topic.labels: invalid wire type: Varint (expected LengthDelimited)"));
  CHECK(ps2_refused(topic, PS2_BYTES(0x12, 0x02, 0x10, 0x01),
                    "Topic.labels: invalid wire type: Varint (expected LengthDelimited)"));
  CHECK(ps2_refused(topic, PS2_BYTES(0x12, 0x03, 0x0a, 0x01, 0xff),
                    "Topic.labels: invalid string value: data is not UTF-8 encoded"));
  CHECK(ps2_refused(topic, PS2_BYTES(0x12, 0x03, 0x12, 0x01, 0xff),
                    "Topic.labels: invalid string value: data is not UTF-8 encoded"));
  CHECK(ps2_refused(topic, PS2_BYTES(0x12, 0x05), "Topic.labels: buffer underflow"));
  CHECK(ps2_refused(topic, PS2_BYTES(0x12, 0x01, 0x1c), "Topic.labels: unexpected end group tag"));
  CHECK(ps2_refused(FEMU_PS_PB_DESC_STRUCT, PS2_BYTES(0x0a, 0x04, 0x12, 0x02, 0x1a, 0x05),
                    "Value.kind: Struct.fields: buffer underflow"));
  ps2_end();
}

/* NUL and control characters are valid protobuf strings; ill-formed UTF-8 is not. Bytes fields take anything. */
static FEMU_TEST_NOINLINE void test_ps_2_decode_strings(void) {
  ps2_begin();
  const femu_ps_pb_desc_t *topic = FEMU_PS_PB_DESC_TOPIC;
  static const char kBad[] = "Topic.name: invalid string value: data is not UTF-8 encoded";
  femu_ps_pb_msg_t *msg = ps2_decode(topic, PS2_BYTES(0x0a, 0x04, 0x61, 0x00, 0x01, 0x7f));
  CHECK(msg != NULL);
  femu_slice_t name = femu_ps_pb_str(msg, FEMU_PS_PB_TOPIC__NAME);
  CHECK(name.len == 4U && memcmp(name.ptr, "a\0\x01\x7f", 4U) == 0);
  CHECK(ps2_decode(topic, PS2_BYTES(0x0a, 0x02, 0xc3, 0xa9)) != NULL);
  CHECK(ps2_decode(topic, PS2_BYTES(0x0a, 0x04, 0xf4, 0x8f, 0xbf, 0xbf)) != NULL); /* U+10FFFF */
  CHECK(ps2_decode(topic, PS2_BYTES(0x0a, 0x03, 0xed, 0x9f, 0xbf)) != NULL);       /* U+D7FF */
  CHECK(ps2_decode(topic, PS2_BYTES(0x0a, 0x03, 0xe2, 0x80, 0xae)) != NULL);       /* U+202E is still a string */
  CHECK(ps2_refused(topic, PS2_BYTES(0x0a, 0x01, 0xff), kBad));
  CHECK(ps2_refused(topic, PS2_BYTES(0x0a, 0x01, 0x80), kBad));
  CHECK(ps2_refused(topic, PS2_BYTES(0x0a, 0x01, 0xc3), kBad));             /* truncated sequence */
  CHECK(ps2_refused(topic, PS2_BYTES(0x0a, 0x02, 0xc0, 0x80), kBad));       /* over-long NUL */
  CHECK(ps2_refused(topic, PS2_BYTES(0x0a, 0x03, 0xed, 0xa0, 0x80), kBad)); /* U+D800 */
  CHECK(ps2_refused(topic, PS2_BYTES(0x0a, 0x04, 0xf4, 0x90, 0x80, 0x80), kBad)); /* beyond U+10FFFF */
  CHECK(ps2_refused(topic, PS2_BYTES(0x0a, 0x03, 0x61, 0xff, 0x62), kBad));
  /* Every string position is checked: repeated elements, map keys and values, oneof members. */
  CHECK(ps2_refused(FEMU_PS_PB_DESC_FIELD_MASK, PS2_BYTES(0x0a, 0x01, 0x61, 0x0a, 0x01, 0xff),
                    "FieldMask.paths: invalid string value: data is not UTF-8 encoded"));
  CHECK(ps2_refused(FEMU_PS_PB_DESC_VALUE, PS2_BYTES(0x1a, 0x01, 0xff),
                    "Value.kind: invalid string value: data is not UTF-8 encoded"));
  /* `PubsubMessage.data` is bytes. */
  msg = ps2_decode(FEMU_PS_PB_DESC_PUBSUB_MESSAGE, PS2_BYTES(0x0a, 0x03, 0xff, 0x00, 0xc0));
  CHECK(msg != NULL);
  femu_slice_t data = femu_ps_pb_str(msg, FEMU_PS_PB_PUBSUB_MESSAGE__DATA);
  CHECK(data.len == 3U && data.ptr[0] == 0xff && data.ptr[1] == 0x00 && data.ptr[2] == 0xc0);
  /* ...but its attributes and ordering key are strings. */
  CHECK(ps2_refused(FEMU_PS_PB_DESC_PUBSUB_MESSAGE, PS2_BYTES(0x2a, 0x01, 0xff),
                    "PubsubMessage.ordering_key: invalid string value: data is not UTF-8 encoded"));
  /* An empty input is the default message; a NULL pointer with length 0 is the same. */
  msg = ps2_decode(topic, (const uint8_t *)"", 0U);
  CHECK(msg != NULL && femu_ps_pb_is_default(msg));
  msg = ps2_decode(topic, NULL, 0U);
  CHECK(msg != NULL && femu_ps_pb_is_default(msg));
  ps2_end();
}

/* --- prost's merge rules --- */

static FEMU_TEST_NOINLINE void test_ps_2_merge_semantics(void) {
  ps2_begin();
  const femu_ps_pb_desc_t *topic = FEMU_PS_PB_DESC_TOPIC;
  /* A scalar keeps the last value. */
  CHECK(ps2_recodes(topic, PS2_BYTES(0x0a, 0x01, 0x61, 0x0a, 0x01, 0x62), PS2_BYTES(0x0a, 0x01, 0x62)));
  CHECK(ps2_recodes(topic, PS2_BYTES(0x0a, 0x01, 0x61, 0x0a, 0x00), NULL, 0U));
  /* A message field merges: {regions: ["x"]} then {enforce_in_transit: true}. */
  CHECK(ps2_recodes(topic, PS2_BYTES(0x1a, 0x03, 0x0a, 0x01, 0x78, 0x1a, 0x02, 0x10, 0x01),
                    PS2_BYTES(0x1a, 0x05, 0x0a, 0x01, 0x78, 0x10, 0x01)));
  /* A present but empty message stays present. */
  CHECK(ps2_recodes(topic, PS2_BYTES(0x1a, 0x00), PS2_BYTES(0x1a, 0x00)));
  /* The active oneof member merges with a repeat of itself... */
  CHECK(ps2_recodes(FEMU_PS_PB_DESC_PUSH_CONFIG, PS2_BYTES(0x1a, 0x03, 0x0a, 0x01, 0x61, 0x1a, 0x03, 0x12, 0x01, 0x62),
                    PS2_BYTES(0x1a, 0x06, 0x0a, 0x01, 0x61, 0x12, 0x01, 0x62)));
  /* ...another member replaces it, and coming back starts from an empty message. */
  CHECK(ps2_recodes(FEMU_PS_PB_DESC_INGESTION_DATA_SOURCE_SETTINGS,
                    PS2_BYTES(0x0a, 0x02, 0x08, 0x01, 0x12, 0x00, 0x0a, 0x00), PS2_BYTES(0x0a, 0x00)));
  CHECK(ps2_recodes(FEMU_PS_PB_DESC_VALUE, PS2_BYTES(0x1a, 0x01, 0x78, 0x20, 0x01), PS2_BYTES(0x20, 0x01)));
  CHECK(ps2_recodes(FEMU_PS_PB_DESC_VALUE, PS2_BYTES(0x20, 0x01, 0x1a, 0x01, 0x78), PS2_BYTES(0x1a, 0x01, 0x78)));
  /* The two oneofs of PushConfig are independent. */
  CHECK(ps2_recodes(FEMU_PS_PB_DESC_PUSH_CONFIG, PS2_BYTES(0x1a, 0x00, 0x22, 0x00, 0x2a, 0x00),
                    PS2_BYTES(0x1a, 0x00, 0x2a, 0x00)));
  /* Maps: the last entry of a key wins; inside an entry the last key and the last value win. */
  CHECK(ps2_recodes(topic, PS2_BYTES(0x12, 0x06, 0x0a, 0x01, 0x6b, 0x12, 0x01, 0x31, 0x12, 0x06, 0x0a, 0x01, 0x6b, 0x12,
                                     0x01, 0x32),
                    PS2_BYTES(0x12, 0x06, 0x0a, 0x01, 0x6b, 0x12, 0x01, 0x32)));
  CHECK(ps2_recodes(topic, PS2_BYTES(0x12, 0x0c, 0x0a, 0x01, 0x61, 0x0a, 0x01, 0x62, 0x12, 0x01, 0x31, 0x12, 0x01, 0x32),
                    PS2_BYTES(0x12, 0x06, 0x0a, 0x01, 0x62, 0x12, 0x01, 0x32)));
  /* An entry with an unknown field, without a value, and an entirely empty entry. */
  CHECK(ps2_recodes(topic, PS2_BYTES(0x12, 0x05, 0x0a, 0x01, 0x6b, 0x18, 0x07), PS2_BYTES(0x12, 0x03, 0x0a, 0x01, 0x6b)));
  CHECK(ps2_recodes(topic, PS2_BYTES(0x12, 0x00), PS2_BYTES(0x12, 0x00)));
  /* prost reads a map entry whatever the field's wire type: here the "varint" 0 is taken as an empty entry. */
  CHECK(ps2_recodes(topic, PS2_BYTES(0x10, 0x00), PS2_BYTES(0x12, 0x00)));
  /* Entries come out sorted by key bytes, a shorter key before its extensions. */
  CHECK(ps2_recodes(topic, PS2_BYTES(0x12, 0x04, 0x0a, 0x02, 0x62, 0x61, 0x12, 0x03, 0x0a, 0x01, 0x62, 0x12, 0x03, 0x0a,
                                     0x01, 0x61, 0x12, 0x00),
                    PS2_BYTES(0x12, 0x00, 0x12, 0x03, 0x0a, 0x01, 0x61, 0x12, 0x03, 0x0a, 0x01, 0x62, 0x12, 0x04, 0x0a,
                              0x02, 0x62, 0x61)));
  /* A map of messages: the value merges within an entry, and a later entry replaces the earlier one whole. */
  CHECK(ps2_recodes(FEMU_PS_PB_DESC_STRUCT,
                    PS2_BYTES(0x0a, 0x07, 0x0a, 0x01, 0x6b, 0x12, 0x02, 0x20, 0x01, 0x0a, 0x03, 0x0a, 0x01, 0x6b),
                    PS2_BYTES(0x0a, 0x03, 0x0a, 0x01, 0x6b)));
  /* Repeated fields append; packed and unpacked numbers mix; the reference writes this field unpacked. */
  CHECK(ps2_recodes(FEMU_PS_PB_DESC_FIELD_MASK, PS2_BYTES(0x0a, 0x01, 0x62, 0x0a, 0x01, 0x61, 0x0a, 0x00),
                    PS2_BYTES(0x0a, 0x01, 0x62, 0x0a, 0x01, 0x61, 0x0a, 0x00)));
  CHECK(ps2_recodes(FEMU_PS_PB_DESC_STREAMING_PULL_REQUEST, PS2_BYTES(0x18, 0x01, 0x1a, 0x02, 0x02, 0x03, 0x18, 0x04),
                    PS2_BYTES(0x18, 0x01, 0x18, 0x02, 0x18, 0x03, 0x18, 0x04)));
  CHECK(ps2_recodes(FEMU_PS_PB_DESC_STREAMING_PULL_REQUEST, PS2_BYTES(0x1a, 0x00), NULL, 0U));
  /* Numbers: an int32 keeps the low 32 bits, a bool is "non-zero", an enum keeps unknown values. */
  femu_ps_pb_msg_t *sub = ps2_decode(FEMU_PS_PB_DESC_SUBSCRIPTION,
                                     PS2_BYTES(0x28, 0x85, 0x80, 0x80, 0x80, 0x10, 0x78, 0x02, 0x98, 0x01, 0x63));
  CHECK(sub != NULL);
  CHECK(femu_ps_pb_i64(sub, FEMU_PS_PB_SUBSCRIPTION__ACK_DEADLINE_SECONDS) == 5);
  CHECK(femu_ps_pb_bool(sub, FEMU_PS_PB_SUBSCRIPTION__DETACHED));
  CHECK(femu_ps_pb_i64(sub, FEMU_PS_PB_SUBSCRIPTION__STATE) == 99);
  CHECK(ps2_encodes(sub, PS2_BYTES(0x28, 0x05, 0x78, 0x01, 0x98, 0x01, 0x63)));
  sub = ps2_decode(FEMU_PS_PB_DESC_SUBSCRIPTION, PS2_BYTES(0x28, 0xff, 0xff, 0xff, 0xff, 0x0f));
  CHECK(sub != NULL && femu_ps_pb_i64(sub, FEMU_PS_PB_SUBSCRIPTION__ACK_DEADLINE_SECONDS) == -1);
  CHECK(ps2_encodes(sub, PS2_BYTES(0x28, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01)));
  /* Unknown fields are dropped. */
  CHECK(ps2_recodes(topic, PS2_BYTES(0xc0, 0x3e, 0x01, 0x0a, 0x01, 0x61, 0xc3, 0x3e, 0xc4, 0x3e),
                    PS2_BYTES(0x0a, 0x01, 0x61)));
  ps2_end();
}

/* --- The recursion budget of 100 --- */

static FEMU_TEST_NOINLINE void test_ps_2_recursion_budget(void) {
  static const uint8_t kListValue[] = {1U, 6U}; /* ListValue.values = 1 -> Value, Value.list_value = 6 -> ListValue */
  static const uint8_t kStruct[] = {1U, 2U, 5U}; /* Struct.fields entry, entry value, Value.struct_value */
  for (size_t levels = 98U; levels <= 102U; levels++) {
    ps2_begin();
    femu_ps_buf_t body;
    femu_ps_buf_init(&body);
    ps2_nest(&body, kListValue, 2U, levels);
    femu_ps_pb_error_t err;
    femu_ps_pb_msg_t *msg =
        femu_ps_pb_decode(&ps2_arena, FEMU_PS_PB_DESC_LIST_VALUE, (const uint8_t *)body.ptr, body.len, &err);
    if (levels <= 100U) {
      CHECK(msg != NULL);
      CHECK(ps2_encodes(msg, (const uint8_t *)body.ptr, body.len));
    } else {
      CHECK(msg == NULL && err.status == FEMU_PS_PB_ERR_DECODE);
      CHECK(strcmp(err.description, "recursion limit reached") == 0);
      CHECK(err.stack_len == 101U); /* every level that was entered reports itself */
      CHECK(strcmp(err.stack[100].message, "ListValue") == 0 && strcmp(err.stack[100].field, "values") == 0);
      CHECK(strcmp(err.stack[99].message, "Value") == 0 && strcmp(err.stack[99].field, "kind") == 0);
    }
    femu_ps_buf_free(&body);

    /* A map entry costs one level and its message value another. */
    femu_ps_buf_init(&body);
    ps2_nest(&body, kStruct, 3U, levels);
    msg = femu_ps_pb_decode(&ps2_arena, FEMU_PS_PB_DESC_STRUCT, (const uint8_t *)body.ptr, body.len, &err);
    CHECK((msg != NULL) == (levels <= 100U));
    if (msg == NULL) CHECK(strcmp(err.description, "recursion limit reached") == 0);
    femu_ps_buf_free(&body);

    /* Unknown groups nest under the same budget, and so does an unknown field inside them. */
    femu_ps_buf_init(&body);
    for (size_t i = 0U; i < levels; i++) femu_ps_buf_bytes(&body, "\xc3\x3e", 2U);
    for (size_t i = 0U; i < levels; i++) femu_ps_buf_bytes(&body, "\xc4\x3e", 2U);
    msg = femu_ps_pb_decode(&ps2_arena, FEMU_PS_PB_DESC_TOPIC, (const uint8_t *)body.ptr, body.len, &err);
    CHECK((msg != NULL) == (levels <= 100U));
    if (msg == NULL) CHECK(strcmp(err.description, "recursion limit reached") == 0 && err.stack_len == 0U);
    femu_ps_buf_free(&body);
    femu_ps_buf_init(&body);
    for (size_t i = 0U; i < levels; i++) femu_ps_buf_bytes(&body, "\xc3\x3e", 2U);
    femu_ps_buf_bytes(&body, "\x08\x01", 2U);
    for (size_t i = 0U; i < levels; i++) femu_ps_buf_bytes(&body, "\xc4\x3e", 2U);
    msg = femu_ps_pb_decode(&ps2_arena, FEMU_PS_PB_DESC_TOPIC, (const uint8_t *)body.ptr, body.len, &err);
    CHECK((msg != NULL) == (levels <= 99U));
    femu_ps_buf_free(&body);

    /* An unknown field at the innermost message needs a non-zero budget too. */
    femu_ps_buf_init(&body);
    femu_ps_buf_bytes(&body, "\xc0\x3e\x01", 3U);
    ps2_nest(&body, kListValue, 2U, levels);
    msg = femu_ps_pb_decode(&ps2_arena, FEMU_PS_PB_DESC_LIST_VALUE, (const uint8_t *)body.ptr, body.len, &err);
    CHECK((msg != NULL) == (levels <= 99U));
    femu_ps_buf_free(&body);
    ps2_end();
  }
}

/* --- The arena bound stops a decode; the refusal is distinct from prost's --- */

static FEMU_TEST_NOINLINE void test_ps_2_memory_bound(void) {
  /* 4,000 empty messages are 8,000 bytes on the wire and far more than 16 KiB of nodes. */
  femu_ps_buf_t in;
  femu_ps_buf_init(&in);
  for (size_t i = 0U; i < 4000U; i++) femu_ps_buf_bytes(&in, "\x12\x00", 2U);
  femu_arena_t small;
  CHECK(femu_arena_init_bounded(&small, 1024U, 16384U));
  femu_ps_pb_error_t err;
  CHECK(femu_ps_pb_decode(&small, FEMU_PS_PB_DESC_PUBLISH_REQUEST, (const uint8_t *)in.ptr, in.len, &err) == NULL);
  CHECK(err.status == FEMU_PS_PB_ERR_RESOURCE && err.stack_len == 0U);
  femu_ps_buf_t text;
  femu_ps_buf_init(&text);
  femu_ps_pb_error_format(&err, &text);
  CHECK(text.len == strlen("protobuf message exceeds the decoder's memory bound") &&
        memcmp(text.ptr, "protobuf message exceeds the decoder's memory bound", text.len) == 0);
  femu_ps_buf_free(&text);
  femu_arena_destroy(&small);
  /* The same input fits a larger arena. */
  ps2_begin();
  femu_ps_pb_msg_t *msg = ps2_decode(FEMU_PS_PB_DESC_PUBLISH_REQUEST, (const uint8_t *)in.ptr, in.len);
  CHECK(msg != NULL && femu_ps_pb_count(msg, FEMU_PS_PB_PUBLISH_REQUEST__MESSAGES) == 4000U);
  CHECK(femu_ps_pb_item_sub(msg, FEMU_PS_PB_PUBLISH_REQUEST__MESSAGES, 3999U) != NULL);
  CHECK(femu_ps_pb_item_sub(msg, FEMU_PS_PB_PUBLISH_REQUEST__MESSAGES, 4000U) == NULL);
  /* Many map entries with one key collapse to one. */
  femu_ps_buf_free(&in);
  femu_ps_buf_init(&in);
  for (size_t i = 0U; i < 3000U; i++) {
    uint8_t entry[9] = {0x12, 0x07, 0x0a, 0x01, (uint8_t)('a' + i % 3U), 0x12, 0x02, (uint8_t)('0' + i % 10U),
                        (uint8_t)('0' + (i / 10U) % 10U)};
    femu_ps_buf_bytes(&in, entry, sizeof(entry));
  }
  msg = ps2_decode(FEMU_PS_PB_DESC_TOPIC, (const uint8_t *)in.ptr, in.len);
  CHECK(msg != NULL && femu_ps_pb_count(msg, FEMU_PS_PB_TOPIC__LABELS) == 3U);
  /* The last entries were i = 2997 ("a"), 2998 ("b"), 2999 ("c"). */
  CHECK(ps2_slice_is(femu_ps_pb_entry(msg, FEMU_PS_PB_TOPIC__LABELS, 0U)->key, "a"));
  CHECK(ps2_slice_is(femu_ps_pb_entry(msg, FEMU_PS_PB_TOPIC__LABELS, 0U)->value.bytes, "79"));
  CHECK(ps2_slice_is(femu_ps_pb_entry(msg, FEMU_PS_PB_TOPIC__LABELS, 1U)->value.bytes, "89"));
  CHECK(ps2_slice_is(femu_ps_pb_entry(msg, FEMU_PS_PB_TOPIC__LABELS, 2U)->value.bytes, "99"));
  CHECK(femu_ps_pb_entry(msg, FEMU_PS_PB_TOPIC__LABELS, 3U) == NULL);
  femu_ps_buf_free(&in);
  /* An input of 4 GiB or more is refused before it is read. */
  static const uint8_t kOne[1] = {0U};
  CHECK(femu_ps_pb_decode(&ps2_arena, FEMU_PS_PB_DESC_TOPIC, kOne, (size_t)UINT32_MAX, &err) == NULL);
  CHECK(err.status == FEMU_PS_PB_ERR_RESOURCE);
  ps2_end();
}

/* --- prost's encoding --- */

static FEMU_TEST_NOINLINE void test_ps_2_encode_vectors(void) {
  ps2_begin();
  CHECK(ps2_recodes(FEMU_PS_PB_DESC_MESSAGE_TRANSFORM, PS2_BYTES(0x20, 1), PS2_BYTES(0x20, 1)));
  CHECK(ps2_recodes(FEMU_PS_PB_DESC_BIG_QUERY_CONFIG, PS2_BYTES(0x10, 1, 0x3a, 1, 'a'),
                    PS2_BYTES(0x10, 1, 0x3a, 1, 'a')));
  CHECK(ps2_recodes(FEMU_PS_PB_DESC_CLOUD_STORAGE_CONFIG, PS2_BYTES(0x5a, 1, 'a'), PS2_BYTES(0x5a, 1, 'a')));
  femu_arena_t *a = &ps2_arena;
  /* Defaults are left out; a map is written in key order whatever the insertion order. */
  femu_ps_pb_msg_t *topic = femu_ps_pb_new(a, FEMU_PS_PB_DESC_TOPIC);
  CHECK(topic != NULL && femu_ps_pb_is_default(topic));
  CHECK(ps2_encodes(topic, NULL, 0U));
  CHECK(femu_ps_pb_set_str(topic, FEMU_PS_PB_TOPIC__NAME, ps2_s("t")));
  CHECK(!femu_ps_pb_is_default(topic));
  CHECK(femu_ps_pb_map_put_str(a, topic, FEMU_PS_PB_TOPIC__LABELS, ps2_s("b"), ps2_s("2")));
  CHECK(femu_ps_pb_map_put_str(a, topic, FEMU_PS_PB_TOPIC__LABELS, ps2_s("a"), ps2_s("0")));
  CHECK(femu_ps_pb_map_put_str(a, topic, FEMU_PS_PB_TOPIC__LABELS, ps2_s("a"), ps2_s("1")));
  CHECK(ps2_slice_is(femu_ps_pb_map_get(topic, FEMU_PS_PB_TOPIC__LABELS, ps2_s("a"))->value.bytes, "1"));
  CHECK(ps2_encodes(topic, PS2_BYTES(0x0a, 0x01, 0x74, 0x12, 0x06, 0x0a, 0x01, 0x61, 0x12, 0x01, 0x31, 0x12, 0x06, 0x0a,
                                     0x01, 0x62, 0x12, 0x01, 0x32)));
  CHECK(femu_ps_pb_count(topic, FEMU_PS_PB_TOPIC__LABELS) == 2U);
  CHECK(ps2_slice_is(femu_ps_pb_map_get(topic, FEMU_PS_PB_TOPIC__LABELS, ps2_s("a"))->value.bytes, "1"));
  CHECK(femu_ps_pb_map_get(topic, FEMU_PS_PB_TOPIC__LABELS, ps2_s("c")) == NULL);
  CHECK(femu_ps_pb_map_get(topic, FEMU_PS_PB_TOPIC__LABELS, ps2_s("")) == NULL);
  /* A singular scalar set to its default is not written; setting the name back to "" drops it. */
  CHECK(femu_ps_pb_set_str(topic, FEMU_PS_PB_TOPIC__NAME, ps2_s("")));
  femu_ps_pb_clear(topic, FEMU_PS_PB_TOPIC__LABELS);
  CHECK(femu_ps_pb_count(topic, FEMU_PS_PB_TOPIC__LABELS) == 0U);
  CHECK(femu_ps_pb_is_default(topic) && ps2_encodes(topic, NULL, 0U));
  /* A present message is written even when empty. */
  CHECK(femu_ps_pb_mut_sub(a, topic, FEMU_PS_PB_TOPIC__MESSAGE_STORAGE_POLICY) != NULL);
  CHECK(!femu_ps_pb_is_default(topic));
  CHECK(ps2_encodes(topic, PS2_BYTES(0x1a, 0x00)));
  femu_ps_pb_clear(topic, FEMU_PS_PB_TOPIC__MESSAGE_STORAGE_POLICY);
  CHECK(ps2_encodes(topic, NULL, 0U));
  /* Map entries leave an empty key or value out. */
  CHECK(femu_ps_pb_map_put_str(a, topic, FEMU_PS_PB_TOPIC__LABELS, ps2_s(""), ps2_s("")));
  CHECK(ps2_encodes(topic, PS2_BYTES(0x12, 0x00)));
  CHECK(femu_ps_pb_map_put_str(a, topic, FEMU_PS_PB_TOPIC__LABELS, ps2_s(""), ps2_s("v")));
  CHECK(ps2_encodes(topic, PS2_BYTES(0x12, 0x03, 0x12, 0x01, 0x76)));
  CHECK(femu_ps_pb_map_put_str(a, topic, FEMU_PS_PB_TOPIC__LABELS, ps2_s("k"), ps2_s("")));
  CHECK(ps2_encodes(topic, PS2_BYTES(0x12, 0x03, 0x12, 0x01, 0x76, 0x12, 0x03, 0x0a, 0x01, 0x6b)));

  /* Field numbers above 15 take a two-byte key (Subscription.tags = 26). */
  femu_ps_pb_msg_t *sub = femu_ps_pb_new(a, FEMU_PS_PB_DESC_SUBSCRIPTION);
  CHECK(femu_ps_pb_map_put_str(a, sub, FEMU_PS_PB_SUBSCRIPTION__TAGS, ps2_s("a"), ps2_s("b")));
  CHECK(ps2_encodes(sub, PS2_BYTES(0xd2, 0x01, 0x06, 0x0a, 0x01, 0x61, 0x12, 0x01, 0x62)));
  /* A negative int32 is sign-extended to ten bytes; fields are written in tag order, not declaration order
     (push_config = 4 is declared before ack_deadline_seconds = 5, bigquery_config = 18 before both). */
  sub = femu_ps_pb_new(a, FEMU_PS_PB_DESC_SUBSCRIPTION);
  CHECK(femu_ps_pb_set_i64(sub, FEMU_PS_PB_SUBSCRIPTION__ACK_DEADLINE_SECONDS, -1));
  CHECK(femu_ps_pb_mut_sub(a, sub, FEMU_PS_PB_SUBSCRIPTION__BIGQUERY_CONFIG) != NULL);
  CHECK(femu_ps_pb_mut_sub(a, sub, FEMU_PS_PB_SUBSCRIPTION__PUSH_CONFIG) != NULL);
  CHECK(femu_ps_pb_set_i64(sub, FEMU_PS_PB_SUBSCRIPTION__RETAIN_ACKED_MESSAGES, 1));
  CHECK(ps2_encodes(sub, PS2_BYTES(0x22, 0x00, 0x28, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01, 0x38,
                                   0x01, 0x92, 0x01, 0x00)));

  /* A oneof is written where its smallest member number sorts (members 1, 2, 3, 5, 6; platform_logs_settings = 4). */
  femu_ps_pb_msg_t *ingestion = femu_ps_pb_new(a, FEMU_PS_PB_DESC_INGESTION_DATA_SOURCE_SETTINGS);
  CHECK(femu_ps_pb_mut_sub(a, ingestion, FEMU_PS_PB_INGESTION_DATA_SOURCE_SETTINGS__PLATFORM_LOGS_SETTINGS) != NULL);
  CHECK(femu_ps_pb_mut_sub(a, ingestion, FEMU_PS_PB_INGESTION_DATA_SOURCE_SETTINGS__CONFLUENT_CLOUD) != NULL);
  CHECK(ps2_encodes(ingestion, PS2_BYTES(0x32, 0x00, 0x22, 0x00)));
  /* Selecting another member clears the first. */
  CHECK(femu_ps_pb_mut_sub(a, ingestion, FEMU_PS_PB_INGESTION_DATA_SOURCE_SETTINGS__AWS_KINESIS) != NULL);
  CHECK(!femu_ps_pb_has(ingestion, FEMU_PS_PB_INGESTION_DATA_SOURCE_SETTINGS__CONFLUENT_CLOUD));
  CHECK(femu_ps_pb_sub(ingestion, FEMU_PS_PB_INGESTION_DATA_SOURCE_SETTINGS__CONFLUENT_CLOUD) == NULL);
  CHECK(femu_ps_pb_has(ingestion, FEMU_PS_PB_INGESTION_DATA_SOURCE_SETTINGS__PLATFORM_LOGS_SETTINGS));
  CHECK(ps2_encodes(ingestion, PS2_BYTES(0x0a, 0x00, 0x22, 0x00)));

  /* Oneof members and proto3 `optional` fields are written even at their default value. */
  femu_ps_pb_msg_t *value = femu_ps_pb_new(a, FEMU_PS_PB_DESC_VALUE);
  CHECK(ps2_encodes(value, NULL, 0U));
  CHECK(femu_ps_pb_set_i64(value, FEMU_PS_PB_VALUE__NULL_VALUE, 0));
  CHECK(femu_ps_pb_has(value, FEMU_PS_PB_VALUE__NULL_VALUE) && !femu_ps_pb_is_default(value));
  CHECK(ps2_encodes(value, PS2_BYTES(0x08, 0x00)));
  CHECK(femu_ps_pb_set_i64(value, FEMU_PS_PB_VALUE__BOOL_VALUE, 0));
  CHECK(!femu_ps_pb_has(value, FEMU_PS_PB_VALUE__NULL_VALUE));
  CHECK(ps2_encodes(value, PS2_BYTES(0x20, 0x00)));
  CHECK(femu_ps_pb_set_str(value, FEMU_PS_PB_VALUE__STRING_VALUE, ps2_s("")));
  CHECK(ps2_encodes(value, PS2_BYTES(0x1a, 0x00)));
  CHECK(femu_ps_pb_set_i64(value, FEMU_PS_PB_VALUE__NUMBER_VALUE, INT64_MIN)); /* the bits of -0.0 */
  CHECK(ps2_encodes(value, PS2_BYTES(0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80)));
  CHECK(femu_ps_pb_set_i64(value, FEMU_PS_PB_VALUE__NUMBER_VALUE, 0x3FF0000000000000LL)); /* 1.0 */
  CHECK(ps2_encodes(value, PS2_BYTES(0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf0, 0x3f)));
  femu_ps_pb_clear(value, FEMU_PS_PB_VALUE__NUMBER_VALUE);
  CHECK(femu_ps_pb_is_default(value) && ps2_encodes(value, NULL, 0U));
  femu_ps_pb_msg_t *text = femu_ps_pb_new(a, FEMU_PS_PB_DESC_INGESTION_DATA_SOURCE_SETTINGS_CLOUD_STORAGE_TEXT_FORMAT);
  CHECK(ps2_encodes(text, NULL, 0U));
  CHECK(femu_ps_pb_set_str(text, 0U, ps2_s("")));
  CHECK(femu_ps_pb_has(text, 0U));
  CHECK(ps2_encodes(text, PS2_BYTES(0x0a, 0x00)));

  /* A map of messages leaves a default value out of its entry, but not a set-to-zero oneof. */
  femu_ps_pb_msg_t *st = femu_ps_pb_new(a, FEMU_PS_PB_DESC_STRUCT);
  femu_ps_pb_msg_t *v = femu_ps_pb_map_put_sub(a, st, FEMU_PS_PB_STRUCT__FIELDS, ps2_s("k"));
  CHECK(v != NULL);
  CHECK(ps2_encodes(st, PS2_BYTES(0x0a, 0x03, 0x0a, 0x01, 0x6b)));
  CHECK(femu_ps_pb_set_i64(v, FEMU_PS_PB_VALUE__NULL_VALUE, 0));
  CHECK(ps2_encodes(st, PS2_BYTES(0x0a, 0x07, 0x0a, 0x01, 0x6b, 0x12, 0x02, 0x08, 0x00)));
  /* Putting the key again replaces the value with a fresh one. */
  v = femu_ps_pb_map_put_sub(a, st, FEMU_PS_PB_STRUCT__FIELDS, ps2_s("k"));
  CHECK(v != NULL && femu_ps_pb_is_default(v));
  CHECK(ps2_encodes(st, PS2_BYTES(0x0a, 0x03, 0x0a, 0x01, 0x6b)));
  CHECK(femu_ps_pb_count(st, FEMU_PS_PB_STRUCT__FIELDS) == 1U);

  /* Extremes of the 64-bit and 32-bit numbers. */
  femu_ps_pb_msg_t *ts = femu_ps_pb_new(a, FEMU_PS_PB_DESC_TIMESTAMP);
  CHECK(femu_ps_pb_set_i64(ts, FEMU_PS_PB_TIMESTAMP__SECONDS, INT64_MIN));
  CHECK(femu_ps_pb_set_i64(ts, FEMU_PS_PB_TIMESTAMP__NANOS, 999999999));
  CHECK(ps2_encodes(ts, PS2_BYTES(0x08, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01, 0x10, 0xff, 0x93,
                                  0xeb, 0xdc, 0x03)));
  CHECK(femu_ps_pb_set_i64(ts, FEMU_PS_PB_TIMESTAMP__SECONDS, INT64_MAX));
  CHECK(femu_ps_pb_set_i64(ts, FEMU_PS_PB_TIMESTAMP__NANOS, 0));
  CHECK(ps2_encodes(ts, PS2_BYTES(0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f)));

  /* Repeated strings and messages take one key each; this repeated int32 is written unpacked. */
  femu_ps_pb_msg_t *pull = femu_ps_pb_new(a, FEMU_PS_PB_DESC_STREAMING_PULL_REQUEST);
  CHECK(femu_ps_pb_add_i64(a, pull, FEMU_PS_PB_STREAMING_PULL_REQUEST__MODIFY_DEADLINE_SECONDS, 10));
  CHECK(femu_ps_pb_add_i64(a, pull, FEMU_PS_PB_STREAMING_PULL_REQUEST__MODIFY_DEADLINE_SECONDS, 300));
  CHECK(femu_ps_pb_add_str(a, pull, FEMU_PS_PB_STREAMING_PULL_REQUEST__ACK_IDS, ps2_s("x")));
  CHECK(femu_ps_pb_add_str(a, pull, FEMU_PS_PB_STREAMING_PULL_REQUEST__ACK_IDS, ps2_s("")));
  CHECK(ps2_encodes(pull, PS2_BYTES(0x12, 0x01, 0x78, 0x12, 0x00, 0x18, 0x0a, 0x18, 0xac, 0x02)));
  CHECK(femu_ps_pb_item_i64(pull, FEMU_PS_PB_STREAMING_PULL_REQUEST__MODIFY_DEADLINE_SECONDS, 1U) == 300);
  CHECK(femu_ps_pb_item_i64(pull, FEMU_PS_PB_STREAMING_PULL_REQUEST__MODIFY_DEADLINE_SECONDS, 2U) == 0);
  femu_ps_pb_msg_t *publish = femu_ps_pb_new(a, FEMU_PS_PB_DESC_PUBLISH_REQUEST);
  femu_ps_pb_msg_t *first = femu_ps_pb_add_sub(a, publish, FEMU_PS_PB_PUBLISH_REQUEST__MESSAGES);
  femu_ps_pb_msg_t *second = femu_ps_pb_add_sub(a, publish, FEMU_PS_PB_PUBLISH_REQUEST__MESSAGES);
  CHECK(first != NULL && second != NULL && first != second);
  CHECK(femu_ps_pb_set_str(second, FEMU_PS_PB_PUBSUB_MESSAGE__DATA, ps2_s("hi")));
  CHECK(ps2_encodes(publish, PS2_BYTES(0x12, 0x00, 0x12, 0x04, 0x0a, 0x02, 0x68, 0x69)));
  /* Lists grow past their first allocation without losing elements (a length prefix of two bytes: 200 x 2). */
  femu_ps_pb_msg_t *mask = femu_ps_pb_new(a, FEMU_PS_PB_DESC_FIELD_MASK);
  for (uint32_t i = 0U; i < 200U; i++) CHECK(femu_ps_pb_add_str(a, mask, FEMU_PS_PB_FIELD_MASK__PATHS, ps2_s("")));
  CHECK(femu_ps_pb_count(mask, FEMU_PS_PB_FIELD_MASK__PATHS) == 200U && femu_ps_pb_encoded_len(mask) == 400U);
  femu_ps_pb_msg_t *wrapper = femu_ps_pb_new(a, FEMU_PS_PB_DESC_UPDATE_TOPIC_REQUEST);
  femu_ps_pb_msg_t *inner = femu_ps_pb_mut_sub(a, wrapper, FEMU_PS_PB_UPDATE_TOPIC_REQUEST__UPDATE_MASK);
  CHECK(inner != NULL && inner == femu_ps_pb_mut_sub(a, wrapper, FEMU_PS_PB_UPDATE_TOPIC_REQUEST__UPDATE_MASK));
  for (uint32_t i = 0U; i < 64U; i++) CHECK(femu_ps_pb_add_str(a, inner, FEMU_PS_PB_FIELD_MASK__PATHS, ps2_s("")));
  CHECK(femu_ps_pb_encoded_len(wrapper) == 131U); /* key + two-byte length 128 + body */
  femu_ps_buf_t b;
  femu_ps_buf_init(&b);
  CHECK(femu_ps_pb_encode(wrapper, &b) && b.len == 131U);
  CHECK((uint8_t)b.ptr[0] == 0x12U && (uint8_t)b.ptr[1] == 0x80U && (uint8_t)b.ptr[2] == 0x01U);
  femu_ps_buf_free(&b);
  ps2_end();
}

/* --- Accessors are defensive: a wrong kind, cardinality or index yields the zero value --- */

static FEMU_TEST_NOINLINE void test_ps_2_accessors(void) {
  ps2_begin();
  femu_arena_t *a = &ps2_arena;
  femu_ps_pb_msg_t *topic = femu_ps_pb_new(a, FEMU_PS_PB_DESC_TOPIC);
  CHECK(topic != NULL);
  uint32_t beyond = FEMU_PS_PB_DESC_TOPIC->field_count;
  /* Out of range. */
  CHECK(!femu_ps_pb_has(topic, beyond) && femu_ps_pb_i64(topic, beyond) == 0 && femu_ps_pb_str(topic, beyond).len == 0U);
  CHECK(femu_ps_pb_sub(topic, beyond) == NULL && femu_ps_pb_count(topic, beyond) == 0U);
  CHECK(femu_ps_pb_entry(topic, beyond, 0U) == NULL && femu_ps_pb_map_get(topic, beyond, ps2_s("a")) == NULL);
  CHECK(!femu_ps_pb_set_i64(topic, beyond, 1) && !femu_ps_pb_set_str(topic, beyond, ps2_s("x")));
  CHECK(femu_ps_pb_mut_sub(a, topic, beyond) == NULL && femu_ps_pb_add_sub(a, topic, beyond) == NULL);
  CHECK(!femu_ps_pb_add_i64(a, topic, beyond, 1) && !femu_ps_pb_add_str(a, topic, beyond, ps2_s("x")));
  CHECK(!femu_ps_pb_map_put_str(a, topic, beyond, ps2_s("k"), ps2_s("v")));
  CHECK(femu_ps_pb_map_put_sub(a, topic, beyond, ps2_s("k")) == NULL);
  femu_ps_pb_clear(topic, beyond);
  /* NULL message. */
  CHECK(!femu_ps_pb_has(NULL, 0U) && femu_ps_pb_i64(NULL, 0U) == 0 && femu_ps_pb_count(NULL, 0U) == 0U);
  CHECK(femu_ps_pb_sub(NULL, 0U) == NULL && femu_ps_pb_str(NULL, 0U).len == 0U);
  /* Wrong kind: name is a string, state a number, labels a map, message_transforms a repeated message. */
  CHECK(!femu_ps_pb_set_i64(topic, FEMU_PS_PB_TOPIC__NAME, 1));
  CHECK(!femu_ps_pb_set_str(topic, FEMU_PS_PB_TOPIC__STATE, ps2_s("x")));
  CHECK(!femu_ps_pb_set_str(topic, FEMU_PS_PB_TOPIC__LABELS, ps2_s("x")));
  CHECK(!femu_ps_pb_set_str(topic, FEMU_PS_PB_TOPIC__MESSAGE_STORAGE_POLICY, ps2_s("x")));
  CHECK(femu_ps_pb_mut_sub(a, topic, FEMU_PS_PB_TOPIC__NAME) == NULL);
  CHECK(femu_ps_pb_mut_sub(a, topic, FEMU_PS_PB_TOPIC__MESSAGE_TRANSFORMS) == NULL);
  CHECK(!femu_ps_pb_add_str(a, topic, FEMU_PS_PB_TOPIC__NAME, ps2_s("x")));
  CHECK(!femu_ps_pb_add_str(a, topic, FEMU_PS_PB_TOPIC__LABELS, ps2_s("x")));
  CHECK(!femu_ps_pb_add_str(a, topic, FEMU_PS_PB_TOPIC__MESSAGE_TRANSFORMS, ps2_s("x")));
  CHECK(!femu_ps_pb_add_i64(a, topic, FEMU_PS_PB_TOPIC__STATE, 1));
  CHECK(femu_ps_pb_add_sub(a, topic, FEMU_PS_PB_TOPIC__MESSAGE_STORAGE_POLICY) == NULL);
  CHECK(femu_ps_pb_add_sub(a, topic, FEMU_PS_PB_TOPIC__LABELS) == NULL);
  CHECK(!femu_ps_pb_map_put_str(a, topic, FEMU_PS_PB_TOPIC__NAME, ps2_s("k"), ps2_s("v")));
  CHECK(!femu_ps_pb_map_put_str(a, topic, FEMU_PS_PB_TOPIC__MESSAGE_TRANSFORMS, ps2_s("k"), ps2_s("v")));
  CHECK(femu_ps_pb_map_put_sub(a, topic, FEMU_PS_PB_TOPIC__LABELS, ps2_s("k")) == NULL);
  CHECK(femu_ps_pb_is_default(topic));
  CHECK(femu_ps_pb_set_str(topic, FEMU_PS_PB_TOPIC__NAME, ps2_s("n")));
  CHECK(femu_ps_pb_set_i64(topic, FEMU_PS_PB_TOPIC__STATE, 2));
  CHECK(femu_ps_pb_map_put_str(a, topic, FEMU_PS_PB_TOPIC__LABELS, ps2_s("k"), ps2_s("v")));
  CHECK(femu_ps_pb_add_sub(a, topic, FEMU_PS_PB_TOPIC__MESSAGE_TRANSFORMS) != NULL);
  CHECK(femu_ps_pb_i64(topic, FEMU_PS_PB_TOPIC__NAME) == 0 && femu_ps_pb_i64(topic, FEMU_PS_PB_TOPIC__LABELS) == 0);
  CHECK(femu_ps_pb_str(topic, FEMU_PS_PB_TOPIC__STATE).len == 0U);
  CHECK(femu_ps_pb_str(topic, FEMU_PS_PB_TOPIC__LABELS).len == 0U);
  CHECK(femu_ps_pb_sub(topic, FEMU_PS_PB_TOPIC__NAME) == NULL);
  CHECK(femu_ps_pb_sub(topic, FEMU_PS_PB_TOPIC__MESSAGE_TRANSFORMS) == NULL);
  CHECK(femu_ps_pb_sub(topic, FEMU_PS_PB_TOPIC__MESSAGE_STORAGE_POLICY) == NULL); /* unset */
  CHECK(femu_ps_pb_count(topic, FEMU_PS_PB_TOPIC__NAME) == 0U);
  CHECK(femu_ps_pb_count(topic, FEMU_PS_PB_TOPIC__LABELS) == 1U);
  CHECK(femu_ps_pb_count(topic, FEMU_PS_PB_TOPIC__MESSAGE_TRANSFORMS) == 1U);
  CHECK(!femu_ps_pb_has(topic, FEMU_PS_PB_TOPIC__LABELS)); /* `has` is for optional and oneof fields */
  CHECK(femu_ps_pb_item_str(topic, FEMU_PS_PB_TOPIC__MESSAGE_TRANSFORMS, 0U).len == 0U);
  CHECK(femu_ps_pb_item_i64(topic, FEMU_PS_PB_TOPIC__MESSAGE_TRANSFORMS, 0U) == 0);
  CHECK(femu_ps_pb_item_sub(topic, FEMU_PS_PB_TOPIC__MESSAGE_TRANSFORMS, 0U) != NULL);
  CHECK(femu_ps_pb_item_sub(topic, FEMU_PS_PB_TOPIC__MESSAGE_TRANSFORMS, 1U) == NULL);
  CHECK(femu_ps_pb_item_sub(topic, FEMU_PS_PB_TOPIC__LABELS, 0U) == NULL);
  CHECK(femu_ps_pb_entry(topic, FEMU_PS_PB_TOPIC__MESSAGE_TRANSFORMS, 0U) == NULL);
  CHECK(femu_ps_pb_entry(topic, FEMU_PS_PB_TOPIC__LABELS, 0U) != NULL);
  CHECK(femu_ps_pb_entry(topic, FEMU_PS_PB_TOPIC__LABELS, 1U) == NULL);
  CHECK(femu_ps_pb_map_get(topic, FEMU_PS_PB_TOPIC__MESSAGE_TRANSFORMS, ps2_s("k")) == NULL);
  CHECK(femu_ps_pb_bool(topic, FEMU_PS_PB_TOPIC__STATE) && !femu_ps_pb_bool(topic, FEMU_PS_PB_TOPIC__SATISFIES_PZS));
  femu_ps_pb_msg_t *mask = femu_ps_pb_new(a, FEMU_PS_PB_DESC_FIELD_MASK);
  CHECK(femu_ps_pb_add_str(a, mask, FEMU_PS_PB_FIELD_MASK__PATHS, ps2_s("p")));
  CHECK(ps2_slice_is(femu_ps_pb_item_str(mask, FEMU_PS_PB_FIELD_MASK__PATHS, 0U), "p"));
  CHECK(femu_ps_pb_item_str(mask, FEMU_PS_PB_FIELD_MASK__PATHS, 1U).len == 0U);
  CHECK(femu_ps_pb_item_i64(mask, FEMU_PS_PB_FIELD_MASK__PATHS, 0U) == 0);
  CHECK(femu_ps_pb_item_sub(mask, FEMU_PS_PB_FIELD_MASK__PATHS, 0U) == NULL);
  CHECK(!femu_ps_pb_add_i64(a, mask, FEMU_PS_PB_FIELD_MASK__PATHS, 1));
  /* Clearing a oneof member leaves its group empty; clearing a singular zeroes it. */
  femu_ps_pb_msg_t *value = femu_ps_pb_new(a, FEMU_PS_PB_DESC_VALUE);
  CHECK(femu_ps_pb_mut_sub(a, value, FEMU_PS_PB_VALUE__LIST_VALUE) != NULL);
  femu_ps_pb_clear(value, FEMU_PS_PB_VALUE__LIST_VALUE);
  CHECK(femu_ps_pb_is_default(value) && femu_ps_pb_sub(value, FEMU_PS_PB_VALUE__LIST_VALUE) == NULL);
  femu_ps_pb_clear(topic, FEMU_PS_PB_TOPIC__STATE);
  CHECK(femu_ps_pb_i64(topic, FEMU_PS_PB_TOPIC__STATE) == 0);
  /* An allocation failure surfaces as NULL / false. */
  femu_arena_t tiny;
  CHECK(femu_arena_init_bounded(&tiny, 64U, 512U));
  femu_ps_pb_msg_t *small = femu_ps_pb_new(&tiny, FEMU_PS_PB_DESC_FIELD_MASK);
  bool failed = small == NULL;
  for (uint32_t i = 0U; !failed && i < 1000U; i++) {
    failed = !femu_ps_pb_add_str(&tiny, small, FEMU_PS_PB_FIELD_MASK__PATHS, ps2_s("x"));
  }
  CHECK(failed);
  CHECK(femu_ps_pb_new(&tiny, FEMU_PS_PB_DESC_SUBSCRIPTION) == NULL);
  femu_arena_destroy(&tiny);
  ps2_end();
}

/* --- The generated schema --- */

static FEMU_TEST_NOINLINE void test_ps_2_schema_tables(void) {
  CHECK((uint32_t)FEMU_PS_PB_T_COUNT == 87U);
  CHECK(femu_ps_pb_desc_by_name(ps2_s("google.pubsub.v1.Topic")) == FEMU_PS_PB_DESC_TOPIC);
  CHECK(femu_ps_pb_desc_by_name(ps2_s("google.protobuf.Timestamp")) == FEMU_PS_PB_DESC_TIMESTAMP);
  CHECK(femu_ps_pb_desc_by_name(ps2_s("google.pubsub.v1.Subscription.AnalyticsHubSubscriptionInfo")) != NULL);
  CHECK(femu_ps_pb_desc_by_name(ps2_s("google.pubsub.v1.Topi")) == NULL);
  CHECK(femu_ps_pb_desc_by_name(ps2_s("google.pubsub.v1.Topics")) == NULL);
  CHECK(femu_ps_pb_desc_by_name(ps2_s("")) == NULL);
  size_t fields = 0U;
  for (uint32_t t = 0U; t < (uint32_t)FEMU_PS_PB_T_COUNT; t++) {
    const femu_ps_pb_desc_t *d = &femu_ps_pb_descs[t];
    CHECK(d->full_name != NULL && d->rust_name != NULL);
    CHECK(femu_ps_pb_desc_by_name(ps2_s(d->full_name)) == d);
    fields += d->field_count;
    bool seen[64] = {false};
    CHECK(d->field_count <= 64U);
    uint32_t previous_key = 0U;
    for (uint32_t i = 0U; i < d->field_count; i++) {
      const femu_ps_pb_field_t *f = &d->fields[i];
      CHECK(f->number >= 1U && f->number < (1U << 29U));
      CHECK((f->kind == FEMU_PS_PB_KIND_MESSAGE) == (f->sub != NULL));
      CHECK((f->card == FEMU_PS_PB_CARD_ONEOF) == (f->oneof != 0U));
      CHECK(f->card != FEMU_PS_PB_CARD_MAP || f->kind == FEMU_PS_PB_KIND_STRING || f->kind == FEMU_PS_PB_KIND_MESSAGE);
      CHECK(f->packed == 0U || (f->card == FEMU_PS_PB_CARD_REPEATED && ps2_kind_is_varint(f->kind)));
      for (uint32_t k = 0U; k < i; k++) CHECK(d->fields[k].number != f->number);
      /* encode_order is a permutation whose keys (a oneof's smallest number, else the number) do not decrease. */
      uint32_t index = d->encode_order[i];
      CHECK(index < d->field_count && !seen[index]);
      seen[index] = true;
      const femu_ps_pb_field_t *e = &d->fields[index];
      uint32_t key = e->number;
      for (uint32_t k = 0U; k < d->field_count; k++) {
        if (e->oneof != 0U && d->fields[k].oneof == e->oneof && d->fields[k].number < key) key = d->fields[k].number;
      }
      CHECK(key >= previous_key);
      previous_key = key;
    }
  }
  CHECK(fields == 278U);
  /* The names prost reports: heck's UpperCamelCase for types, the oneof name for a member. */
  CHECK(strcmp(FEMU_PS_PB_DESC_AI_INFERENCE->rust_name, "AiInference") == 0);
  CHECK(strcmp(FEMU_PS_PB_DESC_JAVA_SCRIPT_UDF->rust_name, "JavaScriptUdf") == 0);
  CHECK(strcmp(FEMU_PS_PB_DESC_PUSH_CONFIG->fields[FEMU_PS_PB_PUSH_CONFIG__OIDC_TOKEN].rust_name,
               "authentication_method") == 0);
  CHECK(strcmp(FEMU_PS_PB_DESC_PUSH_CONFIG->fields[FEMU_PS_PB_PUSH_CONFIG__NO_WRAPPER].rust_name, "wrapper") == 0);
  CHECK(strcmp(FEMU_PS_PB_DESC_PUSH_CONFIG->fields[FEMU_PS_PB_PUSH_CONFIG__OIDC_TOKEN].name, "oidc_token") == 0);
  CHECK(strcmp(FEMU_PS_PB_DESC_SUBSCRIPTION->fields[FEMU_PS_PB_SUBSCRIPTION__ACK_DEADLINE_SECONDS].json_name,
               "ackDeadlineSeconds") == 0);
}

/* --- convert.rs: unsupported subscription fields --- */

static bool ps2_err_is(femu_ps_error_t *err, femu_ps_code_t code, const char *message) {
  bool ok = err->code == code && err->message != NULL && err->message_len == strlen(message) &&
            memcmp(err->message, message, err->message_len) == 0;
  if (!ok) {
    fprintf(stderr, "ps2: expected %s [%s]\n          got %s [%s]\n", femu_ps_code_name(code), message,
            femu_ps_code_name(err->code), femu_ps_error_message(err));
  }
  femu_ps_error_reset(err);
  return ok;
}

static FEMU_TEST_NOINLINE void test_ps_2_subscription_options(void) {
  ps2_begin();
  femu_arena_t *a = &ps2_arena;
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  femu_ps_pb_msg_t *sub = femu_ps_pb_new(a, FEMU_PS_PB_DESC_SUBSCRIPTION);
  CHECK(femu_ps_pb_validate_subscription_options(sub, &err) && err.code == FEMU_PS_OK);
  /* Every supported field may be set. */
  CHECK(femu_ps_pb_set_str(sub, FEMU_PS_PB_SUBSCRIPTION__NAME, ps2_s("projects/p/subscriptions/s")));
  CHECK(femu_ps_pb_set_i64(sub, FEMU_PS_PB_SUBSCRIPTION__ACK_DEADLINE_SECONDS, 30));
  CHECK(femu_ps_pb_set_i64(sub, FEMU_PS_PB_SUBSCRIPTION__RETAIN_ACKED_MESSAGES, 1));
  CHECK(femu_ps_pb_set_i64(sub, FEMU_PS_PB_SUBSCRIPTION__ENABLE_MESSAGE_ORDERING, 1));
  CHECK(femu_ps_pb_set_i64(sub, FEMU_PS_PB_SUBSCRIPTION__STATE, 1));
  CHECK(femu_ps_pb_map_put_str(a, sub, FEMU_PS_PB_SUBSCRIPTION__LABELS, ps2_s("k"), ps2_s("v")));
  CHECK(femu_ps_pb_mut_sub(a, sub, FEMU_PS_PB_SUBSCRIPTION__RETRY_POLICY) != NULL);
  CHECK(femu_ps_pb_mut_sub(a, sub, FEMU_PS_PB_SUBSCRIPTION__DEAD_LETTER_POLICY) != NULL);
  CHECK(femu_ps_pb_mut_sub(a, sub, FEMU_PS_PB_SUBSCRIPTION__EXPIRATION_POLICY) != NULL);
  CHECK(femu_ps_pb_mut_sub(a, sub, FEMU_PS_PB_SUBSCRIPTION__MESSAGE_RETENTION_DURATION) != NULL);
  CHECK(femu_ps_pb_mut_sub(a, sub, FEMU_PS_PB_SUBSCRIPTION__PUSH_CONFIG) != NULL);
  CHECK(femu_ps_pb_validate_subscription_options(sub, &err));

  /* Each unsupported field is refused by name, in the reference's order of precedence (convert.rs:263). */
  static const struct {
    uint32_t field;
    int how; /* 0 message, 1 bool, 2 repeated message, 3 map, 4 sink */
    const char *name;
  } kCases[] = {
      {FEMU_PS_PB_SUBSCRIPTION__TAGS, 3, "tags"},
      {FEMU_PS_PB_SUBSCRIPTION__MESSAGE_TRANSFORMS, 2, "message_transforms"},
      {FEMU_PS_PB_SUBSCRIPTION__ANALYTICS_HUB_SUBSCRIPTION_INFO, 0, "analytics_hub_subscription_info"},
      {FEMU_PS_PB_SUBSCRIPTION__TOPIC_MESSAGE_RETENTION_DURATION, 0, "topic_message_retention_duration"},
      {FEMU_PS_PB_SUBSCRIPTION__ENABLE_EXACTLY_ONCE_DELIVERY, 1, "enable_exactly_once_delivery"},
      {FEMU_PS_PB_SUBSCRIPTION__DETACHED, 1, "detached"},
      {FEMU_PS_PB_SUBSCRIPTION__BIGTABLE_CONFIG, 4, "bigtable_config"},
      {FEMU_PS_PB_SUBSCRIPTION__CLOUD_STORAGE_CONFIG, 4, "cloud_storage_config"},
      {FEMU_PS_PB_SUBSCRIPTION__BIGQUERY_CONFIG, 4, "bigquery_config"},
  };
  /* The fields accumulate from the lowest precedence up, so each step must report the newest one. */
  for (size_t i = 0U; i < sizeof(kCases) / sizeof(kCases[0]); i++) {
    switch (kCases[i].how) {
      case 0:
        CHECK(femu_ps_pb_mut_sub(a, sub, kCases[i].field) != NULL);
        break;
      case 1:
        CHECK(femu_ps_pb_set_i64(sub, kCases[i].field, 1));
        break;
      case 2:
        CHECK(femu_ps_pb_add_sub(a, sub, kCases[i].field) != NULL);
        break;
      case 4: {
        femu_ps_pb_msg_t *sink = femu_ps_pb_mut_sub(a, sub, kCases[i].field);
        /* The table or bucket is the first field in each sink. */
        CHECK(sink && femu_ps_pb_set_str(sink, 0U, ps2_s("t")));
        break;
      }
      default:
        CHECK(femu_ps_pb_map_put_str(a, sub, kCases[i].field, ps2_s("k"), ps2_s("v")));
        break;
    }
    char expected[128];
    snprintf(expected, sizeof(expected), "subscription.%s is not supported by the Pub/Sub emulator", kCases[i].name);
    CHECK(!femu_ps_pb_validate_subscription_options(sub, &err));
    CHECK(ps2_err_is(&err, FEMU_PS_UNIMPLEMENTED, expected));
  }
  /* Each alone, too. */
  for (size_t i = 0U; i < sizeof(kCases) / sizeof(kCases[0]); i++) {
    femu_ps_pb_msg_t *one = femu_ps_pb_new(a, FEMU_PS_PB_DESC_SUBSCRIPTION);
    if (kCases[i].how == 0) CHECK(femu_ps_pb_mut_sub(a, one, kCases[i].field) != NULL);
    if (kCases[i].how == 1) CHECK(femu_ps_pb_set_i64(one, kCases[i].field, 1));
    if (kCases[i].how == 2) CHECK(femu_ps_pb_add_sub(a, one, kCases[i].field) != NULL);
    if (kCases[i].how == 3) CHECK(femu_ps_pb_map_put_str(a, one, kCases[i].field, ps2_s("k"), ps2_s("v")));
    if (kCases[i].how == 4) {
      femu_ps_pb_msg_t *sink = femu_ps_pb_mut_sub(a, one, kCases[i].field);
      CHECK(sink && femu_ps_pb_validate_subscription_options(one, &err));
      CHECK(femu_ps_pb_set_str(sink, 0U, ps2_s("t")));
    }
    CHECK(!femu_ps_pb_validate_subscription_options(one, &err));
    CHECK(err.code == FEMU_PS_UNIMPLEMENTED && strstr(err.message, kCases[i].name) != NULL);
    femu_ps_error_reset(&err);
  }

  /* Push options (convert.rs:171): an OIDC token is admitted only when empty; either wrapper is refused. */
  CHECK(femu_ps_pb_validate_push_config_options(NULL, &err));
  femu_ps_pb_msg_t *push = femu_ps_pb_new(a, FEMU_PS_PB_DESC_PUSH_CONFIG);
  CHECK(femu_ps_pb_set_str(push, FEMU_PS_PB_PUSH_CONFIG__PUSH_ENDPOINT, ps2_s("https://example.com/push")));
  CHECK(femu_ps_pb_map_put_str(a, push, FEMU_PS_PB_PUSH_CONFIG__ATTRIBUTES, ps2_s("x-goog-version"), ps2_s("v1")));
  CHECK(femu_ps_pb_validate_push_config_options(push, &err));
  femu_ps_pb_msg_t *oidc = femu_ps_pb_mut_sub(a, push, FEMU_PS_PB_PUSH_CONFIG__OIDC_TOKEN);
  CHECK(oidc != NULL && femu_ps_pb_validate_push_config_options(push, &err));
  static const char kAuth[] = "subscription.push_config.authentication_method is not supported by the Pub/Sub emulator";
  CHECK(femu_ps_pb_set_str(push, FEMU_PS_PB_PUSH_CONFIG__PUSH_ENDPOINT, ps2_s("")));
  static const char kWrapper[] = "pushConfig wrapper requires pushEndpoint";
  CHECK(femu_ps_pb_set_str(oidc, FEMU_PS_PB_PUSH_CONFIG_OIDC_TOKEN__AUDIENCE, ps2_s("aud")));
  CHECK(!femu_ps_pb_validate_push_config_options(push, &err) && ps2_err_is(&err, FEMU_PS_UNIMPLEMENTED, kAuth));
  CHECK(femu_ps_pb_set_str(oidc, FEMU_PS_PB_PUSH_CONFIG_OIDC_TOKEN__AUDIENCE, ps2_s("")));
  CHECK(femu_ps_pb_set_str(oidc, FEMU_PS_PB_PUSH_CONFIG_OIDC_TOKEN__SERVICE_ACCOUNT_EMAIL, ps2_s("a@b")));
  CHECK(!femu_ps_pb_validate_push_config_options(push, &err) && ps2_err_is(&err, FEMU_PS_UNIMPLEMENTED, kAuth));
  /* The authentication method is judged before the wrapper. */
  CHECK(femu_ps_pb_mut_sub(a, push, FEMU_PS_PB_PUSH_CONFIG__NO_WRAPPER) != NULL);
  CHECK(!femu_ps_pb_validate_push_config_options(push, &err) && ps2_err_is(&err, FEMU_PS_UNIMPLEMENTED, kAuth));
  CHECK(femu_ps_pb_set_str(oidc, FEMU_PS_PB_PUSH_CONFIG_OIDC_TOKEN__SERVICE_ACCOUNT_EMAIL, ps2_s("")));
  CHECK(!femu_ps_pb_validate_push_config_options(push, &err) && ps2_err_is(&err, FEMU_PS_INVALID_ARGUMENT, kWrapper));
  CHECK(femu_ps_pb_mut_sub(a, push, FEMU_PS_PB_PUSH_CONFIG__PUBSUB_WRAPPER) != NULL);
  CHECK(!femu_ps_pb_validate_push_config_options(push, &err) && ps2_err_is(&err, FEMU_PS_INVALID_ARGUMENT, kWrapper));
  /* A subscription's push config goes through the same check, after its own fields. */
  femu_ps_pb_msg_t *with_push = femu_ps_pb_new(a, FEMU_PS_PB_DESC_SUBSCRIPTION);
  femu_ps_pb_msg_t *nested = femu_ps_pb_mut_sub(a, with_push, FEMU_PS_PB_SUBSCRIPTION__PUSH_CONFIG);
  CHECK(femu_ps_pb_mut_sub(a, nested, FEMU_PS_PB_PUSH_CONFIG__PUBSUB_WRAPPER) != NULL);
  CHECK(!femu_ps_pb_validate_subscription_options(with_push, &err));
  CHECK(ps2_err_is(&err, FEMU_PS_INVALID_ARGUMENT, kWrapper));
  CHECK(femu_ps_pb_set_i64(with_push, FEMU_PS_PB_SUBSCRIPTION__DETACHED, 1));
  CHECK(!femu_ps_pb_validate_subscription_options(with_push, &err));
  CHECK(ps2_err_is(&err, FEMU_PS_UNIMPLEMENTED, "subscription.detached is not supported by the Pub/Sub emulator"));

  /* The strict ack deadline (convert.rs:598): 0 or 10..=600. */
  static const int32_t kGood[] = {0, 10, 11, 599, 600};
  static const int32_t kBad[] = {-1, 1, 9, 601, INT32_MAX, INT32_MIN};
  for (size_t i = 0U; i < 5U; i++) {
    CHECK(femu_ps_pb_strict_ack_deadline_ok(kGood[i]) && femu_ps_pb_validate_strict_ack_deadline(kGood[i], &err));
  }
  for (size_t i = 0U; i < 6U; i++) {
    CHECK(!femu_ps_pb_strict_ack_deadline_ok(kBad[i]) && !femu_ps_pb_validate_strict_ack_deadline(kBad[i], &err));
    CHECK(err.code == FEMU_PS_INVALID_ARGUMENT);
    femu_ps_error_reset(&err);
  }
  CHECK(!femu_ps_pb_validate_strict_ack_deadline(9, &err));
  CHECK(ps2_err_is(&err, FEMU_PS_INVALID_ARGUMENT,
                   "Invalid ack deadline given (ack_deadline=9). The ack deadline must be between 10 and 600 "
                   "seconds."));
  CHECK(!femu_ps_pb_validate_strict_ack_deadline(INT32_MIN, &err));
  CHECK(ps2_err_is(&err, FEMU_PS_INVALID_ARGUMENT,
                   "Invalid ack deadline given (ack_deadline=-2147483648). The ack deadline must be between 10 and "
                   "600 seconds."));
  ps2_end();
}

/* --- convert.rs: topic fields per profile --- */

static FEMU_TEST_NOINLINE void test_ps_2_topic_options(void) {
  ps2_begin();
  femu_arena_t *a = &ps2_arena;
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  static const char kPolicy[] =
      "topic.message_storage_policy is not supported by the strict profile: production checks every "
      "allowed_persistence_regions entry against Google Cloud's list of Pub/Sub regions and answers INVALID_ARGUMENT "
      "for one it does not know, and Fireemu has no cited copy of that list to check against, so it cannot give "
      "production's answer. Leave message_storage_policy out, or select the emulator profile (profile = \"emulator\"), "
      "which stores the policy as given and returns it from get, list and update, as the official emulator does";
  static const char kKms[] =
      "topic.kms_key_name is refused by the strict profile: production checks the key against Cloud KMS and the "
      "Pub/Sub service agent's access to it; Fireemu has no Cloud KMS inventory, and production's answer is not "
      "recorded. Leave the field out, or select profile = \"emulator\", which stores it as given and returns it from "
      "get and list";
  static const char kTags[] =
      "topic.tags is refused by the strict profile: production checks Resource Manager tag keys and values and the "
      "caller's permission to bind them; Fireemu has no tag inventory, and production's answer is not recorded. Leave "
      "the field out, or select profile = \"emulator\", which stores it as given and returns it from get and list";

  /* Supported and output-only fields pass in both profiles (convert.rs:1041). */
  femu_ps_pb_msg_t *plain = femu_ps_pb_new(a, FEMU_PS_PB_DESC_TOPIC);
  CHECK(femu_ps_pb_validate_topic_options(plain, true, &err) && femu_ps_pb_validate_topic_options(plain, false, &err));
  CHECK(femu_ps_pb_set_str(plain, FEMU_PS_PB_TOPIC__NAME, ps2_s("projects/p/topics/t")));
  CHECK(femu_ps_pb_map_put_str(a, plain, FEMU_PS_PB_TOPIC__LABELS, ps2_s("env"), ps2_s("test")));
  CHECK(femu_ps_pb_set_i64(plain, FEMU_PS_PB_TOPIC__SATISFIES_PZS, 1));
  CHECK(femu_ps_pb_set_i64(plain, FEMU_PS_PB_TOPIC__STATE, 1));
  CHECK(femu_ps_pb_mut_sub(a, plain, FEMU_PS_PB_TOPIC__MESSAGE_RETENTION_DURATION) != NULL);
  CHECK(femu_ps_pb_validate_topic_options(plain, true, &err) && femu_ps_pb_validate_topic_options(plain, false, &err));

  /* One field at a time: refused in both profiles, or in strict only. */
  static const struct {
    uint32_t field;
    int how; /* 0 message, 2 repeated message, 3 map, 4 string */
    bool strict_only;
    const char *message;
  } kCases[] = {
      {FEMU_PS_PB_TOPIC__SCHEMA_SETTINGS, 0, false, "topic.schema_settings is not supported by the Pub/Sub emulator"},
      {FEMU_PS_PB_TOPIC__KMS_KEY_NAME, 4, true, kKms},
      {FEMU_PS_PB_TOPIC__MESSAGE_STORAGE_POLICY, 0, true, kPolicy},
      {FEMU_PS_PB_TOPIC__INGESTION_DATA_SOURCE_SETTINGS, 0, false,
       "topic.ingestion_data_source_settings is not supported by the Pub/Sub emulator"},
      {FEMU_PS_PB_TOPIC__MESSAGE_TRANSFORMS, 2, false,
       "topic.message_transforms is not supported by the Pub/Sub emulator"},
      {FEMU_PS_PB_TOPIC__TAGS, 3, true, kTags},
  };
  size_t count = sizeof(kCases) / sizeof(kCases[0]);
  for (size_t i = 0U; i < count; i++) {
    femu_ps_pb_msg_t *topic = femu_ps_pb_new(a, FEMU_PS_PB_DESC_TOPIC);
    if (kCases[i].how == 0) CHECK(femu_ps_pb_mut_sub(a, topic, kCases[i].field) != NULL);
    if (kCases[i].how == 2) CHECK(femu_ps_pb_add_sub(a, topic, kCases[i].field) != NULL);
    if (kCases[i].how == 3) CHECK(femu_ps_pb_map_put_str(a, topic, kCases[i].field, ps2_s("env"), ps2_s("test")));
    if (kCases[i].how == 4) CHECK(femu_ps_pb_set_str(topic, kCases[i].field, ps2_s("projects/p/locations/l/k")));
    CHECK(!femu_ps_pb_validate_topic_options(topic, true, &err));
    CHECK(ps2_err_is(&err, FEMU_PS_UNIMPLEMENTED, kCases[i].message));
    if (kCases[i].strict_only) {
      CHECK(femu_ps_pb_validate_topic_options(topic, false, &err) && err.code == FEMU_PS_OK);
    } else {
      CHECK(!femu_ps_pb_validate_topic_options(topic, false, &err));
      CHECK(ps2_err_is(&err, FEMU_PS_UNIMPLEMENTED, kCases[i].message));
    }
  }
  /* Precedence (convert.rs:357): set from the last to the first; strict always reports the newest. */
  femu_ps_pb_msg_t *all = femu_ps_pb_new(a, FEMU_PS_PB_DESC_TOPIC);
  const char *emulator_expected = NULL;
  for (size_t k = count; k > 0U; k--) {
    size_t i = k - 1U;
    if (kCases[i].how == 0) CHECK(femu_ps_pb_mut_sub(a, all, kCases[i].field) != NULL);
    if (kCases[i].how == 2) CHECK(femu_ps_pb_add_sub(a, all, kCases[i].field) != NULL);
    if (kCases[i].how == 3) CHECK(femu_ps_pb_map_put_str(a, all, kCases[i].field, ps2_s("env"), ps2_s("test")));
    if (kCases[i].how == 4) CHECK(femu_ps_pb_set_str(all, kCases[i].field, ps2_s("key")));
    CHECK(!femu_ps_pb_validate_topic_options(all, true, &err));
    CHECK(ps2_err_is(&err, FEMU_PS_UNIMPLEMENTED, kCases[i].message));
    if (!kCases[i].strict_only) emulator_expected = kCases[i].message;
    if (emulator_expected == NULL) {
      CHECK(femu_ps_pb_validate_topic_options(all, false, &err));
    } else {
      CHECK(!femu_ps_pb_validate_topic_options(all, false, &err));
      CHECK(ps2_err_is(&err, FEMU_PS_UNIMPLEMENTED, emulator_expected));
    }
  }
  ps2_end();
}

/* --- convert.rs: update masks --- */

static femu_ps_pb_msg_t *ps2_topic_update(const char *path, bool with_topic) {
  femu_ps_pb_msg_t *request = femu_ps_pb_new(&ps2_arena, FEMU_PS_PB_DESC_UPDATE_TOPIC_REQUEST);
  CHECK(request != NULL);
  if (with_topic) CHECK(femu_ps_pb_mut_sub(&ps2_arena, request, FEMU_PS_PB_UPDATE_TOPIC_REQUEST__TOPIC) != NULL);
  if (path != NULL) {
    femu_ps_pb_msg_t *mask = femu_ps_pb_mut_sub(&ps2_arena, request, FEMU_PS_PB_UPDATE_TOPIC_REQUEST__UPDATE_MASK);
    CHECK(mask != NULL && femu_ps_pb_add_str(&ps2_arena, mask, FEMU_PS_PB_FIELD_MASK__PATHS, ps2_s(path)));
  }
  return request;
}

static FEMU_TEST_NOINLINE void test_ps_2_update_masks(void) {
  ps2_begin();
  femu_arena_t *a = &ps2_arena;
  femu_ps_error_t err;
  femu_ps_error_init(&err);

  /* Subscription paths (convert.rs:232). */
  static const char *const kMutable[] = {"ack_deadline_seconds", "push_config", "labels", "expiration_policy",
                                         "retain_acked_messages", "message_retention_duration", "retry_policy",
                                         "dead_letter_policy"};
  for (size_t i = 0U; i < 8U; i++) CHECK(femu_ps_pb_validate_subscription_update_path(ps2_s(kMutable[i]), &err));
  static const char *const kImmutable[] = {"name", "topic", "enable_message_ordering", "filter"};
  for (size_t i = 0U; i < 4U; i++) {
    char expected[200];
    snprintf(expected, sizeof(expected),
             "Invalid update_mask provided in the UpdateSubscriptionRequest: the '%s' field in the Subscription is "
             "not mutable.",
             kImmutable[i]);
    CHECK(!femu_ps_pb_validate_subscription_update_path(ps2_s(kImmutable[i]), &err));
    CHECK(ps2_err_is(&err, FEMU_PS_INVALID_ARGUMENT, expected));
  }
  static const char *const kUnsupported[] = {"bigquery_config", "cloud_storage_config", "bigtable_config", "detached",
                                             "enable_exactly_once_delivery", "topic_message_retention_duration",
                                             "analytics_hub_subscription_info", "message_transforms", "tags", "state"};
  for (size_t i = 0U; i < 10U; i++) {
    char expected[200];
    snprintf(expected, sizeof(expected), "updating %s is not supported by the Pub/Sub emulator", kUnsupported[i]);
    CHECK(femu_ps_pb_is_declared_subscription_field(ps2_s(kUnsupported[i])));
    if (i < 3U || i == 7U) {
      CHECK(femu_ps_pb_validate_subscription_update_path(ps2_s(kUnsupported[i]), &err));
      continue;
    }
    CHECK(!femu_ps_pb_validate_subscription_update_path(ps2_s(kUnsupported[i]), &err));
    CHECK(ps2_err_is(&err, FEMU_PS_UNIMPLEMENTED, expected));
  }
  static const char *const kUnknown[] = {"", "pushConfig", "no_such_field", "labels.k", "Labels", "label", "labelss",
                                         "push_config.push_endpoint", " labels"};
  for (size_t i = 0U; i < 9U; i++) {
    char expected[300];
    snprintf(expected, sizeof(expected),
             "Invalid update_mask provided in the UpdateSubscriptionRequest: '%s' is not a known Subscription field. "
             "Note that field paths must be of the form 'push_config' rather than 'pushConfig'.",
             kUnknown[i]);
    CHECK(!femu_ps_pb_is_declared_subscription_field(ps2_s(kUnknown[i])));
    CHECK(!femu_ps_pb_validate_subscription_update_path(ps2_s(kUnknown[i]), &err));
    CHECK(ps2_err_is(&err, FEMU_PS_INVALID_ARGUMENT, expected));
  }
  /* A path with a NUL is unknown; the diagnostic carries it as given. */
  CHECK(!femu_ps_pb_validate_subscription_update_path(femu_slice_from_bytes((const uint8_t *)"labels\0", 7U), &err));
  CHECK(err.code == FEMU_PS_INVALID_ARGUMENT && err.message_len == strlen(
            "Invalid update_mask provided in the UpdateSubscriptionRequest: '' is not a known Subscription field. "
            "Note that field paths must be of the form 'push_config' rather than 'pushConfig'.") + 7U);
  femu_ps_error_reset(&err);
  /* A mask is judged path by path, the first failure deciding; no mask and an empty mask pass. */
  CHECK(femu_ps_pb_validate_subscription_update_mask(NULL, &err));
  femu_ps_pb_msg_t *mask = femu_ps_pb_new(a, FEMU_PS_PB_DESC_FIELD_MASK);
  CHECK(femu_ps_pb_validate_subscription_update_mask(mask, &err));
  CHECK(femu_ps_pb_add_str(a, mask, FEMU_PS_PB_FIELD_MASK__PATHS, ps2_s("labels")));
  CHECK(femu_ps_pb_add_str(a, mask, FEMU_PS_PB_FIELD_MASK__PATHS, ps2_s("retry_policy")));
  CHECK(femu_ps_pb_validate_subscription_update_mask(mask, &err));
  CHECK(femu_ps_pb_add_str(a, mask, FEMU_PS_PB_FIELD_MASK__PATHS, ps2_s("detached")));
  CHECK(femu_ps_pb_add_str(a, mask, FEMU_PS_PB_FIELD_MASK__PATHS, ps2_s("name")));
  CHECK(!femu_ps_pb_validate_subscription_update_mask(mask, &err));
  CHECK(ps2_err_is(&err, FEMU_PS_UNIMPLEMENTED, "updating detached is not supported by the Pub/Sub emulator"));

  /* Topic fields (convert.rs:296-325). */
  static const char *const kTopicDeclared[] = {"name", "labels", "message_storage_policy", "kms_key_name", "tags",
                                               "state", "satisfies_pzs", "message_retention_duration",
                                               "schema_settings", "ingestion_data_source_settings",
                                               "message_transforms"};
  for (size_t i = 0U; i < 11U; i++) CHECK(femu_ps_pb_is_declared_topic_field(ps2_s(kTopicDeclared[i])));
  CHECK(!femu_ps_pb_is_declared_topic_field(ps2_s("")) && !femu_ps_pb_is_declared_topic_field(ps2_s("topic")));
  CHECK(!femu_ps_pb_is_declared_topic_field(ps2_s("label")) && !femu_ps_pb_is_declared_topic_field(ps2_s("labelsx")));

  /* UpdateTopic (convert.rs:390). Without a mask the topic's own fields are checked; without either, nothing. */
  CHECK(femu_ps_pb_validate_topic_update_options(ps2_topic_update(NULL, false), true, &err));
  femu_ps_pb_msg_t *request = ps2_topic_update(NULL, true);
  CHECK(femu_ps_pb_validate_topic_update_options(request, true, &err));
  femu_ps_pb_msg_t *topic = femu_ps_pb_sub(request, FEMU_PS_PB_UPDATE_TOPIC_REQUEST__TOPIC);
  CHECK(femu_ps_pb_mut_sub(a, topic, FEMU_PS_PB_TOPIC__SCHEMA_SETTINGS) != NULL);
  CHECK(!femu_ps_pb_validate_topic_update_options(request, false, &err));
  CHECK(ps2_err_is(&err, FEMU_PS_UNIMPLEMENTED, "topic.schema_settings is not supported by the Pub/Sub emulator"));
  /* With a mask only the named paths matter, even when the topic carries an unsupported value (convert.rs:1075). */
  request = ps2_topic_update("labels", true);
  topic = femu_ps_pb_sub(request, FEMU_PS_PB_UPDATE_TOPIC_REQUEST__TOPIC);
  CHECK(femu_ps_pb_mut_sub(a, topic, FEMU_PS_PB_TOPIC__SCHEMA_SETTINGS) != NULL);
  CHECK(femu_ps_pb_validate_topic_update_options(request, true, &err));
  /* An empty mask is a mask: nothing to check. */
  request = ps2_topic_update(NULL, true);
  topic = femu_ps_pb_sub(request, FEMU_PS_PB_UPDATE_TOPIC_REQUEST__TOPIC);
  CHECK(femu_ps_pb_mut_sub(a, topic, FEMU_PS_PB_TOPIC__SCHEMA_SETTINGS) != NULL);
  CHECK(femu_ps_pb_mut_sub(a, request, FEMU_PS_PB_UPDATE_TOPIC_REQUEST__UPDATE_MASK) != NULL);
  CHECK(femu_ps_pb_validate_topic_update_options(request, true, &err));

  static const char *const kBothOk[] = {"labels", "name", "state", "satisfies_pzs", "message_retention_duration",
                                        "labels.env", "name.x.y"};
  for (size_t i = 0U; i < 7U; i++) {
    CHECK(femu_ps_pb_validate_topic_update_options(ps2_topic_update(kBothOk[i], true), true, &err));
    CHECK(femu_ps_pb_validate_topic_update_options(ps2_topic_update(kBothOk[i], false), false, &err));
  }
  static const char *const kNever[] = {"schema_settings", "ingestion_data_source_settings", "message_transforms",
                                       "schema_settings.schema", "message_transforms.x"};
  static const char *const kNeverHead[] = {"schema_settings", "ingestion_data_source_settings", "message_transforms",
                                           "schema_settings", "message_transforms"};
  for (size_t i = 0U; i < 5U; i++) {
    char expected[128];
    snprintf(expected, sizeof(expected), "topic.%s is not supported by the Pub/Sub emulator", kNeverHead[i]);
    for (int strict = 0; strict < 2; strict++) {
      CHECK(!femu_ps_pb_validate_topic_update_options(ps2_topic_update(kNever[i], true), strict == 1, &err));
      CHECK(ps2_err_is(&err, FEMU_PS_UNIMPLEMENTED, expected));
    }
  }
  /* Strict refuses the three stored-as-given fields with their own reasons, whatever follows the head. */
  static const char *const kStrictOnly[] = {"message_storage_policy",
                                            "message_storage_policy.allowed_persistence_regions",
                                            "message_storage_policy.enforce_in_transit", "kms_key_name",
                                            "message_storage_policy.anything"};
  for (size_t i = 0U; i < 5U; i++) {
    CHECK(!femu_ps_pb_validate_topic_update_options(ps2_topic_update(kStrictOnly[i], true), true, &err));
    CHECK(err.code == FEMU_PS_UNIMPLEMENTED && strstr(err.message, "profile = \"emulator\"") != NULL);
    CHECK(strstr(err.message, i == 3U ? "Cloud KMS" : "list of Pub/Sub regions") != NULL);
    femu_ps_error_reset(&err);
    if (i < 4U) CHECK(femu_ps_pb_validate_topic_update_options(ps2_topic_update(kStrictOnly[i], true), false, &err));
  }
  CHECK(!femu_ps_pb_validate_topic_update_options(ps2_topic_update("tags", true), true, &err));
  CHECK(err.code == FEMU_PS_UNIMPLEMENTED && strstr(err.message, "Resource Manager") != NULL);
  femu_ps_error_reset(&err);
  /* In the emulator profile tags are immutable. */
  CHECK(!femu_ps_pb_validate_topic_update_options(ps2_topic_update("tags", true), false, &err));
  CHECK(ps2_err_is(&err, FEMU_PS_INVALID_ARGUMENT,
                   "topic.tags is immutable: tags can only be set when the topic is created"));
  CHECK(!femu_ps_pb_validate_topic_update_options(ps2_topic_update("tags.env", true), false, &err));
  CHECK(ps2_err_is(&err, FEMU_PS_INVALID_ARGUMENT,
                   "topic.tags is immutable: tags can only be set when the topic is created"));
  /* Unknown heads and unknown policy members (convert.rs:1101). */
  static const char *const kUnknownTopic[] = {"message_storage_policy_x", "message_storage_policy.anything",
                                              "message_storage_policy.allowed_persistence_region",
                                              "message_storage_policy.enforce_in_transit.x", "", ".labels", "topic",
                                              "labelss", "messageStoragePolicy"};
  for (size_t i = 0U; i < 9U; i++) {
    char expected[128];
    snprintf(expected, sizeof(expected), "unknown update_mask path %s", kUnknownTopic[i]);
    CHECK(!femu_ps_pb_validate_topic_update_options(ps2_topic_update(kUnknownTopic[i], true), false, &err));
    CHECK(ps2_err_is(&err, FEMU_PS_INVALID_ARGUMENT, expected));
  }
  /* The first failing path decides. */
  request = ps2_topic_update("labels", true);
  mask = femu_ps_pb_sub(request, FEMU_PS_PB_UPDATE_TOPIC_REQUEST__UPDATE_MASK);
  CHECK(femu_ps_pb_add_str(a, mask, FEMU_PS_PB_FIELD_MASK__PATHS, ps2_s("nope")));
  CHECK(femu_ps_pb_add_str(a, mask, FEMU_PS_PB_FIELD_MASK__PATHS, ps2_s("schema_settings")));
  CHECK(!femu_ps_pb_validate_topic_update_options(request, false, &err));
  CHECK(ps2_err_is(&err, FEMU_PS_INVALID_ARGUMENT, "unknown update_mask path nope"));
  ps2_end();
}

/* --- Timestamps and durations --- */

static FEMU_TEST_NOINLINE void test_ps_2_time(void) {
  femu_ps_pb_time_t t;
  femu_ps_pb_time_from_nanos(0, &t);
  CHECK(t.seconds == 0 && t.nanos == 0);
  femu_ps_pb_time_from_nanos(999999999LL, &t);
  CHECK(t.seconds == 0 && t.nanos == 999999999);
  femu_ps_pb_time_from_nanos(1000000000LL, &t);
  CHECK(t.seconds == 1 && t.nanos == 0);
  femu_ps_pb_time_from_nanos(1500000000LL, &t);
  CHECK(t.seconds == 1 && t.nanos == 500000000);
  /* Before the epoch the division floors, so nanos stays non-negative (`div_euclid` / `rem_euclid`). */
  femu_ps_pb_time_from_nanos(-1LL, &t);
  CHECK(t.seconds == -1 && t.nanos == 999999999);
  femu_ps_pb_time_from_nanos(-1000000000LL, &t);
  CHECK(t.seconds == -1 && t.nanos == 0);
  femu_ps_pb_time_from_nanos(-1000000001LL, &t);
  CHECK(t.seconds == -2 && t.nanos == 999999999);
  femu_ps_pb_time_from_nanos(INT64_MAX, &t);
  CHECK(t.seconds == 9223372036LL && t.nanos == 854775807);
  femu_ps_pb_time_from_nanos(INT64_MIN, &t);
  CHECK(t.seconds == -9223372037LL && t.nanos == 145224192);

  CHECK(femu_ps_pb_duration_is_canonical(0, 0) && femu_ps_pb_duration_is_canonical(INT64_MAX, 999999999));
  CHECK(!femu_ps_pb_duration_is_canonical(-1, 0) && !femu_ps_pb_duration_is_canonical(0, -1));
  CHECK(!femu_ps_pb_duration_is_canonical(0, 1000000000) && !femu_ps_pb_duration_is_canonical(INT64_MIN, 0));
  CHECK(!femu_ps_pb_duration_is_canonical(1, INT32_MIN) && !femu_ps_pb_duration_is_canonical(1, INT32_MAX));

  ps2_begin();
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  femu_ps_pb_msg_t *d = femu_ps_pb_new(&ps2_arena, FEMU_PS_PB_DESC_DURATION);
  femu_ps_pb_time_t out = {7, 7};
  CHECK(femu_ps_pb_duration_read(d, false, &out, &err) && out.seconds == 0 && out.nanos == 0);
  femu_ps_pb_time_write(d, (femu_ps_pb_time_t){600, 999999999});
  CHECK(femu_ps_pb_duration_read(d, true, &out, &err) && out.seconds == 600 && out.nanos == 999999999);
  CHECK(ps2_encodes(d, PS2_BYTES(0x08, 0xd8, 0x04, 0x10, 0xff, 0x93, 0xeb, 0xdc, 0x03)));
  femu_ps_pb_time_write(d, (femu_ps_pb_time_t){-1, 0});
  CHECK(!femu_ps_pb_duration_read(d, false, &out, &err));
  CHECK(ps2_err_is(&err, FEMU_PS_INVALID_ARGUMENT, "duration must use non-negative canonical seconds and nanos"));
  CHECK(!femu_ps_pb_duration_read(d, true, &out, &err));
  CHECK(ps2_err_is(&err, FEMU_PS_INVALID_ARGUMENT,
                   "retry policy duration must use non-negative canonical seconds and nanos"));
  femu_ps_pb_time_write(d, (femu_ps_pb_time_t){1, 1000000000});
  CHECK(!femu_ps_pb_duration_read(d, false, &out, &err));
  femu_ps_error_reset(&err);
  femu_ps_pb_time_write(d, (femu_ps_pb_time_t){1, -1});
  CHECK(!femu_ps_pb_duration_read(d, false, &out, &err));
  femu_ps_error_reset(&err);
  /* A timestamp is read as given, negative nanos included (`from_timestamp` does not validate). */
  femu_ps_pb_msg_t *ts = ps2_decode(FEMU_PS_PB_DESC_TIMESTAMP,
                                    PS2_BYTES(0x08, 0x05, 0x10, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01));
  CHECK(ts != NULL);
  femu_ps_pb_time_t read = femu_ps_pb_timestamp_read(ts);
  CHECK(read.seconds == 5 && read.nanos == -1);
  ps2_end();
}

/* --- The production wording of not-found and already-exists (convert.rs:33) --- */

static bool ps2_wire_message(femu_ps_code_t code, const char *message, const char *expected) {
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  femu_ps_fail(&err, code, message);
  femu_ps_buf_t b;
  femu_ps_buf_init(&b);
  femu_ps_pb_wire_error_message(&err, &b);
  bool ok = !b.failed && b.len == strlen(expected) && memcmp(b.ptr, expected, b.len) == 0;
  if (!ok) fprintf(stderr, "ps2: wire message [%.*s], expected [%s]\n", (int)b.len, b.ptr, expected);
  femu_ps_buf_free(&b);
  femu_ps_error_reset(&err);
  return ok;
}

static FEMU_TEST_NOINLINE void test_ps_2_wire_error_message(void) {
  static const char *const kKinds[] = {"topic", "subscription", "snapshot", "dead-letter topic"};
  for (size_t i = 0U; i < 4U; i++) {
    char message[128];
    snprintf(message, sizeof(message), "%s projects/demo-app/resources/abc-1 not found", kKinds[i]);
    CHECK(ps2_wire_message(FEMU_PS_NOT_FOUND, message, "Resource not found (resource=abc-1)."));
    /* The suffix must be the one of the error's class. */
    CHECK(ps2_wire_message(FEMU_PS_ALREADY_EXISTS, message, message));
    CHECK(ps2_wire_message(FEMU_PS_INVALID_ARGUMENT, message, message));
    CHECK(ps2_wire_message(FEMU_PS_FAILED_PRECONDITION, message, message));
    snprintf(message, sizeof(message), "%s projects/demo-app/resources/abc-1 already exists", kKinds[i]);
    CHECK(ps2_wire_message(FEMU_PS_ALREADY_EXISTS, message,
                           "Resource already exists in the project (resource=abc-1)."));
    CHECK(ps2_wire_message(FEMU_PS_NOT_FOUND, message, message));
    CHECK(ps2_wire_message(FEMU_PS_UNIMPLEMENTED, message, message));
    CHECK(ps2_wire_message(FEMU_PS_RESOURCE_EXHAUSTED, message, message));
  }
  /* Everything else is passed through. */
  CHECK(ps2_wire_message(FEMU_PS_NOT_FOUND, "topic abc not found", "topic abc not found")); /* no '/' */
  CHECK(ps2_wire_message(FEMU_PS_NOT_FOUND, "topic  not found", "topic  not found"));
  CHECK(ps2_wire_message(FEMU_PS_NOT_FOUND, "topic not found", "topic not found"));
  CHECK(ps2_wire_message(FEMU_PS_NOT_FOUND, "schema projects/p/schemas/x not found", "schema projects/p/schemas/x not found"));
  CHECK(ps2_wire_message(FEMU_PS_NOT_FOUND, "topic projects/p/topics/x missing", "topic projects/p/topics/x missing"));
  CHECK(ps2_wire_message(FEMU_PS_NOT_FOUND, "Topic projects/p/topics/x not found", "Topic projects/p/topics/x not found"));
  CHECK(ps2_wire_message(FEMU_PS_NOT_FOUND, "", ""));
  CHECK(ps2_wire_message(FEMU_PS_NOT_FOUND, "topic", "topic"));
  CHECK(ps2_wire_message(FEMU_PS_NOT_FOUND, " not found", " not found"));
  CHECK(ps2_wire_message(FEMU_PS_ALREADY_EXISTS, "topic x/y not found", "topic x/y not found"));
  /* The leaf is what follows the last '/', which may be empty or contain spaces. */
  CHECK(ps2_wire_message(FEMU_PS_NOT_FOUND, "topic a/b/ not found", "Resource not found (resource=)."));
  CHECK(ps2_wire_message(FEMU_PS_NOT_FOUND, "topic /x not found", "Resource not found (resource=x)."));
  CHECK(ps2_wire_message(FEMU_PS_NOT_FOUND, "topic a/b already exists not found",
                         "Resource not found (resource=b already exists)."));
  CHECK(ps2_wire_message(FEMU_PS_ALREADY_EXISTS, "subscription a/b c already exists",
                         "Resource already exists in the project (resource=b c)."));
  /* An error without a message gives the empty string. */
  femu_ps_error_t none;
  femu_ps_error_init(&none);
  none.code = FEMU_PS_NOT_FOUND;
  femu_ps_buf_t b;
  femu_ps_buf_init(&b);
  femu_ps_pb_wire_error_message(&none, &b);
  CHECK(b.len == 0U && !b.failed);
  femu_ps_buf_free(&b);
}

/* --- Builders of the wire resources --- */

static FEMU_TEST_NOINLINE void test_ps_2_builders(void) {
  ps2_begin();
  femu_arena_t *a = &ps2_arena;
  femu_ps_attr_t labels[2] = {{ps2_s("b"), ps2_s("2")}, {ps2_s("a"), ps2_s("1")}};
  femu_ps_pb_msg_t *topic = femu_ps_pb_topic_new(a, ps2_s("projects/p/topics/t"), labels, 2U);
  CHECK(topic != NULL);
  CHECK(ps2_encodes(topic, PS2_BYTES(0x0a, 0x13, 'p', 'r', 'o', 'j', 'e', 'c', 't', 's', '/', 'p', '/', 't', 'o', 'p',
                                     'i', 'c', 's', '/', 't', 0x12, 0x06, 0x0a, 0x01, 0x61, 0x12, 0x01, 0x31, 0x12,
                                     0x06, 0x0a, 0x01, 0x62, 0x12, 0x01, 0x32)));
  topic = femu_ps_pb_topic_new(a, ps2_s("t"), NULL, 0U);
  CHECK(topic != NULL && ps2_encodes(topic, PS2_BYTES(0x0a, 0x01, 0x74)));

  femu_ps_attr_t attrs[1] = {{ps2_s("k"), ps2_s("v")}};
  femu_ps_message_t message = {ps2_s("hi"), attrs, 1U, ps2_s("o"), 0U};
  femu_ps_pb_msg_t *wire = femu_ps_pb_message_new(a, &message, ps2_s("7"), 1500000000LL);
  CHECK(wire != NULL);
  CHECK(ps2_encodes(wire, PS2_BYTES(0x0a, 0x02, 0x68, 0x69, 0x12, 0x06, 0x0a, 0x01, 0x6b, 0x12, 0x01, 0x76, 0x1a, 0x01,
                                    0x37, 0x22, 0x08, 0x08, 0x01, 0x10, 0x80, 0xca, 0xb5, 0xee, 0x01, 0x2a, 0x01,
                                    0x6f)));
  /* The publish time is present even at the epoch; before the epoch the seconds go negative and nanos stay positive. */
  femu_ps_message_t empty = {ps2_s(""), NULL, 0U, ps2_s(""), 0U};
  wire = femu_ps_pb_message_new(a, &empty, ps2_s(""), 0);
  CHECK(wire != NULL && ps2_encodes(wire, PS2_BYTES(0x22, 0x00)));
  wire = femu_ps_pb_message_new(a, &empty, ps2_s(""), -1);
  CHECK(wire != NULL);
  CHECK(ps2_encodes(wire, PS2_BYTES(0x22, 0x11, 0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01, 0x10,
                                    0xff, 0x93, 0xeb, 0xdc, 0x03)));

  femu_ps_pb_msg_t *snapshot = femu_ps_pb_snapshot_new(a, ps2_s("s"), ps2_s("t"), 2000000000LL, labels, 1U);
  CHECK(snapshot != NULL);
  CHECK(ps2_encodes(snapshot, PS2_BYTES(0x0a, 0x01, 0x73, 0x12, 0x01, 0x74, 0x1a, 0x02, 0x08, 0x02, 0x22, 0x06, 0x0a,
                                        0x01, 0x62, 0x12, 0x01, 0x32)));
  /* Allocation failures give NULL. */
  femu_arena_t tiny;
  CHECK(femu_arena_init_bounded(&tiny, 64U, 256U));
  bool failed = false;
  for (int i = 0; i < 64 && !failed; i++) {
    failed = femu_ps_pb_topic_new(&tiny, ps2_s("t"), labels, 2U) == NULL ||
             femu_ps_pb_message_new(&tiny, &message, ps2_s("7"), 1) == NULL ||
             femu_ps_pb_snapshot_new(&tiny, ps2_s("s"), ps2_s("t"), 1, labels, 2U) == NULL;
  }
  CHECK(failed);
  femu_arena_destroy(&tiny);
  ps2_end();
}

/* --- Shapes pubsub.proto does not use today (a packed repeated number, a double without presence), driven through
   a descriptor written here, so the generic engine stays right if the schema grows them --- */

static const femu_ps_pb_field_t ps2_synthetic_fields[] = {
    {1U, FEMU_PS_PB_KIND_INT32, FEMU_PS_PB_CARD_REPEATED, 0U, 1U, "nums", "nums", "nums", NULL},
    {2U, FEMU_PS_PB_KIND_DOUBLE, FEMU_PS_PB_CARD_SINGULAR, 0U, 0U, "ratio", "ratio", "ratio", NULL},
    {3U, FEMU_PS_PB_KIND_STRING, FEMU_PS_PB_CARD_SINGULAR, 0U, 0U, "note", "note", "note", NULL},
};
static const uint16_t ps2_synthetic_order[] = {0U, 1U, 2U};
static const femu_ps_pb_desc_t ps2_synthetic_desc = {"test.Synthetic", "Synthetic", ps2_synthetic_fields,
                                                     ps2_synthetic_order, 3U};

static FEMU_TEST_NOINLINE void test_ps_2_synthetic_schema(void) {
  ps2_begin();
  const femu_ps_pb_desc_t *desc = &ps2_synthetic_desc;
  /* Packed stays packed; the unpacked form is read too and written packed. An empty list writes nothing. */
  CHECK(ps2_recodes(desc, PS2_BYTES(0x0a, 0x03, 0x01, 0xac, 0x02), PS2_BYTES(0x0a, 0x03, 0x01, 0xac, 0x02)));
  CHECK(ps2_recodes(desc, PS2_BYTES(0x08, 0x01, 0x08, 0xac, 0x02), PS2_BYTES(0x0a, 0x03, 0x01, 0xac, 0x02)));
  CHECK(ps2_recodes(desc, PS2_BYTES(0x0a, 0x00), NULL, 0U));
  CHECK(ps2_recodes(desc, PS2_BYTES(0x0a, 0x01, 0x07), PS2_BYTES(0x0a, 0x01, 0x07)));
  /* A negative element takes ten bytes inside the packed run. */
  CHECK(ps2_recodes(desc, PS2_BYTES(0x08, 0xff, 0xff, 0xff, 0xff, 0x0f, 0x08, 0x02),
                    PS2_BYTES(0x0a, 0x0b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01, 0x02)));
  femu_ps_pb_msg_t *msg = ps2_decode(desc, PS2_BYTES(0x0a, 0x03, 0x01, 0xac, 0x02));
  CHECK(msg != NULL && femu_ps_pb_count(msg, 0U) == 2U);
  CHECK(femu_ps_pb_item_i64(msg, 0U, 0U) == 1 && femu_ps_pb_item_i64(msg, 0U, 1U) == 300);
  /* A packed run that ends inside a varint is refused. */
  CHECK(ps2_refused(desc, PS2_BYTES(0x0a, 0x02, 0x01, 0xac), "Synthetic.nums: invalid varint"));

  /* A double keeps its eight bytes in order; both zeros are the default and are left out. */
  CHECK(ps2_recodes(desc, PS2_BYTES(0x11, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08),
                    PS2_BYTES(0x11, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08)));
  CHECK(ps2_recodes(desc, PS2_BYTES(0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00), NULL, 0U));
  CHECK(ps2_recodes(desc, PS2_BYTES(0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80), NULL, 0U));
  CHECK(ps2_recodes(desc, PS2_BYTES(0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40),
                    PS2_BYTES(0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40)));
  msg = ps2_decode(desc, PS2_BYTES(0x11, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08));
  CHECK(msg != NULL && femu_ps_pb_i64(msg, 1U) == 0x0807060504030201LL);

  /* The same double as a oneof member of google.protobuf.Value is written even when zero, and a later member of
     the group replaces an earlier one whichever end of the field table it sits at. */
  CHECK(ps2_recodes(FEMU_PS_PB_DESC_VALUE, PS2_BYTES(0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00),
                    PS2_BYTES(0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)));
  CHECK(ps2_recodes(FEMU_PS_PB_DESC_VALUE, PS2_BYTES(0x32, 0x00, 0x11, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08),
                    PS2_BYTES(0x11, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08)));
  CHECK(ps2_recodes(FEMU_PS_PB_DESC_VALUE, PS2_BYTES(0x08, 0x00, 0x32, 0x00), PS2_BYTES(0x32, 0x00)));
  CHECK(ps2_recodes(FEMU_PS_PB_DESC_VALUE, PS2_BYTES(0x32, 0x00, 0x08, 0x00), PS2_BYTES(0x08, 0x00)));

  /* A message is "default" only when no field at all is set, the last one of the table included. */
  femu_ps_pb_msg_t *stamp = femu_ps_pb_new(&ps2_arena, FEMU_PS_PB_DESC_TIMESTAMP);
  CHECK(stamp != NULL && femu_ps_pb_is_default(stamp));
  CHECK(femu_ps_pb_set_i64(stamp, FEMU_PS_PB_TIMESTAMP__NANOS, 5));
  CHECK(!femu_ps_pb_is_default(stamp));
  stamp = femu_ps_pb_new(&ps2_arena, FEMU_PS_PB_DESC_TIMESTAMP);
  CHECK(stamp != NULL && femu_ps_pb_set_i64(stamp, FEMU_PS_PB_TIMESTAMP__SECONDS, 5));
  CHECK(!femu_ps_pb_is_default(stamp));
  ps2_end();
}

/* --- Map entries are written sorted by key bytes (a prefix sorts first), and the last value of a key wins, also
   across a normalization --- */

static FEMU_TEST_NOINLINE void test_ps_2_map_order(void) {
  ps2_begin();
  femu_ps_pb_msg_t *topic = femu_ps_pb_new(&ps2_arena, FEMU_PS_PB_DESC_TOPIC);
  CHECK(topic != NULL);
  static const char *const kPuts[][2] = {{"b", "1"}, {"ab", "2"}, {"a", "3"}, {"a", "4"}, {"b", "5"}, {"a", "6"}};
  for (size_t i = 0U; i < 6U; i++) {
    CHECK(femu_ps_pb_map_put_str(&ps2_arena, topic, FEMU_PS_PB_TOPIC__LABELS, ps2_s(kPuts[i][0]), ps2_s(kPuts[i][1])));
  }
  CHECK(ps2_encodes(topic, PS2_BYTES(0x12, 0x06, 0x0a, 0x01, 'a', 0x12, 0x01, '6',
                                     0x12, 0x07, 0x0a, 0x02, 'a', 'b', 0x12, 0x01, '2',
                                     0x12, 0x06, 0x0a, 0x01, 'b', 0x12, 0x01, '5')));
  CHECK(femu_ps_pb_count(topic, FEMU_PS_PB_TOPIC__LABELS) == 3U);
  /* Entries put after the encode replace the ones kept by it, the last kept one included. */
  CHECK(femu_ps_pb_map_put_str(&ps2_arena, topic, FEMU_PS_PB_TOPIC__LABELS, ps2_s("b"), ps2_s("8")));
  CHECK(femu_ps_pb_map_put_str(&ps2_arena, topic, FEMU_PS_PB_TOPIC__LABELS, ps2_s("a"), ps2_s("9")));
  CHECK(femu_ps_pb_map_put_str(&ps2_arena, topic, FEMU_PS_PB_TOPIC__LABELS, ps2_s("ab"), ps2_s("7")));
  CHECK(femu_ps_pb_map_put_str(&ps2_arena, topic, FEMU_PS_PB_TOPIC__LABELS, ps2_s("aa"), ps2_s("0")));
  CHECK(ps2_encodes(topic, PS2_BYTES(0x12, 0x06, 0x0a, 0x01, 'a', 0x12, 0x01, '9',
                                     0x12, 0x07, 0x0a, 0x02, 'a', 'a', 0x12, 0x01, '0',
                                     0x12, 0x07, 0x0a, 0x02, 'a', 'b', 0x12, 0x01, '7',
                                     0x12, 0x06, 0x0a, 0x01, 'b', 0x12, 0x01, '8')));
  /* The same from the wire: three values of one key, then a longer key with the same first byte. */
  CHECK(ps2_recodes(FEMU_PS_PB_DESC_TOPIC,
                    PS2_BYTES(0x12, 0x06, 0x0a, 0x01, 'k', 0x12, 0x01, '1', 0x12, 0x06, 0x0a, 0x01, 'k', 0x12, 0x01, '2',
                              0x12, 0x07, 0x0a, 0x02, 'k', 'a', 0x12, 0x01, 'x', 0x12, 0x06, 0x0a, 0x01, 'k', 0x12, 0x01, '3',
                              0x12, 0x06, 0x0a, 0x01, 'j', 0x12, 0x01, 'y'),
                    PS2_BYTES(0x12, 0x06, 0x0a, 0x01, 'j', 0x12, 0x01, 'y', 0x12, 0x06, 0x0a, 0x01, 'k', 0x12, 0x01, '3',
                              0x12, 0x07, 0x0a, 0x02, 'k', 'a', 0x12, 0x01, 'x')));
  /* Values of one key put back to back: the last still wins (their insertion numbers differ by one). */
  femu_ps_pb_msg_t *run = femu_ps_pb_new(&ps2_arena, FEMU_PS_PB_DESC_TOPIC);
  CHECK(run != NULL);
  static const char *const kRun[][2] = {{"z", "1"}, {"z", "2"}, {"z", "3"}, {"y", "4"}, {"y", "5"},
                                        {"x", "6"}, {"x", "7"}, {"x", "8"}, {"x", "9"}};
  for (size_t i = 0U; i < 9U; i++) {
    CHECK(femu_ps_pb_map_put_str(&ps2_arena, run, FEMU_PS_PB_TOPIC__LABELS, ps2_s(kRun[i][0]), ps2_s(kRun[i][1])));
  }
  CHECK(ps2_encodes(run, PS2_BYTES(0x12, 0x06, 0x0a, 0x01, 'x', 0x12, 0x01, '9',
                                   0x12, 0x06, 0x0a, 0x01, 'y', 0x12, 0x01, '5',
                                   0x12, 0x06, 0x0a, 0x01, 'z', 0x12, 0x01, '3')));
  /* Messages nested in a repeated field have their maps normalized too. */
  CHECK(ps2_recodes(FEMU_PS_PB_DESC_PUBLISH_REQUEST,
                    PS2_BYTES(0x12, 0x10, 0x12, 0x06, 0x0a, 0x01, 'b', 0x12, 0x01, '1', 0x12, 0x06, 0x0a, 0x01, 'a', 0x12,
                              0x01, '2'),
                    PS2_BYTES(0x12, 0x10, 0x12, 0x06, 0x0a, 0x01, 'a', 0x12, 0x01, '2', 0x12, 0x06, 0x0a, 0x01, 'b', 0x12,
                              0x01, '1')));
  ps2_end();
}

/* --- An index at or past the count reads as the default, also after the field was cleared --- */

static FEMU_TEST_NOINLINE void test_ps_2_index_bounds(void) {
  ps2_begin();
  femu_ps_pb_msg_t *mask = femu_ps_pb_new(&ps2_arena, FEMU_PS_PB_DESC_FIELD_MASK);
  CHECK(mask != NULL && femu_ps_pb_add_str(&ps2_arena, mask, FEMU_PS_PB_FIELD_MASK__PATHS, ps2_s("labels")));
  CHECK(femu_ps_pb_add_str(&ps2_arena, mask, FEMU_PS_PB_FIELD_MASK__PATHS, ps2_s("tags")));
  CHECK(ps2_slice_is(femu_ps_pb_item_str(mask, FEMU_PS_PB_FIELD_MASK__PATHS, 1U), "tags"));
  CHECK(femu_ps_pb_item_str(mask, FEMU_PS_PB_FIELD_MASK__PATHS, 2U).len == 0U);
  femu_ps_pb_clear(mask, FEMU_PS_PB_FIELD_MASK__PATHS);
  CHECK(femu_ps_pb_count(mask, FEMU_PS_PB_FIELD_MASK__PATHS) == 0U);
  CHECK(femu_ps_pb_item_str(mask, FEMU_PS_PB_FIELD_MASK__PATHS, 0U).len == 0U);

  femu_ps_pb_msg_t *pull = femu_ps_pb_new(&ps2_arena, FEMU_PS_PB_DESC_STREAMING_PULL_REQUEST);
  CHECK(pull != NULL);
  CHECK(femu_ps_pb_add_i64(&ps2_arena, pull, FEMU_PS_PB_STREAMING_PULL_REQUEST__MODIFY_DEADLINE_SECONDS, 30));
  CHECK(femu_ps_pb_item_i64(pull, FEMU_PS_PB_STREAMING_PULL_REQUEST__MODIFY_DEADLINE_SECONDS, 0U) == 30);
  CHECK(femu_ps_pb_item_i64(pull, FEMU_PS_PB_STREAMING_PULL_REQUEST__MODIFY_DEADLINE_SECONDS, 1U) == 0);
  femu_ps_pb_clear(pull, FEMU_PS_PB_STREAMING_PULL_REQUEST__MODIFY_DEADLINE_SECONDS);
  CHECK(femu_ps_pb_item_i64(pull, FEMU_PS_PB_STREAMING_PULL_REQUEST__MODIFY_DEADLINE_SECONDS, 0U) == 0);

  femu_ps_pb_msg_t *publish = femu_ps_pb_new(&ps2_arena, FEMU_PS_PB_DESC_PUBLISH_REQUEST);
  CHECK(publish != NULL && femu_ps_pb_add_sub(&ps2_arena, publish, FEMU_PS_PB_PUBLISH_REQUEST__MESSAGES) != NULL);
  CHECK(femu_ps_pb_item_sub(publish, FEMU_PS_PB_PUBLISH_REQUEST__MESSAGES, 0U) != NULL);
  CHECK(femu_ps_pb_item_sub(publish, FEMU_PS_PB_PUBLISH_REQUEST__MESSAGES, 1U) == NULL);
  femu_ps_pb_clear(publish, FEMU_PS_PB_PUBLISH_REQUEST__MESSAGES);
  CHECK(femu_ps_pb_item_sub(publish, FEMU_PS_PB_PUBLISH_REQUEST__MESSAGES, 0U) == NULL);
  ps2_end();
}
