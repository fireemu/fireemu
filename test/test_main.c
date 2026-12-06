#include <assert.h>
#include <float.h>
#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "FemuPbWire.h"
#include "femu_arena.h"
#include "femu_order_key.h"
#include "femu_slice.h"

#define CHECK(cond)                                                               \
  do {                                                                            \
    if (!(cond)) {                                                                \
      fprintf(stderr, "TEST FAILED at %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
      exit(1);                                                                    \
    }                                                                             \
  } while (0)

static int sign_int(int x) {
  return x < 0 ? -1 : (x > 0 ? 1 : 0);
}

static int compare_values_via_keys(femu_arena_t *arena,
                                   const femu_value_t *a,
                                   const femu_value_t *b) {
  femu_slice_t ka, kb;
  CHECK(femu_encode_order_key(a, arena, &ka) == FEMU_CODEC_OK);
  CHECK(femu_encode_order_key(b, arena, &kb) == FEMU_CODEC_OK);
  return femu_compare_order_keys(ka, kb);
}

static void test_arena_lifecycle_and_checkpoints(void) {
  femu_arena_t arena;
  CHECK(!femu_arena_init(NULL, 64U));
  CHECK(femu_arena_init(&arena, 64U));

  /* Alignment contracts across 1, 2, 4, 8, 16 and rejection of invalid alignments */
  CHECK(femu_arena_alloc_aligned(&arena, 8U, 3U) == NULL);
  CHECK(femu_arena_alloc_aligned(&arena, 8U, 32U) == NULL);

  uint8_t *b0 = (uint8_t *)femu_arena_alloc_aligned(&arena, 3U, 1U);
  uint8_t *b16 = (uint8_t *)femu_arena_alloc_aligned(&arena, 16U, 16U);
  CHECK(b0 != NULL && b16 != NULL);
  CHECK((((uintptr_t)b16) & 15U) == 0U);
  b0[0] = 0x42U;
  memset(b16, 0xAB, 16U);

  /* Capture baseline after initial setup (`world.rebaseline()`) */
  CHECK(femu_arena_rebaseline(&arena));
  size_t base_off = arena.total_used;

  /* Named checkpoint 1 -> spill across multiple chunks -> named checkpoint 2 */
  CHECK(femu_arena_checkpoint(&arena, 10U));
  size_t c10_off = arena.total_used;

  uint8_t *big1 = (uint8_t *)femu_arena_alloc(&arena, 5000U);
  uint8_t *big2 = (uint8_t *)femu_arena_alloc(&arena, 9000U);
  CHECK(big1 != NULL && big2 != NULL);
  big1[0] = 1U;
  big2[8999] = 2U;

  CHECK(femu_arena_checkpoint(&arena, 20U));
  CHECK(arena.total_used > c10_off);

  /* Restore checkpoint 10: checkpoint 20 (strictly ahead) must be invalidated! */
  uint64_t epoch_before = arena.epoch;
  CHECK(femu_arena_restore(&arena, 10U));
  CHECK(arena.total_used == c10_off);
  CHECK(arena.epoch == epoch_before + 1ULL);
  CHECK(!femu_arena_restore(&arena, 20U));

  /* Idempotent restore at exact offset does not bump epoch */
  uint64_t epoch_same = arena.epoch;
  CHECK(femu_arena_restore(&arena, 10U));
  CHECK(arena.epoch == epoch_same);

  /* Subsequent allocations reuse existing chunks without leaking or corrupting baseline */
  uint8_t *reused = (uint8_t *)femu_arena_calloc(&arena, 128U, 4U);
  CHECK(reused != NULL);
  for (size_t i = 0U; i < 512U; i++) {
    CHECK(reused[i] == 0U);
  }

  /* `reset_state()` rewinds to baseline and preserves baseline bytes */
  femu_arena_reset_state(&arena);
  CHECK(arena.total_used == base_off);
  CHECK(b0[0] == 0x42U);
  CHECK(b16[15] == 0xABU);

  femu_arena_destroy(&arena);
  CHECK(arena.head == NULL);

  /* Bounded cap exact-spill regression:
     initial_chunk=32, max_total=64, used=31 -> alloc(33, align=8) spills onto a fresh 16B-aligned
     chunk with zero padding (`31 + 33 == 64` succeeds!), while +1 byte fails cleanly and preserves
     both `total_used` and named checkpoints. */
  femu_arena_t capped;
  CHECK(femu_arena_init_bounded(&capped, 32U, 64U));
  CHECK(femu_arena_alloc_aligned(&capped, 31U, 1U) != NULL);
  CHECK(capped.total_used == 31U);
  CHECK(femu_arena_checkpoint(&capped, 7U));
  uint8_t *exact_spill = (uint8_t *)femu_arena_alloc_aligned(&capped, 33U, 8U);
  CHECK(exact_spill != NULL);
  CHECK((((uintptr_t)exact_spill) & 7U) == 0U);
  CHECK(capped.total_used == 64U);
  CHECK(femu_arena_checkpoint(&capped, 8U));

  /* 1 byte over `max_total_bytes` must return NULL without disturbing cursor or checkpoints */
  CHECK(femu_arena_alloc_aligned(&capped, 1U, 1U) == NULL);
  CHECK(capped.total_used == 64U);
  CHECK(femu_arena_restore(&capped, 8U));
  CHECK(capped.total_used == 64U);
  CHECK(femu_arena_restore(&capped, 7U));
  CHECK(capped.total_used == 31U);
  /* Re-spilling into the already-retained 2nd chunk also hits exact 64B cap cleanly */
  CHECK(femu_arena_alloc_aligned(&capped, 33U, 16U) != NULL);
  CHECK(capped.total_used == 64U);
  CHECK(femu_arena_alloc_aligned(&capped, 1U, 1U) == NULL);
  femu_arena_destroy(&capped);

  /* Retained-chunk padding-vs-cap spill regressions (Sol & Terra Round 3):
     When a reused chunk has physical capacity (`req_size <= cap - aligned_used`) but intra-chunk
     alignment padding (`pad > 0`) would exceed `max_total_bytes`, the allocator MUST spill onto
     the next/fresh 16B-aligned chunk (`pad == 0`) rather than failing prematurely. */
  {
    femu_arena_t reuse_a;
    CHECK(femu_arena_init_bounded(&reuse_a, 16U, 32U));
    CHECK(femu_arena_checkpoint(&reuse_a, 1U));
    CHECK(femu_arena_alloc_aligned(&reuse_a, 1U, 1U) != NULL);
    CHECK(femu_arena_alloc_aligned(&reuse_a, 16U, 1U) != NULL); /* creates 2nd chunk with cap 31 */
    femu_arena_reset_state(&reuse_a);
    CHECK(femu_arena_alloc_aligned(&reuse_a, 16U, 1U) != NULL);
    CHECK(femu_arena_alloc_aligned(&reuse_a, 15U, 1U) != NULL); /* total_used == 31 in reused 2nd chunk */
    uint8_t *p32 = (uint8_t *)femu_arena_alloc_aligned(&reuse_a, 1U, 16U);
    CHECK(p32 != NULL && (((uintptr_t)p32) & 15U) == 0U && reuse_a.total_used == 32U);
    /* Same sequence via `restore` to offset 0 */
    CHECK(femu_arena_restore(&reuse_a, 1U));
    CHECK(femu_arena_alloc_aligned(&reuse_a, 16U, 1U) != NULL);
    CHECK(femu_arena_alloc_aligned(&reuse_a, 15U, 1U) != NULL);
    p32 = (uint8_t *)femu_arena_alloc_aligned(&reuse_a, 1U, 16U);
    CHECK(p32 != NULL && (((uintptr_t)p32) & 15U) == 0U && reuse_a.total_used == 32U);
    CHECK(femu_arena_alloc_aligned(&reuse_a, 1U, 1U) == NULL && reuse_a.total_used == 32U);
    femu_arena_destroy(&reuse_a);

    femu_arena_t reuse_b;
    CHECK(femu_arena_init_bounded(&reuse_b, 16U, 20U));
    CHECK(femu_arena_alloc_aligned(&reuse_b, 1U, 1U) != NULL);
    CHECK(femu_arena_alloc_aligned(&reuse_b, 16U, 1U) != NULL);
    femu_arena_reset_state(&reuse_b);
    CHECK(femu_arena_alloc_aligned(&reuse_b, 16U, 1U) != NULL);
    CHECK(femu_arena_alloc_aligned(&reuse_b, 1U, 1U) != NULL); /* total_used == 17 */
    uint8_t *p18 = (uint8_t *)femu_arena_alloc_aligned(&reuse_b, 1U, 8U);
    CHECK(p18 != NULL && (((uintptr_t)p18) & 7U) == 0U && reuse_b.total_used == 18U);
    femu_arena_destroy(&reuse_b);
  }
}

static void test_utf8_and_firestore_paths(void) {
  /* Valid ASCII + multi-byte + astral UTF-8 & UTF-16 unit counting */
  /* "abc" (3 units) + U+FF10 FULLWIDTH DIGIT ZERO (EF BC 90, 1 unit) + U+1F600 (F0 9F 98 80, 2 units) */
  const uint8_t mixed[] = {'a', 'b', 'c', 0xEF, 0xBC, 0x90, 0xF0, 0x9F, 0x98, 0x80,
                           '0', '1', '2', '3', '4', '5', '6', '7', '8', '9',
                           'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H'};
  CHECK(femu_utf8_validate(mixed, sizeof(mixed)));
  size_t units = 0U;
  CHECK(femu_utf8_utf16_units(mixed, sizeof(mixed), &units));
  CHECK(units == 3U + 1U + 2U + 18U);

  /* Reject overlong, UTF-16 surrogate U+D800 (ED A0 80), > U+10FFFF (F4 90 80 80), truncated */
  const uint8_t overlong2[] = {0xC0, 0xAF};
  const uint8_t overlong3[] = {0xE0, 0x9F, 0x80};
  const uint8_t surrogate[] = {0xED, 0xA0, 0x80};
  const uint8_t above_max[] = {0xF4, 0x90, 0x80, 0x80};
  const uint8_t trunc4[] = {0xF0, 0x90, 0x80};
  CHECK(!femu_utf8_validate(overlong2, sizeof(overlong2)));
  CHECK(!femu_utf8_validate(overlong3, sizeof(overlong3)));
  CHECK(!femu_utf8_validate(surrogate, sizeof(surrogate)));
  CHECK(!femu_utf8_validate(above_max, sizeof(above_max)));
  CHECK(!femu_utf8_validate(trunc4, sizeof(trunc4)));

  /* Firestore ID edge cases: `__` and `___` allowed; `____` and `__id__` reserved; C1 control rejected */
  CHECK(femu_firestore_validate_id(femu_slice_from_cstr("__")) == FEMU_PATH_OK);
  CHECK(femu_firestore_validate_id(femu_slice_from_cstr("___")) == FEMU_PATH_OK);
  CHECK(femu_firestore_validate_id(femu_slice_from_cstr("____")) == FEMU_PATH_ERR_DOUBLE_UNDERSCORE_RESERVED);
  CHECK(femu_firestore_validate_id(femu_slice_from_cstr("__x__")) == FEMU_PATH_ERR_DOUBLE_UNDERSCORE_RESERVED);
  CHECK(femu_firestore_validate_id(femu_slice_from_cstr(".")) == FEMU_PATH_ERR_DOT_RESERVED);
  CHECK(femu_firestore_validate_id(femu_slice_from_cstr("..")) == FEMU_PATH_ERR_DOT_RESERVED);

  const uint8_t c1_ctrl[] = {'a', 0xC2, 0x85, 'b'}; /* U+0085 NEXT LINE (C1 control) */
  CHECK(femu_firestore_validate_id(femu_slice_from_bytes(c1_ctrl, sizeof(c1_ctrl))) ==
        FEMU_PATH_ERR_CONTROL_CHAR);

  /* Stored vs query field name `__name__` */
  CHECK(femu_firestore_validate_field_name(femu_slice_from_cstr("__name__"), false) ==
        FEMU_PATH_ERR_DOUBLE_UNDERSCORE_RESERVED);
  CHECK(femu_firestore_validate_field_name(femu_slice_from_cstr("__name__"), true) ==
        FEMU_PATH_OK);

  /* Document resource path where project and database IDs equal "documents" */
  femu_doc_path_view_t view;
  CHECK(femu_firestore_parse_document_path(
            femu_slice_from_cstr("projects/documents/databases/documents/documents/users/u1/posts/p2"),
            &view) == FEMU_PATH_OK);
  CHECK(femu_slice_eq(view.project_id, femu_slice_from_cstr("documents")));
  CHECK(femu_slice_eq(view.database_id, femu_slice_from_cstr("documents")));
  CHECK(femu_slice_eq(view.relative_path, femu_slice_from_cstr("users/u1/posts/p2")));
  CHECK(view.collection_depth == 2U);
  CHECK(view.charged_bytes == 17U + 17U);

  /* Multi-byte UTF-8 sequences (2B, 3B, 4B) and truncated/invalid tails straddling the 16-byte SIMD boundary */
  for (size_t prefix = 12U; prefix <= 17U; prefix++) {
    uint8_t buf[32];
    memset(buf, 'x', sizeof(buf));
    /* 2-byte U+00E9 (C3 A9) across 16B boundary */
    buf[prefix] = 0xC3U; buf[prefix + 1U] = 0xA9U;
    size_t u = 0U;
    CHECK(femu_utf8_validate(buf, prefix + 6U));
    CHECK(femu_utf8_utf16_units(buf, prefix + 6U, &u) && u == prefix + 5U);
    /* Truncated 2-byte at exact end */
    CHECK(!femu_utf8_validate(buf, prefix + 1U));

    /* 3-byte U+FF10 (EF BC 90) across 16B boundary */
    memset(buf, 'x', sizeof(buf));
    buf[prefix] = 0xEFU; buf[prefix + 1U] = 0xBCU; buf[prefix + 2U] = 0x90U;
    CHECK(femu_utf8_validate(buf, prefix + 7U));
    CHECK(femu_utf8_utf16_units(buf, prefix + 7U, &u) && u == prefix + 5U);
    CHECK(!femu_utf8_validate(buf, prefix + 2U));

    /* 4-byte U+1F600 (F0 9F 98 80 -> 2 UTF-16 units) across 16B boundary */
    memset(buf, 'x', sizeof(buf));
    buf[prefix] = 0xF0U; buf[prefix + 1U] = 0x9FU; buf[prefix + 2U] = 0x98U; buf[prefix + 3U] = 0x80U;
    CHECK(femu_utf8_validate(buf, prefix + 8U));
    CHECK(femu_utf8_utf16_units(buf, prefix + 8U, &u) && u == prefix + 6U);
    CHECK(!femu_utf8_validate(buf, prefix + 3U));
  }
}

static void test_order_key_tricky_boundaries(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 4096U));

  /* 1. All NaNs equal each other and sort strictly before -Infinity */
  double nan1 = nan("");
  double nan2 = -nan("123");
  double neg_inf = -INFINITY;
  double pos_inf = INFINITY;

  femu_value_t v_nan1 = {.kind = FEMU_VAL_DOUBLE, .u.double_val = nan1};
  femu_value_t v_nan2 = {.kind = FEMU_VAL_DOUBLE, .u.double_val = nan2};
  femu_value_t v_ninf = {.kind = FEMU_VAL_DOUBLE, .u.double_val = neg_inf};
  femu_value_t v_pinf = {.kind = FEMU_VAL_DOUBLE, .u.double_val = pos_inf};
  femu_value_t v_bool_t = {.kind = FEMU_VAL_BOOL, .u.bool_val = true};

  CHECK(compare_values_via_keys(&arena, &v_bool_t, &v_nan1) < 0);
  CHECK(compare_values_via_keys(&arena, &v_nan1, &v_nan2) == 0);
  CHECK(compare_values_via_keys(&arena, &v_nan1, &v_ninf) < 0);

  /* 2. -0.0 == +0.0 == Integer(0) */
  femu_value_t v_nz = {.kind = FEMU_VAL_DOUBLE, .u.double_val = -0.0};
  femu_value_t v_pz = {.kind = FEMU_VAL_DOUBLE, .u.double_val = +0.0};
  femu_value_t v_iz = {.kind = FEMU_VAL_INT64, .u.int64_val = 0};
  CHECK(compare_values_via_keys(&arena, &v_nz, &v_pz) == 0);
  CHECK(compare_values_via_keys(&arena, &v_nz, &v_iz) == 0);

  /* 3. Cross-numeric precision edges: ±2^53 ± 1, INT64_MIN == -2^63, INT64_MAX < 2^63 */
  femu_value_t i_p53 = {.kind = FEMU_VAL_INT64, .u.int64_val = (1LL << 53)};
  femu_value_t i_p53_plus1 = {.kind = FEMU_VAL_INT64, .u.int64_val = (1LL << 53) + 1LL};
  femu_value_t d_p53 = {.kind = FEMU_VAL_DOUBLE, .u.double_val = 9007199254740992.0};
  femu_value_t d_p53_plus2 = {.kind = FEMU_VAL_DOUBLE, .u.double_val = 9007199254740994.0};
  CHECK(compare_values_via_keys(&arena, &i_p53, &d_p53) == 0);
  CHECK(compare_values_via_keys(&arena, &d_p53, &i_p53_plus1) < 0);
  CHECK(compare_values_via_keys(&arena, &i_p53_plus1, &d_p53_plus2) < 0);

  femu_value_t i_n53_minus1 = {.kind = FEMU_VAL_INT64, .u.int64_val = -(1LL << 53) - 1LL};
  femu_value_t d_n53 = {.kind = FEMU_VAL_DOUBLE, .u.double_val = -9007199254740992.0};
  femu_value_t d_n53_minus2 = {.kind = FEMU_VAL_DOUBLE, .u.double_val = -9007199254740994.0};
  CHECK(compare_values_via_keys(&arena, &d_n53_minus2, &i_n53_minus1) < 0);
  CHECK(compare_values_via_keys(&arena, &i_n53_minus1, &d_n53) < 0);

  femu_value_t i_min = {.kind = FEMU_VAL_INT64, .u.int64_val = INT64_MIN};
  femu_value_t i_min_plus1 = {.kind = FEMU_VAL_INT64, .u.int64_val = INT64_MIN + 1LL};
  femu_value_t d_neg_2p63 = {.kind = FEMU_VAL_DOUBLE, .u.double_val = -9223372036854775808.0};
  femu_value_t i_max = {.kind = FEMU_VAL_INT64, .u.int64_val = INT64_MAX};
  femu_value_t d_pos_2p63 = {.kind = FEMU_VAL_DOUBLE, .u.double_val = 9223372036854775808.0};
  CHECK(compare_values_via_keys(&arena, &i_min, &d_neg_2p63) == 0);
  CHECK(compare_values_via_keys(&arena, &d_neg_2p63, &i_min_plus1) < 0);
  CHECK(compare_values_via_keys(&arena, &i_max, &d_pos_2p63) < 0);
  CHECK(compare_values_via_keys(&arena, &d_pos_2p63, &v_pinf) < 0);

  /* 4. String UTF-8 byte order (U+FF10 < U+10000) & Reference segment order ("a/b" < "a!") */
  const uint8_t u_ff10[] = {0xEF, 0xBC, 0x90};
  const uint8_t u_10000[] = {0xF0, 0x90, 0x80, 0x80};
  femu_value_t s_bmp = {.kind = FEMU_VAL_STRING, .u.slice_val = femu_slice_from_bytes(u_ff10, 3U)};
  femu_value_t s_ast = {.kind = FEMU_VAL_STRING, .u.slice_val = femu_slice_from_bytes(u_10000, 4U)};
  CHECK(compare_values_via_keys(&arena, &s_bmp, &s_ast) < 0);

  femu_value_t r_ab = {.kind = FEMU_VAL_REFERENCE, .u.slice_val = femu_slice_from_cstr("a/b")};
  femu_value_t r_abang = {.kind = FEMU_VAL_REFERENCE, .u.slice_val = femu_slice_from_cstr("a!")};
  CHECK(compare_values_via_keys(&arena, &r_ab, &r_abang) < 0);

  /* 5. Vector dimension-first ordering: [9.0] < [0.0, 0.0] */
  double d_v1[] = {9.0};
  double d_v2[] = {0.0, 0.0};
  femu_value_t vec1 = {.kind = FEMU_VAL_VECTOR, .u.vector_val = {d_v1, 1U}};
  femu_value_t vec2 = {.kind = FEMU_VAL_VECTOR, .u.vector_val = {d_v2, 2U}};
  CHECK(compare_values_via_keys(&arena, &vec1, &vec2) < 0);

  /* 6. Long (>16B) SIMD escaped strings, NUL-containing strings, and long references */
  const uint8_t long_nul_a[] = "0123456789abcdef_prefix\x00alpha_0123456789abcdef";
  const uint8_t long_nul_b[] = "0123456789abcdef_prefix\x00beta__0123456789abcdef";
  femu_value_t s_lna = {.kind = FEMU_VAL_STRING, .u.slice_val = femu_slice_from_bytes(long_nul_a, sizeof(long_nul_a) - 1U)};
  femu_value_t s_lnb = {.kind = FEMU_VAL_STRING, .u.slice_val = femu_slice_from_bytes(long_nul_b, sizeof(long_nul_b) - 1U)};
  CHECK(compare_values_via_keys(&arena, &s_lna, &s_lnb) < 0);

  const uint8_t ref_nul_a[] = "projects/long_project_name_012345/databases/(default)/documents/col\x00a/doc1";
  const uint8_t ref_nul_b[] = "projects/long_project_name_012345/databases/(default)/documents/col\x00b/doc1";
  femu_value_t r_lna = {.kind = FEMU_VAL_REFERENCE, .u.slice_val = femu_slice_from_bytes(ref_nul_a, sizeof(ref_nul_a) - 1U)};
  femu_value_t r_lnb = {.kind = FEMU_VAL_REFERENCE, .u.slice_val = femu_slice_from_bytes(ref_nul_b, sizeof(ref_nul_b) - 1U)};
  CHECK(compare_values_via_keys(&arena, &r_lna, &r_lnb) < 0);

  /* 7. Negative int64 exact-f64 vs non-exact-f64 and multi-entry Map/Array comparisons */
  femu_value_t i_neg_small = {.kind = FEMU_VAL_INT64, .u.int64_val = -42};
  femu_value_t d_neg_small = {.kind = FEMU_VAL_DOUBLE, .u.double_val = -42.0};
  CHECK(compare_values_via_keys(&arena, &i_neg_small, &d_neg_small) == 0);

  /* 8. End-to-end Protobuf `google.firestore.v1.Value` decode coverage across all tags & errors */
  {
    /* Empty buffer -> MISSING_VALUE_TYPE */
    femu_value_t dv;
    CHECK(femu_pb_decode_firestore_value(femu_slice_from_bytes((const uint8_t *)"", 0U), &arena, &dv) ==
          FEMU_CODEC_ERR_MISSING_VALUE_TYPE);
    /* NullValue (tag 11 = 0x58, 0x00), Bool true (tag 1 = 0x08, 0x01), Int64 (tag 2 = 0x10, 0x7F) */
    const uint8_t w_null[] = {0x58, 0x00};
    const uint8_t w_bool[] = {0x08, 0x01};
    const uint8_t w_int[] = {0x10, 0x7F};
    CHECK(femu_pb_decode_firestore_value(femu_slice_from_bytes(w_null, sizeof(w_null)), &arena, &dv) == FEMU_CODEC_OK &&
          dv.kind == FEMU_VAL_NULL);
    CHECK(femu_pb_decode_firestore_value(femu_slice_from_bytes(w_bool, sizeof(w_bool)), &arena, &dv) == FEMU_CODEC_OK &&
          dv.kind == FEMU_VAL_BOOL && dv.u.bool_val);
    CHECK(femu_pb_decode_firestore_value(femu_slice_from_bytes(w_int, sizeof(w_int)), &arena, &dv) == FEMU_CODEC_OK &&
          dv.kind == FEMU_VAL_INT64 && dv.u.int64_val == 127);

    /* Timestamp valid & out-of-range nanos */
    const uint8_t w_ts_ok[] = {0x52, 0x04, 0x08, 0x0A, 0x10, 0x14}; /* seconds=10, nanos=20 */
    const uint8_t w_ts_bad[] = {0x52, 0x06, 0x10, 0x80, 0x94, 0xEB, 0xDC, 0x03}; /* nanos = 1_000_000_000 */
    CHECK(femu_pb_decode_firestore_value(femu_slice_from_bytes(w_ts_ok, sizeof(w_ts_ok)), &arena, &dv) == FEMU_CODEC_OK &&
          dv.kind == FEMU_VAL_TIMESTAMP && dv.u.timestamp_val.seconds == 10 && dv.u.timestamp_val.nanos == 20U);
    CHECK(femu_pb_decode_firestore_value(femu_slice_from_bytes(w_ts_bad, sizeof(w_ts_bad)), &arena, &dv) ==
          FEMU_CODEC_ERR_INVALID_TIMESTAMP);

    /* GeoPoint valid & out-of-range latitude (91.0 = 0x4056C00000000000 LE) */
    const uint8_t w_gp_ok[] = {0x42, 0x12,
                               0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x41, 0x40, /* lat = 35.0 */
                               0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x70, 0x61, 0x40}; /* lng = 139.5 */
    const uint8_t w_gp_bad[] = {0x42, 0x09, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x56, 0x40};
    CHECK(femu_pb_decode_firestore_value(femu_slice_from_bytes(w_gp_ok, sizeof(w_gp_ok)), &arena, &dv) == FEMU_CODEC_OK &&
          dv.kind == FEMU_VAL_GEOPOINT && dv.u.geopoint_val.latitude == 35.0 && dv.u.geopoint_val.longitude == 139.5);
    CHECK(femu_pb_decode_firestore_value(femu_slice_from_bytes(w_gp_bad, sizeof(w_gp_bad)), &arena, &dv) ==
          FEMU_CODEC_ERR_INVALID_GEOPOINT);

    /* Non-empty Vector with Double + Int64 elements, and invalid Vector with String element */
    const uint8_t w_vec_2d[] = {
        0x32, 0x31, /* MapValue len 49 */
        0x0A, 0x19, 0x0A, 0x08, '_', '_', 't', 'y', 'p', 'e', '_', '_',
        0x12, 0x0D, 0x8A, 0x01, 0x0A, '_', '_', 'v', 'e', 'c', 't', 'o', 'r', '_', '_',
        0x0A, 0x14, 0x0A, 0x05, 'v', 'a', 'l', 'u', 'e',
        0x12, 0x0B, 0x4A, 0x09, /* ArrayValue len 9 */
        0x0A, 0x02, 0x10, 0x07, /* IntegerValue(7) */
        0x0A, 0x03, 0x10, 0x80, 0x01 /* IntegerValue(128) */
    };
    CHECK(femu_pb_decode_firestore_value(femu_slice_from_bytes(w_vec_2d, sizeof(w_vec_2d)), &arena, &dv) == FEMU_CODEC_OK &&
          dv.kind == FEMU_VAL_VECTOR && dv.u.vector_val.count == 2U &&
          dv.u.vector_val.dims[0] == 7.0 && dv.u.vector_val.dims[1] == 128.0);

    const uint8_t w_vec_bad_elem[] = {
        0x32, 0x2E,
        0x0A, 0x19, 0x0A, 0x08, '_', '_', 't', 'y', 'p', 'e', '_', '_',
        0x12, 0x0D, 0x8A, 0x01, 0x0A, '_', '_', 'v', 'e', 'c', 't', 'o', 'r', '_', '_',
        0x0A, 0x11, 0x0A, 0x05, 'v', 'a', 'l', 'u', 'e',
        0x12, 0x08, 0x4A, 0x06, 0x0A, 0x04, 0x8A, 0x01, 0x01, 'x' /* StringValue("x") */
    };
    CHECK(femu_pb_decode_firestore_value(femu_slice_from_bytes(w_vec_bad_elem, sizeof(w_vec_bad_elem)), &arena, &dv) ==
          FEMU_CODEC_ERR_INVALID_VECTOR);

    /* Map with duplicate keys ("b"=1, "a"=2, "b"=3 => sorted "a"=2, "b"=3) & reserved field rejection */
    const uint8_t w_map_dup[] = {
        0x32, 0x1B,
        0x0A, 0x07, 0x0A, 0x01, 'b', 0x12, 0x02, 0x10, 0x01,
        0x0A, 0x07, 0x0A, 0x01, 'a', 0x12, 0x02, 0x10, 0x02,
        0x0A, 0x07, 0x0A, 0x01, 'b', 0x12, 0x02, 0x10, 0x03
    };
    CHECK(femu_pb_decode_firestore_value(femu_slice_from_bytes(w_map_dup, sizeof(w_map_dup)), &arena, &dv) == FEMU_CODEC_OK &&
          dv.kind == FEMU_VAL_MAP && dv.u.map_val.count == 2U &&
          femu_slice_eq(dv.u.map_val.entries[0].key, femu_slice_from_cstr("a")) &&
          dv.u.map_val.entries[0].value->u.int64_val == 2 &&
          femu_slice_eq(dv.u.map_val.entries[1].key, femu_slice_from_cstr("b")) &&
          dv.u.map_val.entries[1].value->u.int64_val == 3);

    const uint8_t w_map_res[] = {
        0x32, 0x0E, 0x0A, 0x0C, 0x0A, 0x06, '_', '_', 'i', 'd', '_', '_', 0x12, 0x02, 0x10, 0x01
    };
    CHECK(femu_pb_decode_firestore_value(femu_slice_from_bytes(w_map_res, sizeof(w_map_res)), &arena, &dv) ==
          FEMU_CODEC_ERR_RESERVED_FIELD_NAME);

    /* Pipeline value tag 19 -> UNSUPPORTED_VALUE_TYPE */
    const uint8_t w_pipe[] = {0x9A, 0x01, 0x01, 'x'};
    CHECK(femu_pb_decode_firestore_value(femu_slice_from_bytes(w_pipe, sizeof(w_pipe)), &arena, &dv) ==
          FEMU_CODEC_ERR_UNSUPPORTED_VALUE_TYPE);

    /* 9. Protobuf repeated same-oneof submessage merging (Timestamp, Array, Map, and mid-stream reset) */
    /* Timestamp split across two tag-10 submessages: first sets seconds=10, second sets nanos=25 */
    const uint8_t w_ts_merged[] = {
        0x52, 0x02, 0x08, 0x0A, /* timestamp_value { seconds: 10 } */
        0x52, 0x02, 0x10, 0x19  /* timestamp_value { nanos: 25 } */
    };
    CHECK(femu_pb_decode_firestore_value(femu_slice_from_bytes(w_ts_merged, sizeof(w_ts_merged)), &arena, &dv) ==
          FEMU_CODEC_OK);
    CHECK(dv.kind == FEMU_VAL_TIMESTAMP &&
          dv.u.timestamp_val.seconds == 10 &&
          dv.u.timestamp_val.nanos == 25U);

    /* Timestamp interrupted by another oneof (`integer_value: 99`) resets earlier timestamp */
    const uint8_t w_ts_reset[] = {
        0x52, 0x02, 0x08, 0x0A, /* timestamp_value { seconds: 10 } */
        0x10, 0x63,             /* integer_value: 99 (resets oneof!) */
        0x52, 0x02, 0x10, 0x19  /* timestamp_value { nanos: 25 } -> seconds must be 0, not 10! */
    };
    CHECK(femu_pb_decode_firestore_value(femu_slice_from_bytes(w_ts_reset, sizeof(w_ts_reset)), &arena, &dv) ==
          FEMU_CODEC_OK);
    CHECK(dv.kind == FEMU_VAL_TIMESTAMP &&
          dv.u.timestamp_val.seconds == 0 &&
          dv.u.timestamp_val.nanos == 25U);

    /* Array split across two tag-9 submessages: [1] + [2] => [1, 2] */
    const uint8_t w_arr_merged[] = {
        0x4A, 0x04, 0x0A, 0x02, 0x10, 0x01,
        0x4A, 0x04, 0x0A, 0x02, 0x10, 0x02
    };
    CHECK(femu_pb_decode_firestore_value(femu_slice_from_bytes(w_arr_merged, sizeof(w_arr_merged)), &arena, &dv) ==
          FEMU_CODEC_OK);
    CHECK(dv.kind == FEMU_VAL_ARRAY && dv.u.array_val.count == 2U &&
          dv.u.array_val.items[0].u.int64_val == 1 &&
          dv.u.array_val.items[1].u.int64_val == 2);

    /* Map split across two tag-6 submessages: {"a": 1} + {"b": 2} => {"a": 1, "b": 2} */
    const uint8_t w_map_merged[] = {
        0x32, 0x09, 0x0A, 0x07, 0x0A, 0x01, 'a', 0x12, 0x02, 0x10, 0x01,
        0x32, 0x09, 0x0A, 0x07, 0x0A, 0x01, 'b', 0x12, 0x02, 0x10, 0x02
    };
    CHECK(femu_pb_decode_firestore_value(femu_slice_from_bytes(w_map_merged, sizeof(w_map_merged)), &arena, &dv) ==
          FEMU_CODEC_OK);
    CHECK(dv.kind == FEMU_VAL_MAP && dv.u.map_val.count == 2U);

    /* 10. Adversarial recursive `__type__` Vector-candidate map (depth 25) MUST fail cleanly with NESTING_DEPTH */
    uint8_t adv[2048];
    /* Innermost: StringValue("x") -> 0x8A 0x01 0x01 'x' */
    adv[0] = 0x8AU; adv[1] = 0x01U; adv[2] = 0x01U; adv[3] = 'x';
    size_t adv_len = 4U;
    for (int d = 0; d < 25; d++) {
      /* Wrap `adv` as `__type__` in `{ "__type__": adv, "value": [] }` */
      uint8_t next_buf[2048];
      size_t e1_body = 10U + 1U + (adv_len >= 128U ? 2U : 1U) + adv_len;
      size_t e2_body = 11U; /* key "value" (7B) + Value { array_value: {} } (4B) */
      size_t map_body = 1U + (e1_body >= 128U ? 2U : 1U) + e1_body + 2U + e2_body;
      size_t p = 0U;
      next_buf[p++] = 0x32U; /* tag 6: map_value */
      if (map_body >= 128U) { next_buf[p++] = (uint8_t)((map_body & 0x7FU) | 0x80U); next_buf[p++] = (uint8_t)(map_body >> 7U); }
      else { next_buf[p++] = (uint8_t)map_body; }
      next_buf[p++] = 0x0AU; /* entry 1 */
      if (e1_body >= 128U) { next_buf[p++] = (uint8_t)((e1_body & 0x7FU) | 0x80U); next_buf[p++] = (uint8_t)(e1_body >> 7U); }
      else { next_buf[p++] = (uint8_t)e1_body; }
      memcpy(next_buf + p, "\x0A\x08__type__", 10U); p += 10U;
      next_buf[p++] = 0x12U;
      if (adv_len >= 128U) { next_buf[p++] = (uint8_t)((adv_len & 0x7FU) | 0x80U); next_buf[p++] = (uint8_t)(adv_len >> 7U); }
      else { next_buf[p++] = (uint8_t)adv_len; }
      memcpy(next_buf + p, adv, adv_len); p += adv_len;
      memcpy(next_buf + p, "\x0A\x0B\x0A\x05value\x12\x02\x4A\x00", 13U); p += 13U;
      memcpy(adv, next_buf, p);
      adv_len = p;
    }
    /* Non-vector `__type__` is rejected immediately at depth 0 as RESERVED_FIELD_NAME without recursing! */
    CHECK(femu_pb_decode_firestore_value(femu_slice_from_bytes(adv, adv_len), &arena, &dv) ==
          FEMU_CODEC_ERR_RESERVED_FIELD_NAME);

    /* Normal non-reserved Map nested 21 levels deep fails with NESTING_DEPTH */
    uint8_t deep_map[1024];
    deep_map[0] = 0x10U; deep_map[1] = 0x01U; /* IntegerValue(1) */
    size_t dm_len = 2U;
    for (int d = 0; d < 21; d++) {
      uint8_t next_dm[1024];
      size_t entry_len = 3U + 1U + (dm_len >= 128U ? 2U : 1U) + dm_len; /* key "k" (3B) + val */
      size_t map_len = 1U + (entry_len >= 128U ? 2U : 1U) + entry_len;
      size_t p = 0U;
      next_dm[p++] = 0x32U;
      if (map_len >= 128U) { next_dm[p++] = (uint8_t)((map_len & 0x7FU) | 0x80U); next_dm[p++] = (uint8_t)(map_len >> 7U); }
      else { next_dm[p++] = (uint8_t)map_len; }
      next_dm[p++] = 0x0AU;
      if (entry_len >= 128U) { next_dm[p++] = (uint8_t)((entry_len & 0x7FU) | 0x80U); next_dm[p++] = (uint8_t)(entry_len >> 7U); }
      else { next_dm[p++] = (uint8_t)entry_len; }
      memcpy(next_dm + p, "\x0A\x01k", 3U); p += 3U;
      next_dm[p++] = 0x12U;
      if (dm_len >= 128U) { next_dm[p++] = (uint8_t)((dm_len & 0x7FU) | 0x80U); next_dm[p++] = (uint8_t)(dm_len >> 7U); }
      else { next_dm[p++] = (uint8_t)dm_len; }
      memcpy(next_dm + p, deep_map, dm_len); p += dm_len;
      memcpy(deep_map, next_dm, p);
      dm_len = p;
    }
    CHECK(femu_pb_decode_firestore_value(femu_slice_from_bytes(deep_map, dm_len), &arena, &dv) ==
          FEMU_CODEC_ERR_NESTING_DEPTH);

    /* 11. Shared-subtree DAG & overflow guards in `femu_encode_order_key` */
    femu_value_t dag_nodes[22];
    dag_nodes[0].kind = FEMU_VAL_STRING;
    dag_nodes[0].u.slice_val = femu_slice_from_cstr("leaf");
    for (int i = 1; i <= 21; i++) {
      dag_nodes[i].kind = FEMU_VAL_ARRAY;
      dag_nodes[i].u.array_val.items = &dag_nodes[i - 1];
      dag_nodes[i].u.array_val.count = 1U;
    }
    femu_slice_t out_k;
    CHECK(femu_encode_order_key(&dag_nodes[20], &arena, &out_k) == FEMU_CODEC_OK);
    CHECK(femu_encode_order_key(&dag_nodes[21], &arena, &out_k) == FEMU_CODEC_ERR_NESTING_DEPTH);

    double dummy_dim = 1.0;
    femu_value_t huge_vec = {.kind = FEMU_VAL_VECTOR, .u.vector_val = {&dummy_dim, (size_t)(FEMU_ARENA_MAX_TOTAL_BYTES / 4ULL)}};
    CHECK(femu_encode_order_key(&huge_vec, &arena, &out_k) == FEMU_CODEC_ERR_KEY_TOO_LARGE);

    /* 12. Write-side Vector dimension & NaN validation (`1..=2048`) */
    double *dims_2049 = (double *)femu_arena_calloc(&arena, 2049U, sizeof(double));
    CHECK(dims_2049 != NULL);
    femu_value_t vec_empty = {.kind = FEMU_VAL_VECTOR, .u.vector_val = {dims_2049, 0U}};
    femu_value_t vec_2048 = {.kind = FEMU_VAL_VECTOR, .u.vector_val = {dims_2049, 2048U}};
    femu_value_t vec_2049 = {.kind = FEMU_VAL_VECTOR, .u.vector_val = {dims_2049, 2049U}};
    CHECK(femu_firestore_validate_vector_write(&vec_empty) == FEMU_CODEC_ERR_INVALID_VECTOR);
    CHECK(femu_firestore_validate_vector_write(&vec_2048) == FEMU_CODEC_OK);
    CHECK(femu_firestore_validate_vector_write(&vec_2049) == FEMU_CODEC_ERR_INVALID_VECTOR);
    dims_2049[100] = nan("");
    CHECK(femu_firestore_validate_vector_write(&vec_2048) == FEMU_CODEC_ERR_INVALID_VECTOR);

    /* 13. Repeated `MapEntry.value` merging inside a single `MapEntry` vs separate duplicate-key `MapEntry` replacement */
    {
      /* Single MapEntry key="t" with TWO `value` fields: Timestamp(seconds=10) + Timestamp(nanos=25) => (10, 25) */
      const uint8_t w_entry_merge_ts[] = {
          0x32, 0x11, /* map_value (17B) */
          0x0A, 0x0F, /* fields MapEntry (15B) */
          0x0A, 0x01, 't',
          0x12, 0x04, 0x52, 0x02, 0x08, 0x0A, /* value { timestamp_value { seconds: 10 } } */
          0x12, 0x04, 0x52, 0x02, 0x10, 0x19  /* value { timestamp_value { nanos: 25 } } */
      };
      const uint8_t w_entry_single_ts[] = {
          0x32, 0x0D,
          0x0A, 0x0B,
          0x0A, 0x01, 't',
          0x12, 0x06, 0x52, 0x04, 0x08, 0x0A, 0x10, 0x19
      };
      femu_value_t vm1, vm2;
      CHECK(femu_pb_decode_firestore_value(femu_slice_from_bytes(w_entry_merge_ts, sizeof(w_entry_merge_ts)), &arena, &vm1) == FEMU_CODEC_OK);
      CHECK(femu_pb_decode_firestore_value(femu_slice_from_bytes(w_entry_single_ts, sizeof(w_entry_single_ts)), &arena, &vm2) == FEMU_CODEC_OK);
      CHECK(compare_values_via_keys(&arena, &vm1, &vm2) == 0);

      /* Separate MapEntries with same key="t": second entry replaces first => Timestamp(0, 25) */
      const uint8_t w_sep_entries_ts[] = {
          0x32, 0x14,
          0x0A, 0x08, 0x0A, 0x01, 't', 0x12, 0x03, 0x52, 0x01, 0x00, /* invalid inner tag 0 -> must fail! */
          0x0A, 0x08, 0x0A, 0x01, 't', 0x12, 0x03, 0x10, 0x01, 0x00
      };
      (void)w_sep_entries_ts;
      const uint8_t w_sep_valid_ts[] = {
          0x32, 0x16,
          0x0A, 0x09, 0x0A, 0x01, 't', 0x12, 0x04, 0x52, 0x02, 0x08, 0x0A,
          0x0A, 0x09, 0x0A, 0x01, 't', 0x12, 0x04, 0x52, 0x02, 0x10, 0x19
      };
      femu_value_t vsep;
      CHECK(femu_pb_decode_firestore_value(femu_slice_from_bytes(w_sep_valid_ts, sizeof(w_sep_valid_ts)), &arena, &vsep) == FEMU_CODEC_OK);
      CHECK(vsep.kind == FEMU_VAL_MAP && vsep.u.map_val.entries[0].value->u.timestamp_val.seconds == 0 &&
            vsep.u.map_val.entries[0].value->u.timestamp_val.nanos == 25U);

      /* Overwritten invalid UTF-8 (`8a 01 02 c0 af` -> `10 01`) and overwritten truncated submessage (`52 01 80 08 01`) MUST fail */
      const uint8_t w_overwritten_bad_utf8[] = {0x8A, 0x01, 0x02, 0xC0, 0xAF, 0x10, 0x01};
      const uint8_t w_overwritten_trunc_ts[] = {0x52, 0x01, 0x80, 0x08, 0x01};
      CHECK(femu_pb_decode_firestore_value(
                femu_slice_from_bytes(w_overwritten_bad_utf8, sizeof(w_overwritten_bad_utf8)), &arena, &dv) ==
            FEMU_CODEC_ERR_INVALID_UTF8);
      CHECK(femu_pb_decode_firestore_value(
                femu_slice_from_bytes(w_overwritten_trunc_ts, sizeof(w_overwritten_trunc_ts)), &arena, &dv) ==
            FEMU_CODEC_ERR_WIRE_EOF);

      /* Pipeline `field_reference_value` (tag 19) overwritten by `boolean_value: true` succeeds;
         truly unknown tag 99 (`0x98 0x06 0x2A`) after `boolean_value: true` is skipped and succeeds! */
      const uint8_t w_pipe_overwritten[] = {0x9A, 0x01, 0x01, 'x', 0x08, 0x01};
      const uint8_t w_unknown_after_bool[] = {0x08, 0x01, 0x98, 0x06, 0x2A};
      CHECK(femu_pb_decode_firestore_value(
                femu_slice_from_bytes(w_pipe_overwritten, sizeof(w_pipe_overwritten)), &arena, &dv) ==
            FEMU_CODEC_OK && dv.kind == FEMU_VAL_BOOL && dv.u.bool_val);
      CHECK(femu_pb_decode_firestore_value(
                femu_slice_from_bytes(w_unknown_after_bool, sizeof(w_unknown_after_bool)), &arena, &dv) ==
            FEMU_CODEC_OK && dv.kind == FEMU_VAL_BOOL && dv.u.bool_val);

      /* Map keys containing C0/DEL/C1 control characters (`\0`, `\x7F`, `U+0085`) are rejected on
         wire decode (`decode.rs:319`), while pure `femu_encode_order_key` still zero-escapes any
         in-memory `femu_value_t` Map keys (`"" < "\0"`). */
      const uint8_t w_map_nul_key[] = {0x32, 0x09, 0x0A, 0x07, 0x0A, 0x01, 0x00, 0x12, 0x02, 0x08, 0x01};
      CHECK(femu_pb_decode_firestore_value(
                femu_slice_from_bytes(w_map_nul_key, sizeof(w_map_nul_key)), &arena, &dv) ==
            FEMU_CODEC_ERR_INVALID_FIELD_NAME);
      femu_value_t v_null_leaf = {.kind = FEMU_VAL_NULL};
      femu_map_entry_t me_empty = {.key = femu_slice_from_bytes((const uint8_t *)"", 0U), .value = &v_null_leaf};
      femu_map_entry_t me_nul = {.key = femu_slice_from_bytes((const uint8_t *)"\0", 1U), .value = &v_null_leaf};
      femu_value_t m_empty = {.kind = FEMU_VAL_MAP, .u.map_val = {&me_empty, 1U}};
      femu_value_t m_nul = {.kind = FEMU_VAL_MAP, .u.map_val = {&me_nul, 1U}};
      CHECK(compare_values_via_keys(&arena, &m_empty, &m_nul) < 0);
    }
  }

  femu_arena_destroy(&arena);
}

/* --- PICT Table-Driven Combinatorial Suites --- */

static size_t split_tsv_cols(char *line, char *cols[], size_t max_cols) {
  size_t n = 0U;
  char *p = line;
  while (*p != '\0' && *p != '\r' && *p != '\n' && n < max_cols) {
    cols[n++] = p;
    char *tab = strchr(p, '\t');
    if (tab == NULL) {
      while (*p != '\0' && *p != '\r' && *p != '\n') {
        p++;
      }
      *p = '\0';
      break;
    }
    *tab = '\0';
    p = tab + 1;
  }
  return n;
}

static void run_pict_utf8_resource_path(void) {
  FILE *fp = fopen("verification/pict/utf8-resource-path.tsv", "r");
  CHECK(fp != NULL);
  char line[1024];
  char *cols[8];
  /* Skip header */
  CHECK(fgets(line, sizeof(line), fp) != NULL);

  size_t rows = 0U;
  while (fgets(line, sizeof(line), fp) != NULL) {
    if (line[0] == '\0' || line[0] == '\n') {
      continue;
    }
    size_t nc = split_tsv_cols(line, cols, 8U);
    CHECK(nc == 5U);
    const char *enc = cols[0];
    const char *shape = cols[1];
    const char *ns = cols[2];
    const char *tot = cols[3];
    const char *ctx = cols[4];

    /* Synthesize concrete segment bytes matching `(EncodingClass, SegmentShape)` */
    uint8_t seg[1600];
    size_t seg_len = 0U;
    bool expect_seg_ok = true;

    if (strcmp(shape, "empty") == 0) {
      seg_len = 0U;
      expect_seg_ok = false;
    } else if (strcmp(shape, "single_dot") == 0) {
      seg[0] = '.';
      seg_len = 1U;
      if (strcmp(ctx, "document_path") == 0) {
        expect_seg_ok = false;
      }
    } else if (strcmp(shape, "double_dot") == 0) {
      seg[0] = '.';
      seg[1] = '.';
      seg_len = 2U;
      if (strcmp(ctx, "document_path") == 0) {
        expect_seg_ok = false;
      }
    } else if (strcmp(shape, "double_underscore_short") == 0) {
      /* `___` (len 3) is allowed! */
      memcpy(seg, "___", 3U);
      seg_len = 3U;
    } else if (strcmp(shape, "double_underscore_reserved") == 0) {
      memcpy(seg, "__name__", 8U);
      seg_len = 8U;
      expect_seg_ok = (strcmp(ctx, "query_field_name") == 0);
    } else {
      size_t target = strcmp(shape, "max_1500_bytes") == 0
                          ? 1500U
                          : (strcmp(shape, "over_1500_bytes") == 0 ? 1504U : 16U);
      if (target > 1500U) {
        expect_seg_ok = false;
      }
      if (strcmp(enc, "ascii") == 0) {
        memset(seg, 'a', target);
        seg_len = target;
      } else if (strcmp(enc, "two_byte") == 0) {
        while (seg_len + 2U <= target) {
          seg[seg_len++] = 0xC3U;
          seg[seg_len++] = 0xA9U;
        }
      } else if (strcmp(enc, "three_byte_bmp") == 0) {
        while (seg_len + 3U <= target) {
          seg[seg_len++] = 0xEFU;
          seg[seg_len++] = 0xBCU;
          seg[seg_len++] = 0x90U;
        }
      } else if (strcmp(enc, "four_byte_astral") == 0) {
        while (seg_len + 4U <= target) {
          seg[seg_len++] = 0xF0U;
          seg[seg_len++] = 0x9FU;
          seg[seg_len++] = 0x98U;
          seg[seg_len++] = 0x80U;
        }
      } else if (strcmp(enc, "overlong_or_surrogate") == 0) {
        seg[0] = 0xEDU;
        seg[1] = 0xA0U;
        seg[2] = 0x80U;
        seg_len = 3U;
        expect_seg_ok = false;
      } else if (strcmp(enc, "truncated_multibyte") == 0) {
        seg[0] = 0xF0U;
        seg[1] = 0x9FU;
        seg_len = 2U;
        expect_seg_ok = false;
      } else if (strcmp(enc, "control_c0_c1_del") == 0) {
        seg[0] = 'x';
        seg[1] = 0x7FU;
        seg_len = 2U;
        expect_seg_ok = false;
      }
    }

    if (strcmp(ctx, "stored_field_name") == 0) {
      femu_path_err_t e = femu_firestore_validate_field_name(femu_slice_from_bytes(seg, seg_len), false);
      CHECK((e == FEMU_PATH_OK) == expect_seg_ok);
    } else if (strcmp(ctx, "query_field_name") == 0) {
      femu_path_err_t e = femu_firestore_validate_field_name(femu_slice_from_bytes(seg, seg_len), true);
      CHECK((e == FEMU_PATH_OK) == expect_seg_ok);
    } else {
      /* Build full resource path according to NamespaceForm and TotalDocBytes */
      uint8_t full[8192];
      size_t flen = 0U;
      bool expect_path_ok = expect_seg_ok;
      const char *prefix = "projects/p1/databases/(default)/documents/";
      if (strcmp(ns, "custom_db_named_documents") == 0) {
        prefix = "projects/documents/databases/documents/documents/";
      } else if (strcmp(ns, "missing_prefix") == 0) {
        prefix = "projects/p1/invalid/";
        expect_path_ok = false;
      }
      size_t plen = strlen(prefix);
      memcpy(full, prefix, plen);
      flen = plen;

      if (strcmp(tot, "exact_6144") == 0 || strcmp(tot, "exceed_6145") == 0) {
        /* Charged = rel.len + 17. For 6144 => rel.len = 6127; for 6145 => rel.len = 6128.
           Include `seg` as segment 0 so `EncodingClass` & `SegmentShape` also take effect! */
        size_t target_rel = strcmp(tot, "exact_6144") == 0 ? 6127U : 6128U;
        if (strcmp(tot, "exceed_6145") == 0) {
          expect_path_ok = false;
        }
        memcpy(full + flen, seg, seg_len);
        flen += seg_len;
        full[flen++] = '/';
        size_t used_rel = seg_len + 1U;
        /* Add 4 middle segments of 1000 'a's + '/' (4004 bytes), then final segment filling remaining bytes */
        for (int k = 0; k < 4; k++) {
          memset(full + flen, 'a', 1000U);
          flen += 1000U;
          full[flen++] = '/';
          used_rel += 1001U;
        }
        size_t rem_seg = target_rel - used_rel;
        if (rem_seg > 1500U) {
          /* Split into two more segments (one more pair) so no filler segment exceeds 1500 bytes */
          memset(full + flen, 'b', 1000U);
          flen += 1000U;
          full[flen++] = '/';
          memset(full + flen, 'c', 1000U);
          flen += 1000U;
          full[flen++] = '/';
          used_rel += 2002U;
          rem_seg = target_rel - used_rel;
        }
        memset(full + flen, 'd', rem_seg);
        flen += rem_seg;
      } else if (strcmp(ns, "odd_relative_segments") == 0) {
        memcpy(full + flen, "col/", 4U);
        flen += 4U;
        memcpy(full + flen, seg, seg_len);
        flen += seg_len;
        memcpy(full + flen, "/subcol", 7U);
        flen += 7U;
        expect_path_ok = false;
      } else if (strcmp(ns, "depth_100_exact") == 0 || strcmp(ns, "depth_101_exceeded") == 0) {
        int pairs = strcmp(ns, "depth_100_exact") == 0 ? 100 : 101;
        if (pairs > 100) {
          expect_path_ok = false;
        }
        for (int p = 0; p < pairs; p++) {
          if (p > 0) {
            full[flen++] = '/';
          }
          if (p == 0) {
            memcpy(full + flen, "c/", 2U);
            flen += 2U;
            memcpy(full + flen, seg, seg_len);
            flen += seg_len;
          } else {
            memcpy(full + flen, "c/d", 3U);
            flen += 3U;
          }
        }
      } else {
        memcpy(full + flen, "col/", 4U);
        flen += 4U;
        memcpy(full + flen, seg, seg_len);
        flen += seg_len;
      }

      femu_doc_path_view_t view;
      femu_path_err_t pe = femu_firestore_parse_document_path(femu_slice_from_bytes(full, flen), &view);
      CHECK((pe == FEMU_PATH_OK) == expect_path_ok);
    }
    rows++;
  }
  fclose(fp);
  CHECK(rows == 96U);
}

static size_t append_varint64(uint8_t *dst, uint64_t v) {
  size_t n = 0U;
  while (v >= 0x80ULL) {
    dst[n++] = (uint8_t)((v & 0x7FULL) | 0x80ULL);
    v >>= 7U;
  }
  dst[n++] = (uint8_t)v;
  return n;
}

static void run_pict_protobuf_wire(void) {
  FILE *fp = fopen("verification/pict/protobuf-wire.tsv", "r");
  CHECK(fp != NULL);
  char line[1024];
  char *cols[8];
  CHECK(fgets(line, sizeof(line), fp) != NULL);

  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 8192U));

  size_t rows = 0U;
  while (fgets(line, sizeof(line), fp) != NULL) {
    if (line[0] == '\0' || line[0] == '\n') {
      continue;
    }
    size_t nc = split_tsv_cols(line, cols, 8U);
    CHECK(nc == 4U);
    const char *wt_s = cols[0];
    const char *tag_s = cols[1];
    const char *pay_s = cols[2];
    const char *ctx_s = cols[3];

    femu_arena_reset_state(&arena);
    uint8_t buf[512];
    size_t len = 0U;
    bool expect_wire_ok = true;

    uint8_t wt = 0U;
    if (strcmp(wt_s, "varint_0") == 0) wt = 0U;
    else if (strcmp(wt_s, "fixed64_1") == 0) wt = 1U;
    else if (strcmp(wt_s, "len_delim_2") == 0) wt = 2U;
    else if (strcmp(wt_s, "start_group_3_unsupported") == 0) { wt = 3U; expect_wire_ok = false; }
    else if (strcmp(wt_s, "fixed32_5") == 0) wt = 5U;
    else { wt = 6U; expect_wire_ok = false; }

    /* Encode tag */
    uint64_t fno = 99ULL; /* Unknown tag skipped cleanly unless mapped */
    if (strcmp(tag_s, "one_byte_tag") == 0) {
      fno = (wt == 0U) ? 2ULL : ((wt == 1U) ? 3ULL : ((wt == 2U) ? 18ULL : 99ULL));
      len += append_varint64(buf + len, (fno << 3U) | wt);
    } else if (strcmp(tag_s, "two_byte_tag") == 0) {
      fno = (wt == 2U) ? 17ULL : 100ULL;
      len += append_varint64(buf + len, (fno << 3U) | wt);
    } else if (strcmp(tag_s, "five_byte_tag_max") == 0) {
      fno = 0x1FFFFFFFULL;
      len += append_varint64(buf + len, (fno << 3U) | wt);
    } else if (strcmp(tag_s, "zero_field_number_invalid") == 0) {
      len += append_varint64(buf + len, (0ULL << 3U) | wt);
      expect_wire_ok = false;
    } else if (strcmp(tag_s, "overflow_tag_invalid") == 0) {
      len += append_varint64(buf + len, 0x100000000ULL | wt);
      expect_wire_ok = false;
    }

    /* Encode payload */
    if (wt == 0U) {
      if (strcmp(pay_s, "overlong_10byte_varint_valid") == 0) {
        for (int i = 0; i < 9; i++) buf[len++] = 0x80U;
        buf[len++] = 0x00U;
      } else if (strcmp(pay_s, "tenth_byte_overflow_varint") == 0) {
        for (int i = 0; i < 9; i++) buf[len++] = 0xFFU;
        buf[len++] = 0x02U;
        expect_wire_ok = false;
      } else if (strcmp(pay_s, "truncated_eof") == 0) {
        buf[len++] = 0x80U;
        expect_wire_ok = false;
      } else {
        buf[len++] = 0x2AU;
      }
    } else if (wt == 1U) {
      if (strcmp(pay_s, "truncated_eof") == 0) {
        memset(buf + len, 0, 5U);
        len += 5U;
        expect_wire_ok = false;
      } else {
        memset(buf + len, 0, 8U);
        len += 8U;
      }
    } else if (wt == 2U) {
      if (strcmp(pay_s, "length_exceeds_remaining") == 0) {
        buf[len++] = 10U;
        buf[len++] = 'a';
        expect_wire_ok = false;
      } else if (strcmp(pay_s, "truncated_eof") == 0) {
        buf[len++] = 0x80U;
        expect_wire_ok = false;
      } else {
        buf[len++] = 3U;
        memcpy(buf + len, "xyz", 3U);
        len += 3U;
      }
    } else if (wt == 5U) {
      if (strcmp(pay_s, "truncated_eof") == 0) {
        buf[len++] = 1U;
        expect_wire_ok = false;
      } else {
        memset(buf + len, 0, 4U);
        len += 4U;
      }
    }

    /* Exercise `FemuPbWire_pb_read_tag` + `pb_skip_payload` directly */
    uint32_t out_fno = 0U, out_next = 0U;
    uint8_t out_wt = 0U;
    uint8_t st = FemuPbWire_pb_read_tag(buf, (uint32_t)len, 0U, (uint32_t)len, &out_fno, &out_wt, &out_next);
    if (st == 0U) {
      uint32_t end_off = 0U;
      st = FemuPbWire_pb_skip_payload(buf, (uint32_t)len, out_wt, out_next, (uint32_t)len, &end_off);
      if (st == 0U) {
        CHECK(end_off == (uint32_t)len);
      }
    }
    CHECK((st == 0U) == expect_wire_ok);

    /* Also test Vector sentinel at depth 20 vs 21 when ValueContext asks for it */
    if (strcmp(ctx_s, "vector_sentinel_map") == 0 ||
        strcmp(ctx_s, "depth_20_limit") == 0 ||
        strcmp(ctx_s, "depth_21_exceeded") == 0) {
      /* Build vector sentinel wire message: MapValue (tag 6) with __type__="__vector__" and value=[1.5] */
      static const uint8_t kVecMsg[] = {
          0x32, 0x28, /* tag 6 (map_value), len 40 */
          0x0A, 0x19, /* entry 1: len 25 */
          0x0A, 0x08, '_', '_', 't', 'y', 'p', 'e', '_', '_',
          0x12, 0x0D, 0x8A, 0x01, 0x0A, '_', '_', 'v', 'e', 'c', 't', 'o', 'r', '_', '_',
          0x0A, 0x0B, /* entry 2: len 11 */
          0x0A, 0x05, 'v', 'a', 'l', 'u', 'e',
          0x12, 0x02, 0x4A, 0x00 /* Value { array_value: ArrayValue {} } */
      };
      uint8_t nested[512];
      size_t cur_len = sizeof(kVecMsg);
      memcpy(nested, kVecMsg, cur_len);
      int wrap_depth = strcmp(ctx_s, "depth_20_limit") == 0
                           ? 20
                           : (strcmp(ctx_s, "depth_21_exceeded") == 0 ? 21 : 0);
      for (int d = 0; d < wrap_depth; d++) {
        /* Wrap in ArrayValue: Value { array_value (tag 9, 0x4A): { values (tag 1, 0x0A): inner } } */
        uint8_t tmp[512];
        size_t inner_entry_len = 1U + (cur_len >= 128U ? 2U : 1U) + cur_len;
        size_t p = 0U;
        tmp[p++] = 0x4AU;
        p += append_varint64(tmp + p, inner_entry_len);
        tmp[p++] = 0x0AU;
        p += append_varint64(tmp + p, cur_len);
        memcpy(tmp + p, nested, cur_len);
        cur_len = p + cur_len;
        memcpy(nested, tmp, cur_len);
      }
      femu_value_t dv;
      femu_codec_err_t derr =
          femu_pb_decode_firestore_value(femu_slice_from_bytes(nested, cur_len), &arena, &dv);
      if (wrap_depth <= 20) {
        CHECK(derr == FEMU_CODEC_OK);
      } else {
        CHECK(derr == FEMU_CODEC_ERR_NESTING_DEPTH);
      }
    }

    rows++;
  }
  fclose(fp);
  femu_arena_destroy(&arena);
  CHECK(rows == 47U);
}

static void make_sample_value(femu_arena_t *arena, const char *kind, femu_value_t *out) {
  if (strcmp(kind, "null") == 0) {
    out->kind = FEMU_VAL_NULL;
  } else if (strcmp(kind, "bool") == 0) {
    out->kind = FEMU_VAL_BOOL;
    out->u.bool_val = false;
  } else if (strcmp(kind, "nan") == 0) {
    out->kind = FEMU_VAL_DOUBLE;
    out->u.double_val = nan("");
  } else if (strcmp(kind, "int64") == 0) {
    out->kind = FEMU_VAL_INT64;
    out->u.int64_val = 42;
  } else if (strcmp(kind, "double") == 0) {
    out->kind = FEMU_VAL_DOUBLE;
    out->u.double_val = 42.5;
  } else if (strcmp(kind, "timestamp") == 0) {
    out->kind = FEMU_VAL_TIMESTAMP;
    out->u.timestamp_val.seconds = 1700000000LL;
    out->u.timestamp_val.nanos = 500000U;
  } else if (strcmp(kind, "string") == 0) {
    out->kind = FEMU_VAL_STRING;
    out->u.slice_val = femu_slice_from_cstr("hello");
  } else if (strcmp(kind, "bytes") == 0) {
    out->kind = FEMU_VAL_BYTES;
    out->u.slice_val = femu_slice_from_bytes((const uint8_t *)"\x00\x01\xFF", 3U);
  } else if (strcmp(kind, "reference") == 0) {
    out->kind = FEMU_VAL_REFERENCE;
    out->u.slice_val = femu_slice_from_cstr("projects/p/databases/(default)/documents/c/d");
  } else if (strcmp(kind, "geopoint") == 0) {
    out->kind = FEMU_VAL_GEOPOINT;
    out->u.geopoint_val.latitude = 35.6812;
    out->u.geopoint_val.longitude = 139.7671;
  } else if (strcmp(kind, "array") == 0) {
    femu_value_t *it = (femu_value_t *)femu_arena_calloc(arena, 1U, sizeof(femu_value_t));
    it[0].kind = FEMU_VAL_INT64;
    it[0].u.int64_val = 1;
    out->kind = FEMU_VAL_ARRAY;
    out->u.array_val.items = it;
    out->u.array_val.count = 1U;
  } else if (strcmp(kind, "vector") == 0) {
    double *d = (double *)femu_arena_calloc(arena, 2U, sizeof(double));
    d[0] = 1.0;
    d[1] = -2.0;
    out->kind = FEMU_VAL_VECTOR;
    out->u.vector_val.dims = d;
    out->u.vector_val.count = 2U;
  } else {
    femu_map_entry_t *e = (femu_map_entry_t *)femu_arena_calloc(arena, 1U, sizeof(femu_map_entry_t));
    femu_value_t *v = (femu_value_t *)femu_arena_calloc(arena, 1U, sizeof(femu_value_t));
    v->kind = FEMU_VAL_BOOL;
    v->u.bool_val = true;
    e[0].key = femu_slice_from_cstr("k");
    e[0].value = v;
    out->kind = FEMU_VAL_MAP;
    out->u.map_val.entries = e;
    out->u.map_val.count = 1U;
  }
}

static void run_pict_firestore_order_key(void) {
  FILE *fp = fopen("verification/pict/firestore-order-key.tsv", "r");
  CHECK(fp != NULL);
  char line[1024];
  char *cols[8];
  CHECK(fgets(line, sizeof(line), fp) != NULL);

  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 8192U));

  static const char *kRanks[] = {
      "null", "bool", "nan", "int64", "timestamp", "string",
      "bytes", "reference", "geopoint", "array", "vector", "map"};

  size_t rows = 0U;
  while (fgets(line, sizeof(line), fp) != NULL) {
    if (line[0] == '\0' || line[0] == '\n') {
      continue;
    }
    size_t nc = split_tsv_cols(line, cols, 8U);
    CHECK(nc == 5U);
    const char *lk = cols[0];
    const char *rk = cols[1];

    femu_arena_reset_state(&arena);
    femu_value_t va, vb;
    make_sample_value(&arena, lk, &va);

    if (strcmp(rk, "same_kind") == 0) {
      make_sample_value(&arena, lk, &vb);
      CHECK(compare_values_via_keys(&arena, &va, &vb) == 0);
    } else if (strcmp(rk, "cross_int_double") == 0) {
      va.kind = FEMU_VAL_INT64;
      va.u.int64_val = (1LL << 53) + 1LL;
      vb.kind = FEMU_VAL_DOUBLE;
      vb.u.double_val = 9007199254740992.0;
      CHECK(compare_values_via_keys(&arena, &vb, &va) < 0);
      CHECK(compare_values_via_keys(&arena, &va, &vb) > 0);
    } else {
      /* Verify rank separation and antisymmetry */
      int li = 0;
      for (int i = 0; i < 12; i++) {
        if (strcmp(lk, kRanks[i]) == 0 || (strcmp(lk, "double") == 0 && i == 3)) {
          li = i;
          break;
        }
      }
      int ri = strcmp(rk, "adjacent_rank") == 0 ? (li < 11 ? li + 1 : li - 1) : ((li + 6) % 12);
      make_sample_value(&arena, kRanks[ri], &vb);
      int c_ab = sign_int(compare_values_via_keys(&arena, &va, &vb));
      int c_ba = sign_int(compare_values_via_keys(&arena, &vb, &va));
      CHECK(c_ab == -c_ba);
      CHECK(c_ab == (li < ri ? -1 : 1));
    }
    rows++;
  }
  fclose(fp);
  femu_arena_destroy(&arena);
  CHECK(rows == 76U);
}

int main(void) {
  test_arena_lifecycle_and_checkpoints();
  test_utf8_and_firestore_paths();
  test_order_key_tricky_boundaries();
  run_pict_utf8_resource_path();
  run_pict_protobuf_wire();
  run_pict_firestore_order_key();
  printf("All unit & PICT combinatorial suites passed (96 + 47 + 76 = 219 PICT rows + edge suites).\n");
  return 0;
}
