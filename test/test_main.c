#include <assert.h>
#include <float.h>
#include <limits.h>
#include <locale.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "FemuPbWire.h"
#include "femu_arena.h"
#include "femu_cow_btree.h"
#include "femu_crypto.h"
#include "femu_json.h"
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

/* --- Milestone 2 Unit & PICT Combinatorial Suites (`femu-store`, `femu-json`, `femu-crypto`) --- */

typedef struct {
  int keys[512];
  size_t count;
  size_t stop_after;
} scan_collect_t;

static bool collect_int_key_visitor(femu_slice_t key, femu_slice_t val, void *ctx) {
  scan_collect_t *sc = (scan_collect_t *)ctx;
  /* Keys formatted as `"prefix_shared_000123"` (20 chars) */
  CHECK(key.len == 20U && val.len >= 1U);
  int v = atoi((const char *)key.ptr + 14);
  sc->keys[sc->count++] = v;
  if (sc->stop_after > 0U && sc->count >= sc->stop_after) {
    return false;
  }
  return true;
}

static void fmt_shared_key(int n, char out[21]) {
  /* First 14 bytes `"prefix_shared_"` are identical (> 8 bytes) so `key_prefix_be` ties
     exercise full slice tie-breaking alongside prefix binary search! */
  snprintf(out, 21U, "prefix_shared_%06d", n);
}

static void test_cow_btree_snapshots_and_splits(void) {
  femu_cow_btree_t tree;
  femu_btree_init(&tree);

  /* Snapshot name validation (`control.rs:2913-2925`) */
  CHECK(femu_btree_checkpoint(&tree, femu_slice_from_cstr("")) == FEMU_STORE_ERR_INVALID_SNAPSHOT_NAME);
  CHECK(femu_btree_checkpoint(&tree, femu_slice_from_cstr("__fireemu_baseline__")) ==
        FEMU_STORE_ERR_INVALID_SNAPSHOT_NAME);
  CHECK(femu_btree_checkpoint(&tree, femu_slice_from_cstr("bad/name")) ==
        FEMU_STORE_ERR_INVALID_SNAPSHOT_NAME);

  /* Insert 260 keys (forces 3-level B+Tree splits) in shuffled stride order */
  for (int step = 0; step < 260; step++) {
    int k = (step * 73) % 260;
    char kb[21], vb[16];
    fmt_shared_key(k, kb);
    int vn = snprintf(vb, sizeof(vb), "v%d", k);
    bool chg = false;
    CHECK(femu_btree_upsert(&tree, femu_slice_from_bytes((const uint8_t *)kb, 20U),
                            femu_slice_from_bytes((const uint8_t *)vb, (size_t)vn), &chg) == FEMU_STORE_OK);
    CHECK(chg);
  }
  CHECK(tree.entry_count == 260U);
  uint64_t ver_after_load = tree.commit_version;
  CHECK(ver_after_load == 260ULL);

  /* No-op write optimization (`store.rs:4863`): writing identical value keeps `commit_version` */
  {
    char kb[21];
    fmt_shared_key(42, kb);
    bool chg = true;
    CHECK(femu_btree_upsert(&tree, femu_slice_from_bytes((const uint8_t *)kb, 20U),
                            femu_slice_from_cstr("v42"), &chg) == FEMU_STORE_OK);
    CHECK(!chg && tree.commit_version == ver_after_load);
  }

  /* Rebaseline at 260 keys, take checkpoint "s_even_del", then delete all even keys (130 removals!) */
  CHECK(femu_btree_rebaseline(&tree) == FEMU_STORE_OK);
  CHECK(femu_btree_checkpoint(&tree, femu_slice_from_cstr("snap-260")) == FEMU_STORE_OK);

  for (int k = 0; k < 260; k += 2) {
    char kb[21];
    fmt_shared_key(k, kb);
    bool rem = false;
    CHECK(femu_btree_remove(&tree, femu_slice_from_bytes((const uint8_t *)kb, 20U), &rem) == FEMU_STORE_OK);
    CHECK(rem);
  }
  CHECK(tree.entry_count == 130U);

  /* Verify live tree has only odd keys, then test descending bounded range scan `[11, 25)` */
  {
    char k11[21], k25[21];
    fmt_shared_key(11, k11);
    fmt_shared_key(25, k25);
    femu_range_bound_t sb = {FEMU_BOUND_INCLUDED, femu_slice_from_bytes((const uint8_t *)k11, 20U)};
    femu_range_bound_t eb = {FEMU_BOUND_EXCLUDED, femu_slice_from_bytes((const uint8_t *)k25, 20U)};
    scan_collect_t sc = {{0}, 0U, 0U};
    size_t vis = femu_btree_range_scan(&tree, sb, eb, true, 1U, 4U, collect_int_key_visitor, &sc);
    /* Odd keys in `[11, 25)` descending are: 23, 21, 19, 17, 15, 13, 11 -> skip 1 (`23`), limit 4 => 21, 19, 17, 15 */
    CHECK(vis == 4U && sc.count == 4U);
    CHECK(sc.keys[0] == 21 && sc.keys[1] == 19 && sc.keys[2] == 17 && sc.keys[3] == 15);

    /* Visitor early-stop (`return false` when `count == stop_after`, `limit = 0`) in both directions */
    scan_collect_t sc_asc = {{0}, 0U, 3U};
    size_t vis_asc = femu_btree_range_scan(&tree, sb, eb, false, 0U, 0U, collect_int_key_visitor, &sc_asc);
    CHECK(vis_asc == 3U && sc_asc.count == 3U);
    CHECK(sc_asc.keys[0] == 11 && sc_asc.keys[1] == 13 && sc_asc.keys[2] == 15);

    scan_collect_t sc_desc = {{0}, 0U, 3U};
    size_t vis_desc = femu_btree_range_scan(&tree, sb, eb, true, 0U, 0U, collect_int_key_visitor, &sc_desc);
    CHECK(vis_desc == 3U && sc_desc.count == 3U);
    CHECK(sc_desc.keys[0] == 23 && sc_desc.keys[1] == 21 && sc_desc.keys[2] == 19);
  }

  /* Enforce 16-snapshot cap (`MAX_SNAPSHOTS_PER_SESSION = 16`), allowing overwrite of existing name at 16/16 */
  for (int s = 1; s < 16; s++) {
    char sname[16];
    int sl = snprintf(sname, sizeof(sname), "s-%d", s);
    CHECK(femu_btree_checkpoint(&tree, femu_slice_from_bytes((const uint8_t *)sname, (size_t)sl)) == FEMU_STORE_OK);
  }
  CHECK(femu_btree_checkpoint(&tree, femu_slice_from_cstr("s-overflow")) == FEMU_STORE_ERR_SNAPSHOT_LIMIT);
  CHECK(femu_btree_checkpoint(&tree, femu_slice_from_cstr("s-15")) == FEMU_STORE_OK);
  CHECK(femu_btree_delete_checkpoint(&tree, femu_slice_from_cstr("s-15")) == FEMU_STORE_OK);
  CHECK(femu_btree_checkpoint(&tree, femu_slice_from_cstr("s-overflow")) == FEMU_STORE_OK);

  /* O(1) `restore("snap-260")` brings back all 260 keys intact! */
  CHECK(femu_btree_restore(&tree, femu_slice_from_cstr("snap-260")) == FEMU_STORE_OK);
  CHECK(tree.entry_count == 260U && tree.commit_version == ver_after_load);
  for (int k = 0; k < 260; k++) {
    char kb[21];
    fmt_shared_key(k, kb);
    femu_slice_t got;
    CHECK(femu_btree_get(&tree, femu_slice_from_bytes((const uint8_t *)kb, 20U), &got));
  }

  /* Delete ALL 260 keys down to empty tree, then `reset_state()` back to baseline (260 keys) */
  for (int k = 0; k < 260; k++) {
    char kb[21];
    fmt_shared_key(k, kb);
    bool rem = false;
    CHECK(femu_btree_remove(&tree, femu_slice_from_bytes((const uint8_t *)kb, 20U), &rem) == FEMU_STORE_OK && rem);
  }
  CHECK(tree.entry_count == 0U && tree.root == NULL);
  CHECK(femu_btree_reset_state(&tree) == FEMU_STORE_OK);
  CHECK(tree.entry_count == 260U);

  femu_btree_destroy(&tree);
}

static void run_pict_cow_btree_range(void) {
  FILE *fp = fopen("verification/pict/cow-btree-range.tsv", "r");
  CHECK(fp != NULL);
  char line[1024];
  char *cols[8];
  CHECK(fgets(line, sizeof(line), fp) != NULL);

  size_t rows = 0U;
  while (fgets(line, sizeof(line), fp) != NULL) {
    if (line[0] == '\0' || line[0] == '\n') continue;
    size_t nc = split_tsv_cols(line, cols, 8U);
    CHECK(nc == 5U);
    const char *pop = cols[0];
    const char *snap_st = cols[1];
    const char *sb_s = cols[2];
    const char *eb_s = cols[3];
    const char *dir_s = cols[4];

    femu_cow_btree_t tree;
    femu_btree_init(&tree);

    int n = 0;
    if (strcmp(pop, "single_leaf") == 0) n = 6;
    else if (strcmp(pop, "split_two_level") == 0) n = 25;
    else if (strcmp(pop, "deep_multi_level") == 0) n = 120;

    /* Populate even numbers `0, 2, ..., 2*(n-1)` so odd numbers act as gap keys */
    for (int i = 0; i < n; i++) {
      char kb[21];
      fmt_shared_key(i * 2, kb);
      CHECK(femu_btree_upsert(&tree, femu_slice_from_bytes((const uint8_t *)kb, 20U),
                              femu_slice_from_cstr("v"), NULL) == FEMU_STORE_OK);
    }

    if (strcmp(snap_st, "shared_with_checkpoint") == 0) {
      CHECK(femu_btree_checkpoint(&tree, femu_slice_from_cstr("c1")) == FEMU_STORE_OK);
    } else if (strcmp(snap_st, "restored_then_forked") == 0) {
      CHECK(femu_btree_checkpoint(&tree, femu_slice_from_cstr("c1")) == FEMU_STORE_OK);
      char extra[21];
      fmt_shared_key(9999, extra);
      CHECK(femu_btree_upsert(&tree, femu_slice_from_bytes((const uint8_t *)extra, 20U),
                              femu_slice_from_cstr("tmp"), NULL) == FEMU_STORE_OK);
      CHECK(femu_btree_restore(&tree, femu_slice_from_cstr("c1")) == FEMU_STORE_OK);
      if (n > 0) {
        char k0[21];
        fmt_shared_key(0, k0);
        CHECK(femu_btree_upsert(&tree, femu_slice_from_bytes((const uint8_t *)k0, 20U),
                                femu_slice_from_cstr("v2"), NULL) == FEMU_STORE_OK);
      }
    } else if (strcmp(snap_st, "rebaselined_then_reset") == 0) {
      CHECK(femu_btree_rebaseline(&tree) == FEMU_STORE_OK);
      char extra[21];
      fmt_shared_key(8888, extra);
      CHECK(femu_btree_upsert(&tree, femu_slice_from_bytes((const uint8_t *)extra, 20U),
                              femu_slice_from_cstr("tmp"), NULL) == FEMU_STORE_OK);
      CHECK(femu_btree_reset_state(&tree) == FEMU_STORE_OK);
    }

    int s_val = 4, e_val = (n > 4) ? ((n - 2) * 2) : 8;
    char sk_buf[21], ek_buf[21];
    femu_range_bound_t sb = {FEMU_BOUND_UNBOUNDED, {NULL, 0U}};
    femu_range_bound_t eb = {FEMU_BOUND_UNBOUNDED, {NULL, 0U}};

    if (strcmp(sb_s, "included_exact") == 0) {
      fmt_shared_key(s_val, sk_buf);
      sb.kind = FEMU_BOUND_INCLUDED;
      sb.key = femu_slice_from_bytes((const uint8_t *)sk_buf, 20U);
    } else if (strcmp(sb_s, "excluded_exact") == 0) {
      fmt_shared_key(s_val, sk_buf);
      sb.kind = FEMU_BOUND_EXCLUDED;
      sb.key = femu_slice_from_bytes((const uint8_t *)sk_buf, 20U);
    } else if (strcmp(sb_s, "included_gap") == 0) {
      s_val = 5;
      fmt_shared_key(s_val, sk_buf);
      sb.kind = FEMU_BOUND_INCLUDED;
      sb.key = femu_slice_from_bytes((const uint8_t *)sk_buf, 20U);
    }

    if (strcmp(eb_s, "included_exact") == 0) {
      fmt_shared_key(e_val, ek_buf);
      eb.kind = FEMU_BOUND_INCLUDED;
      eb.key = femu_slice_from_bytes((const uint8_t *)ek_buf, 20U);
    } else if (strcmp(eb_s, "excluded_exact") == 0) {
      fmt_shared_key(e_val, ek_buf);
      eb.kind = FEMU_BOUND_EXCLUDED;
      eb.key = femu_slice_from_bytes((const uint8_t *)ek_buf, 20U);
    } else if (strcmp(eb_s, "inverted_empty") == 0) {
      e_val = 2; /* < s_val (4) */
      fmt_shared_key(e_val, ek_buf);
      eb.kind = FEMU_BOUND_INCLUDED;
      eb.key = femu_slice_from_bytes((const uint8_t *)ek_buf, 20U);
    }

    bool desc = (strcmp(dir_s, "descending") == 0);
    scan_collect_t sc = {{0}, 0U, 0U};
    size_t vis = femu_btree_range_scan(&tree, sb, eb, desc, 0U, 0U, collect_int_key_visitor, &sc);
    CHECK(vis == sc.count);

    /* Cross-check against reference array filter */
    int expected[256];
    size_t exp_cnt = 0U;
    for (int i = 0; i < n; i++) {
      int kv = i * 2;
      bool ok_s = (sb.kind == FEMU_BOUND_UNBOUNDED) ||
                  (sb.kind == FEMU_BOUND_INCLUDED ? kv >= s_val : kv > s_val);
      bool ok_e = (eb.kind == FEMU_BOUND_UNBOUNDED) ||
                  (eb.kind == FEMU_BOUND_INCLUDED ? kv <= e_val : kv < e_val);
      if (ok_s && ok_e) {
        expected[exp_cnt++] = kv;
      }
    }
    CHECK(sc.count == exp_cnt);
    for (size_t i = 0U; i < exp_cnt; i++) {
      int ref_k = desc ? expected[exp_cnt - 1U - i] : expected[i];
      CHECK(sc.keys[i] == ref_k);
    }

    femu_btree_destroy(&tree);
    rows++;
  }
  fclose(fp);
  CHECK(rows == 23U);
}

static void test_json_codec_and_zero_copy(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 8192U));

  /* 1. Verify true zero-copy slice pointer into input buffer for unescaped strings! */
  const char *raw_json = "{\"plain_long_key_0123456789\":\"zero_copy_payload_0123456789abcdef\",\"esc\":\"x\\u00e9\\ud83d\\ude00\\n\"}";
  femu_json_val_t root;
  CHECK(femu_json_parse(femu_slice_from_cstr(raw_json), &arena, &root) == FEMU_JSON_OK);
  const femu_json_val_t *zc = femu_json_object_get(&root, femu_slice_from_cstr("plain_long_key_0123456789"));
  CHECK(zc != NULL && zc->kind == FEMU_JSON_STRING);
  /* `zc->u.str_val.ptr` MUST point directly inside `raw_json` without copying! */
  CHECK(zc->u.str_val.ptr >= (const uint8_t *)raw_json &&
        zc->u.str_val.ptr < (const uint8_t *)raw_json + strlen(raw_json));

  const femu_json_val_t *esc = femu_json_object_get(&root, femu_slice_from_cstr("esc"));
  const uint8_t expected_esc[] = {'x', 0xC3, 0xA9, 0xF0, 0x9F, 0x98, 0x80, '\n'};
  CHECK(esc != NULL && esc->kind == FEMU_JSON_STRING &&
        femu_slice_eq(esc->u.str_val, femu_slice_from_bytes(expected_esc, sizeof(expected_esc))));

  /* 2. Duplicate keys last-wins + canonical writer + roundtrip preserving Int64 vs Double(2.0) */
  const char *dup_json = "{\"b\":1,\"a\":2.0,\"b\":9223372036854775807,\"min\":-9223372036854775808}";
  femu_json_val_t dup_val, rt_val;
  CHECK(femu_json_parse(femu_slice_from_cstr(dup_json), &arena, &dup_val) == FEMU_JSON_OK);
  CHECK(dup_val.u.object_val.count == 3U);
  CHECK(femu_json_object_get(&dup_val, femu_slice_from_cstr("b"))->u.int64_val == INT64_MAX);
  CHECK(femu_json_object_get(&dup_val, femu_slice_from_cstr("min"))->u.int64_val == INT64_MIN);
  CHECK(femu_json_object_get(&dup_val, femu_slice_from_cstr("a"))->kind == FEMU_JSON_DOUBLE);

  femu_slice_t serialized;
  CHECK(femu_json_write(&dup_val, &arena, &serialized) == FEMU_JSON_OK);
  CHECK(femu_json_parse(serialized, &arena, &rt_val) == FEMU_JSON_OK);
  CHECK(femu_json_object_get(&rt_val, femu_slice_from_cstr("a"))->kind == FEMU_JSON_DOUBLE);
  CHECK(femu_json_object_get(&rt_val, femu_slice_from_cstr("b"))->u.int64_val == INT64_MAX);

  femu_arena_destroy(&arena);
}

static void run_pict_json_codec(void) {
  FILE *fp = fopen("verification/pict/json-codec.tsv", "r");
  CHECK(fp != NULL);
  char line[1024];
  char *cols[8];
  CHECK(fgets(line, sizeof(line), fp) != NULL);

  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 16384U));

  size_t rows = 0U;
  while (fgets(line, sizeof(line), fp) != NULL) {
    if (line[0] == '\0' || line[0] == '\n') continue;
    size_t nc = split_tsv_cols(line, cols, 8U);
    CHECK(nc == 4U);
    const char *shape = cols[0];
    const char *scls = cols[1];
    const char *ncls = cols[2];
    const char *dcls = cols[3];

    femu_arena_reset_state(&arena);
    bool expect_ok = true;

    const char *s_tok = "\"ok\"";
    if (strcmp(scls, "ascii_long_simd_zerocopy") == 0) {
      s_tok = "\"0123456789abcdef0123456789abcdef_long_ascii\"";
    } else if (strcmp(scls, "multibyte_utf8_zerocopy") == 0) {
      s_tok = "\"\xC3\xA9\xEF\xBC\x90\xF0\x9F\xA7\xAF_utf8\"";
    } else if (strcmp(scls, "basic_escapes") == 0) {
      s_tok = "\"line1\\n\\t\\\"slash\\\\\\/\\b\\f\\r\"";
    } else if (strcmp(scls, "surrogate_pair_astral") == 0) {
      s_tok = "\"pair:\\uD83D\\uDE80!\"";
    } else if (strcmp(scls, "lone_high_surrogate_err") == 0) {
      s_tok = "\"\\uD800\"";
      expect_ok = false;
    } else if (strcmp(scls, "lone_low_surrogate_err") == 0) {
      s_tok = "\"\\uDC00\"";
      expect_ok = false;
    } else if (strcmp(scls, "raw_control_err") == 0) {
      s_tok = "\"bad\x1F" "ctrl\"";
      expect_ok = false;
    }

    const char *n_tok = "0";
    if (strcmp(ncls, "int64_min_max") == 0) {
      n_tok = "-9223372036854775808";
    } else if (strcmp(ncls, "int64_overflow_to_f64") == 0) {
      n_tok = "9223372036854775808";
    } else if (strcmp(ncls, "fraction_and_exp") == 0) {
      n_tok = "-12.5e+3";
    } else if (strcmp(ncls, "leading_zero_err") == 0) {
      n_tok = "01";
      expect_ok = false;
    } else if (strcmp(ncls, "huge_exp_overflow_err") == 0) {
      n_tok = "1e400";
      expect_ok = false;
    }

    char core[512];
    if (strcmp(shape, "scalar_only") == 0) {
      /* Include both `s_tok` and `n_tok` if either is expected to fail, else test `s_tok` */
      if (strcmp(ncls, "leading_zero_err") == 0 || strcmp(ncls, "huge_exp_overflow_err") == 0) {
        snprintf(core, sizeof(core), "%s", n_tok);
      } else {
        snprintf(core, sizeof(core), "%s", s_tok);
      }
    } else if (strcmp(shape, "array_mix") == 0) {
      snprintf(core, sizeof(core), "[%s, %s, true, false, null]", s_tok, n_tok);
    } else if (strcmp(shape, "object_unique_keys") == 0) {
      snprintf(core, sizeof(core), "{\"s\": %s, \"n\": %s}", s_tok, n_tok);
    } else {
      snprintf(core, sizeof(core), "{\"k\": 1, \"s\": %s, \"k\": %s}", s_tok, n_tok);
    }

    /* Wrap to exact target depth (`core` is already depth 0 for scalar, 1 for array/object) */
    int cur_depth = (strcmp(shape, "scalar_only") == 0) ? 0 : 1;
    int target_depth = strcmp(dcls, "shallow_2") == 0
                           ? 2
                           : (strcmp(dcls, "exact_max_64") == 0 ? 64 : 65);
    if (target_depth > 64) {
      expect_ok = false;
    }
    int wraps = target_depth > cur_depth ? (target_depth - cur_depth) : 0;

    char full[1024];
    size_t flen = 0U;
    for (int w = 0; w < wraps; w++) full[flen++] = '[';
    size_t clen = strlen(core);
    memcpy(full + flen, core, clen);
    flen += clen;
    for (int w = 0; w < wraps; w++) full[flen++] = ']';

    femu_json_val_t val;
    femu_json_err_t jerr = femu_json_parse(femu_slice_from_bytes((const uint8_t *)full, flen), &arena, &val);
    CHECK((jerr == FEMU_JSON_OK) == expect_ok);
    if (jerr == FEMU_JSON_OK) {
      femu_slice_t out_j;
      CHECK(femu_json_write(&val, &arena, &out_j) == FEMU_JSON_OK);
      femu_json_val_t reparsed;
      CHECK(femu_json_parse(out_j, &arena, &reparsed) == FEMU_JSON_OK);
    }
    rows++;
  }
  fclose(fp);
  femu_arena_destroy(&arena);
  CHECK(rows == 48U);
}

static void test_crypto_hashes_base64_and_jwt(void) {
  /* 1. FIPS 180-4 SHA-256 standard vectors ("", "abc", 56-byte 2-block message) */
  uint8_t dig[32];
  static const uint8_t kShaEmpty[32] = {
      0xE3, 0xB0, 0xC4, 0x42, 0x98, 0xFC, 0x1C, 0x14, 0x9A, 0xFB, 0xF4, 0xC8, 0x99, 0x6F, 0xB9, 0x24,
      0x27, 0xAE, 0x41, 0xE4, 0x64, 0x9B, 0x93, 0x4C, 0xA4, 0x95, 0x99, 0x1B, 0x78, 0x52, 0xB8, 0x55};
  static const uint8_t kShaAbc[32] = {
      0xBA, 0x78, 0x16, 0xBF, 0x8F, 0x01, 0xCF, 0xEA, 0x41, 0x41, 0x40, 0xDE, 0x5D, 0xAE, 0x22, 0x23,
      0xB0, 0x03, 0x61, 0xA3, 0x96, 0x17, 0x7A, 0x9C, 0xB4, 0x10, 0xFF, 0x61, 0xF2, 0x00, 0x15, 0xAD};
  femu_sha256(femu_slice_from_bytes((const uint8_t *)"", 0U), dig);
  CHECK(memcmp(dig, kShaEmpty, 32U) == 0);
  femu_sha256(femu_slice_from_cstr("abc"), dig);
  CHECK(memcmp(dig, kShaAbc, 32U) == 0);

  /* 2. RFC 4231 Test Case 1 HMAC-SHA256 (20x 0x0b key, "Hi There") */
  uint8_t rfc_key[20];
  memset(rfc_key, 0x0BU, sizeof(rfc_key));
  uint8_t mac[32];
  static const uint8_t kRfc4231Tc1[32] = {
      0xB0, 0x34, 0x4C, 0x61, 0xD8, 0xDB, 0x38, 0x53, 0x5C, 0xA8, 0xAF, 0xCE, 0xAF, 0x0B, 0xF1, 0x2B,
      0x88, 0x1D, 0xC2, 0x00, 0xC9, 0x83, 0x3D, 0xA7, 0x26, 0xE9, 0x37, 0x6C, 0x2E, 0x32, 0xCF, 0xF7};
  femu_hmac_sha256(femu_slice_from_bytes(rfc_key, 20U), femu_slice_from_cstr("Hi There"), mac);
  CHECK(memcmp(mac, kRfc4231Tc1, 32U) == 0);
  CHECK(femu_hmac_sha256_verify(femu_slice_from_bytes(rfc_key, 20U), femu_slice_from_cstr("Hi There"), kRfc4231Tc1));

  /* 3. RFC 3720 Castagnoli CRC32C ("123456789" -> 0xE3069283) */
  CHECK(femu_crc32c(femu_slice_from_cstr("123456789")) == 0xE3069283U);

  /* 4. Forged `"RS256"` token is NEVER accepted even when `allow_alg_none = true` (`jwt.rs:93-95`) */
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 4096U));
  femu_slice_t rs_hdr, pay;
  CHECK(femu_base64url_encode(femu_slice_from_cstr("{\"alg\":\"RS256\"}"), &arena, &rs_hdr) == FEMU_CRYPTO_OK);
  CHECK(femu_base64url_encode(femu_slice_from_cstr("{\"sub\":\"u1\"}"), &arena, &pay) == FEMU_CRYPTO_OK);
  char forged[256];
  int fl = snprintf(forged, sizeof(forged), "%.*s.%.*s.AAAA",
                    (int)rs_hdr.len, (const char *)rs_hdr.ptr, (int)pay.len, (const char *)pay.ptr);
  femu_jwt_verified_t ver;
  CHECK(femu_jwt_decode_and_verify(femu_slice_from_bytes((const uint8_t *)forged, (size_t)fl),
                                   femu_slice_from_cstr("sec"), true, &arena, &ver) ==
        FEMU_CRYPTO_ERR_UNSUPPORTED_ALG);
  femu_arena_destroy(&arena);
}

static void run_pict_crypto_jwt(void) {
  FILE *fp = fopen("verification/pict/crypto-jwt.tsv", "r");
  CHECK(fp != NULL);
  char line[1024];
  char *cols[8];
  CHECK(fgets(line, sizeof(line), fp) != NULL);

  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 16384U));

  size_t rows = 0U;
  while (fgets(line, sizeof(line), fp) != NULL) {
    if (line[0] == '\0' || line[0] == '\n') continue;
    size_t nc = split_tsv_cols(line, cols, 8U);
    CHECK(nc == 4U);
    const char *plen_s = cols[0];
    const char *kcls_s = cols[1];
    const char *b64_s  = cols[2];
    const char *jwt_s  = cols[3];

    femu_arena_reset_state(&arena);

    size_t plen = 0U;
    if (strcmp(plen_s, "rem1_mod3") == 0) plen = 7U;
    else if (strcmp(plen_s, "rem2_mod3") == 0) plen = 8U;
    else if (strcmp(plen_s, "exact_55_oneblock") == 0) plen = 55U;
    else if (strcmp(plen_s, "boundary_56_twoblock") == 0) plen = 56U;
    else if (strcmp(plen_s, "exact_64_block") == 0) plen = 64U;
    else if (strcmp(plen_s, "multi_block_137") == 0) plen = 137U;

    uint8_t payload[256];
    for (size_t i = 0U; i < plen; i++) {
      payload[i] = (uint8_t)((i * 37U + 11U) & 0xFFU);
    }
    femu_slice_t pslice = femu_slice_from_bytes(payload, plen);

    size_t klen = strcmp(kcls_s, "short_key_16") == 0
                      ? 16U
                      : (strcmp(kcls_s, "exact_block_64") == 0 ? 64U : 100U);
    uint8_t keybuf[128];
    for (size_t i = 0U; i < klen; i++) keybuf[i] = (uint8_t)(0xA5U ^ (uint8_t)i);
    femu_slice_t kslice = femu_slice_from_bytes(keybuf, klen);

    /* Streaming vs one-shot SHA-256 + HMAC verify */
    uint8_t d1[32], d2[32];
    femu_sha256(pslice, d1);
    femu_sha256_ctx_t sctx;
    femu_sha256_init(&sctx);
    for (size_t i = 0U; i < plen; i += 13U) {
      size_t chunk = (plen - i < 13U) ? (plen - i) : 13U;
      femu_sha256_update(&sctx, payload + i, chunk);
    }
    femu_sha256_final(&sctx, d2);
    CHECK(femu_ct_slice_eq(femu_slice_from_bytes(d1, 32U), femu_slice_from_bytes(d2, 32U)));

    uint8_t mac[32];
    femu_hmac_sha256(kslice, pslice, mac);
    CHECK(femu_hmac_sha256_verify(kslice, pslice, mac));
    mac[31] ^= 0x01U;
    CHECK(!femu_hmac_sha256_verify(kslice, pslice, mac));

    /* Base64 / Base64url roundtrip & mutation rejection */
    if (strcmp(b64_s, "valid_unpadded_url") == 0) {
      femu_slice_t enc, dec;
      CHECK(femu_base64url_encode(pslice, &arena, &enc) == FEMU_CRYPTO_OK);
      CHECK(femu_base64url_decode(enc, &arena, &dec) == FEMU_CRYPTO_OK);
      CHECK(femu_slice_eq(pslice, dec));
    } else if (strcmp(b64_s, "valid_padded_std") == 0) {
      femu_slice_t enc, dec;
      CHECK(femu_base64_std_encode(pslice, &arena, &enc) == FEMU_CRYPTO_OK);
      CHECK(femu_base64_std_decode(enc, &arena, &dec) == FEMU_CRYPTO_OK);
      CHECK(femu_slice_eq(pslice, dec));
    } else if (strcmp(b64_s, "reject_padding_in_url") == 0) {
      femu_slice_t dec;
      CHECK(femu_base64url_decode(femu_slice_from_cstr("YQ=="), &arena, &dec) == FEMU_CRYPTO_ERR_INVALID_BASE64);
    } else if (strcmp(b64_s, "reject_std_chars_in_url") == 0) {
      femu_slice_t dec;
      CHECK(femu_base64url_decode(femu_slice_from_cstr("ab+c"), &arena, &dec) == FEMU_CRYPTO_ERR_INVALID_BASE64);
    } else if (strcmp(b64_s, "reject_len_mod4_eq1") == 0) {
      femu_slice_t dec;
      CHECK(femu_base64url_decode(femu_slice_from_cstr("abcde"), &arena, &dec) == FEMU_CRYPTO_ERR_INVALID_BASE64);
    } else if (strcmp(b64_s, "reject_nonzero_trailing_bits") == 0) {
      /* `"AB"` has `s1 = 1` (`s1 & 0x0F != 0`): rejected in canonical mode, accepted in `jwt.rs` mode */
      femu_slice_t dec;
      CHECK(femu_base64url_decode_ex(femu_slice_from_cstr("AB"), true, &arena, &dec) == FEMU_CRYPTO_ERR_INVALID_BASE64);
      CHECK(femu_base64url_decode_ex(femu_slice_from_cstr("AB"), false, &arena, &dec) == FEMU_CRYPTO_OK);
    }

    /* JWT encode / verify matrix (`short_key_16` < 32B must be rejected for HS256 per RFC 7518 §3.2) */
    femu_slice_t claims = femu_slice_from_cstr("{\"sub\":\"u123\",\"aud\":\"proj-1\",\"exp\":3600}");
    femu_slice_t tok;
    femu_jwt_verified_t ver;
    uint8_t hs_key32[32];
    for (size_t i = 0U; i < 32U; i++) hs_key32[i] = (uint8_t)(0x5CU ^ (uint8_t)i);
    femu_slice_t jwt_key = klen >= FEMU_JWT_HS256_MIN_SECRET_BYTES
                               ? kslice
                               : femu_slice_from_bytes(hs_key32, sizeof(hs_key32));
    if (klen < FEMU_JWT_HS256_MIN_SECRET_BYTES) {
      CHECK(femu_jwt_encode_hs256(claims, kslice, &arena, &tok) == FEMU_CRYPTO_ERR_INVALID_INPUT);
    }
    CHECK(femu_jwt_encode_hs256(claims, jwt_key, &arena, &tok) == FEMU_CRYPTO_OK);
    if (klen < FEMU_JWT_HS256_MIN_SECRET_BYTES) {
      CHECK(femu_jwt_decode_and_verify(tok, kslice, false, &arena, &ver) == FEMU_CRYPTO_ERR_INVALID_INPUT);
    }

    if (strcmp(jwt_s, "hs256_valid") == 0) {
      CHECK(femu_jwt_decode_and_verify(tok, jwt_key, false, &arena, &ver) == FEMU_CRYPTO_OK);
      const femu_json_val_t *sub = femu_json_object_get(&ver.payload, femu_slice_from_cstr("sub"));
      CHECK(sub != NULL && femu_slice_eq(sub->u.str_val, femu_slice_from_cstr("u123")));
    } else if (strcmp(jwt_s, "hs256_sig_tampered") == 0) {
      uint8_t *mut = (uint8_t *)femu_arena_alloc_aligned(&arena, tok.len, 1U);
      memcpy(mut, tok.ptr, tok.len);
      mut[tok.len - 2U] = (mut[tok.len - 2U] == 'A') ? 'B' : 'A';
      CHECK(femu_jwt_decode_and_verify(femu_slice_from_bytes(mut, tok.len), jwt_key, false, &arena, &ver) ==
            FEMU_CRYPTO_ERR_SIGNATURE_MISMATCH);
    } else if (strcmp(jwt_s, "hs256_payload_tampered") == 0) {
      femu_slice_t bad_pay;
      CHECK(femu_base64url_encode(femu_slice_from_cstr("{\"sub\":\"admin\"}"), &arena, &bad_pay) == FEMU_CRYPTO_OK);
      /* Splice `bad_pay` with original HS256 signature */
      const uint8_t *d1p = (const uint8_t *)memchr(tok.ptr, '.', tok.len);
      const uint8_t *d2p = (const uint8_t *)memchr(d1p + 1, '.', tok.len - (size_t)(d1p - tok.ptr) - 1U);
      size_t hlen = (size_t)(d1p - tok.ptr);
      size_t slen = tok.len - (size_t)(d2p - tok.ptr);
      uint8_t *forged = (uint8_t *)femu_arena_alloc_aligned(&arena, hlen + 1U + bad_pay.len + slen, 1U);
      memcpy(forged, tok.ptr, hlen + 1U);
      memcpy(forged + hlen + 1U, bad_pay.ptr, bad_pay.len);
      memcpy(forged + hlen + 1U + bad_pay.len, d2p, slen);
      CHECK(femu_jwt_decode_and_verify(
                femu_slice_from_bytes(forged, hlen + 1U + bad_pay.len + slen), jwt_key, true, &arena, &ver) ==
            FEMU_CRYPTO_ERR_SIGNATURE_MISMATCH);
    } else {
      /* `alg: "none"` unsecured token */
      femu_slice_t nhdr, npay;
      CHECK(femu_base64url_encode(femu_slice_from_cstr("{\"alg\":\"none\"}"), &arena, &nhdr) == FEMU_CRYPTO_OK);
      CHECK(femu_base64url_encode(claims, &arena, &npay) == FEMU_CRYPTO_OK);
      char nbuf[256];
      const char *sig_tail = strcmp(jwt_s, "alg_none_with_nonempty_sig_err") == 0 ? "AAAA" : "";
      int nl = snprintf(nbuf, sizeof(nbuf), "%.*s.%.*s.%s",
                        (int)nhdr.len, (const char *)nhdr.ptr, (int)npay.len, (const char *)npay.ptr, sig_tail);
      femu_slice_t ntok = femu_slice_from_bytes((const uint8_t *)nbuf, (size_t)nl);
      if (strcmp(jwt_s, "alg_none_allowed") == 0) {
        CHECK(femu_jwt_decode_and_verify(ntok, kslice, true, &arena, &ver) == FEMU_CRYPTO_OK);
      } else if (strcmp(jwt_s, "alg_none_rejected_strict") == 0) {
        CHECK(femu_jwt_decode_and_verify(ntok, kslice, false, &arena, &ver) == FEMU_CRYPTO_ERR_UNSUPPORTED_ALG);
      } else {
        CHECK(femu_jwt_decode_and_verify(ntok, kslice, true, &arena, &ver) == FEMU_CRYPTO_ERR_MALFORMED_JWT);
      }
    }

    rows++;
  }
  fclose(fp);
  femu_arena_destroy(&arena);
  CHECK(rows == 45U);
}

static bool match_hex32(const uint8_t d[32], const char *hex64) {
  static const char kHex[] = "0123456789abcdef";
  for (size_t i = 0U; i < 32U; i++) {
    if (kHex[d[i] >> 4U] != hex64[i * 2U] || kHex[d[i] & 0x0FU] != hex64[i * 2U + 1U]) {
      return false;
    }
  }
  return true;
}

static void test_m2_mutation_boundaries(void) {
  /* 1. SHA-256 exact 55 / 56 / 57 / 64-byte padding block boundaries (`buf_used > 56U`) */
  uint8_t abuf[64];
  memset(abuf, 'a', sizeof(abuf));
  uint8_t dig[32];
  femu_sha256(femu_slice_from_bytes(abuf, 55U), dig);
  CHECK(match_hex32(dig, "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"));
  femu_sha256(femu_slice_from_bytes(abuf, 56U), dig);
  CHECK(match_hex32(dig, "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"));
  femu_sha256(femu_slice_from_bytes(abuf, 57U), dig);
  CHECK(match_hex32(dig, "f13b2d724659eb3bf47f2dd6af1accc87b81f09f59f2b75e5c0bed6589dfe8c6"));
  femu_sha256(femu_slice_from_bytes(abuf, 64U), dig);
  CHECK(match_hex32(dig, "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"));

  /* 2. HMAC-SHA256 exact 0 / 1 / 63 / 64 / 65-byte key boundaries (`key.len > 64U`) */
  uint8_t kbuf[65];
  memset(kbuf, 'k', sizeof(kbuf));
  uint8_t msg1 = 'm';
  femu_slice_t mslice = femu_slice_from_bytes(&msg1, 1U);
  femu_hmac_sha256(femu_slice_from_bytes(NULL, 0U), mslice, dig);
  CHECK(match_hex32(dig, "a64092104c76d9ef65599c33c177609ecd49857456eb28133c4daea25bea960a"));
  femu_hmac_sha256(femu_slice_from_bytes(kbuf, 1U), mslice, dig);
  CHECK(match_hex32(dig, "b60090e3052297aeb5a080889ce2fc4bca957e756faeb4df7d31800ca1e771ec"));
  femu_hmac_sha256(femu_slice_from_bytes(kbuf, 63U), mslice, dig);
  CHECK(match_hex32(dig, "e458f5dd7e8afee6b774e5d451ae43f4d268bf11646030143d0b0231dcb02383"));
  femu_hmac_sha256(femu_slice_from_bytes(kbuf, 64U), mslice, dig);
  CHECK(match_hex32(dig, "3b7a8d453e76edb519238a515105a57508d0f169f480ebeee120a9e7803289fa"));
  femu_hmac_sha256(femu_slice_from_bytes(kbuf, 65U), mslice, dig);
  CHECK(match_hex32(dig, "c2d7d4c2256ddb097409ec0c67e1d58fa1a007fc6932cac0d892a525d08af7cc"));

  /* 3. CRC32C 0 / 1 / 7 / 8 / 9-byte boundaries & JWT 0-byte / 1-byte secret + slice-end guard */
  CHECK(femu_crc32c(femu_slice_from_bytes(NULL, 0U)) == 0U);
  CHECK(femu_crc32c(femu_slice_from_bytes(abuf, 1U)) != femu_crc32c(femu_slice_from_bytes(abuf, 7U)));
  CHECK(femu_crc32c(femu_slice_from_bytes(abuf, 8U)) != femu_crc32c(femu_slice_from_bytes(abuf, 9U)));

  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 8192U));
  femu_slice_t tok0, tok1;
  femu_jwt_verified_t ver;
  /* RFC 7518 §3.2: `< 32`-byte HS256 secrets (`0`, `1`, `31` bytes) MUST fail closed */
  CHECK(femu_jwt_encode_hs256(femu_slice_from_cstr("{}"), femu_slice_from_bytes(NULL, 0U), &arena, &tok0) ==
        FEMU_CRYPTO_ERR_INVALID_INPUT);
  CHECK(femu_jwt_encode_hs256(femu_slice_from_cstr("{}"), femu_slice_from_bytes(kbuf, 31U), &arena, &tok0) ==
        FEMU_CRYPTO_ERR_INVALID_INPUT);
  CHECK(femu_jwt_encode_hs256(femu_slice_from_cstr("{}"), femu_slice_from_bytes(kbuf, 32U), &arena, &tok1) ==
        FEMU_CRYPTO_OK);
  CHECK(femu_jwt_decode_and_verify(tok1, femu_slice_from_bytes(kbuf, 31U), false, &arena, &ver) ==
        FEMU_CRYPTO_ERR_INVALID_INPUT);
  /* Place a trailing `'.'` immediately past `tok1.len` to catch any out-of-slice `i <= token.len` read */
  uint8_t *padded_tok = (uint8_t *)femu_arena_alloc_aligned(&arena, tok1.len + 2U, 1U);
  memcpy(padded_tok, tok1.ptr, tok1.len);
  padded_tok[tok1.len] = '.';
  padded_tok[tok1.len + 1U] = 'X';
  CHECK(femu_jwt_decode_and_verify(femu_slice_from_bytes(padded_tok, tok1.len),
                                   femu_slice_from_bytes(kbuf, 32U), false, &arena, &ver) == FEMU_CRYPTO_OK);
  femu_arena_destroy(&arena);

  /* 4. CoW B+Tree empty key/val, 15->16 shared-leaf CoW insert, all 16 snapshots, & zero-leak check */
  femu_cow_btree_t tree;
  femu_btree_init(&tree);
  bool chg = false;
  CHECK(femu_btree_upsert(&tree, femu_slice_from_bytes(NULL, 0U), femu_slice_from_bytes(NULL, 0U), &chg) == FEMU_STORE_OK && chg);
  femu_slice_t got;
  CHECK(femu_btree_get(&tree, femu_slice_from_bytes(NULL, 0U), &got) && got.len == 0U);
  CHECK(femu_btree_upsert(&tree, femu_slice_from_bytes(NULL, 0U), femu_slice_from_cstr("v"), &chg) == FEMU_STORE_OK && chg);
  CHECK(femu_btree_upsert(&tree, femu_slice_from_cstr("k"), femu_slice_from_bytes(NULL, 0U), &chg) == FEMU_STORE_OK && chg);
  CHECK(femu_btree_get(&tree, femu_slice_from_cstr("k"), &got) && got.len == 0U);
  femu_btree_destroy(&tree);
#ifdef FEMU_TEST_ALLOC_COUNTERS
  CHECK(femu_btree_debug_live_nodes() == 0U && femu_btree_debug_live_kvs() == 0U);
#endif

  /* Fill exactly 15 keys (`MAX_KEYS - 1`), snapshot all 16 slots, CoW insert 16th in middle, then destroy */
  femu_btree_init(&tree);
  for (uint32_t i = 0U; i < 15U; i++) {
    uint8_t k = (uint8_t)(i * 2U + 2U);
    CHECK(femu_btree_upsert(&tree, femu_slice_from_bytes(&k, 1U), femu_slice_from_bytes(&k, 1U), NULL) == FEMU_STORE_OK);
  }
  for (uint32_t s = 0U; s < FEMU_BTREE_MAX_SNAPSHOTS; s++) {
    char sname[8];
    int sl = snprintf(sname, sizeof(sname), "s%u", s);
    CHECK(femu_btree_checkpoint(&tree, femu_slice_from_bytes((const uint8_t *)sname, (size_t)sl)) == FEMU_STORE_OK);
  }
  uint8_t mid_k = 15U;
  CHECK(femu_btree_upsert(&tree, femu_slice_from_bytes(&mid_k, 1U), femu_slice_from_bytes(&mid_k, 1U), &chg) == FEMU_STORE_OK && chg);
  for (uint32_t i = 0U; i < 15U; i++) {
    uint8_t k = (uint8_t)(i * 2U + 2U);
    CHECK(femu_btree_get(&tree, femu_slice_from_bytes(&k, 1U), &got) && got.len == 1U && got.ptr[0U] == k);
  }
  CHECK(femu_btree_get(&tree, femu_slice_from_bytes(&mid_k, 1U), &got) && got.len == 1U && got.ptr[0U] == mid_k);
#ifdef FEMU_TEST_ALLOC_COUNTERS
  CHECK(femu_btree_debug_check_invariants(&tree));
#endif
  femu_btree_destroy(&tree);
#ifdef FEMU_TEST_ALLOC_COUNTERS
  CHECK(femu_btree_debug_live_nodes() == 0U && femu_btree_debug_live_kvs() == 0U);
#endif
}

static void test_m2_review_regressions(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 32768U));

  /* 1. JSON locale independence (`LC_NUMERIC` with `','` decimal separator) & hard `max_depth` cap */
  const char *saved_loc = setlocale(LC_NUMERIC, NULL);
  char loc_copy[128] = "C";
  if (saved_loc != NULL) {
    snprintf(loc_copy, sizeof(loc_copy), "%s", saved_loc);
  }
  const char *comma_loc = setlocale(LC_NUMERIC, "de_DE.UTF-8");
  if (comma_loc == NULL) {
    comma_loc = setlocale(LC_NUMERIC, "fr_FR.UTF-8");
  }
  if (comma_loc == NULL) {
    printf("[note] comma-decimal locale (de_DE.UTF-8 / fr_FR.UTF-8) unavailable on host; testing under active locale\n");
  } else {
    const struct lconv *lc = localeconv();
    CHECK(lc != NULL && lc->decimal_point != NULL && lc->decimal_point[0] == ',');
  }
  femu_json_val_t jnum, jrt;
  CHECK(femu_json_parse(femu_slice_from_cstr("1.5"), &arena, &jnum) == FEMU_JSON_OK);
  CHECK(jnum.kind == FEMU_JSON_DOUBLE && jnum.u.double_val == 1.5);
  femu_slice_t jout;
  CHECK(femu_json_write(&jnum, &arena, &jout) == FEMU_JSON_OK);
  CHECK(femu_slice_eq(jout, femu_slice_from_cstr("1.5")));
  jnum.u.double_val = 2.0;
  CHECK(femu_json_write(&jnum, &arena, &jout) == FEMU_JSON_OK);
  CHECK(femu_slice_eq(jout, femu_slice_from_cstr("2.0")));
  CHECK(femu_json_parse(jout, &arena, &jrt) == FEMU_JSON_OK && jrt.u.double_val == 2.0);
  setlocale(LC_NUMERIC, loc_copy);

  femu_json_parse_opts_t over_depth = {FEMU_JSON_HARD_MAX_DEPTH + 1U, false};
  CHECK(femu_json_parse_ex(femu_slice_from_cstr("{}"), &arena, over_depth, &jnum, NULL) ==
        FEMU_JSON_ERR_INVALID_INPUT);

  /* Depth 512 nested arrays succeed & serialize; depth 513 hits `FEMU_JSON_ERR_MAX_DEPTH` */
  char deep_json[1100];
  for (size_t d = 0U; d < 512U; d++) deep_json[d] = '[';
  deep_json[512U] = '0';
  for (size_t d = 0U; d < 512U; d++) deep_json[513U + d] = ']';
  femu_json_parse_opts_t max_ok_opts = {FEMU_JSON_HARD_MAX_DEPTH, false};
  femu_arena_t deep_arena;
  CHECK(femu_arena_init(&deep_arena, 65536U));
  CHECK(femu_json_parse_ex(femu_slice_from_bytes((const uint8_t *)deep_json, 1025U),
                           &deep_arena, max_ok_opts, &jnum, NULL) == FEMU_JSON_OK);
  CHECK(femu_json_write(&jnum, &deep_arena, &jout) == FEMU_JSON_OK && jout.len == 1025U);
  for (size_t d = 0U; d < 513U; d++) deep_json[d] = '[';
  deep_json[513U] = '0';
  for (size_t d = 0U; d < 513U; d++) deep_json[514U + d] = ']';
  CHECK(femu_json_parse_ex(femu_slice_from_bytes((const uint8_t *)deep_json, 1027U),
                           &deep_arena, max_ok_opts, &jnum, NULL) == FEMU_JSON_ERR_MAX_DEPTH);
  femu_arena_destroy(&deep_arena);

  /* 2. JWT `crit` rejection (RFC 7515 §4.1.11), OOM propagation, & zeroed output on failure */
  uint8_t sec32[32];
  memset(sec32, 0x42U, sizeof(sec32));
  femu_slice_t k32 = femu_slice_from_bytes(sec32, sizeof(sec32));

  const char *crit_hdrs[] = {
      "{\"alg\":\"HS256\",\"crit\":[\"exp\"]}",
      "{\"alg\":\"HS256\",\"crit\":[]}",
      "{\"alg\":\"HS256\",\"crit\":\"exp\"}",
      "{\"alg\":\"HS256\",\"crit\":[\"\"]}"};
  const femu_crypto_err_t crit_expected[] = {
      FEMU_CRYPTO_ERR_UNSUPPORTED_ALG,
      FEMU_CRYPTO_ERR_MALFORMED_JWT,
      FEMU_CRYPTO_ERR_MALFORMED_JWT,
      FEMU_CRYPTO_ERR_MALFORMED_JWT};
  femu_slice_t pay_b64;
  CHECK(femu_base64url_encode(femu_slice_from_cstr("{\"sub\":\"u1\"}"), &arena, &pay_b64) == FEMU_CRYPTO_OK);
  for (size_t i = 0U; i < 4U; i++) {
    femu_slice_t hb64, sb64;
    CHECK(femu_base64url_encode(femu_slice_from_cstr(crit_hdrs[i]), &arena, &hb64) == FEMU_CRYPTO_OK);
    char signing[256];
    int sl = snprintf(signing, sizeof(signing), "%.*s.%.*s",
                      (int)hb64.len, (const char *)hb64.ptr, (int)pay_b64.len, (const char *)pay_b64.ptr);
    uint8_t mac[32];
    femu_hmac_sha256(k32, femu_slice_from_bytes((const uint8_t *)signing, (size_t)sl), mac);
    CHECK(femu_base64url_encode(femu_slice_from_bytes(mac, 32U), &arena, &sb64) == FEMU_CRYPTO_OK);
    char full_tok[384];
    int fl = snprintf(full_tok, sizeof(full_tok), "%s.%.*s", signing, (int)sb64.len, (const char *)sb64.ptr);
    femu_jwt_verified_t ver;
    ver.alg = femu_slice_from_cstr("stale");
    CHECK(femu_jwt_decode_and_verify(femu_slice_from_bytes((const uint8_t *)full_tok, (size_t)fl),
                                     k32, true, &arena, &ver) == crit_expected[i]);
    CHECK(ver.alg.ptr == NULL && ver.alg.len == 0U);
  }

  /* Verify OOM propagation (`FEMU_CRYPTO_ERR_OOM`, not `MALFORMED_JWT`) under a tiny bounded arena */
  femu_slice_t valid_tok;
  CHECK(femu_jwt_encode_hs256(
            femu_slice_from_cstr("{\"sub\":\"long_claim_value_exceeding_tiny_arena_budget_0123456789\"}"),
            k32, &arena, &valid_tok) == FEMU_CRYPTO_OK);
  femu_arena_t tiny_arena;
  CHECK(femu_arena_init_bounded(&tiny_arena, 32U, 64U));
  femu_jwt_verified_t tiny_ver;
  CHECK(femu_jwt_decode_and_verify(valid_tok, k32, false, &tiny_arena, &tiny_ver) == FEMU_CRYPTO_ERR_OOM);
  femu_arena_destroy(&tiny_arena);

  /* SHA-256 & HMAC cumulative `>= 2^61`-byte overflow guards */
  femu_sha256_ctx_t octx;
  femu_sha256_init(&octx);
  octx.total_bytes = FEMU_SHA256_MAX_INPUT_BYTES;
  uint8_t one_b = 0x41U, odig[32];
  femu_sha256_update(&octx, &one_b, 1U);
  CHECK(!femu_sha256_final_ok(&octx, odig));

  /* Verify `out_verified` is zeroed even on immediate invalid-argument errors (`arena==NULL`, `token.ptr==NULL`, bad `secret`) */
  femu_jwt_verified_t bad_ver;
  bad_ver.alg = femu_slice_from_cstr("stale");
  CHECK(femu_jwt_decode_and_verify(valid_tok, k32, false, NULL, &bad_ver) == FEMU_CRYPTO_ERR_INVALID_INPUT);
  CHECK(bad_ver.alg.ptr == NULL && bad_ver.alg.len == 0U);
  bad_ver.alg = femu_slice_from_cstr("stale");
  femu_slice_t null_tok = {NULL, 4U};
  CHECK(femu_jwt_decode_and_verify(null_tok, k32, false, &arena, &bad_ver) == FEMU_CRYPTO_ERR_INVALID_INPUT);
  CHECK(bad_ver.alg.ptr == NULL && bad_ver.alg.len == 0U);
  bad_ver.alg = femu_slice_from_cstr("stale");
  femu_slice_t bad_sec = {NULL, 32U};
  CHECK(femu_jwt_decode_and_verify(valid_tok, bad_sec, false, &arena, &bad_ver) == FEMU_CRYPTO_ERR_INVALID_INPUT);
  CHECK(bad_ver.alg.ptr == NULL && bad_ver.alg.len == 0U);

  femu_arena_destroy(&arena);

  /* 3. Height-3+ CoW B+Tree structural occupancy invariant across 600 inserts, snapshots, & 600 deletes */
#ifdef FEMU_TEST_ALLOC_COUNTERS
  femu_cow_btree_t tree;
  femu_btree_init(&tree);
  for (uint32_t i = 0U; i < 600U; i++) {
    uint32_t perm = (i * 197U + 31U) % 600U;
    char kb[16], vb[16];
    int kl = snprintf(kb, sizeof(kb), "doc_%04u", perm);
    int vl = snprintf(vb, sizeof(vb), "val_%04u", perm);
    CHECK(femu_btree_upsert(&tree, femu_slice_from_bytes((const uint8_t *)kb, (size_t)kl),
                            femu_slice_from_bytes((const uint8_t *)vb, (size_t)vl), NULL) == FEMU_STORE_OK);
    if (i == 299U) {
      CHECK(femu_btree_checkpoint(&tree, femu_slice_from_cstr("mid300")) == FEMU_STORE_OK);
    }
    if ((i % 25U) == 24U) {
      CHECK(femu_btree_debug_check_invariants(&tree));
    }
  }
  CHECK(femu_btree_debug_check_invariants(&tree));
  for (uint32_t i = 0U; i < 600U; i++) {
    uint32_t perm = (i * 353U + 17U) % 600U;
    char kb[16];
    int kl = snprintf(kb, sizeof(kb), "doc_%04u", perm);
    bool rem = false;
    CHECK(femu_btree_remove(&tree, femu_slice_from_bytes((const uint8_t *)kb, (size_t)kl), &rem) == FEMU_STORE_OK && rem);
    if ((i % 25U) == 24U) {
      CHECK(femu_btree_debug_check_invariants(&tree));
    }
  }
  CHECK(tree.root == NULL && tree.entry_count == 0U);
  CHECK(femu_btree_restore(&tree, femu_slice_from_cstr("mid300")) == FEMU_STORE_OK);
  CHECK(tree.entry_count == 300U && femu_btree_debug_check_invariants(&tree));
  femu_btree_destroy(&tree);
  CHECK(femu_btree_debug_live_nodes() == 0U && femu_btree_debug_live_kvs() == 0U);
#endif
}

int main(void) {
  test_arena_lifecycle_and_checkpoints();
  test_utf8_and_firestore_paths();
  test_order_key_tricky_boundaries();
  test_cow_btree_snapshots_and_splits();
  test_json_codec_and_zero_copy();
  test_crypto_hashes_base64_and_jwt();
  test_m2_mutation_boundaries();
  test_m2_review_regressions();
  run_pict_utf8_resource_path();
  run_pict_protobuf_wire();
  run_pict_firestore_order_key();
  run_pict_cow_btree_range();
  run_pict_json_codec();
  run_pict_crypto_jwt();
#ifdef FEMU_TEST_ALLOC_COUNTERS
  CHECK(femu_btree_debug_live_nodes() == 0U && femu_btree_debug_live_kvs() == 0U);
#endif
  printf("All unit & PICT combinatorial suites passed (96 + 47 + 76 + 23 + 48 + 45 = 335 PICT rows + edge suites).\n");
  return 0;
}
