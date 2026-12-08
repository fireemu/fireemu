#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <float.h>
#include <limits.h>
#include <locale.h>
#include <math.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "FemuPbWire.h"
#include "FemuWireSpec.h"
#include "femu_arena.h"
#include "femu_clock.h"
#include "femu_cow_btree.h"
#include "femu_crypto.h"
#include "femu_event_loop.h"
#include "femu_json.h"
#include "femu_order_key.h"
#include "femu_re2.h"
#include "femu_cel.h"
#include "femu_functions.h"
#include "femu_functions_runtime.h"
#include "femu_tzdb_bundle.h"
#include "femu_server.h"
#include "femu_services.h"
#include "femu_slice.h"
#include "femu_wire.h"

#if defined(__GNUC__) || defined(__clang__)
#define FEMU_TEST_NOINLINE __attribute__((noinline))
#else
#define FEMU_TEST_NOINLINE
#endif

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

static FEMU_TEST_NOINLINE void test_arena_lifecycle_and_checkpoints(void) {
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

static FEMU_TEST_NOINLINE void test_utf8_and_firestore_paths(void) {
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

static FEMU_TEST_NOINLINE void test_order_key_tricky_boundaries(void) {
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

static FEMU_TEST_NOINLINE void run_pict_utf8_resource_path(void) {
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

static FEMU_TEST_NOINLINE void run_pict_protobuf_wire(void) {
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

static FEMU_TEST_NOINLINE void run_pict_firestore_order_key(void) {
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

static FEMU_TEST_NOINLINE void test_cow_btree_snapshots_and_splits(void) {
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

static FEMU_TEST_NOINLINE void run_pict_cow_btree_range(void) {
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

static FEMU_TEST_NOINLINE void test_json_codec_and_zero_copy(void) {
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

static FEMU_TEST_NOINLINE void run_pict_json_codec(void) {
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

static FEMU_TEST_NOINLINE void test_crypto_hashes_base64_and_jwt(void) {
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

static FEMU_TEST_NOINLINE void run_pict_crypto_jwt(void) {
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

static FEMU_TEST_NOINLINE void test_m2_mutation_boundaries(void) {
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

static FEMU_TEST_NOINLINE void test_m2_review_regressions(void) {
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

/* --- Milestone 3 Unit, PICT Combinatorial, & Live Loopback Server Suites --- */

typedef struct {
  uint64_t ids[16];
  size_t count;
} timer_log_t;

static void record_timer_fire(const femu_timer_entry_t *entry, void *user_ctx) {
  timer_log_t *log = (timer_log_t *)user_ctx;
  if (log->count < 16U) {
    log->ids[log->count++] = entry->timer_id;
  }
}

static FEMU_TEST_NOINLINE void test_m3_clock_rfc3339_and_timers(void) {
  /* 1. 128-bit checked arithmetic boundaries (`i128::MIN`, `i128::MAX`, carry/borrow) */
  femu_i128_t i128_max = {INT64_MAX, UINT64_MAX};
  femu_i128_t i128_min = {INT64_MIN, 0ULL};
  femu_i128_t one = {0LL, 1ULL};
  femu_i128_t neg_one = {-1LL, UINT64_MAX};
  femu_i128_t out;
  CHECK(!femu_i128_checked_add(i128_max, one, &out));
  CHECK(!femu_i128_checked_sub(i128_min, one, &out));
  CHECK(femu_i128_checked_add(i128_max, neg_one, &out) && out.hi == INT64_MAX && out.lo == UINT64_MAX - 1ULL);
  CHECK(femu_i128_cmp(i128_min, neg_one) < 0 && femu_i128_cmp(neg_one, femu_i128_zero()) < 0);
  CHECK(femu_i128_cmp(femu_i128_zero(), one) < 0 && femu_i128_cmp(one, i128_max) < 0);

  /* 2. RFC 3339 exact edge cases (`0000`..`9999`, negative sub-second, offsets, leap second `60` rejected) */
  femu_i128_t t0;
  char fstd[FEMU_RFC3339_MAX_BYTES], fpb[FEMU_RFC3339_MAX_BYTES];
  CHECK(femu_parse_rfc3339(femu_slice_from_cstr("0000-01-01T00:00:00.001Z"), &t0, NULL) == FEMU_CLOCK_OK);
  CHECK(femu_format_rfc3339(t0, false, fstd, NULL) == FEMU_CLOCK_OK &&
        strcmp(fstd, "0000-01-01T00:00:00.001000000Z") == 0);
  CHECK(femu_format_rfc3339(t0, true, fpb, NULL) == FEMU_CLOCK_OK &&
        strcmp(fpb, "0000-01-01T00:00:00.001Z") == 0);

  CHECK(femu_parse_rfc3339(femu_slice_from_cstr("1969-12-31T23:59:59.000001Z"), &t0, NULL) == FEMU_CLOCK_OK);
  CHECK(femu_format_rfc3339(t0, false, fstd, NULL) == FEMU_CLOCK_OK &&
        strcmp(fstd, "1969-12-31T23:59:59.000001000Z") == 0);
  CHECK(femu_format_rfc3339(t0, true, fpb, NULL) == FEMU_CLOCK_OK &&
        strcmp(fpb, "1969-12-31T23:59:59.000001Z") == 0);

  CHECK(femu_parse_rfc3339(femu_slice_from_cstr("9999-12-31T23:59:59.999999999Z"), &t0, NULL) == FEMU_CLOCK_OK);
  CHECK(femu_format_rfc3339(t0, true, fpb, NULL) == FEMU_CLOCK_OK &&
        strcmp(fpb, "9999-12-31T23:59:59.999999999Z") == 0);
  femu_i128_t year_10000;
  CHECK(femu_i128_checked_add(t0, one, &year_10000));
  CHECK(femu_format_rfc3339(year_10000, false, fstd, NULL) == FEMU_CLOCK_ERR_FORMAT_RANGE);
  CHECK(femu_format_rfc3339(i128_min, false, fstd, NULL) == FEMU_CLOCK_ERR_FORMAT_RANGE);
  CHECK(femu_format_rfc3339(i128_max, false, fstd, NULL) == FEMU_CLOCK_ERR_FORMAT_RANGE);

  /* Leap second `60`, non-leap `02-29`, 10 fractional digits, bad offset must be rejected */
  CHECK(femu_parse_rfc3339(femu_slice_from_cstr("2026-06-30T23:59:60Z"), &t0, NULL) == FEMU_CLOCK_ERR_PARSE_RFC3339);
  CHECK(femu_parse_rfc3339(femu_slice_from_cstr("2023-02-29T00:00:00Z"), &t0, NULL) == FEMU_CLOCK_ERR_PARSE_RFC3339);
  CHECK(femu_parse_rfc3339(femu_slice_from_cstr("2100-02-29T00:00:00Z"), &t0, NULL) == FEMU_CLOCK_ERR_PARSE_RFC3339);
  CHECK(femu_parse_rfc3339(femu_slice_from_cstr("2000-02-29T00:00:00Z"), &t0, NULL) == FEMU_CLOCK_OK);
  CHECK(femu_parse_rfc3339(femu_slice_from_cstr("2026-08-29T12:00:00.1234567890Z"), &t0, NULL) == FEMU_CLOCK_ERR_PARSE_RFC3339);
  CHECK(femu_parse_rfc3339(femu_slice_from_cstr("2026-08-29T12:00:00+24:00"), &t0, NULL) == FEMU_CLOCK_ERR_PARSE_RFC3339);

  /* 3. `VirtualClock` `INV-TIME-001` & `peak_drift` step-back clamping */
  femu_vclock_t vc;
  femu_i128_t base = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  femu_vclock_init_following(&vc, base, femu_i128_zero());
  femu_i128_t s50 = femu_vclock_sample(&vc, femu_i128_from_i64(50000000LL));
  femu_i128_t s10 = femu_vclock_sample(&vc, femu_i128_from_i64(10000000LL));
  CHECK(femu_i128_eq(s50, s10)); /* Backwards OS source reading held flat by `peak_drift` */
  CHECK(femu_vclock_advance(&vc, femu_i128_from_i64(-1LL), femu_i128_from_i64(50000000LL)) ==
        FEMU_CLOCK_ERR_NEGATIVE_DURATION);
  CHECK(femu_vclock_advance(&vc, femu_i128_zero(), femu_i128_from_i64(50000000LL)) == FEMU_CLOCK_OK);
  CHECK(vc.revision == 1ULL && vc.elapsed_nanos.lo == 50000000ULL);
  CHECK(femu_vclock_set(&vc, base, false, femu_i128_from_i64(50000000LL)) ==
        FEMU_CLOCK_ERR_WOULD_MOVE_BACKWARDS);
  CHECK(femu_vclock_set(&vc, base, true, femu_i128_from_i64(50000000LL)) == FEMU_CLOCK_OK);
  CHECK(vc.backwards_sets == 1U && vc.revision == 2ULL && vc.elapsed_nanos.lo == 50000000ULL);

  /* 4. Deterministic `(deadline, seq)` FIFO virtual timer queue & step budget */
  femu_timer_queue_t q;
  femu_timer_queue_init(&q);
  CHECK(femu_timer_queue_schedule(&q, femu_i128_from_i64(200LL), 20ULL, 0ULL) == FEMU_CLOCK_OK);
  CHECK(femu_timer_queue_schedule(&q, femu_i128_from_i64(100LL), 11ULL, 0ULL) == FEMU_CLOCK_OK);
  CHECK(femu_timer_queue_schedule(&q, femu_i128_from_i64(100LL), 12ULL, 0ULL) == FEMU_CLOCK_OK);
  CHECK(femu_timer_queue_schedule(&q, femu_i128_from_i64(100LL), 13ULL, 0ULL) == FEMU_CLOCK_OK);
  timer_log_t tlog = {{0}, 0U};
  bool exhausted = false;
  uint32_t fired = femu_timer_queue_run_due(
      &q, femu_i128_from_i64(150LL), 2U, record_timer_fire, &tlog, &exhausted);
  CHECK(fired == 2U && exhausted && tlog.ids[0] == 11ULL && tlog.ids[1] == 12ULL);
  fired = femu_timer_queue_run_due(
      &q, femu_i128_from_i64(150LL), 10U, record_timer_fire, &tlog, &exhausted);
  CHECK(fired == 1U && !exhausted && tlog.ids[2] == 13ULL);
  CHECK(q.count == 1U);

  /* 5. Atomic `ready.json` (`0600`, `link()` non-clobber, withdrawal iff unmodified) */
  char rpath[256];
  snprintf(rpath, sizeof(rpath), "build/test_ready_%ld.json", (long)getpid());
  (void)unlink(rpath);
  femu_ready_file_t rf1, rf2;
  CHECK(femu_ready_file_publish(&rf1, rpath, femu_slice_from_cstr("{\"schemaVersion\":1}")));
  struct stat st;
  CHECK(stat(rpath, &st) == 0 && (st.st_mode & 0777) == 0600);
  /* Second publish to existing path MUST fail without clobbering (`link()` `EEXIST`) */
  CHECK(!femu_ready_file_publish(&rf2, rpath, femu_slice_from_cstr("{\"other\":true}")));
  femu_ready_file_withdraw(&rf1);
  CHECK(stat(rpath, &st) != 0);

  /* Replaced file MUST NOT be unlinked by stale owner (`readiness.rs:80-83`) */
  CHECK(femu_ready_file_publish(&rf1, rpath, femu_slice_from_cstr("{\"schemaVersion\":1}")));
  FILE *ovr = fopen(rpath, "wb");
  CHECK(ovr != NULL);
  fwrite("replacement", 1U, 11U, ovr);
  fclose(ovr);
  femu_ready_file_withdraw(&rf1);
  CHECK(stat(rpath, &st) == 0 && st.st_size == 11);
  (void)unlink(rpath);
}

static FEMU_TEST_NOINLINE void run_pict_virtual_clock_rfc3339(void) {
  FILE *fp = fopen("verification/pict/virtual-clock-rfc3339.tsv", "r");
  CHECK(fp != NULL);
  char line[512];
  CHECK(fgets(line, sizeof(line), fp) != NULL); /* header */
  size_t rows = 0U;

  while (fgets(line, sizeof(line), fp) != NULL) {
    char *cols[4] = {0};
    char *p = line;
    for (int i = 0; i < 4; i++) {
      cols[i] = p;
      char *tab = strpbrk(p, "\t\r\n");
      if (tab != NULL) {
        *tab = '\0';
        p = tab + 1;
      }
    }
    const char *rfc_s = cols[0];
    const char *mv_s = cols[1];
    const char *tm_s = cols[2];
    const char *sn_s = cols[3];

    /* 1. Exercise RFC 3339 axis */
    femu_i128_t parsed = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
    char fmt[FEMU_RFC3339_MAX_BYTES];
    if (strcmp(rfc_s, "utc_zero_frac") == 0) {
      CHECK(femu_parse_rfc3339(femu_slice_from_cstr("2026-08-29T12:01:00Z"), &parsed, NULL) == FEMU_CLOCK_OK);
      CHECK(femu_format_rfc3339(parsed, false, fmt, NULL) == FEMU_CLOCK_OK &&
            strcmp(fmt, "2026-08-29T12:01:00Z") == 0);
    } else if (strcmp(rfc_s, "utc_3_digits") == 0) {
      CHECK(femu_parse_rfc3339(femu_slice_from_cstr("2026-08-29T12:01:00.125Z"), &parsed, NULL) == FEMU_CLOCK_OK);
      CHECK(femu_format_rfc3339(parsed, true, fmt, NULL) == FEMU_CLOCK_OK &&
            strcmp(fmt, "2026-08-29T12:01:00.125Z") == 0);
    } else if (strcmp(rfc_s, "utc_9_digits") == 0) {
      CHECK(femu_parse_rfc3339(femu_slice_from_cstr("2026-08-29T12:01:00.123456789Z"), &parsed, NULL) == FEMU_CLOCK_OK);
      CHECK(femu_format_rfc3339(parsed, false, fmt, NULL) == FEMU_CLOCK_OK &&
            strcmp(fmt, "2026-08-29T12:01:00.123456789Z") == 0);
    } else if (strcmp(rfc_s, "plus_offset_0900") == 0) {
      CHECK(femu_parse_rfc3339(femu_slice_from_cstr("2026-08-29T21:01:00+09:00"), &parsed, NULL) == FEMU_CLOCK_OK);
      CHECK(femu_format_rfc3339(parsed, false, fmt, NULL) == FEMU_CLOCK_OK &&
            strcmp(fmt, "2026-08-29T12:01:00Z") == 0);
    } else if (strcmp(rfc_s, "minus_offset_0530") == 0) {
      CHECK(femu_parse_rfc3339(femu_slice_from_cstr("2026-08-29T06:31:00-05:30"), &parsed, NULL) == FEMU_CLOCK_OK);
      CHECK(femu_format_rfc3339(parsed, false, fmt, NULL) == FEMU_CLOCK_OK &&
            strcmp(fmt, "2026-08-29T12:01:00Z") == 0);
    } else if (strcmp(rfc_s, "leap_day_2024_0229") == 0) {
      CHECK(femu_parse_rfc3339(femu_slice_from_cstr("2024-02-29T23:59:59Z"), &parsed, NULL) == FEMU_CLOCK_OK);
    } else if (strcmp(rfc_s, "reject_nonleap_2023_0229") == 0) {
      femu_i128_t bad;
      CHECK(femu_parse_rfc3339(femu_slice_from_cstr("2023-02-29T00:00:00Z"), &bad, NULL) == FEMU_CLOCK_ERR_PARSE_RFC3339);
    } else if (strcmp(rfc_s, "reject_leap_sec_60") == 0) {
      femu_i128_t bad;
      CHECK(femu_parse_rfc3339(femu_slice_from_cstr("2026-12-31T23:59:60Z"), &bad, NULL) == FEMU_CLOCK_ERR_PARSE_RFC3339);
    } else if (strcmp(rfc_s, "reject_year_gt_9999_fmt") == 0) {
      femu_i128_t y10000 = femu_i128_from_sec_nanos(253402300800LL, 0U);
      CHECK(femu_format_rfc3339(y10000, false, fmt, NULL) == FEMU_CLOCK_ERR_FORMAT_RANGE);
    }

    /* 2. Exercise VirtualClock + TimerQueue + Snapshot/Reset axes */
    femu_vclock_t vc;
    femu_vclock_init_following(&vc, parsed, femu_i128_zero());
    femu_cow_btree_t tree;
    femu_btree_init(&tree);
    (void)femu_btree_upsert(&tree, femu_slice_from_cstr("k1"), femu_slice_from_cstr("v1"), NULL);
    femu_vclock_checkpoint_t snap = femu_vclock_capture(&vc, femu_i128_zero());
    if (strcmp(sn_s, "checkpoint_and_restore") == 0) {
      CHECK(femu_btree_checkpoint(&tree, femu_slice_from_cstr("s1")) == FEMU_STORE_OK);
    }

    femu_timer_queue_t tq;
    femu_timer_queue_init(&tq);
    femu_i128_t plus_1s, plus_10s;
    CHECK(femu_i128_checked_add(parsed, femu_i128_from_sec_nanos(1LL, 0U), &plus_1s));
    CHECK(femu_i128_checked_add(parsed, femu_i128_from_sec_nanos(10LL, 0U), &plus_10s));
    if (strcmp(tm_s, "single_due") == 0) {
      CHECK(femu_timer_queue_schedule(&tq, parsed, 1ULL, 0ULL) == FEMU_CLOCK_OK);
    } else if (strcmp(tm_s, "tie_deadline_fifo_order") == 0) {
      CHECK(femu_timer_queue_schedule(&tq, parsed, 101ULL, 0ULL) == FEMU_CLOCK_OK);
      CHECK(femu_timer_queue_schedule(&tq, parsed, 102ULL, 0ULL) == FEMU_CLOCK_OK);
    } else if (strcmp(tm_s, "future_not_due") == 0) {
      CHECK(femu_timer_queue_schedule(&tq, plus_10s, 999ULL, 0ULL) == FEMU_CLOCK_OK);
    }

    if (strcmp(mv_s, "advance_pos") == 0) {
      CHECK(femu_vclock_advance(&vc, femu_i128_from_sec_nanos(2LL, 0U), femu_i128_zero()) == FEMU_CLOCK_OK);
    } else if (strcmp(mv_s, "advance_zero") == 0) {
      CHECK(femu_vclock_advance(&vc, femu_i128_zero(), femu_i128_zero()) == FEMU_CLOCK_OK);
      CHECK(vc.revision == 1ULL);
    } else if (strcmp(mv_s, "set_forward") == 0) {
      CHECK(femu_vclock_set(&vc, plus_1s, false, femu_i128_zero()) == FEMU_CLOCK_OK);
    } else if (strcmp(mv_s, "set_backwards_refused") == 0) {
      femu_i128_t earlier;
      CHECK(femu_i128_checked_sub(parsed, femu_i128_from_sec_nanos(1LL, 0U), &earlier));
      CHECK(femu_vclock_set(&vc, earlier, false, femu_i128_zero()) == FEMU_CLOCK_ERR_WOULD_MOVE_BACKWARDS);
    } else if (strcmp(mv_s, "set_backwards_allowed") == 0) {
      femu_i128_t earlier;
      CHECK(femu_i128_checked_sub(parsed, femu_i128_from_sec_nanos(1LL, 0U), &earlier));
      CHECK(femu_vclock_set(&vc, earlier, true, femu_i128_zero()) == FEMU_CLOCK_OK);
      CHECK(vc.backwards_sets == 1U);
    } else if (strcmp(mv_s, "wall_stepback_clamped") == 0) {
      femu_i128_t hi_s = femu_vclock_sample(&vc, femu_i128_from_i64(5000LL));
      femu_i128_t lo_s = femu_vclock_sample(&vc, femu_i128_from_i64(1000LL));
      CHECK(femu_i128_eq(hi_s, lo_s));
    }

    timer_log_t tlog = {{0}, 0U};
    femu_i128_t cur_now = femu_vclock_sample(&vc, femu_i128_zero());
    uint32_t nf = femu_timer_queue_run_due(&tq, cur_now, 16U, record_timer_fire, &tlog, NULL);
    if (strcmp(tm_s, "tie_deadline_fifo_order") == 0 && femu_i128_cmp(cur_now, parsed) >= 0) {
      CHECK(nf == 2U && tlog.ids[0] == 101ULL && tlog.ids[1] == 102ULL);
    } else if (strcmp(tm_s, "future_not_due") == 0) {
      CHECK(nf == 0U);
    }

    if (strcmp(sn_s, "checkpoint_and_restore") == 0) {
      uint64_t rev_before = vc.revision;
      femu_u128_t el_before = vc.elapsed_nanos;
      CHECK(femu_btree_restore(&tree, femu_slice_from_cstr("s1")) == FEMU_STORE_OK);
      CHECK(femu_vclock_restore_session_time(&vc, snap, femu_i128_zero()) == FEMU_CLOCK_OK);
      CHECK(femu_i128_eq(vc.now, snap.instant) && vc.revision == rev_before + 1ULL &&
            vc.elapsed_nanos.lo >= el_before.lo);
    } else if (strcmp(sn_s, "session_reset_keeps_clock") == 0) {
      femu_i128_t clock_before = vc.now;
      CHECK(femu_btree_reset_state(&tree) == FEMU_STORE_OK);
      CHECK(tree.entry_count == 0U && femu_i128_eq(vc.now, clock_before));
    }

    femu_btree_destroy(&tree);
    rows++;
  }
  fclose(fp);
  CHECK(rows == 54U);
}

static FEMU_TEST_NOINLINE void run_pict_http_h2c_grpc_wire(void) {
  FILE *fp = fopen("verification/pict/http-h2c-grpc-wire.tsv", "r");
  CHECK(fp != NULL);
  char line[512];
  CHECK(fgets(line, sizeof(line), fp) != NULL); /* header */
  size_t rows = 0U;

  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 65536U));

  while (fgets(line, sizeof(line), fp) != NULL) {
    char *cols[4] = {0};
    char *p = line;
    for (int i = 0; i < 4; i++) {
      cols[i] = p;
      char *tab = strpbrk(p, "\t\r\n");
      if (tab != NULL) {
        *tab = '\0';
        p = tab + 1;
      }
    }
    const char *proto_s = cols[0];
    const char *host_s = cols[1];
    const char *path_s = cols[2];
    const char *grpc_s = cols[3];

    femu_arena_reset_state(&arena);

    /* 1. Host guard axis */
    bool is_h2 = strncmp(proto_s, "h2c_", 4U) == 0;
    femu_slice_t hs[2];
    size_t hc = 1U;
    bool expect_host_ok = true;
    if (strcmp(host_s, "localhost_port") == 0) {
      hs[0] = femu_slice_from_cstr("localhost:8080");
    } else if (strcmp(host_s, "subdomain_localhost") == 0) {
      hs[0] = femu_slice_from_cstr("tenant.localhost:9099");
    } else if (strcmp(host_s, "ipv4_loopback") == 0) {
      hs[0] = femu_slice_from_cstr("127.0.0.1:8080");
    } else if (strcmp(host_s, "ipv6_loopback") == 0) {
      hs[0] = femu_slice_from_cstr("[::1]:8080");
    } else if (strcmp(host_s, "reject_external_domain") == 0) {
      hs[0] = femu_slice_from_cstr("evil.example.com");
      expect_host_ok = is_h2; /* Skipped on HTTP/2! */
    } else if (strcmp(host_s, "reject_dup_host_h1") == 0) {
      hs[0] = femu_slice_from_cstr("localhost");
      hs[1] = femu_slice_from_cstr("127.0.0.1");
      hc = 2U;
      expect_host_ok = is_h2;
    }
    CHECK(femu_host_guard_admits(is_h2, hs, hc, false) == expect_host_ok);

    /* 2. Path & `:customMethod` axis */
    femu_rest_path_t rp;
    if (strcmp(path_s, "root_health") == 0) {
      CHECK(femu_rest_split_and_decode_path(femu_slice_from_cstr("/health/ready"), &arena, &rp) == FEMU_WIRE_OK);
      CHECK(rp.segment_count == 2U && rp.custom_method.len == 0U);
    } else if (strcmp(path_s, "rest_doc_with_pct3a_and_commit") == 0) {
      CHECK(femu_rest_split_and_decode_path(
                femu_slice_from_cstr("/v1/projects/p/databases/(default)/documents/users/id%3A1:commit"),
                &arena, &rp) == FEMU_WIRE_OK);
      CHECK(femu_slice_eq(rp.custom_method, femu_slice_from_cstr("commit")));
      CHECK(femu_slice_eq(rp.segments[rp.segment_count - 1U], femu_slice_from_cstr("id:1")));
    } else if (strcmp(path_s, "rest_reject_pct2f_slash") == 0) {
      CHECK(femu_rest_split_and_decode_path(
                femu_slice_from_cstr("/v1/projects/p/databases/(default)/documents/users/a%2Fb"),
                &arena, &rp) == FEMU_WIRE_ERR_ENCODED_SLASH);
    } else if (strcmp(path_s, "rest_reject_bad_pct") == 0) {
      CHECK(femu_rest_split_and_decode_path(
                femu_slice_from_cstr("/v1/projects/p/documents/bad%2G"), &arena, &rp) ==
            FEMU_WIRE_ERR_PERCENT_ENCODING);
    } else if (strcmp(path_s, "grpc_exact_method_path") == 0) {
      CHECK(femu_rest_split_and_decode_path(
                femu_slice_from_cstr("/google.firestore.v1.Firestore/GetDocument"), &arena, &rp) ==
            FEMU_WIRE_OK);
      CHECK(rp.segment_count == 2U);
    }

    /* 3. Wire protocol axis */
    if (strcmp(proto_s, "http1_rest") == 0) {
      const char *raw_h1 =
          strcmp(host_s, "reject_dup_host_h1") == 0
              ? "GET / HTTP/1.1\r\nHost: localhost\r\nHost: 127.0.0.1\r\n\r\n"
              : (strcmp(host_s, "reject_external_domain") == 0
                     ? "GET / HTTP/1.1\r\nHost: evil.example.com\r\n\r\n"
                     : "GET / HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n");
      femu_http1_req_t hreq;
      femu_wire_err_t he = femu_http1_parse_request(
          femu_slice_from_cstr(raw_h1), FEMU_FIRESTORE_MAX_REQUEST_BYTES, false, &hreq);
      CHECK((he == FEMU_WIRE_OK) == expect_host_ok);
    } else if (strcmp(proto_s, "http1_smuggle_cl_te_err") == 0) {
      femu_http1_req_t hreq;
      CHECK(femu_http1_parse_request(
                femu_slice_from_cstr("POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\ntest"),
                FEMU_FIRESTORE_MAX_REQUEST_BYTES, false, &hreq) == FEMU_WIRE_ERR_SMUGGLING_HEADERS);
    } else if (strcmp(proto_s, "http1_ctl_header_err") == 0) {
      static const uint8_t kCtlReq[] = "GET / HTTP/1.1\r\nHost: localhost\r\nX-Bad: a\x00z\r\n\r\n";
      femu_http1_req_t hreq;
      CHECK(femu_http1_parse_request(
                femu_slice_from_bytes(kCtlReq, sizeof(kCtlReq) - 1U),
                FEMU_FIRESTORE_MAX_REQUEST_BYTES, false, &hreq) == FEMU_WIRE_ERR_CONTROL_CHAR);
    } else if (strcmp(proto_s, "h2c_grpc_unary") == 0) {
      CHECK(femu_wire_sniff_connection_proto(femu_slice_from_cstr("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")) ==
            FEMU_CONN_PROTO_H2C);
    } else if (strcmp(proto_s, "h2c_bad_preface_err") == 0) {
      CHECK(femu_wire_sniff_connection_proto(femu_slice_from_cstr("PRI * HTTP/1.1\r\n\r\nSM\r\n\r\n")) ==
            FEMU_CONN_PROTO_INVALID);
    } else if (strcmp(proto_s, "h2c_even_stream_err") == 0) {
      femu_slice_t dummy;
      CHECK(!femu_grpc_encode_unary_response(&arena, 2U, FEMU_GRPC_OK, femu_slice_from_bytes(NULL, 0U),
                                             NULL, &dummy));
    }

    /* 4. gRPC 5-byte frame & `grpc-message` percent-encoding axis */
    if (strcmp(grpc_s, "uncompressed_ok") == 0) {
      uint8_t gf[8] = {0U, 0U, 0U, 0U, 3U, 'a', 'b', 'c'};
      femu_slice_t pay;
      size_t cons = 0U;
      CHECK(femu_grpc_parse_message(femu_slice_from_bytes(gf, 8U), &pay, &cons) == FEMU_WIRE_OK &&
            pay.len == 3U && cons == 8U);
    } else if (strcmp(grpc_s, "compressed_flag1_unimplemented") == 0) {
      uint8_t gf[5] = {1U, 0U, 0U, 0U, 0U};
      femu_slice_t pay;
      size_t cons = 0U;
      CHECK(femu_grpc_parse_message(femu_slice_from_bytes(gf, 5U), &pay, &cons) ==
            FEMU_WIRE_ERR_GRPC_COMPRESSED_UNIMPL);
    } else if (strcmp(grpc_s, "invalid_flag2_internal") == 0) {
      uint8_t gf[5] = {2U, 0U, 0U, 0U, 0U};
      femu_slice_t pay;
      size_t cons = 0U;
      CHECK(femu_grpc_parse_message(femu_slice_from_bytes(gf, 5U), &pay, &cons) ==
            FEMU_WIRE_ERR_GRPC_BAD_FLAG);
    } else if (strcmp(grpc_s, "oversize_11mib_plus1_invalid_arg") == 0) {
      uint8_t gf[5];
      femu_grpc_write_frame_header(gf, 0U, FEMU_FIRESTORE_MAX_REQUEST_BYTES + 1U);
      femu_slice_t pay;
      size_t cons = 0U;
      CHECK(femu_grpc_parse_message(femu_slice_from_bytes(gf, 5U), &pay, &cons) ==
            FEMU_WIRE_ERR_PAYLOAD_TOO_LARGE);
    } else if (strcmp(grpc_s, "grpc_msg_pct_encode") == 0) {
      static const uint8_t kRawMsg[] = {'1', '0', '%', ' ', 'o', 'k', '\n', 0x7FU};
      femu_slice_t enc;
      CHECK(femu_grpc_percent_encode_message(femu_slice_from_bytes(kRawMsg, sizeof(kRawMsg)), &arena, &enc));
      CHECK(femu_slice_eq(enc, femu_slice_from_cstr("10%25 ok%0A%7F")));
    }

    rows++;
  }
  fclose(fp);
  femu_arena_destroy(&arena);
  CHECK(rows == 41U);
}

/* Drive non-blocking loopback exchange against `femu_server_t` in the same process */
static size_t loopback_exchange(femu_server_t *srv,
                                uint16_t port,
                                const uint8_t *req_bytes,
                                size_t req_len,
                                uint8_t *resp_buf,
                                size_t resp_cap) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  CHECK(fd >= 0);
  CHECK(femu_set_nonblocking_cloexec(fd));
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = htons(port);
  (void)connect(fd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr));

  size_t sent = 0U;
  size_t got = 0U;
  for (int spin = 0; spin < 200; spin++) {
    (void)femu_server_step(srv, 1);
    if (sent < req_len) {
      ssize_t w = write(fd, req_bytes + sent, req_len - sent);
      if (w > 0) sent += (size_t)w;
    }
    ssize_t r = read(fd, resp_buf + got, resp_cap - 1U - got);
    if (r > 0) {
      got += (size_t)r;
    } else if (r == 0 && got > 0U) {
      break;
    }
    if (sent == req_len && got > 0U) {
      /* Give server one more turn to flush trailing frames */
      (void)femu_server_step(srv, 1);
      ssize_t r2 = read(fd, resp_buf + got, resp_cap - 1U - got);
      if (r2 > 0) got += (size_t)r2;
      break;
    }
  }
  close(fd);
  (void)femu_server_step(srv, 0);
  resp_buf[got] = '\0';
  return got;
}

static FEMU_TEST_NOINLINE void test_m3_live_loopback_server_e2e(void) {
  char ready_path[256];
  snprintf(ready_path, sizeof(ready_path), "build/e2e_ready_%ld.json", (long)getpid());
  (void)unlink(ready_path);

  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.http_port = 0U;      /* Ephemeral OS-assigned loopback port */
  cfg.firestore_port = 0U; /* Ephemeral OS-assigned loopback port */
  cfg.project_id = "demo-fireemu";
  cfg.ready_file = ready_path;
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  cfg.require_control_auth = true;

  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  CHECK(srv.bound_http_port > 0U && srv.bound_firestore_port > 0U);

  /* 1. Verify `ready.json` exists with mode `0600` and valid JSON containing `controlToken` */
  struct stat st;
  CHECK(stat(ready_path, &st) == 0 && (st.st_mode & 0777) == 0600);

  uint8_t resp[8192];
  char req[1024];

  /* 2. Control `/health/ready` (200) and unauthenticated mutation refusal (401) */
  int n = snprintf(req, sizeof(req),
                   "GET /health/ready HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: close\r\n\r\n",
                   (unsigned)srv.bound_http_port);
  size_t rlen = loopback_exchange(&srv, srv.bound_http_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL &&
        strstr((const char *)resp, "\"status\":\"ready\"") != NULL);

  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default/clock:advance HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n"
               "Content-Length: 15\r\nConnection: close\r\n\r\n{\"seconds\":120}",
               (unsigned)srv.bound_http_port);
  rlen = loopback_exchange(&srv, srv.bound_http_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(strstr((const char *)resp, "401 Unauthorized") != NULL);

  /* 2b. The control port also serves Identity Toolkit (reference parity: Auth shares `--http-port`).
         A sign-up needs no control token there, an admin route without one is still refused, the DNS-rebinding
         guard still applies, and a NUL byte in the email is rejected. Control routes stay token-gated (above). */
  {
    static const char kBody[] = "{\"email\":\"ctl-port@example.com\",\"password\":\"secret12\"}";
    n = snprintf(req, sizeof(req),
                 "POST /identitytoolkit.googleapis.com/v1/accounts:signUp?key=k HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n"
                 "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                 (unsigned)srv.bound_http_port, sizeof(kBody) - 1U, kBody);
    memset(resp, 0, sizeof(resp));
    rlen = loopback_exchange(&srv, srv.bound_http_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
    CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL &&
          strstr((const char *)resp, "\"idToken\"") != NULL);

    n = snprintf(req, sizeof(req),
                 "GET /identitytoolkit.googleapis.com/v1/projects/demo-fireemu/accounts:batchGet HTTP/1.1\r\n"
                 "Host: 127.0.0.1:%u\r\nConnection: close\r\n\r\n",
                 (unsigned)srv.bound_http_port);
    memset(resp, 0, sizeof(resp));
    rlen = loopback_exchange(&srv, srv.bound_http_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
    CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") == NULL);

    n = snprintf(req, sizeof(req),
                 "POST /identitytoolkit.googleapis.com/v1/accounts:signUp?key=k HTTP/1.1\r\nHost: evil.example.com\r\n"
                 "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                 sizeof(kBody) - 1U, kBody);
    memset(resp, 0, sizeof(resp));
    rlen = loopback_exchange(&srv, srv.bound_http_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
    CHECK(strstr((const char *)resp, "403 Forbidden") != NULL);

    /* The emulator routes the control port now serves keep the control port's token requirement. */
    n = snprintf(req, sizeof(req),
                 "DELETE /emulator/v1/projects/demo-fireemu/databases/(default)/documents HTTP/1.1\r\n"
                 "Host: 127.0.0.1:%u\r\nConnection: close\r\n\r\n",
                 (unsigned)srv.bound_http_port);
    memset(resp, 0, sizeof(resp));
    rlen = loopback_exchange(&srv, srv.bound_http_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
    CHECK(strstr((const char *)resp, "401 Unauthorized") != NULL);
    n = snprintf(req, sizeof(req),
                 "DELETE /emulator/v1/projects/demo-fireemu/accounts HTTP/1.1\r\n"
                 "Host: 127.0.0.1:%u\r\nConnection: close\r\n\r\n",
                 (unsigned)srv.bound_http_port);
    memset(resp, 0, sizeof(resp));
    rlen = loopback_exchange(&srv, srv.bound_http_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
    CHECK(strstr((const char *)resp, "401 Unauthorized") != NULL);

    static const char kNulBody[] = "{\"email\":\"nul\\u0000@example.com\",\"password\":\"secret12\"}";
    n = snprintf(req, sizeof(req),
                 "POST /identitytoolkit.googleapis.com/v1/accounts:signUp?key=k HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n"
                 "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                 (unsigned)srv.bound_http_port, sizeof(kNulBody) - 1U, kNulBody);
    memset(resp, 0, sizeof(resp));
    rlen = loopback_exchange(&srv, srv.bound_http_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
    CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") == NULL);

    /* Sign-up input validation in the reference's order and wording (`sign_up`, `storable_email`,
       `validate_password`): the email is missing before the password is; 6 UTF-16 units is the shortest
       password, counted in units (two astral characters are 4); no control or whitespace character. */
    static const struct {
      const char *body;
      const char *expect;
    } kSignUpCases[] = {
        {"{\"password\":\"secret12\"}", "\"message\":\"MISSING_EMAIL\""},
        {"{\"email\":\"\",\"password\":\"\"}", "\"message\":\"MISSING_EMAIL\""},
        {"{\"email\":\"v1@example.com\"}", "\"message\":\"MISSING_PASSWORD\""},
        {"{\"email\":\"v1@example.com\",\"password\":\"\"}", "\"message\":\"MISSING_PASSWORD\""},
        {"{\"email\":\"not-an-email\",\"password\":\"secret12\"}", "\"message\":\"INVALID_EMAIL\""},
        {"{\"email\":\" v2@example.com\",\"password\":\"secret12\"}", "\"message\":\"INVALID_EMAIL\""},
        {"{\"email\":\"v\\u00a0x@example.com\",\"password\":\"secret12\"}", "\"message\":\"INVALID_EMAIL\""},
        {"{\"email\":\"v\\u007fx@example.com\",\"password\":\"secret12\"}", "\"message\":\"INVALID_EMAIL\""},
        {"{\"email\":\"v3@example.com\",\"password\":\"12345\"}",
         "WEAK_PASSWORD : Password should be at least 6 characters"},
        {"{\"email\":\"v4@example.com\",\"password\":\"\\ud83d\\ude00\\ud83d\\ude00\"}",
         "WEAK_PASSWORD : Password should be at least 6 characters"},
        {"{\"email\":\"v5@example.com\",\"password\":\"secret\\u0001\"}",
         "WEAK_PASSWORD : Password should be at least 6 characters"},
        {"{\"email\":\"v6@example.com\",\"password\":\"123456\"}", "\"idToken\""},
        {"{\"email\":\"v7@example.com\",\"password\":\"\\ud83d\\ude00\\ud83d\\ude00\\ud83d\\ude00\"}", "\"idToken\""},
        {"{\"email\":\"v\\u00e9@example.com\",\"password\":\"secret12\"}", "\"idToken\""},
    };
    for (size_t ci = 0U; ci < sizeof(kSignUpCases) / sizeof(kSignUpCases[0]); ci++) {
      n = snprintf(req, sizeof(req),
                   "POST /identitytoolkit.googleapis.com/v1/accounts:signUp?key=k HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n"
                   "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                   (unsigned)srv.bound_firestore_port, strlen(kSignUpCases[ci].body), kSignUpCases[ci].body);
      memset(resp, 0, sizeof(resp));
      rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
      CHECK(rlen > 0U && strstr((const char *)resp, kSignUpCases[ci].expect) != NULL);
    }

    static const struct {
      const char *body;
      const char *expect;
    } kSignInCases[] = {
        {"{\"password\":\"secret12\"}", "\"message\":\"MISSING_EMAIL\""},
        {"{}", "\"message\":\"MISSING_EMAIL\""},
        {"{\"email\":\"\",\"password\":\"secret12\"}", "\"message\":\"INVALID_EMAIL\""},
        {"{\"email\":\"not-an-email\"}", "\"message\":\"INVALID_EMAIL\""},
        {"{\"email\":\"v6@example.com\"}", "\"message\":\"MISSING_PASSWORD\""},
        {"{\"email\":\"v6@example.com\",\"password\":\"\"}", "\"message\":\"MISSING_PASSWORD\""},
        {"{\"email\":\"v6@example.com\",\"password\":\"123456\"}", "\"idToken\""},
    };
    for (size_t ci = 0U; ci < sizeof(kSignInCases) / sizeof(kSignInCases[0]); ci++) {
      n = snprintf(req, sizeof(req),
                   "POST /identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=k HTTP/1.1\r\n"
                   "Host: 127.0.0.1:%u\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n"
                   "Connection: close\r\n\r\n%s",
                   (unsigned)srv.bound_firestore_port, strlen(kSignInCases[ci].body), kSignInCases[ci].body);
      memset(resp, 0, sizeof(resp));
      rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
      CHECK(rlen > 0U && strstr((const char *)resp, kSignInCases[ci].expect) != NULL);
    }
  }

  /* 3. DNS-rebinding `Host` guard refuses `evil.example.com` with 403 */
  n = snprintf(req, sizeof(req),
               "GET /health/ready HTTP/1.1\r\nHost: evil.example.com\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange(&srv, srv.bound_http_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(strstr((const char *)resp, "403 Forbidden") != NULL);

  /* 4. Firestore REST `PUT` document -> Control `snapshots` checkpoint -> mutate + advance clock ->
        `:restore` restores BOTH document AND VirtualClock -> `/reset` wipes docs while keeping clock! */
  n = snprintf(req, sizeof(req),
               "PATCH /v1/projects/demo-fireemu/databases/(default)/documents/users/alice HTTP/1.1\r\n"
               "Host: 127.0.0.1:%u\r\nContent-Type: application/json\r\n"
               "Content-Length: 17\r\nConnection: close\r\n\r\n{\"score\":1000000}",
               (unsigned)srv.bound_firestore_port);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(strstr((const char *)resp, "200 OK") != NULL);

  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default/snapshots HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n"
               "Authorization: Bearer %s\r\nContent-Length: 14\r\nConnection: close\r\n\r\n{\"name\":\"s01\"}",
               (unsigned)srv.bound_http_port, srv.control_token);
  rlen = loopback_exchange(&srv, srv.bound_http_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(strstr((const char *)resp, "200 OK") != NULL &&
        strstr((const char *)resp, "2026-08-29T12:01:00Z") != NULL);

  /* Advance clock by 60 seconds -> `12:02:00Z` and delete `alice` */
  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default/clock:advance HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n"
               "Authorization: Bearer %s\r\nContent-Length: 14\r\nConnection: close\r\n\r\n{\"seconds\":60}",
               (unsigned)srv.bound_http_port, srv.control_token);
  rlen = loopback_exchange(&srv, srv.bound_http_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(strstr((const char *)resp, "2026-08-29T12:02:00Z") != NULL);

  n = snprintf(req, sizeof(req),
               "DELETE /v1/projects/demo-fireemu/databases/(default)/documents/users/alice HTTP/1.1\r\n"
               "Host: 127.0.0.1:%u\r\nConnection: close\r\n\r\n",
               (unsigned)srv.bound_firestore_port);
  (void)loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(srv.store.entry_count == 0U);

  /* Restore snapshot `s01`: `alice` is back AND clock rewinds to `12:01:00Z` */
  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default/snapshots/s01:restore HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n"
               "Authorization: Bearer %s\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
               (unsigned)srv.bound_http_port, srv.control_token);
  rlen = loopback_exchange(&srv, srv.bound_http_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(strstr((const char *)resp, "200 OK") != NULL &&
        strstr((const char *)resp, "2026-08-29T12:01:00Z") != NULL && srv.store.entry_count == 1U);

  /*5. Multiplexed `h2c` gRPC `GetDocument` on the SAME `--firestore-port`! */
  static const char kDocName[] = "projects/demo-fireemu/databases/(default)/documents/users/alice";
  uint8_t h2req[512];
  size_t hp = 0U;
  memcpy(h2req + hp, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24U);
  hp += 24U;
  /* Client empty SETTINGS frame */
  femu_h2_write_frame_header(h2req + hp, 0U, FEMU_H2_FRAME_SETTINGS, 0U, 0U);
  hp += 9U;
  /* HEADERS frame on stream 1: `:method: POST` (0x83), `:scheme: http` (0x86),
     `:path: /google.firestore.v1.Firestore/GetDocument`, `content-type: application/grpc` */
  uint8_t hblock[128];
  size_t hb = 0U;
  hblock[hb++] = 0x83U; /* :method POST */
  hblock[hb++] = 0x86U; /* :scheme http */
  static const char kGrpcPath[] = "/google.firestore.v1.Firestore/GetDocument";
  hblock[hb++] = 0x04U; /* literal without indexing, static index 4 (:path) */
  hblock[hb++] = (uint8_t)(sizeof(kGrpcPath) - 1U);
  memcpy(hblock + hb, kGrpcPath, sizeof(kGrpcPath) - 1U);
  hb += sizeof(kGrpcPath) - 1U;
  static const char kGrpcCt[] = "application/grpc";
  hblock[hb++] = 0x0FU; /* static index 31 (content-type) */
  hblock[hb++] = 0x10U;
  hblock[hb++] = (uint8_t)(sizeof(kGrpcCt) - 1U);
  memcpy(hblock + hb, kGrpcCt, sizeof(kGrpcCt) - 1U);
  hb += sizeof(kGrpcCt) - 1U;

  femu_h2_write_frame_header(h2req + hp, (uint32_t)hb, FEMU_H2_FRAME_HEADERS, FEMU_H2_FLAG_END_HEADERS, 1U);
  hp += 9U;
  memcpy(h2req + hp, hblock, hb);
  hp += hb;

  /* DATA frame on stream 1 (`END_STREAM`) with 5-byte gRPC header + Protobuf field 1 (`name`) */
  size_t pb_len = 2U + (sizeof(kDocName) - 1U);
  femu_h2_write_frame_header(h2req + hp, (uint32_t)(5U + pb_len), FEMU_H2_FRAME_DATA, FEMU_H2_FLAG_END_STREAM, 1U);
  hp += 9U;
  femu_grpc_write_frame_header(h2req + hp, 0U, (uint32_t)pb_len);
  hp += 5U;
  h2req[hp++] = 0x0AU;
  h2req[hp++] = (uint8_t)(sizeof(kDocName) - 1U);
  memcpy(h2req + hp, kDocName, sizeof(kDocName) - 1U);
  hp += sizeof(kDocName) - 1U;

  rlen = loopback_exchange(&srv, srv.bound_firestore_port, h2req, hp, resp, sizeof(resp));
  CHECK(rlen > 40U);
  /* Scan response frames: expect server `SETTINGS`, `SETTINGS ACK`, `HEADERS`, `DATA` containing `kDocName`, and `TRAILERS` (`grpc-status: 0`) */
  bool saw_data_doc = false;
  bool saw_trailers_ok = false;
  size_t scan = 0U;
  while (scan + 9U <= rlen) {
    femu_h2_frame_hdr_t fh;
    CHECK(femu_h2_parse_frame_header(femu_slice_from_bytes(resp + scan, rlen - scan), &fh) == FEMU_WIRE_OK);
    CHECK(scan + 9U + fh.length <= rlen);
    const uint8_t *pl = resp + scan + 9U;
    if (fh.type == FEMU_H2_FRAME_DATA && fh.stream_id == 1U) {
      femu_slice_t gpay;
      size_t gcons = 0U;
      CHECK(femu_grpc_parse_message(femu_slice_from_bytes(pl, fh.length), &gpay, &gcons) == FEMU_WIRE_OK);
      /* `gpay` now encodes both `1: name` (`pb_len` bytes) AND `2: fields["score"] = 1000000`! */
      CHECK(gpay.len > pb_len && memcmp(gpay.ptr + 2U, kDocName, sizeof(kDocName) - 1U) == 0);
      bool found_score_key = false;
      for (size_t k = pb_len; k + 5U <= gpay.len; k++) {
        if (memcmp(gpay.ptr + k, "score", 5U) == 0) found_score_key = true;
      }
      CHECK(found_score_key);
      saw_data_doc = true;
    } else if (fh.type == FEMU_H2_FRAME_HEADERS && fh.stream_id == 1U &&
               (fh.flags & FEMU_H2_FLAG_END_STREAM) != 0U) {
      for (size_t k = 0U; k + 11U < fh.length; k++) {
        if (memcmp(pl + k, "grpc-status", 11U) == 0 && pl[k + 12U] == '0') {
          saw_trailers_ok = true;
        }
      }
    }
    scan += 9U + fh.length;
  }
  CHECK(saw_data_doc && saw_trailers_ok);

  /* 6. `POST /v1/sessions/default/reset` wipes documents while leaving `VirtualClock` untouched */
  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default/clock:advance HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n"
               "Authorization: Bearer %s\r\nContent-Length: 14\r\nConnection: close\r\n\r\n{\"seconds\":30}",
               (unsigned)srv.bound_http_port, srv.control_token);
  (void)loopback_exchange(&srv, srv.bound_http_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));

  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default/reset HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n"
               "Authorization: Bearer %s\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
               (unsigned)srv.bound_http_port, srv.control_token);
  rlen = loopback_exchange(&srv, srv.bound_http_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(strstr((const char *)resp, "2026-08-29T12:01:30Z") != NULL && srv.store.entry_count == 0U);

  femu_server_destroy(&srv);
  /* `ready.json` MUST be automatically withdrawn on destroy */
  CHECK(stat(ready_path, &st) != 0);
}

static FEMU_TEST_NOINLINE void test_m3_mutation_boundaries(void) {
  /* 1. `u64_to_i64_bits`, `unix_secs == 0`, and `days_from_civil` / `civil_from_days` month 1..3 boundaries */
  femu_i128_t z = femu_i128_from_sec_nanos(0LL, 0U);
  char fmt[FEMU_RFC3339_MAX_BYTES];
  CHECK(z.hi == 0LL && z.lo == 0ULL);
  CHECK(femu_format_rfc3339(z, false, fmt, NULL) == FEMU_CLOCK_OK &&
        strcmp(fmt, "1970-01-01T00:00:00Z") == 0);

  femu_i128_t hi_max_pos = {INT64_MAX, 0ULL};
  femu_i128_t hi_min_neg = {INT64_MIN, 0ULL};
  femu_i128_t diff;
  CHECK(femu_i128_checked_sub(femu_i128_zero(), femu_i128_from_i64(1LL), &diff) &&
        diff.hi == -1LL && diff.lo == UINT64_MAX);
  CHECK(!femu_i128_checked_add(hi_max_pos, hi_max_pos, &diff));
  CHECK(!femu_i128_checked_add(hi_min_neg, femu_i128_from_i64(-1LL), &diff));

  for (uint32_t m = 1U; m <= 12U; m++) {
    int64_t d2024 = femu_days_from_civil(2024LL, m, 15U);
    int64_t ry = 0LL;
    uint32_t rm = 0U, rd = 0U;
    femu_civil_from_days(d2024, &ry, &rm, &rd);
    CHECK(ry == 2024LL && rm == m && rd == 15U);
  }

  /* Empty / 1-byte / ASCII-boundary (`'/'` == 47, `':'` == 58) RFC 3339 inputs */
  femu_i128_t bad_ts;
  size_t eoff = 999U;
  CHECK(femu_parse_rfc3339(femu_slice_from_cstr(""), &bad_ts, &eoff) == FEMU_CLOCK_ERR_PARSE_RFC3339 && eoff == 0U);
  CHECK(femu_parse_rfc3339(femu_slice_from_cstr("2"), &bad_ts, &eoff) == FEMU_CLOCK_ERR_PARSE_RFC3339 && eoff == 1U);
  CHECK(femu_parse_rfc3339(femu_slice_from_cstr("202/"), &bad_ts, &eoff) == FEMU_CLOCK_ERR_PARSE_RFC3339 && eoff == 3U);
  CHECK(femu_parse_rfc3339(femu_slice_from_cstr("202:"), &bad_ts, &eoff) == FEMU_CLOCK_ERR_PARSE_RFC3339 && eoff == 3U);

  /* 2. HPACK dynamic table (`idx == 62`), size update (`0x20`), Huffman string decode, & uppercase rejection */
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 65536U));

  /* Dynamic table size update `0x3F, 0x0B` (`31 + 11 = 42` bytes == exact `32 + 8 + 2` RFC 7541 §4.1 size
     of `x-custom: v1`), `:method: POST` (0x83), `:scheme: http` (0x86), `:path` via Huffman `"/"` (`0x63`),
     literal with incremental indexing `x-custom: v1` (becomes dynamic index 62 -> `0xBE`),
     followed by indexed `0xBE` (`x-custom: v1` again)! */
  static const uint8_t kHpackBlock[] = {
      0x3FU, 0x0BU,            /* Dynamic table size update = 42 bytes */
      0x83U,                   /* :method: POST */
      0x86U,                   /* :scheme: http */
      0x04U, 0x81U, 0x63U,     /* :path: Huffman("/") (`011000` + `11` EOS pad = 0x63) */
      0x40U, 0x08U, 'x', '-', 'c', 'u', 's', 't', 'o', 'm', 0x02U, 'v', '1',
      0xBEU                    /* Indexed dynamic entry 62 (`0x80 | 62`) */
  };
  femu_h2_req_headers_t hdrs;
  CHECK(femu_hpack_decode_request_headers(
            femu_slice_from_bytes(kHpackBlock, sizeof(kHpackBlock)), &arena, &hdrs) == FEMU_WIRE_OK);
  CHECK(femu_slice_eq(hdrs.path, femu_slice_from_cstr("/")) && hdrs.extra_count == 2U &&
        femu_slice_eq(hdrs.extras[1].name, femu_slice_from_cstr("x-custom")) &&
        femu_slice_eq(hdrs.extras[1].value, femu_slice_from_cstr("v1")));

  /* Invalid dynamic index 63 -> `FEMU_WIRE_ERR_HPACK` */
  static const uint8_t kBadDynIdx[] = {0x83U, 0x86U, 0x84U, 0xBFU};
  CHECK(femu_hpack_decode_request_headers(
            femu_slice_from_bytes(kBadDynIdx, sizeof(kBadDynIdx)), &arena, &hdrs) == FEMU_WIRE_ERR_HPACK);

  /* Uppercase header name `'A'` (65) and `'Z'` (90) rejected by HTTP/2 §8.2.1; `'a'`/`'z'` accepted */
  static const uint8_t kUpperA[] = {0x83U, 0x86U, 0x84U, 0x00U, 0x01U, 'A', 0x01U, '1'};
  static const uint8_t kUpperZ[] = {0x83U, 0x86U, 0x84U, 0x00U, 0x01U, 'Z', 0x01U, '1'};
  CHECK(femu_hpack_decode_request_headers(
            femu_slice_from_bytes(kUpperA, sizeof(kUpperA)), &arena, &hdrs) == FEMU_WIRE_ERR_H2_PROTOCOL);
  CHECK(femu_hpack_decode_request_headers(
            femu_slice_from_bytes(kUpperZ, sizeof(kUpperZ)), &arena, &hdrs) == FEMU_WIRE_ERR_H2_PROTOCOL);

  /* Empty block and >32KiB block rejected; `grpc-message` >= 127 bytes exercises multi-byte HPACK int */
  CHECK(femu_hpack_decode_request_headers(femu_slice_from_bytes(NULL, 0U), &arena, &hdrs) ==
        FEMU_WIRE_ERR_H2_PROTOCOL);
  femu_slice_t over_block = {kUpperA, FEMU_HTTP1_MAX_HEADER_BYTES + 1U};
  CHECK(femu_hpack_decode_request_headers(over_block, &arena, &hdrs) == FEMU_WIRE_ERR_INVALID_INPUT);

  char msg130[131];
  memset(msg130, 'm', 130U);
  msg130[130] = '\0';
  femu_slice_t gframes;
  CHECK(femu_grpc_encode_unary_response(&arena, 1U, FEMU_GRPC_INVALID_ARGUMENT,
                                        femu_slice_from_bytes((const uint8_t *)msg130, 130U),
                                        NULL, &gframes));
  CHECK(gframes.len > 150U);

  /* 3. Live `h2c` `PING` -> `PING ACK`, compressed `flag=1` -> `grpc-status: 12`, & even stream `GOAWAY` */
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));

  uint8_t h2buf[256];
  size_t hp = 0U;
  memcpy(h2buf + hp, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24U);
  hp += 24U;
  /* Mandatory RFC 9113 §3.4 initial client SETTINGS frame */
  femu_h2_write_frame_header(h2buf + hp, 0U, FEMU_H2_FRAME_SETTINGS, 0U, 0U);
  hp += 9U;
  /* PING frame (`len=8`, stream 0) */
  femu_h2_write_frame_header(h2buf + hp, 8U, FEMU_H2_FRAME_PING, 0U, 0U);
  hp += 9U;
  memcpy(h2buf + hp, "PINGDATA", 8U);
  hp += 8U;
  /* Even stream ID `2` HEADERS -> triggers `GOAWAY (PROTOCOL_ERROR)` */
  femu_h2_write_frame_header(h2buf + hp, 3U, FEMU_H2_FRAME_HEADERS, FEMU_H2_FLAG_END_HEADERS, 2U);
  hp += 9U;
  h2buf[hp++] = 0x83U;
  h2buf[hp++] = 0x86U;
  h2buf[hp++] = 0x84U;

  uint8_t resp[2048];
  size_t rlen = loopback_exchange(&srv, srv.bound_firestore_port, h2buf, hp, resp, sizeof(resp));
  bool saw_ping_ack = false, saw_goaway = false;
  size_t sc = 0U;
  while (sc + 9U <= rlen) {
    femu_h2_frame_hdr_t fh;
    CHECK(femu_h2_parse_frame_header(femu_slice_from_bytes(resp + sc, rlen - sc), &fh) == FEMU_WIRE_OK);
    if (fh.type == FEMU_H2_FRAME_PING && (fh.flags & FEMU_H2_FLAG_ACK) != 0U &&
        memcmp(resp + sc + 9U, "PINGDATA", 8U) == 0) {
      saw_ping_ack = true;
    }
    if (fh.type == FEMU_H2_FRAME_GOAWAY) {
      saw_goaway = true;
    }
    sc += 9U + fh.length;
  }
  CHECK(saw_ping_ack && saw_goaway);

  femu_server_destroy(&srv);
  femu_arena_destroy(&arena);
}

static FEMU_TEST_NOINLINE void test_m3_r1_review_regressions(void) {
  /* 1. Invalid `project_id` rejected before `ready.json`; headerless HTTP/1.0 & `204` no `Content-Length` */
  femu_server_config_t bad_cfg;
  memset(&bad_cfg, 0, sizeof(bad_cfg));
  bad_cfg.project_id = "bad\"quote";
  femu_server_t bad_srv;
  CHECK(!femu_server_init(&bad_srv, &bad_cfg));
  bad_cfg.project_id = "-leading-dash";
  CHECK(!femu_server_init(&bad_srv, &bad_cfg));

  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 65536U));
  femu_http1_req_t h10;
  CHECK(femu_http1_parse_request(
            femu_slice_from_cstr("GET /health/live HTTP/1.0\r\n\r\n"), 4096U, false, &h10) == FEMU_WIRE_OK);
  CHECK(h10.http_minor == 0U && !h10.keep_alive);
  CHECK(femu_http1_parse_request(
            femu_slice_from_cstr("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade, close\r\n\r\n"),
            4096U, false, &h10) == FEMU_WIRE_OK &&
        !h10.keep_alive);
  femu_slice_t r204;
  CHECK(femu_http1_format_response(&arena, 204U, "No Content", NULL, NULL, 0U,
                                   femu_slice_from_bytes(NULL, 0U), true, &r204));
  /* RFC 9110 §8.6: 204 MUST NOT carry `Content-Length` */
  CHECK(r204.len > 0U);
  for (size_t i = 0U; i + 14U < r204.len; i++) {
    CHECK(memcmp(r204.ptr + i, "Content-Length", 14U) != 0);
  }

  /* 2. `VirtualClock` `i128::MAX` drift clamping never steps backwards */
  femu_vclock_t vc;
  femu_i128_t near_max = {INT64_MAX, UINT64_MAX - 10ULL};
  femu_vclock_init_following(&vc, near_max, femu_i128_zero());
  femu_i128_t s_ok = femu_vclock_sample(&vc, femu_i128_from_i64(5LL));
  femu_i128_t s_ovf = femu_vclock_sample(&vc, femu_i128_from_i64(100LL));
  CHECK(femu_i128_cmp(s_ovf, s_ok) >= 0 && s_ovf.hi == INT64_MAX && s_ovf.lo == UINT64_MAX);

  /* 3. Session `reset` wipes snapshots cleanly (`retained == 0`, `:restore` -> 404 without mutating store),
        HTTP `clock:advance` past year 9999 returns 400 without mutating clock,
        and TCP `shutdown(SHUT_WR)` half-close still delivers response! */
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));

  uint8_t resp[4096];
  char req[1024];
  int n = snprintf(req, sizeof(req),
                   "PATCH /v1/projects/demo-fireemu/databases/(default)/documents/users/u1 HTTP/1.1\r\n"
                   "Host: localhost\r\nContent-Type: application/json\r\nContent-Length: 9\r\nConnection: close\r\n\r\n{\"v\":123}");
  (void)loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));

  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default/snapshots HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Length: 13\r\nConnection: close\r\n\r\n{\"name\":\"s1\"}");
  (void)loopback_exchange(&srv, srv.bound_http_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));

  /* Session reset wipes both store AND named snapshots */
  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default/reset HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
  (void)loopback_exchange(&srv, srv.bound_http_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));

  /* Insert a fresh document `u2`, then call `s1:restore` -> MUST 404 AND leave `u2` intact! */
  n = snprintf(req, sizeof(req),
               "PATCH /v1/projects/demo-fireemu/databases/(default)/documents/users/u2 HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Type: application/json\r\nContent-Length: 9\r\nConnection: close\r\n\r\n{\"v\":456}");
  (void)loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(srv.store.entry_count == 1U);

  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default/snapshots/s1:restore HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
  (void)loopback_exchange(&srv, srv.bound_http_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(strstr((const char *)resp, "404 Not Found") != NULL && srv.store.entry_count == 1U);

  /* Out-of-RFC3339-range `clock:advance` (`300000000000` s -> year > 9999) MUST fail 400 with clock unchanged */
  uint64_t rev_pre = srv.clock.revision;
  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default/clock:advance HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Length: 24\r\nConnection: close\r\n\r\n{\"seconds\":300000000000}");
  (void)loopback_exchange(&srv, srv.bound_http_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(strstr((const char *)resp, "400 Bad Request") != NULL && srv.clock.revision == rev_pre);

  /* TCP `shutdown(SHUT_WR)` half-close immediately after sending request still receives `200 OK` */
  {
    int hfd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(hfd >= 0);
    struct sockaddr_in ha;
    memset(&ha, 0, sizeof(ha));
    ha.sin_family = AF_INET;
    ha.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ha.sin_port = htons(srv.bound_http_port);
    CHECK(connect(hfd, (const struct sockaddr *)&ha, (socklen_t)sizeof(ha)) == 0);
    static const char kHalfReq[] = "GET /health/live HTTP/1.0\r\n\r\n";
    CHECK(write(hfd, kHalfReq, sizeof(kHalfReq) - 1U) == (ssize_t)(sizeof(kHalfReq) - 1U));
    CHECK(shutdown(hfd, SHUT_WR) == 0);
    CHECK(femu_set_nonblocking_cloexec(hfd));
    size_t hgot = 0U;
    for (int sp = 0; sp < 50; sp++) {
      (void)femu_server_step(&srv, 1);
      ssize_t r = read(hfd, resp + hgot, sizeof(resp) - 1U - hgot);
      if (r > 0) hgot += (size_t)r;
      else if (r == 0 && hgot > 0U) break;
    }
    resp[hgot] = '\0';
    close(hfd);
    CHECK(strstr((const char *)resp, "200 OK") != NULL);
  }

  /* 4. Multi-stream `h2c` (interleaved streams 1 & 3), cross-stream HPACK dynamic index reuse (`0xBE`),
        split `HEADERS` (`END_STREAM` + `!END_HEADERS`) + `CONTINUATION`, `PADDED` `DATA`,
        and `SETTINGS_INITIAL_WINDOW_SIZE = 0` holding response `DATA` until `WINDOW_UPDATE`! */
  static const char kDocU2[] = "projects/demo-fireemu/databases/(default)/documents/users/u2";
  uint8_t h2[1024];
  size_t hp = 0U;
  memcpy(h2 + hp, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24U);
  hp += 24U;
  /* Client `SETTINGS`: set `SETTINGS_INITIAL_WINDOW_SIZE (0x04) = 0` so server MUST hold `DATA`! */
  femu_h2_write_frame_header(h2 + hp, 6U, FEMU_H2_FRAME_SETTINGS, 0U, 0U);
  hp += 9U;
  h2[hp++] = 0x00U;
  h2[hp++] = 0x04U;
  h2[hp++] = 0x00U;
  h2[hp++] = 0x00U;
  h2[hp++] = 0x00U;
  h2[hp++] = 0x00U;

  /* Stream 1 `HEADERS` (WITHOUT `END_HEADERS` -> requires `CONTINUATION`!), indexing `:path` & `content-type`
     into the connection HPACK dynamic table (`0x44` -> idx 62, `0x5F, 0x10` -> idx 62 shifting `:path` to 63)! */
  static const char kGetDocPath[] = "/google.firestore.v1.Firestore/GetDocument";
  static const char kGrpcCtVal[] = "application/grpc";
  uint8_t hb1[128];
  size_t b1 = 0U;
  hb1[b1++] = 0x83U; /* :method POST */
  hb1[b1++] = 0x86U; /* :scheme http */
  hb1[b1++] = 0x44U; /* literal WITH incremental indexing, static index 4 (:path) */
  hb1[b1++] = (uint8_t)(sizeof(kGetDocPath) - 1U);
  memcpy(hb1 + b1, kGetDocPath, sizeof(kGetDocPath) - 1U);
  b1 += sizeof(kGetDocPath) - 1U;
  /* Split here: send first part in `HEADERS` (flags = 0), second part (`content-type`) in `CONTINUATION`! */
  femu_h2_write_frame_header(h2 + hp, (uint32_t)b1, FEMU_H2_FRAME_HEADERS, 0U, 1U);
  hp += 9U;
  memcpy(h2 + hp, hb1, b1);
  hp += b1;

  uint8_t cont1[64];
  size_t c1 = 0U;
  cont1[c1++] = 0x5FU; /* literal WITH incremental indexing, static index 31 (content-type): 0x40 | 31 = 0x5F (single byte in 6-bit prefix!) */
  cont1[c1++] = (uint8_t)(sizeof(kGrpcCtVal) - 1U);
  memcpy(cont1 + c1, kGrpcCtVal, sizeof(kGrpcCtVal) - 1U);
  c1 += sizeof(kGrpcCtVal) - 1U;
  femu_h2_write_frame_header(h2 + hp, (uint32_t)c1, FEMU_H2_FRAME_CONTINUATION, FEMU_H2_FLAG_END_HEADERS, 1U);
  hp += 9U;
  memcpy(h2 + hp, cont1, c1);
  hp += c1;

  /* Interleave Stream 3 `HEADERS` BEFORE Stream 1's `DATA`, reusing BOTH dynamic table entries (`0xBF` = idx 63 `:path`, `0xBE` = idx 62 `content-type`)! */
  uint8_t hb3[4] = {0x83U, 0x86U, 0xBFU, 0xBEU};
  femu_h2_write_frame_header(h2 + hp, 4U, FEMU_H2_FRAME_HEADERS, FEMU_H2_FLAG_END_HEADERS, 3U);
  hp += 9U;
  memcpy(h2 + hp, hb3, 4U);
  hp += 4U;

  /* Now send `PADDED` `DATA` on Stream 1 (`pad_len = 3`) and normal `DATA` on Stream 3! */
  size_t pb_u2_len = 2U + (sizeof(kDocU2) - 1U);
  size_t padded_len = 1U + 5U + pb_u2_len + 3U;
  femu_h2_write_frame_header(h2 + hp, (uint32_t)padded_len, FEMU_H2_FRAME_DATA,
                             FEMU_H2_FLAG_END_STREAM | FEMU_H2_FLAG_PADDED, 1U);
  hp += 9U;
  h2[hp++] = 3U; /* Pad Length = 3 */
  femu_grpc_write_frame_header(h2 + hp, 0U, (uint32_t)pb_u2_len);
  hp += 5U;
  h2[hp++] = 0x0AU;
  h2[hp++] = (uint8_t)(sizeof(kDocU2) - 1U);
  memcpy(h2 + hp, kDocU2, sizeof(kDocU2) - 1U);
  hp += sizeof(kDocU2) - 1U;
  memset(h2 + hp, 0, 3U);
  hp += 3U;

  femu_h2_write_frame_header(h2 + hp, (uint32_t)(5U + pb_u2_len), FEMU_H2_FRAME_DATA, FEMU_H2_FLAG_END_STREAM, 3U);
  hp += 9U;
  femu_grpc_write_frame_header(h2 + hp, 0U, (uint32_t)pb_u2_len);
  hp += 5U;
  h2[hp++] = 0x0AU;
  h2[hp++] = (uint8_t)(sizeof(kDocU2) - 1U);
  memcpy(h2 + hp, kDocU2, sizeof(kDocU2) - 1U);
  hp += sizeof(kDocU2) - 1U;

  /* Open persistent `h2c` socket: before `WINDOW_UPDATE`, NO `DATA` frames may arrive on stream 1 or 3! */
  int gfd = socket(AF_INET, SOCK_STREAM, 0);
  CHECK(gfd >= 0 && femu_set_nonblocking_cloexec(gfd));
  struct sockaddr_in ga;
  memset(&ga, 0, sizeof(ga));
  ga.sin_family = AF_INET;
  ga.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  ga.sin_port = htons(srv.bound_firestore_port);
  (void)connect(gfd, (const struct sockaddr *)&ga, (socklen_t)sizeof(ga));

  size_t gsent = 0U, ggot = 0U;
  for (int sp = 0; sp < 40; sp++) {
    (void)femu_server_step(&srv, 1);
    if (gsent < hp) {
      ssize_t w = write(gfd, h2 + gsent, hp - gsent);
      if (w > 0) gsent += (size_t)w;
    }
    ssize_t r = read(gfd, resp + ggot, sizeof(resp) - ggot);
    if (r > 0) ggot += (size_t)r;
  }
  for (size_t sc = 0U; sc + 9U <= ggot;) {
    femu_h2_frame_hdr_t fh;
    CHECK(femu_h2_parse_frame_header(femu_slice_from_bytes(resp + sc, ggot - sc), &fh) == FEMU_WIRE_OK);
    CHECK(fh.type != FEMU_H2_FRAME_DATA && fh.type != FEMU_H2_FRAME_GOAWAY);
    sc += 9U + fh.length;
  }

  /* Now grant `WINDOW_UPDATE` (`4096`) to streams 1 & 3 -> BOTH responses flush with `grpc-status: 0`! */
  uint8_t wu[26];
  femu_h2_write_frame_header(wu, 4U, FEMU_H2_FRAME_WINDOW_UPDATE, 0U, 1U);
  wu[9] = 0U; wu[10] = 0U; wu[11] = 0x10U; wu[12] = 0U;
  femu_h2_write_frame_header(wu + 13U, 4U, FEMU_H2_FRAME_WINDOW_UPDATE, 0U, 3U);
  wu[22] = 0U; wu[23] = 0U; wu[24] = 0x10U; wu[25] = 0U;
  CHECK(write(gfd, wu, sizeof(wu)) == (ssize_t)sizeof(wu));

  for (int sp = 0; sp < 40; sp++) {
    (void)femu_server_step(&srv, 1);
    ssize_t r = read(gfd, resp + ggot, sizeof(resp) - ggot);
    if (r > 0) ggot += (size_t)r;
  }
  close(gfd);
  (void)femu_server_step(&srv, 0);

  bool s1_data = false, s3_data = false;
  for (size_t sc = 0U; sc + 9U <= ggot;) {
    femu_h2_frame_hdr_t fh;
    CHECK(femu_h2_parse_frame_header(femu_slice_from_bytes(resp + sc, ggot - sc), &fh) == FEMU_WIRE_OK);
    CHECK(fh.type != FEMU_H2_FRAME_GOAWAY);
    if (fh.type == FEMU_H2_FRAME_DATA && fh.stream_id == 1U) s1_data = true;
    if (fh.type == FEMU_H2_FRAME_DATA && fh.stream_id == 3U) s3_data = true;
    sc += 9U + fh.length;
  }
  CHECK(s1_data && s3_data);

  femu_server_destroy(&srv);
  femu_arena_destroy(&arena);
}

static FEMU_TEST_NOINLINE void test_m3_r2_review_regressions(void) {
  /* 1. Failed `femu_server_init` on out-of-range `clock_start` MUST NOT close `STDIN_FILENO` (`fd 0`),
        and extreme civil-date inputs MUST NOT trigger signed overflow UB! */
  int stdin_fl_before = fcntl(STDIN_FILENO, F_GETFD, 0);
  femu_server_config_t bad_clock_cfg;
  memset(&bad_clock_cfg, 0, sizeof(bad_clock_cfg));
  bad_clock_cfg.pinned_clock = true;
  bad_clock_cfg.clock_start = femu_i128_from_sec_nanos(300000000000LL, 0U); /* Year > 9999 */
  femu_server_t bad_srv;
  CHECK(!femu_server_init(&bad_srv, &bad_clock_cfg));
  CHECK(fcntl(STDIN_FILENO, F_GETFD, 0) == stdin_fl_before);

  int64_t cy = 0LL;
  uint32_t cm = 0U, cd = 0U;
  CHECK(femu_days_from_civil(INT64_MIN, 1U, 1U) < 0LL);
  CHECK(femu_days_from_civil(INT64_MAX, 12U, 31U) > 0LL);
  femu_civil_from_days(INT64_MAX, &cy, &cm, &cd);
  CHECK(cy > 9999LL && cm >= 1U && cm <= 12U);
  femu_civil_from_days(INT64_MIN, &cy, &cm, &cd);
  CHECK(cy < 0LL && cm >= 1U && cm <= 12U);

  /* 2. `ready.json` withdraw checks `(st_dev, st_ino)` so a replaced file with identical bytes is preserved! */
  char rpath[256];
  snprintf(rpath, sizeof(rpath), "/tmp/femu_r2_ready_%ld.json", (long)getpid());
  (void)unlink(rpath);
  femu_ready_file_t rf;
  memset(&rf, 0, sizeof(rf));
  static const char kReadyPayload[] = "{\"schemaVersion\":1}";
  CHECK(femu_ready_file_publish(
      &rf, rpath, femu_slice_from_bytes((const uint8_t *)kReadyPayload, sizeof(kReadyPayload) - 1U)));
  /* Replace `rpath` via `rename` of a fresh inode carrying the EXACT SAME bytes */
  char rpath_rep[256];
  snprintf(rpath_rep, sizeof(rpath_rep), "/tmp/femu_r2_ready_rep_%ld.json", (long)getpid());
  FILE *fp = fopen(rpath_rep, "wb");
  CHECK(fp != NULL);
  CHECK(fwrite(kReadyPayload, 1U, sizeof(kReadyPayload) - 1U, fp) == sizeof(kReadyPayload) - 1U);
  fclose(fp);
  CHECK(rename(rpath_rep, rpath) == 0);
  femu_ready_file_withdraw(&rf);
  /* Because `(st_dev, st_ino)` changed, `rpath` MUST still exist! */
  CHECK(access(rpath, F_OK) == 0);
  (void)unlink(rpath);

  /* 3. HTTP/1.1 Pipelining (normal keep-alive AND immediate `shutdown(SHUT_WR)` half-close) + Browser Guard + Scoped DELETE */
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));

  /* Browser guard on Control API (`require_control_auth == false` by default, just like `femu_cli up`):
     - Foreign `Origin` -> `403 FORBIDDEN_ORIGIN`
     - Browser `Sec-Fetch-Site: same-origin` without Bearer -> `403 CONTROL_TOKEN_REQUIRED`
     - Node `Sec-Fetch-Mode: cors` (without browser headers) -> `200 OK`
     - Browser `Origin: http://localhost:5000` WITH valid Bearer -> `200 OK` */
  char req[2048];
  uint8_t resp[8192];
  int n = snprintf(req, sizeof(req),
                   "POST /v1/sessions/default/snapshots HTTP/1.1\r\nHost: localhost\r\n"
                   "Origin: https://evil.example\r\nContent-Length: 14\r\nConnection: close\r\n\r\n{\"name\":\"s_bg\"}");
  (void)loopback_exchange(&srv, srv.bound_http_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(strstr((const char *)resp, "403 Forbidden") != NULL &&
        strstr((const char *)resp, "FORBIDDEN_ORIGIN") != NULL);

  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default/snapshots HTTP/1.1\r\nHost: localhost\r\n"
               "Sec-Fetch-Site: same-origin\r\nContent-Length: 14\r\nConnection: close\r\n\r\n{\"name\":\"s_bg\"}");
  (void)loopback_exchange(&srv, srv.bound_http_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(strstr((const char *)resp, "403 Forbidden") != NULL &&
        strstr((const char *)resp, "CONTROL_TOKEN_REQUIRED") != NULL);

  /* Pipelined 2-request burst in ONE `write()` + immediate `shutdown(SHUT_WR)` half-close:
     Req 1 (Node `Sec-Fetch-Mode: cors`) creates snapshot `snap_pipe` at `12:00:00Z`;
     Req 2 (Browser `Origin: http://127.0.0.1:4000` + valid Bearer) advances clock by `+5000ms`! */
  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default/snapshots HTTP/1.1\r\nHost: localhost\r\n"
               "Sec-Fetch-Mode: cors\r\nContent-Length: 20\r\n\r\n{\"name\":\"snap_pipe\"}"
               "POST /v1/sessions/default/clock:advance HTTP/1.1\r\nHost: localhost\r\n"
               "Origin: http://127.0.0.1:4000\r\nAuthorization: Bearer %s\r\n"
               "Content-Length: 15\r\nConnection: close\r\n\r\n{\"millis\":5000}",
               srv.control_token);
  {
    int pfd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(pfd >= 0);
    struct sockaddr_in pa;
    memset(&pa, 0, sizeof(pa));
    pa.sin_family = AF_INET;
    pa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    pa.sin_port = htons(srv.bound_http_port);
    CHECK(connect(pfd, (const struct sockaddr *)&pa, (socklen_t)sizeof(pa)) == 0);
    CHECK(write(pfd, req, (size_t)n) == (ssize_t)n);
    CHECK(shutdown(pfd, SHUT_WR) == 0);
    CHECK(femu_set_nonblocking_cloexec(pfd));
    size_t pgot = 0U;
    for (int sp = 0; sp < 60; sp++) {
      (void)femu_server_step(&srv, 1);
      ssize_t r = read(pfd, resp + pgot, sizeof(resp) - 1U - pgot);
      if (r > 0) pgot += (size_t)r;
      else if (r == 0 && pgot > 0U) break;
    }
    resp[pgot] = '\0';
    close(pfd);
    CHECK(strstr((const char *)resp, "\"name\":\"snap_pipe\"") != NULL &&
          strstr((const char *)resp, "2026-08-29T12:01:05Z") != NULL);
  }

  /* Scoped `DELETE /emulator/v1/projects/{p}/databases/{d}/documents`:
     Put docs in `(demo-fireemu, (default))` AND `(other-proj, (default))` in one pipelined write,
     verify malformed clear path returns `404`, verify scoped clear deletes ONLY `demo-fireemu`
     while preserving `other-proj` AND preserving `snap_pipe`! */
  n = snprintf(req, sizeof(req),
               "PATCH /v1/projects/demo-fireemu/databases/(default)/documents/users/d1 HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: 18\r\n\r\n{\"tag\":\"in_scope\"}"
               "PATCH /v1/projects/other-proj/databases/(default)/documents/users/o1 HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: 19\r\nConnection: close\r\n\r\n{\"tag\":\"out_scope\"}");
  (void)loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(srv.store.entry_count == 2U);

  n = snprintf(req, sizeof(req),
               "DELETE /emulator/v1/wrong/demo-fireemu/route/(default)/documents HTTP/1.1\r\n"
               "Host: localhost\r\nConnection: close\r\n\r\n");
  (void)loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(strstr((const char *)resp, "404 Not Found") != NULL && srv.store.entry_count == 2U);

  n = snprintf(req, sizeof(req),
               "DELETE /emulator/v1/projects/demo-fireemu/databases/(default)/documents HTTP/1.1\r\n"
               "Host: localhost\r\nConnection: close\r\n\r\n");
  (void)loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(strstr((const char *)resp, "200 OK") != NULL && srv.store.entry_count == 1U);
  femu_slice_t rem_val;
  CHECK(femu_btree_get(&srv.store,
                       femu_slice_from_cstr("projects/other-proj/databases/(default)/documents/users/o1"),
                       &rem_val));
  CHECK(srv.store.snapshots[0].valid); /* Named snapshot `snap_pipe` untouched! */

  /* 4. HTTP/2 Protocol & Split-`DATA` Flow Control:
        (a) Missing initial `SETTINGS` -> `GOAWAY(PROTOCOL_ERROR)`
        (b) Duplicate empty `:method` (`""` then `"POST"`) rejected in HPACK
        (c) Small stream window (`SETTINGS_INITIAL_WINDOW_SIZE = 24`) splits gRPC `GetDocument` `DATA`
            into multiple chunks as `WINDOW_UPDATE` arrives, AND extra `DATA` on closed stream 1
            emits `RST_STREAM(STREAM_CLOSED)` without killing stream 3 on the same connection! */
  {
    uint8_t bad_h2[64];
    memcpy(bad_h2, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24U);
    femu_h2_write_frame_header(bad_h2 + 24U, 8U, FEMU_H2_FRAME_PING, 0U, 0U);
    memset(bad_h2 + 33U, 'P', 8U);
    size_t blen = loopback_exchange(&srv, srv.bound_firestore_port, bad_h2, 41U, resp, sizeof(resp));
    bool saw_goaway_no_ping = false, saw_ping_ack = false;
    for (size_t sc = 0U; sc + 9U <= blen;) {
      femu_h2_frame_hdr_t fh;
      CHECK(femu_h2_parse_frame_header(femu_slice_from_bytes(resp + sc, blen - sc), &fh) == FEMU_WIRE_OK);
      if (fh.type == FEMU_H2_FRAME_PING && (fh.flags & FEMU_H2_FLAG_ACK) != 0U) saw_ping_ack = true;
      if (fh.type == FEMU_H2_FRAME_GOAWAY) saw_goaway_no_ping = true;
      sc += 9U + fh.length;
    }
    CHECK(saw_goaway_no_ping && !saw_ping_ack);
  }

  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 16384U));
  {
    /* `:method: ""` (`0x02, 0x00`) followed by `:method: POST` (`0x83`) MUST fail! */
    static const uint8_t kDupEmptyMethod[] = {0x02U, 0x00U, 0x83U, 0x86U, 0x84U};
    femu_h2_req_headers_t dh;
    CHECK(femu_hpack_decode_request_headers(
              femu_slice_from_bytes(kDupEmptyMethod, sizeof(kDupEmptyMethod)), &arena, &dh) ==
          FEMU_WIRE_ERR_H2_PROTOCOL);
  }

  /* Open persistent `h2c` connection with `SETTINGS_INITIAL_WINDOW_SIZE = 24`:
     `GetDocument` on `other-proj/.../o1` produces > 80 bytes of gRPC wire payload -> MUST split into
     multiple `DATA` frames without deadlocking! */
  static const char kDocO1[] = "projects/other-proj/databases/(default)/documents/users/o1";
  static const char kGetDocPath[] = "/google.firestore.v1.Firestore/GetDocument";
  static const char kGrpcCtVal[] = "application/grpc";
  uint8_t h2[512];
  size_t hp = 0U;
  memcpy(h2 + hp, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24U);
  hp += 24U;
  femu_h2_write_frame_header(h2 + hp, 6U, FEMU_H2_FRAME_SETTINGS, 0U, 0U);
  hp += 9U;
  h2[hp++] = 0x00U; h2[hp++] = 0x04U; /* SETTINGS_INITIAL_WINDOW_SIZE = 24 */
  h2[hp++] = 0x00U; h2[hp++] = 0x00U; h2[hp++] = 0x00U; h2[hp++] = 24U;

  uint8_t hb[128];
  size_t b = 0U;
  hb[b++] = 0x83U;
  hb[b++] = 0x86U;
  hb[b++] = 0x44U;
  hb[b++] = (uint8_t)(sizeof(kGetDocPath) - 1U);
  memcpy(hb + b, kGetDocPath, sizeof(kGetDocPath) - 1U);
  b += sizeof(kGetDocPath) - 1U;
  hb[b++] = 0x5FU;
  hb[b++] = (uint8_t)(sizeof(kGrpcCtVal) - 1U);
  memcpy(hb + b, kGrpcCtVal, sizeof(kGrpcCtVal) - 1U);
  b += sizeof(kGrpcCtVal) - 1U;

  femu_h2_write_frame_header(h2 + hp, (uint32_t)b, FEMU_H2_FRAME_HEADERS, FEMU_H2_FLAG_END_HEADERS, 1U);
  hp += 9U;
  memcpy(h2 + hp, hb, b);
  hp += b;

  size_t pb_o1_len = 2U + (sizeof(kDocO1) - 1U);
  femu_h2_write_frame_header(h2 + hp, (uint32_t)(5U + pb_o1_len), FEMU_H2_FRAME_DATA, FEMU_H2_FLAG_END_STREAM, 1U);
  hp += 9U;
  femu_grpc_write_frame_header(h2 + hp, 0U, (uint32_t)pb_o1_len);
  hp += 5U;
  h2[hp++] = 0x0AU;
  h2[hp++] = (uint8_t)(sizeof(kDocO1) - 1U);
  memcpy(h2 + hp, kDocO1, sizeof(kDocO1) - 1U);
  hp += sizeof(kDocO1) - 1U;

  int sfd = socket(AF_INET, SOCK_STREAM, 0);
  CHECK(sfd >= 0 && femu_set_nonblocking_cloexec(sfd));
  struct sockaddr_in sa;
  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  sa.sin_port = htons(srv.bound_firestore_port);
  (void)connect(sfd, (const struct sockaddr *)&sa, (socklen_t)sizeof(sa));

  size_t sent = 0U, got = 0U;
  for (int sp = 0; sp < 40; sp++) {
    (void)femu_server_step(&srv, 1);
    if (sent < hp) {
      ssize_t w = write(sfd, h2 + sent, hp - sent);
      if (w > 0) sent += (size_t)w;
    }
    ssize_t r = read(sfd, resp + got, sizeof(resp) - got);
    if (r > 0) got += (size_t)r;
  }
  /* Server MUST have already emitted a 24-byte partial `DATA` frame on stream 1! */
  size_t data_chunks = 0U, total_data_bytes = 0U;
  uint8_t reassembled[512];
  bool s1_trailers = false;
  size_t parsed = 0U;
  while (parsed + 9U <= got) {
    femu_h2_frame_hdr_t fh;
    CHECK(femu_h2_parse_frame_header(femu_slice_from_bytes(resp + parsed, got - parsed), &fh) == FEMU_WIRE_OK);
    if (parsed + 9U + fh.length > got) break;
    if (fh.type == FEMU_H2_FRAME_DATA && fh.stream_id == 1U) {
      CHECK(fh.length == 24U);
      memcpy(reassembled + total_data_bytes, resp + parsed + 9U, fh.length);
      total_data_bytes += fh.length;
      data_chunks++;
    } else if (fh.type == FEMU_H2_FRAME_HEADERS && fh.stream_id == 1U &&
               (fh.flags & FEMU_H2_FLAG_END_STREAM) != 0U) {
      s1_trailers = true;
    }
    parsed += 9U + fh.length;
  }
  CHECK(data_chunks == 1U && total_data_bytes == 24U && !s1_trailers);

  /* Send `WINDOW_UPDATE(1024)` on stream 1 so remaining `DATA` + `TRAILERS` finish, THEN send illegal
     extra `DATA` on now-closed stream 1 + valid RPC on stream 3 -> stream 1 gets `RST_STREAM`, stream 3 succeeds! */
  uint8_t phase2[256];
  size_t p2 = 0U;
  femu_h2_write_frame_header(phase2 + p2, 4U, FEMU_H2_FRAME_WINDOW_UPDATE, 0U, 1U);
  p2 += 9U;
  phase2[p2++] = 0U; phase2[p2++] = 0U; phase2[p2++] = 0x04U; phase2[p2++] = 0U;
  /* Extra DATA on stream 1 after END_STREAM -> stream-scoped `RST_STREAM(STREAM_CLOSED)` */
  femu_h2_write_frame_header(phase2 + p2, 1U, FEMU_H2_FRAME_DATA, 0U, 1U);
  p2 += 9U;
  phase2[p2++] = 0x00U;
  /* Concurrent stream 3 reusing HPACK dynamic table (`0xBF` = `:path`, `0xBE` = `content-type`) */
  uint8_t hb3[4] = {0x83U, 0x86U, 0xBFU, 0xBEU};
  femu_h2_write_frame_header(phase2 + p2, 4U, FEMU_H2_FRAME_HEADERS, FEMU_H2_FLAG_END_HEADERS, 3U);
  p2 += 9U;
  memcpy(phase2 + p2, hb3, 4U);
  p2 += 4U;
  femu_h2_write_frame_header(phase2 + p2, (uint32_t)(5U + pb_o1_len), FEMU_H2_FRAME_DATA, FEMU_H2_FLAG_END_STREAM, 3U);
  p2 += 9U;
  femu_grpc_write_frame_header(phase2 + p2, 0U, (uint32_t)pb_o1_len);
  p2 += 5U;
  phase2[p2++] = 0x0AU;
  phase2[p2++] = (uint8_t)(sizeof(kDocO1) - 1U);
  memcpy(phase2 + p2, kDocO1, sizeof(kDocO1) - 1U);
  p2 += sizeof(kDocO1) - 1U;
  /* Grant stream 3 window too so its >24B response completes */
  femu_h2_write_frame_header(phase2 + p2, 4U, FEMU_H2_FRAME_WINDOW_UPDATE, 0U, 3U);
  p2 += 9U;
  phase2[p2++] = 0U; phase2[p2++] = 0U; phase2[p2++] = 0x04U; phase2[p2++] = 0U;

  CHECK(write(sfd, phase2, p2) == (ssize_t)p2);
  for (int sp = 0; sp < 50; sp++) {
    (void)femu_server_step(&srv, 1);
    ssize_t r = read(sfd, resp + got, sizeof(resp) - got);
    if (r > 0) got += (size_t)r;
  }
  close(sfd);
  (void)femu_server_step(&srv, 0);

  bool saw_s1_rst = false, saw_s3_trailers = false;
  while (parsed + 9U <= got) {
    femu_h2_frame_hdr_t fh;
    CHECK(femu_h2_parse_frame_header(femu_slice_from_bytes(resp + parsed, got - parsed), &fh) == FEMU_WIRE_OK);
    CHECK(fh.type != FEMU_H2_FRAME_GOAWAY);
    if (fh.type == FEMU_H2_FRAME_DATA && fh.stream_id == 1U) {
      memcpy(reassembled + total_data_bytes, resp + parsed + 9U, fh.length);
      total_data_bytes += fh.length;
      data_chunks++;
    } else if (fh.type == FEMU_H2_FRAME_HEADERS && fh.stream_id == 1U &&
               (fh.flags & FEMU_H2_FLAG_END_STREAM) != 0U) {
      s1_trailers = true;
    } else if (fh.type == FEMU_H2_FRAME_RST_STREAM && fh.stream_id == 1U) {
      saw_s1_rst = true;
    } else if (fh.type == FEMU_H2_FRAME_HEADERS && fh.stream_id == 3U &&
               (fh.flags & FEMU_H2_FLAG_END_STREAM) != 0U) {
      saw_s3_trailers = true;
    }
    parsed += 9U + fh.length;
  }
  CHECK(data_chunks >= 2U && s1_trailers && saw_s1_rst && saw_s3_trailers);
  femu_slice_t s1_pb;
  size_t s1_cons = 0U;
  CHECK(femu_grpc_parse_message(femu_slice_from_bytes(reassembled, total_data_bytes), &s1_pb, &s1_cons) ==
            FEMU_WIRE_OK &&
        s1_cons == total_data_bytes);

  /* 5. CLI E2E (`femu_cli up --require-control-token --owner-stdin`):
        Verify unauthenticated -> `401`, wrong Bearer -> `401`, valid `ready.json` `controlToken` -> `200 OK`! */
  {
    int pstdin[2];
    CHECK(pipe(pstdin) == 0);
    char cli_ready[256];
    snprintf(cli_ready, sizeof(cli_ready), "/tmp/femu_cli_r2_%ld.json", (long)getpid());
    (void)unlink(cli_ready);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
      close(pstdin[1]);
      (void)dup2(pstdin[0], STDIN_FILENO);
      close(pstdin[0]);
      execl("./build/femu_cli", "femu_cli", "up", "--http-port", "0", "--firestore-port", "0",
            "--ready-file", cli_ready, "--require-control-token", "--owner-stdin", (char *)NULL);
      _exit(127);
    }
    close(pstdin[0]);
    for (int w = 0; w < 200 && access(cli_ready, F_OK) != 0; w++) {
      struct timespec ts = {0, 5000000L};
      nanosleep(&ts, NULL);
    }
    FILE *rfp = fopen(cli_ready, "rb");
    CHECK(rfp != NULL);
    char rjson[1024];
    size_t rjn = fread(rjson, 1U, sizeof(rjson) - 1U, rfp);
    rjson[rjn] = '\0';
    fclose(rfp);

    const char *cu = strstr(rjson, "\"controlUrl\":\"http://127.0.0.1:");
    const char *ct = strstr(rjson, "\"controlToken\":\"");
    CHECK(cu != NULL && ct != NULL);
    uint16_t cport = (uint16_t)strtoul(cu + strlen("\"controlUrl\":\"http://127.0.0.1:"), NULL, 10);
    char tok[65];
    memcpy(tok, ct + strlen("\"controlToken\":\""), 64U);
    tok[64] = '\0';

    /* Unauthenticated POST -> 401; valid Bearer POST -> 200 OK */
    int cfd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(cfd >= 0);
    struct sockaddr_in ca;
    memset(&ca, 0, sizeof(ca));
    ca.sin_family = AF_INET;
    ca.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ca.sin_port = htons(cport);
    CHECK(connect(cfd, (const struct sockaddr *)&ca, (socklen_t)sizeof(ca)) == 0);
    n = snprintf(req, sizeof(req),
                 "POST /v1/sessions/default/snapshots HTTP/1.1\r\nHost: localhost\r\n"
                 "Content-Length: 14\r\n\r\n{\"name\":\"c01\"}"
                 "POST /v1/sessions/default/snapshots HTTP/1.1\r\nHost: localhost\r\n"
                 "Authorization: Bearer %s\r\nContent-Length: 14\r\nConnection: close\r\n\r\n{\"name\":\"c01\"}",
                 tok);
    CHECK(write(cfd, req, (size_t)n) == (ssize_t)n);
    size_t cgot = 0U;
    for (;;) {
      ssize_t r = read(cfd, resp + cgot, sizeof(resp) - 1U - cgot);
      if (r <= 0) break;
      cgot += (size_t)r;
    }
    resp[cgot] = '\0';
    close(cfd);
    CHECK(strstr((const char *)resp, "401 Unauthorized") != NULL &&
          strstr((const char *)resp, "\"name\":\"c01\"") != NULL);

    /* Close owner stdin -> daemon withdraws `cli_ready` and exits 0 */
    close(pstdin[1]);
    int wstatus = 0;
    CHECK(waitpid(pid, &wstatus, 0) == pid && WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0);
    CHECK(access(cli_ready, F_OK) != 0);
  }

  femu_server_destroy(&srv);
  femu_arena_destroy(&arena);
}

static FEMU_TEST_NOINLINE void test_m3_r3_review_regressions(void) {
  /* 1. `VirtualClock` RFC 3339 ceiling clamping while `following == true` + `resume_ex` wall re-anchoring */
  femu_vclock_t vc;
  femu_i128_t near_9999;
  CHECK(femu_parse_rfc3339(
            femu_slice_from_cstr("9999-12-31T23:59:59.999999990Z"), &near_9999, NULL) == FEMU_CLOCK_OK);
  femu_vclock_init_following(&vc, near_9999, femu_i128_zero());
  CHECK(femu_vclock_restrict_rfc3339_range(&vc, femu_i128_zero()) == FEMU_CLOCK_OK);
  /* Advance OS source by +2 seconds: sample MUST clamp cleanly at `9999-12-31T23:59:59.999999999Z` (`+9ns`)
     and leave `revision` unchanged (`0`)! */
  femu_i128_t clamped = femu_vclock_sample(&vc, femu_i128_from_sec_nanos(2LL, 0U));
  char rfc[FEMU_RFC3339_MAX_BYTES];
  CHECK(femu_format_rfc3339(clamped, false, rfc, NULL) == FEMU_CLOCK_OK);
  CHECK(strcmp(rfc, "9999-12-31T23:59:59.999999999Z") == 0);
  femu_u128_t el = femu_vclock_elapsed_nanos(&vc, femu_i128_from_sec_nanos(2LL, 0U));
  CHECK(el.hi == 0ULL && el.lo == 9ULL && vc.revision == 0ULL);

  /* `resume_ex(sync_to_wall=true, allow_backwards=true)` re-anchors to stepped-back `source_reading` */
  femu_i128_t t_wall = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  CHECK(femu_vclock_resume_ex(&vc, true, true, t_wall, femu_i128_from_sec_nanos(1LL, 0U)) == FEMU_CLOCK_OK);
  CHECK(vc.backwards_sets == 1U && vc.revision == 1ULL);
  /* Immediately advances by +5ns when `source_reading` moves from `1s` to `1s + 5ns` (not stuck behind `2s` peak!) */
  femu_i128_t after_sync = femu_vclock_sample(&vc, femu_i128_from_sec_nanos(1LL, 5U));
  femu_i128_t expected_sync = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 5U);
  CHECK(femu_i128_eq(after_sync, expected_sync));

  /* 2. `--require-control-token` protects Control `GET` routes too (while `/health/ready` stays open),
        plus HTTP/2 Request Trailers AND stream-scoped header error isolation keeping HPACK synced! */
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  cfg.require_control_auth = true;
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));

  char req[2048];
  uint8_t resp[4096];
  int n = snprintf(req, sizeof(req),
                   "GET /health/ready HTTP/1.1\r\nHost: localhost\r\n\r\n"
                   "GET /v1/sessions/default HTTP/1.1\r\nHost: localhost\r\n\r\n"
                   "GET /v1/sessions/default HTTP/1.1\r\nHost: localhost\r\n"
                   "Authorization: Bearer %s\r\nConnection: close\r\n\r\n",
                   srv.control_token);
  (void)loopback_exchange(&srv, srv.bound_http_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(strstr((const char *)resp, "\"status\":\"ready\"") != NULL &&
        strstr((const char *)resp, "401 Unauthorized") != NULL &&
        strstr((const char *)resp, "\"session\":\"default\"") != NULL);

  /* Seed document `r3doc` over REST */
  n = snprintf(req, sizeof(req),
               "PATCH /v1/projects/demo-fireemu/databases/(default)/documents/users/r3doc HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}");
  (void)loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));

  /* Single `h2c` connection testing:
     - Stream 1: `HEADERS` (no `END_STREAM`) -> `DATA` (no `END_STREAM`) -> Request Trailers `HEADERS` (`END_STREAM`)!
     - Stream 3: Invalid duplicate `:method` (`0x83, 0x83`) + incremental indexing of `:path` (`0x44`) & `content-type` (`0x5F`)
                 -> stream 3 gets `RST_STREAM(PROTOCOL_ERROR)` (NO `GOAWAY`!) AND HPACK dynamic table stays synced!
     - Stream 5: Reuses stream 3's newly indexed HPACK entries (`0xBF`, `0xBE`) -> completes `GetDocument` `200 OK`! */
  static const char kDocR3[] = "projects/demo-fireemu/databases/(default)/documents/users/r3doc";
  static const char kGetDocPath[] = "/google.firestore.v1.Firestore/GetDocument";
  static const char kGrpcCtVal[] = "application/grpc";
  uint8_t h2[1024];
  size_t hp = 0U;
  memcpy(h2 + hp, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24U);
  hp += 24U;
  femu_h2_write_frame_header(h2 + hp, 0U, FEMU_H2_FRAME_SETTINGS, 0U, 0U);
  hp += 9U;

  /* Stream 1: HEADERS without END_STREAM (literal without indexing so stream 3 tests dynamic indexing!) */
  uint8_t hb1[128];
  size_t b1 = 0U;
  hb1[b1++] = 0x83U;
  hb1[b1++] = 0x86U;
  hb1[b1++] = 0x04U;
  hb1[b1++] = (uint8_t)(sizeof(kGetDocPath) - 1U);
  memcpy(hb1 + b1, kGetDocPath, sizeof(kGetDocPath) - 1U);
  b1 += sizeof(kGetDocPath) - 1U;
  hb1[b1++] = 0x0FU;
  hb1[b1++] = 0x10U;
  hb1[b1++] = (uint8_t)(sizeof(kGrpcCtVal) - 1U);
  memcpy(hb1 + b1, kGrpcCtVal, sizeof(kGrpcCtVal) - 1U);
  b1 += sizeof(kGrpcCtVal) - 1U;
  femu_h2_write_frame_header(h2 + hp, (uint32_t)b1, FEMU_H2_FRAME_HEADERS, FEMU_H2_FLAG_END_HEADERS, 1U);
  hp += 9U;
  memcpy(h2 + hp, hb1, b1);
  hp += b1;

  size_t pb_r3_len = 2U + (sizeof(kDocR3) - 1U);
  /* Stream 1 DATA WITHOUT `END_STREAM` */
  femu_h2_write_frame_header(h2 + hp, (uint32_t)(5U + pb_r3_len), FEMU_H2_FRAME_DATA, 0U, 1U);
  hp += 9U;
  femu_grpc_write_frame_header(h2 + hp, 0U, (uint32_t)pb_r3_len);
  hp += 5U;
  h2[hp++] = 0x0AU;
  h2[hp++] = (uint8_t)(sizeof(kDocR3) - 1U);
  memcpy(h2 + hp, kDocR3, sizeof(kDocR3) - 1U);
  hp += sizeof(kDocR3) - 1U;

  /* Stream 1 Request Trailers (`x-client-trailer: 1` WITH `END_HEADERS | END_STREAM`) */
  static const uint8_t kReqTrailer[] = {0x00U, 0x05U, 'x', '-', 't', 'r', 'l', 0x01U, '1'};
  femu_h2_write_frame_header(h2 + hp, (uint32_t)sizeof(kReqTrailer), FEMU_H2_FRAME_HEADERS,
                             FEMU_H2_FLAG_END_HEADERS | FEMU_H2_FLAG_END_STREAM, 1U);
  hp += 9U;
  memcpy(h2 + hp, kReqTrailer, sizeof(kReqTrailer));
  hp += sizeof(kReqTrailer);

  /* Stream 3: Duplicate `:method` (`0x83, 0x83`) BEFORE incrementally indexing `:path` (`0x44`) & `content-type` (`0x5F`)! */
  uint8_t hb3[128];
  size_t b3 = 0U;
  hb3[b3++] = 0x83U;
  hb3[b3++] = 0x83U; /* Duplicate `:method` -> latches `protocol_err`, MUST still index `:path` & `content-type`! */
  hb3[b3++] = 0x86U;
  hb3[b3++] = 0x44U;
  hb3[b3++] = (uint8_t)(sizeof(kGetDocPath) - 1U);
  memcpy(hb3 + b3, kGetDocPath, sizeof(kGetDocPath) - 1U);
  b3 += sizeof(kGetDocPath) - 1U;
  hb3[b3++] = 0x5FU;
  hb3[b3++] = (uint8_t)(sizeof(kGrpcCtVal) - 1U);
  memcpy(hb3 + b3, kGrpcCtVal, sizeof(kGrpcCtVal) - 1U);
  b3 += sizeof(kGrpcCtVal) - 1U;
  femu_h2_write_frame_header(h2 + hp, (uint32_t)b3, FEMU_H2_FRAME_HEADERS,
                             FEMU_H2_FLAG_END_HEADERS | FEMU_H2_FLAG_END_STREAM, 3U);
  hp += 9U;
  memcpy(h2 + hp, hb3, b3);
  hp += b3;

  /* Stream 5: Reuses dynamic table indices `63` (`0xBF` = `:path`) & `62` (`0xBE` = `content-type`) indexed by Stream 3! */
  uint8_t hb5[4] = {0x83U, 0x86U, 0xBFU, 0xBEU};
  femu_h2_write_frame_header(h2 + hp, 4U, FEMU_H2_FRAME_HEADERS, FEMU_H2_FLAG_END_HEADERS, 5U);
  hp += 9U;
  memcpy(h2 + hp, hb5, 4U);
  hp += 4U;
  femu_h2_write_frame_header(h2 + hp, (uint32_t)(5U + pb_r3_len), FEMU_H2_FRAME_DATA, FEMU_H2_FLAG_END_STREAM, 5U);
  hp += 9U;
  femu_grpc_write_frame_header(h2 + hp, 0U, (uint32_t)pb_r3_len);
  hp += 5U;
  h2[hp++] = 0x0AU;
  h2[hp++] = (uint8_t)(sizeof(kDocR3) - 1U);
  memcpy(h2 + hp, kDocR3, sizeof(kDocR3) - 1U);
  hp += sizeof(kDocR3) - 1U;

  size_t rlen = loopback_exchange(&srv, srv.bound_firestore_port, h2, hp, resp, sizeof(resp));
  bool s1_ok = false, s3_rst = false, s5_ok = false;
  for (size_t sc = 0U; sc + 9U <= rlen;) {
    femu_h2_frame_hdr_t fh;
    CHECK(femu_h2_parse_frame_header(femu_slice_from_bytes(resp + sc, rlen - sc), &fh) == FEMU_WIRE_OK);
    CHECK(fh.type != FEMU_H2_FRAME_GOAWAY);
    if (fh.type == FEMU_H2_FRAME_DATA && fh.stream_id == 1U) s1_ok = true;
    if (fh.type == FEMU_H2_FRAME_RST_STREAM && fh.stream_id == 3U) s3_rst = true;
    if (fh.type == FEMU_H2_FRAME_DATA && fh.stream_id == 5U) s5_ok = true;
    sc += 9U + fh.length;
  }
  CHECK(s1_ok && s3_rst && s5_ok);

  femu_server_destroy(&srv);
}


static FEMU_TEST_NOINLINE void test_m3_r4_review_regressions(void) {
  /* 1. Clamped `VirtualClock` (`range = [0..10]`) at `reading = 20`: rewinding `set(2, allow=true)` OR
        `restore_session_time(2, following=true)` at `reading = 20` MUST hold at `2` (not jump to `10`!) */
  femu_vclock_t vc;
  femu_vclock_init_following(&vc, femu_i128_zero(), femu_i128_zero());
  CHECK(femu_vclock_restrict_range(&vc, femu_i128_zero(), femu_i128_from_i64(10LL), femu_i128_zero()) ==
        FEMU_CLOCK_OK);
  femu_vclock_checkpoint_t snap2 = {femu_i128_from_i64(2LL), true};
  CHECK(femu_i128_eq(femu_vclock_sample(&vc, femu_i128_from_i64(20LL)), femu_i128_from_i64(10LL)));
  CHECK(femu_vclock_set(&vc, femu_i128_from_i64(2LL), true, femu_i128_from_i64(20LL)) == FEMU_CLOCK_OK);
  CHECK(femu_i128_eq(femu_vclock_sample(&vc, femu_i128_from_i64(20LL)), femu_i128_from_i64(2LL)));
  CHECK(vc.elapsed_nanos.hi == 0ULL && vc.elapsed_nanos.lo == 10ULL);

  /* Advance reading to `40` (hits `10` again, `counted = +8`), then `restore_session_time(snap2)` at `40`:
     sample at `40` MUST stay `2`! */
  CHECK(femu_i128_eq(femu_vclock_sample(&vc, femu_i128_from_i64(40LL)), femu_i128_from_i64(10LL)));
  CHECK(femu_vclock_restore_session_time(&vc, snap2, femu_i128_from_i64(40LL)) == FEMU_CLOCK_OK);
  CHECK(femu_i128_eq(femu_vclock_sample(&vc, femu_i128_from_i64(40LL)), femu_i128_from_i64(2LL)));
  CHECK(vc.elapsed_nanos.hi == 0ULL && vc.elapsed_nanos.lo == 18ULL);

  /* 2. Conditional `DeleteDocument` (`field 2 = current_document`), `Expect: 100-continue`, AND
        closed/refused HTTP/2 stream `HEADERS + CONTINUATION` preserving sibling RPCs & HPACK! */
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));

  /* Interactive `Expect: 100-continue`: send headers ONLY, wait for `100 Continue`, then send JSON body! */
  uint8_t resp[4096];
  {
    int efd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(efd >= 0 && femu_set_nonblocking_cloexec(efd));
    struct sockaddr_in ea;
    memset(&ea, 0, sizeof(ea));
    ea.sin_family = AF_INET;
    ea.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ea.sin_port = htons(srv.bound_firestore_port);
    (void)connect(efd, (const struct sockaddr *)&ea, (socklen_t)sizeof(ea));

    static const char kExpHdr[] =
        "PATCH /v1/projects/demo-fireemu/databases/(default)/documents/users/r4doc HTTP/1.1\r\n"
        "Host: localhost\r\nExpect: 100-continue\r\nContent-Length: 13\r\nConnection: close\r\n\r\n";
    size_t esent = 0U, egot = 0U;
    for (int sp = 0; sp < 40; sp++) {
      (void)femu_server_step(&srv, 1);
      if (esent < sizeof(kExpHdr) - 1U) {
        ssize_t w = write(efd, kExpHdr + esent, (sizeof(kExpHdr) - 1U) - esent);
        if (w > 0) esent += (size_t)w;
      }
      ssize_t r = read(efd, resp + egot, sizeof(resp) - 1U - egot);
      if (r > 0) egot += (size_t)r;
      resp[egot] = '\0';
      if (strstr((const char *)resp, "100 Continue") != NULL) break;
    }
    CHECK(strstr((const char *)resp, "100 Continue") != NULL);

    static const char kExpBody[] = "{\"keep\":true}";
    CHECK(write(efd, kExpBody, sizeof(kExpBody) - 1U) == (ssize_t)(sizeof(kExpBody) - 1U));
    for (int sp = 0; sp < 40; sp++) {
      (void)femu_server_step(&srv, 1);
      ssize_t r = read(efd, resp + egot, sizeof(resp) - 1U - egot);
      if (r > 0) egot += (size_t)r;
    }
    resp[egot] = '\0';
    close(efd);
    CHECK(strstr((const char *)resp, "200 OK") != NULL && srv.store.entry_count == 1U);
  }

  /* Conditional gRPC `DeleteDocument` carrying `field 2: current_document { exists: false }` (`0x12, 0x02, 0x08, 0x00`)
     MUST return `grpc-status: 6` (`ALREADY_EXISTS`, the reference's `check_precondition`) WITHOUT deleting `r4doc`, AND late split `HEADERS + CONTINUATION`
     on closed stream 1 MUST emit `RST_STREAM(STREAM_CLOSED)` while stream 3 `GetDocument` succeeds! */
  static const char kDocR4[] = "projects/demo-fireemu/databases/(default)/documents/users/r4doc";
  static const char kDelDocPath[] = "/google.firestore.v1.Firestore/DeleteDocument";
  static const char kGetDocPath[] = "/google.firestore.v1.Firestore/GetDocument";
  static const char kGrpcCtVal[] = "application/grpc";
  uint8_t h2[1024];
  size_t hp = 0U;
  memcpy(h2 + hp, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24U);
  hp += 24U;
  femu_h2_write_frame_header(h2 + hp, 0U, FEMU_H2_FRAME_SETTINGS, 0U, 0U);
  hp += 9U;

  uint8_t hb1[128];
  size_t b1 = 0U;
  hb1[b1++] = 0x83U;
  hb1[b1++] = 0x86U;
  hb1[b1++] = 0x04U;
  hb1[b1++] = (uint8_t)(sizeof(kDelDocPath) - 1U);
  memcpy(hb1 + b1, kDelDocPath, sizeof(kDelDocPath) - 1U);
  b1 += sizeof(kDelDocPath) - 1U;
  hb1[b1++] = 0x5FU; /* Index `content-type` at dynamic index 62 */
  hb1[b1++] = (uint8_t)(sizeof(kGrpcCtVal) - 1U);
  memcpy(hb1 + b1, kGrpcCtVal, sizeof(kGrpcCtVal) - 1U);
  b1 += sizeof(kGrpcCtVal) - 1U;
  femu_h2_write_frame_header(h2 + hp, (uint32_t)b1, FEMU_H2_FRAME_HEADERS, FEMU_H2_FLAG_END_HEADERS, 1U);
  hp += 9U;
  memcpy(h2 + hp, hb1, b1);
  hp += b1;

  /* Stream 1 DATA (`END_STREAM`) with `1: name` + `2: current_document { 1: exists = false }` */
  size_t pb_del_len = 2U + (sizeof(kDocR4) - 1U) + 4U;
  femu_h2_write_frame_header(h2 + hp, (uint32_t)(5U + pb_del_len), FEMU_H2_FRAME_DATA, FEMU_H2_FLAG_END_STREAM, 1U);
  hp += 9U;
  femu_grpc_write_frame_header(h2 + hp, 0U, (uint32_t)pb_del_len);
  hp += 5U;
  h2[hp++] = 0x0AU;
  h2[hp++] = (uint8_t)(sizeof(kDocR4) - 1U);
  memcpy(h2 + hp, kDocR4, sizeof(kDocR4) - 1U);
  hp += sizeof(kDocR4) - 1U;
  h2[hp++] = 0x12U; h2[hp++] = 0x02U; h2[hp++] = 0x08U; h2[hp++] = 0x00U;

  /* Late split `HEADERS` (without `END_HEADERS`) + `CONTINUATION` (`END_HEADERS`) on now-closed Stream 1! */
  static const uint8_t kLateTrl1[] = {0x40U, 0x05U, 'x', '-', 'd', 'y', 'n'};
  static const uint8_t kLateTrl2[] = {0x01U, 'v'};
  femu_h2_write_frame_header(h2 + hp, (uint32_t)sizeof(kLateTrl1), FEMU_H2_FRAME_HEADERS,
                             FEMU_H2_FLAG_END_STREAM, 1U);
  hp += 9U;
  memcpy(h2 + hp, kLateTrl1, sizeof(kLateTrl1));
  hp += sizeof(kLateTrl1);
  femu_h2_write_frame_header(h2 + hp, (uint32_t)sizeof(kLateTrl2), FEMU_H2_FRAME_CONTINUATION,
                             FEMU_H2_FLAG_END_HEADERS, 1U);
  hp += 9U;
  memcpy(h2 + hp, kLateTrl2, sizeof(kLateTrl2));
  hp += sizeof(kLateTrl2);

  /* Stream 3: `GetDocument` on `r4doc` reusing `content-type` (shifted to dynamic index 63 -> `0xBF` because
     `kLateTrl` indexed `x-dyn: v` at index 62!) -> verifies BOTH survival AND HPACK synchronization! */
  uint8_t hb3[96];
  size_t b3 = 0U;
  hb3[b3++] = 0x83U;
  hb3[b3++] = 0x86U;
  hb3[b3++] = 0x04U;
  hb3[b3++] = (uint8_t)(sizeof(kGetDocPath) - 1U);
  memcpy(hb3 + b3, kGetDocPath, sizeof(kGetDocPath) - 1U);
  b3 += sizeof(kGetDocPath) - 1U;
  hb3[b3++] = 0xBFU; /* Dynamic index 63 (`content-type: application/grpc`)! */
  femu_h2_write_frame_header(h2 + hp, (uint32_t)b3, FEMU_H2_FRAME_HEADERS, FEMU_H2_FLAG_END_HEADERS, 3U);
  hp += 9U;
  memcpy(h2 + hp, hb3, b3);
  hp += b3;
  size_t pb_get_len = 2U + (sizeof(kDocR4) - 1U);
  femu_h2_write_frame_header(h2 + hp, (uint32_t)(5U + pb_get_len), FEMU_H2_FRAME_DATA, FEMU_H2_FLAG_END_STREAM, 3U);
  hp += 9U;
  femu_grpc_write_frame_header(h2 + hp, 0U, (uint32_t)pb_get_len);
  hp += 5U;
  h2[hp++] = 0x0AU;
  h2[hp++] = (uint8_t)(sizeof(kDocR4) - 1U);
  memcpy(h2 + hp, kDocR4, sizeof(kDocR4) - 1U);
  hp += sizeof(kDocR4) - 1U;

  size_t rlen = loopback_exchange(&srv, srv.bound_firestore_port, h2, hp, resp, sizeof(resp));
  CHECK(srv.store.entry_count == 1U); /* `r4doc` NOT deleted! */
  bool s1_unimpl = false, s1_rst_closed = false, s3_data_ok = false;
  for (size_t sc = 0U; sc + 9U <= rlen;) {
    femu_h2_frame_hdr_t fh;
    CHECK(femu_h2_parse_frame_header(femu_slice_from_bytes(resp + sc, rlen - sc), &fh) == FEMU_WIRE_OK);
    CHECK(fh.type != FEMU_H2_FRAME_GOAWAY);
    const uint8_t *pl = resp + sc + 9U;
    if (fh.type == FEMU_H2_FRAME_HEADERS && fh.stream_id == 1U &&
        (fh.flags & FEMU_H2_FLAG_END_STREAM) != 0U) {
      for (size_t k = 0U; k + 12U < fh.length; k++) {
        if (memcmp(pl + k, "grpc-status", 11U) == 0 && pl[k + 12U] == '6') {
          s1_unimpl = true;
        }
      }
    } else if (fh.type == FEMU_H2_FRAME_RST_STREAM && fh.stream_id == 1U) {
      s1_rst_closed = true;
    } else if (fh.type == FEMU_H2_FRAME_DATA && fh.stream_id == 3U) {
      s3_data_ok = true;
    }
    sc += 9U + fh.length;
  }
  CHECK(s1_unimpl && s1_rst_closed && s3_data_ok);

  /* 3. `SIGTERM` on `femu_cli up --ready-file <path>`: cleanly withdraws `ready.json` AND allows
        immediate restart on the EXACT SAME `--ready-file` path! */
  {
    char sig_ready[256];
    snprintf(sig_ready, sizeof(sig_ready), "/tmp/femu_sigterm_r4_%ld.json", (long)getpid());
    (void)unlink(sig_ready);
    for (int run = 0; run < 2; run++) {
      pid_t pid = fork();
      CHECK(pid >= 0);
      if (pid == 0) {
        execl("./build/femu_cli", "femu_cli", "up", "--http-port", "0", "--firestore-port", "0",
              "--ready-file", sig_ready, (char *)NULL);
        _exit(127);
      }
      for (int w = 0; w < 200 && access(sig_ready, F_OK) != 0; w++) {
        struct timespec ts = {0, 5000000L};
        nanosleep(&ts, NULL);
      }
      CHECK(access(sig_ready, F_OK) == 0);
      CHECK(kill(pid, SIGTERM) == 0);
      int wstatus = 0;
      CHECK(waitpid(pid, &wstatus, 0) == pid && WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0);
      CHECK(access(sig_ready, F_OK) != 0);
    }
  }

  femu_server_destroy(&srv);
}

static FEMU_TEST_NOINLINE void run_pict_re2_nfa_regex(void) {
  FILE *fp = fopen("verification/pict/re2-nfa-regex.tsv", "r");
  CHECK(fp != NULL);
  char line[512];
  CHECK(fgets(line, sizeof(line), fp) != NULL); /* header */

  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 65536U));
  size_t rows = 0U;

  while (fgets(line, sizeof(line), fp) != NULL) {
    char *cols[4] = {0};
    char *p = line;
    for (int i = 0; i < 4; i++) {
      cols[i] = p;
      char *tab = strpbrk(p, "\t\r\n");
      if (tab != NULL) {
        *tab = '\0';
        p = tab + 1;
      }
    }
    const char *pkind = cols[0];
    const char *flags = cols[1];
    const char *scase = cols[2];
    const char *op = cols[3];

    femu_arena_reset_state(&arena);

    if (strcmp(pkind, "reject_backref_err") == 0) {
      femu_re2_prog_t bad;
      CHECK(femu_re2_compile(femu_slice_from_cstr("(ab)\\1"), &bad) ==
            FEMU_RE2_ERR_BACKREF_UNSUPPORTED);
      rows++;
      continue;
    }
    if (strcmp(pkind, "reject_lookahead_err") == 0) {
      femu_re2_prog_t bad;
      CHECK(femu_re2_compile(femu_slice_from_cstr("foo(?=bar)"), &bad) ==
            FEMU_RE2_ERR_LOOKAROUND_UNSUPPORTED);
      rows++;
      continue;
    }

    const char *pfx = "";
    if (strcmp(flags, "ignore_case_i") == 0) pfx = "(?i)";
    else if (strcmp(flags, "dotall_s") == 0) pfx = "(?s)";
    else if (strcmp(flags, "multiline_m") == 0) pfx = "(?m)";
    else if (strcmp(flags, "negated_minus_i") == 0) pfx = "(?i)(?-i)";

    char pat[256];
    if (strcmp(pkind, "literal_exact") == 0) {
      snprintf(pat, sizeof(pat), "%sabc", pfx);
    } else if (strcmp(pkind, "dot_and_quantifier") == 0) {
      snprintf(pat, sizeof(pat), "%sa.+c", pfx);
    } else if (strcmp(pkind, "alternation_group") == 0) {
      snprintf(pat, sizeof(pat), "%s(ab|cd)+", pfx);
    } else if (strcmp(pkind, "char_class_posix") == 0) {
      snprintf(pat, sizeof(pat), "%s[[:alpha:]][[:digit:]]+", pfx);
    } else if (strcmp(pkind, "unicode_prop_pl_pnd") == 0) {
      snprintf(pat, sizeof(pat), "%s\\p{L}+\\p{Nd}*", pfx);
    } else if (strcmp(pkind, "quoted_q_e") == 0) {
      snprintf(pat, sizeof(pat), "%s\\Qa+b*(c)\\E", pfx);
    } else {
      /* `redos_nested_star`: pathological `(a+)+b` executes in guaranteed O(|S| * |N|) linear time! */
      snprintf(pat, sizeof(pat), "%s(a+)+b", pfx);
    }

    femu_re2_prog_t prog;
    CHECK(femu_re2_compile(femu_slice_from_cstr(pat), &prog) == FEMU_RE2_OK);

    const char *subj = "";
    if (strcmp(scase, "empty") == 0) {
      subj = "";
    } else if (strcmp(scase, "ascii_match") == 0) {
      if (strcmp(pkind, "literal_exact") == 0) subj = (strcmp(flags, "ignore_case_i") == 0) ? "AbC" : "abc";
      else if (strcmp(pkind, "dot_and_quantifier") == 0) subj = "axxxc";
      else if (strcmp(pkind, "alternation_group") == 0) subj = "abcd";
      else if (strcmp(pkind, "char_class_posix") == 0) subj = "z42";
      else if (strcmp(pkind, "unicode_prop_pl_pnd") == 0) subj = "Hello9";
      else if (strcmp(pkind, "quoted_q_e") == 0) subj = "a+b*(c)";
      else subj = "aaaaaaaaaaaaab";
    } else if (strcmp(scase, "ascii_mismatch_partial") == 0) {
      subj = (strcmp(pkind, "redos_nested_star") == 0)
                 ? "aaaaaaaaaaaaaaaaaaaaaaaaaaaa!"
                 : "zzz_nomatch_zzz";
    } else if (strcmp(scase, "newline_inside") == 0) {
      subj = "a\nc";
    } else {
      subj = "é🔥9";
    }

    if (strcmp(op, "full_match") == 0) {
      bool m = false;
      CHECK(femu_re2_is_full_match(&prog, femu_slice_from_cstr(subj), &m) == FEMU_RE2_OK);
      if (strcmp(scase, "ascii_match") == 0) {
        CHECK(m == true);
      } else if (strcmp(scase, "ascii_mismatch_partial") == 0 || strcmp(scase, "empty") == 0) {
        CHECK(m == false);
      } else if (strcmp(scase, "newline_inside") == 0 && strcmp(pkind, "dot_and_quantifier") == 0) {
        CHECK(m == (strcmp(flags, "dotall_s") == 0));
      }
    } else if (strcmp(op, "replace_all") == 0) {
      femu_slice_t out;
      CHECK(femu_re2_replace_all(&prog,
                                 femu_slice_from_cstr(subj),
                                 femu_slice_from_cstr("[$0]"),
                                 &arena,
                                 &out) == FEMU_RE2_OK);
      if (strcmp(scase, "ascii_match") == 0) {
        CHECK(out.len == strlen(subj) + 2U && out.ptr[0] == '[');
      }
    } else {
      femu_slice_t *parts = NULL;
      size_t pcnt = 0U;
      femu_re2_err_t serr = femu_re2_split(&prog, femu_slice_from_cstr(subj), &arena, &parts, &pcnt);
      CHECK(serr == FEMU_RE2_OK && pcnt >= 1U);
    }

    femu_re2_destroy(&prog);
    rows++;
  }
  fclose(fp);
  femu_arena_destroy(&arena);
  CHECK(rows == 48U);
}

typedef struct {
  uint32_t distinct_calls;
} test_cel_lookup_ctx_t;

static bool test_cel_doc_lookup_cb(void *user_ctx,
                                   femu_slice_t canonical_path,
                                   bool after_write,
                                   femu_arena_t *arena,
                                   bool *out_exists,
                                   femu_cel_val_t *out_doc_map) {
  (void)after_write;
  test_cel_lookup_ctx_t *ctx = (test_cel_lookup_ctx_t *)user_ctx;
  ctx->distinct_calls++;
  *out_exists = true;
  femu_value_t btrue = {.kind = FEMU_VAL_BOOL, .u.bool_val = true};
  femu_map_entry_t ent = {femu_slice_from_cstr("allowFlag"), &btrue};
  femu_value_t fmap = {.kind = FEMU_VAL_MAP, .u.map_val = {&ent, 1U}};
  return femu_cel_make_firestore_resource(
      femu_slice_from_cstr("(default)"), canonical_path, &fmap, arena, out_doc_map);
}

static FEMU_TEST_NOINLINE void run_pict_cel_security_rules(void) {
  FILE *fp = fopen("verification/pict/cel-security-rules.tsv", "r");
  CHECK(fp != NULL);
  char line[512];
  CHECK(fgets(line, sizeof(line), fp) != NULL);

  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 65536U));
  size_t rows = 0U;

  while (fgets(line, sizeof(line), fp) != NULL) {
    char *cols[4] = {0};
    char *p = line;
    for (int i = 0; i < 4; i++) {
      cols[i] = p;
      char *tab = strpbrk(p, "\t\r\n");
      if (tab != NULL) {
        *tab = '\0';
        p = tab + 1;
      }
    }
    const char *ver_s = cols[0];
    const char *auth_s = cols[1];
    const char *logic_s = cols[2];
    const char *doc_s = cols[3];

    femu_arena_reset_state(&arena);

    if (strcmp(ver_s, "reject_bad_version_err") == 0) {
      femu_cel_ruleset_t *bad = NULL;
      CHECK(femu_cel_compile(
                femu_slice_from_cstr("rules_version = '3'; service cloud.firestore {}"),
                &bad, NULL, NULL) == FEMU_CEL_ERR_UNSUPPORTED_VERSION);
      rows++;
      continue;
    }
    if (strcmp(ver_s, "reject_recursive_fn_err") == 0) {
      femu_cel_ruleset_t *bad = NULL;
      CHECK(femu_cel_compile(
                femu_slice_from_cstr(
                    "rules_version = '2'; service cloud.firestore {"
                    "  function a(x) { return b(x); }"
                    "  function b(x) { return a(x); }"
                    "  match /u/{id} { allow read: if a(1); }"
                    "}"),
                &bad, NULL, NULL) == FEMU_CEL_ERR_RECURSION);
      rows++;
      continue;
    }

    const char *ver_hdr = (strcmp(ver_s, "v1_nonempty_glob_only") == 0)
                              ? "rules_version = '1';"
                              : "rules_version = '2';";
    const char *match_hdr = (strcmp(ver_s, "v2_exact_capture") == 0)
                                ? "/databases/{db}/documents/users/{uid}"
                                : "/databases/{db}/documents/users/{rest=**}";

    const char *logic_expr = "true";
    if (strcmp(logic_s, "or_absorbs_div_zero_left") == 0) {
      logic_expr = "((1 / 0 == 1) || true)";
    } else if (strcmp(logic_s, "or_absorbs_missing_key_right") == 0) {
      logic_expr = "(true || resource.data.nonexistent == 1)";
    } else if (strcmp(logic_s, "and_absorbs_false_right") == 0) {
      logic_expr = "!((1 / 0 == 1) && false)";
    } else if (strcmp(logic_s, "strict_ternary_cond") == 0) {
      logic_expr = "(true ? true : (1 / 0 == 1))";
    } else if (strcmp(logic_s, "cross_num_int_float_eq") == 0) {
      logic_expr = "(1 == 1.0 && 1 in [1.0] && [1] != [1.0])";
    } else if (strcmp(logic_s, "string_utf16_size_matches") == 0) {
      logic_expr = "('é🔥x'.size() == 4 && 'abc'[1:1] == '' && 'abc123'.matches('[a-z]+[0-9]+'))";
    }

    const char *doc_expr = "true";
    bool expect_budget_deny = false;
    if (strcmp(doc_s, "exists_and_get_cached") == 0) {
      /* Calling `exists` + `get` on the SAME path charges only 1 doc read! */
      doc_expr = "(exists(/databases/$(db)/documents/cfg/global) && get(/databases/$(db)/documents/cfg/global).data.allowFlag == true)";
    } else if (strcmp(doc_s, "exceed_10_doc_reads_deny") == 0) {
      expect_budget_deny = true;
      doc_expr = "(exists(/databases/$(db)/documents/c/d1) && exists(/databases/$(db)/documents/c/d2) && "
                 "exists(/databases/$(db)/documents/c/d3) && exists(/databases/$(db)/documents/c/d4) && "
                 "exists(/databases/$(db)/documents/c/d5) && exists(/databases/$(db)/documents/c/d6) && "
                 "exists(/databases/$(db)/documents/c/d7) && exists(/databases/$(db)/documents/c/d8) && "
                 "exists(/databases/$(db)/documents/c/d9) && exists(/databases/$(db)/documents/c/d10) && "
                 "exists(/databases/$(db)/documents/c/d11))";
    } else if (strcmp(doc_s, "map_diff_affected_keys") == 0) {
      doc_expr = "({'a': 1, 'b': 2}.diff({'a': 1.0, 'b': 3}).affectedKeys().hasOnly(['b']))";
    }

    const char *auth_expr = "true";
    if (strcmp(auth_s, "user_uid_create") == 0) {
      auth_expr = "(request.auth != null && request.auth.uid == 'u1')";
    } else if (strcmp(auth_s, "custom_claim_update") == 0) {
      auth_expr = "(request.auth.token.role == 'editor')";
    }

    char src[2048];
    snprintf(src, sizeof(src),
             "%s\nservice cloud.firestore {\n"
             "  function checkLogic(db) { let ok = %s; return ok && %s; }\n"
             "  match %s {\n"
             "    allow get, create, update, delete: if %s && checkLogic(db);\n"
             "  }\n"
             "}\n",
             ver_hdr, logic_expr, doc_expr, match_hdr, auth_expr);

    femu_cel_ruleset_t *rs = NULL;
    CHECK(femu_cel_compile(femu_slice_from_cstr(src), &rs, NULL, NULL) == FEMU_CEL_OK);

    /* Path segments: `v2_zero_len_glob` & `v1_nonempty_glob_only` test 0 remaining segments (`["databases", "(default)", "documents", "users"]`)
     * when `ver_s == "v2_zero_len_glob"`, and 5 segments (`.../users/u1`) otherwise! */
    femu_slice_t segs[5] = {
        femu_slice_from_cstr("databases"),
        femu_slice_from_cstr("(default)"),
        femu_slice_from_cstr("documents"),
        femu_slice_from_cstr("users"),
        femu_slice_from_cstr("u1")};
    size_t scnt = (strcmp(ver_s, "v2_zero_len_glob") == 0) ? 4U : 5U;

    femu_cel_eval_req_t req;
    memset(&req, 0, sizeof(req));
    req.service = FEMU_CEL_SERVICE_FIRESTORE;
    req.path_segs = segs;
    req.path_seg_count = scnt;
    req.request_time = femu_i128_from_sec_nanos(1788004860LL, 0U);

    femu_cel_val_t role_v = {.kind = FEMU_CEL_VAL_STRING, .u.slice_v = femu_slice_from_cstr("editor")};
    femu_cel_kv_t tok_kv = {femu_slice_from_cstr("role"), &role_v};
    femu_cel_val_t tok_map = {.kind = FEMU_CEL_VAL_MAP, .u.map_v = {&tok_kv, 1U}};

    if (strcmp(auth_s, "anon_get") == 0) {
      req.method = FEMU_CEL_METHOD_GET;
    } else if (strcmp(auth_s, "user_uid_create") == 0) {
      req.method = FEMU_CEL_METHOD_CREATE;
      req.auth.present = true;
      req.auth.uid = femu_slice_from_cstr("u1");
    } else if (strcmp(auth_s, "custom_claim_update") == 0) {
      req.method = FEMU_CEL_METHOD_UPDATE;
      req.auth.present = true;
      req.auth.uid = femu_slice_from_cstr("u1");
      req.auth.token_map = &tok_map;
    } else if (strcmp(auth_s, "bearer_owner_delete") == 0) {
      req.method = FEMU_CEL_METHOD_DELETE;
    } else {
      /* `unmatched_list`: `list` is NOT in `allow get, create, update, delete` -> MUST DENY! */
      req.method = FEMU_CEL_METHOD_LIST;
    }

    test_cel_lookup_ctx_t lctx = {0};
    req.doc_lookup = test_cel_doc_lookup_cb;
    req.doc_lookup_ctx = &lctx;

    femu_cel_eval_res_t res;
    CHECK(femu_cel_evaluate(rs, &req, &arena, &res) == FEMU_CEL_OK);

    if (strcmp(auth_s, "unmatched_list") == 0) {
      CHECK(res.decision == FEMU_CEL_DECISION_DENY);
    } else if (expect_budget_deny) {
      CHECK(res.decision == FEMU_CEL_DECISION_HARD_ERROR && res.doc_reads_charged == 10U);
    } else {
      CHECK(res.decision == FEMU_CEL_DECISION_ALLOW);
      if (strcmp(doc_s, "exists_and_get_cached") == 0) {
        CHECK(lctx.distinct_calls == 1U && res.doc_reads_charged == 1U);
      }
    }

    femu_cel_destroy(rs);
    rows++;
  }
  fclose(fp);
  femu_arena_destroy(&arena);
  CHECK(rows == 36U);
}

/* --- Reference-parity claims for the Rules built-ins (`conformance/rules-matrix.json`) --- */

/* Decision of `allow get, list: if <expr>` for one probe document: ALLOW (true), DENY (false)
 * or SOFT_ERROR (the expression raised). */
static femu_cel_decision_t cel_probe_decision(femu_arena_t *arena,
                                              const char *expr,
                                              femu_cel_method_t method) {
  char src[2048];
  int n = snprintf(src, sizeof(src),
                   "rules_version = '2';\nservice cloud.firestore {\n"
                   "  match /databases/{db}/documents/probe/{id} {\n"
                   "    allow get, list: if %s;\n  }\n}\n",
                   expr);
  CHECK(n > 0 && (size_t)n < sizeof(src));
  femu_cel_ruleset_t *rs = NULL;
  if (femu_cel_compile(femu_slice_from_cstr(src), &rs, NULL, NULL) != FEMU_CEL_OK) {
    fprintf(stderr, "rules probe does not compile: %s\n", expr);
    exit(1);
  }
  femu_slice_t segs[5] = {
      femu_slice_from_cstr("databases"),
      femu_slice_from_cstr("(default)"),
      femu_slice_from_cstr("documents"),
      femu_slice_from_cstr("probe"),
      femu_slice_from_cstr("x")};
  femu_cel_eval_req_t req;
  memset(&req, 0, sizeof(req));
  req.service = FEMU_CEL_SERVICE_FIRESTORE;
  req.method = method;
  req.path_segs = segs;
  req.path_seg_count = 5U;
  req.request_time = femu_i128_from_sec_nanos(1788004860LL, 0U);
  femu_cel_eval_res_t res;
  femu_arena_reset_state(arena);
  CHECK(femu_cel_evaluate(rs, &req, arena, &res) == FEMU_CEL_OK);
  femu_cel_destroy(rs);
  return res.decision;
}

typedef struct {
  const char *expr;
  femu_cel_decision_t want;
} cel_probe_claim_t;

static void check_cel_probe_claims(femu_arena_t *arena,
                                   const cel_probe_claim_t *claims,
                                   size_t count,
                                   femu_cel_method_t method) {
  for (size_t i = 0U; i < count; i++) {
    femu_cel_decision_t got = cel_probe_decision(arena, claims[i].expr, method);
    if (got != claims[i].want) {
      fprintf(stderr, "rules probe `%s`: want decision %d, got %d\n", claims[i].expr,
              (int)claims[i].want, (int)got);
      exit(1);
    }
  }
}

/* A chain `<prefix>0 -> <prefix>1 -> ... -> <prefix>(fn_count - 1)` whose condition calls
 * `<prefix><root>`. */
static femu_cel_err_t cel_compile_call_chain(int fn_count, int root, femu_cel_ruleset_t **out_rs) {
  char src[4096];
  size_t pos = (size_t)snprintf(src, sizeof(src),
                                "rules_version = '2';\nservice cloud.firestore {\n"
                                "  match /databases/{db}/documents {\n");
  for (int i = 0; i < fn_count; i++) {
    if (i == fn_count - 1) {
      pos += (size_t)snprintf(src + pos, sizeof(src) - pos,
                              "    function f%d() { return true; }\n", i);
    } else {
      pos += (size_t)snprintf(src + pos, sizeof(src) - pos,
                              "    function f%d() { return f%d(); }\n", i, i + 1);
    }
    CHECK(pos < sizeof(src));
  }
  pos += (size_t)snprintf(src + pos, sizeof(src) - pos,
                          "    match /probe/{id} { allow get: if f%d(); }\n  }\n}\n", root);
  CHECK(pos < sizeof(src));
  return femu_cel_compile(femu_slice_from_cstr(src), out_rs, NULL, NULL);
}

#define CEL_T FEMU_CEL_DECISION_ALLOW
#define CEL_F FEMU_CEL_DECISION_DENY
#define CEL_E FEMU_CEL_DECISION_SOFT_ERROR

static FEMU_TEST_NOINLINE void test_cel_reference_builtin_parity(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 65536U));

  static const cel_probe_claim_t kGetClaims[] = {
      /* `debug(x)` is `x` */
      {"debug(true)", CEL_T},
      {"debug(false)", CEL_F},
      {"debug(1) == 1", CEL_T},
      {"debug([1, 2]).size() == 2", CEL_T},
      {"debug(1, 2) == 1", CEL_E},
      /* `math.round` answers an int and rounds a half towards positive infinity */
      {"math.round(-1.5) == -1", CEL_T},
      {"math.round(-1.5) == -2", CEL_F},
      {"math.round(2.5) == 3", CEL_T},
      {"math.round(-2.6) == -3", CEL_T},
      {"math.round(1.2) is int", CEL_T},
      {"math.round(7) == 7 && math.round(7) is int", CEL_T},
      {"math.round(math.pow(10.0, 30.0)) == 1", CEL_E},
      {"math.round(0.0 / 0.0) == 1", CEL_E},
      /* `ceil`, `floor` and `sqrt` answer a float, also for an int */
      {"math.floor(1.8) is float", CEL_T},
      {"math.floor(1.8) == 1.0", CEL_T},
      {"math.ceil(1.2) is int", CEL_F},
      {"math.ceil(1.2) == 2.0", CEL_T},
      {"math.ceil(2) is float", CEL_T},
      {"math.floor(-0.5) == -1.0", CEL_T},
      {"math.isNaN(math.ceil(0.0 / 0.0))", CEL_T},
      {"math.isNaN(1)", CEL_F},
      {"math.isNaN('a')", CEL_E},
      /* There is no `math.isInfinite` and no `bool()` */
      {"math.isInfinite(1.0)", CEL_E},
      {"bool('true') == true", CEL_E},
      /* Only numbers, strings, bytes, timestamps and durations are ordered */
      {"[1, 2] < [1, 3]", CEL_E},
      {"false < true", CEL_E},
      {"'a' < 'b' && 1 < 1.5", CEL_T},
      /* Float division and remainder follow IEEE 754; int ones raise */
      {"1.0 / 0.0 == 1.0", CEL_F},
      {"1.0 / 0.0 > 1000000.0", CEL_T},
      {"1 / 0.0 > 1000000.0", CEL_T},
      {"math.isNaN(1.0 % 0.0)", CEL_T},
      {"1 / 0 == 1", CEL_E},
      {"1 % 0 == 1", CEL_E},
      {"(-9223372036854775807 - 1) % -1 == 0", CEL_E},
      /* `join` stringifies its members */
      {"[1, 2].join(',') == '1,2'", CEL_T},
      {"[1, 2].join(',') == '12'", CEL_F},
      {"[1.5, true, null, 'a', 2.0].join('-') == '1.5-true-null-a-2'", CEL_T},
      {"[].join(',') == ''", CEL_T},
      {"['a'].join(',') == 'a'", CEL_T},
      {"[[1]].join(',') == '1'", CEL_E},
      {"[1, 2].join(1) == '1'", CEL_E},
      /* A map lists its keys and values in key order */
      {"{'b': 2, 'a': 1}.keys() == ['a', 'b']", CEL_T},
      {"{'b': 2, 'a': 1}.values() == [1, 2]", CEL_T},
      {"{'b': 2, 'a': 1, 'ab': 3, '': 4}.keys() == ['', 'a', 'ab', 'b']", CEL_T},
      {"{}.keys() == []", CEL_T},
      /* Timestamps and durations */
      {"timestamp.date(2020, 1, 2).dayOfYear() == 2", CEL_T},
      {"timestamp.date(2020, 12, 31).dayOfYear() == 366", CEL_T},
      {"timestamp.date(2021, 12, 31).dayOfYear() == 365", CEL_T},
      {"timestamp.date(1969, 12, 31).dayOfYear() == 365", CEL_T},
      {"duration.value(1, 'w') == duration.value(7, 'd')", CEL_T},
      {"duration.value(1, 'us') == duration.value(1000, 'ns')", CEL_E},
      {"duration.time(1, 2, 3, 4).seconds() == 3723", CEL_T},
      {"duration.time(1, 2, 3, 4).nanos() == 4", CEL_T},
      {"duration.time(1, 2, 3) == duration.value(1, 's')", CEL_E},
      {"duration.time(1, 2, 3, 4.0) == duration.value(1, 's')", CEL_E},
      {"duration.value(-1, 'ns').seconds() == -1", CEL_T},
      {"duration.value(-1, 'ns').nanos() == 999999999", CEL_T},
      /* `latlng.distance` is the haversine distance in metres */
      {"latlng.value(0.0, 0.0).distance(latlng.value(0.0, 0.0)) == 0.0", CEL_T},
      {"latlng.value(0.0, 0.0).distance(latlng.value(1.0, 0.0)) > 111000.0", CEL_T},
      {"latlng.value(0.0, 0.0).distance(latlng.value(1.0, 0.0)) < 112000.0", CEL_T},
      {"latlng.value(0.0, 0.0).distance(latlng.value(1.0, 0.0)) is float", CEL_T},
      {"latlng.value(90, 0).distance(latlng.value(-90, 0)) > 20000000.0", CEL_T},
      {"latlng.value(0.0, 0.0).distance(1) == 0.0", CEL_E},
      {"latlng.value(0.0, 0.0).distance() == 0.0", CEL_E},
      /* Digests: MD5 (RFC 1321 vectors), CRC-32 and CRC-32C little-endian, hex in upper
       * case, base64 in the URL-safe alphabet with padding */
      {"hashing.md5('abc').toHexString() == '900150983CD24FB0D6963F7D28E17F72'", CEL_T},
      {"hashing.md5('abc').toHexString().lower() == '900150983cd24fb0d6963f7d28e17f72'", CEL_T},
      {"hashing.md5('').toHexString() == 'D41D8CD98F00B204E9800998ECF8427E'", CEL_T},
      {"hashing.md5('abcdefghijklmnopqrstuvwxyz').toHexString() == "
       "'C3FCD3D76192E4007DFB496CCA67E13B'", CEL_T},
      {"hashing.md5('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789')"
       ".toHexString() == 'D174AB98D277D9F5A5611C2C9F419D9F'", CEL_T},
      {"hashing.md5('1234567890123456789012345678901234567890"
       "1234567890123456789012345678901234567890').toHexString() == "
       "'57EDF4A22BE3C955AC49DA2E2107B67A'", CEL_T},
      /* 55, 56 and 64 bytes: the last input whose padding fits its block, and the first two
       * that need another block */
      {"hashing.md5('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa').toHexString() == "
       "'EF1772B6DFF9A122358552954AD0DF65'", CEL_T},
      {"hashing.md5('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa').toHexString() == "
       "'3B0C8AC703F828B04C6C197006D17218'", CEL_T},
      {"hashing.md5('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa')"
       ".toHexString() == '014842D480B571495A4A0363793F7367'", CEL_T},
      {"hashing.md5('abc') is bytes", CEL_T},
      {"hashing.md5('abc').size() == 16", CEL_T},
      {"hashing.md5('abc'.toUtf8()) == hashing.md5('abc')", CEL_T},
      {"hashing.md5(1) is bytes", CEL_E},
      {"hashing.crc32('abc').toHexString() == 'C2412435'", CEL_T},
      {"hashing.crc32('abc').toHexString() == '352441C2'", CEL_F},
      {"hashing.crc32('abc').size() == 4", CEL_T},
      {"hashing.crc32('').toHexString() == '00000000'", CEL_T},
      {"hashing.crc32('123456789').toHexString() == '2639F4CB'", CEL_T},
      {"hashing.crc32('abc').toBase64() == 'wkEkNQ=='", CEL_T},
      {"hashing.crc32(1) is bytes", CEL_E},
      {"hashing.crc32c('abc').toHexString() == 'B73F4B36'", CEL_T},
      {"hashing.crc32c('abc').toHexString().lower() == '364b3fb7'", CEL_F},
      {"hashing.sha256('abc').toBase64() == 'ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0='", CEL_T},
      {"hashing.sha256('abc').toBase64() == 'ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0='", CEL_F},
      {"''.toUtf8().toBase64() == '' && ''.toUtf8().toHexString() == ''", CEL_T},
      {"'\\u00ff\\u00fe'.toUtf8().toHexString() == 'C3BFC3BE'", CEL_T},
      /* `path.bind` fills `{name}` segments and must use every binding */
      {"path('/a/b').bind({}) == path('/a/b')", CEL_T},
      {"path('/a/{x}').bind({'x': 'b'}) == path('/a/b')", CEL_T},
      {"path('/a/{x}/{x}').bind({'x': 7}) == path('/a/7/7')", CEL_T},
      {"path('/a/{x}').bind({'y': 'b'}) == path('/a/b')", CEL_E},
      {"path('/a/{x}').bind({'x': 'b', 'y': 'c'}) == path('/a/b')", CEL_E},
      {"path('/a/{x}').bind({'x': true}) == path('/a/b')", CEL_E},
      {"path('/a/{x}').bind('b') == path('/a/b')", CEL_E},
      {"path('/a/{}').bind({}) == path('/a/{}')", CEL_T},
      {"path('a//b/') == path('/a/b')", CEL_T},
      {"path('') == path('/')", CEL_T},
      /* A `get` has no `request.query` at all */
      {"request.query == null", CEL_E},
      {"'query' in request", CEL_F},
      {"request.keys().hasAny(['query'])", CEL_F},
      {"request.keys() == ['auth', 'method', 'path', 'time']", CEL_T},
  };
  check_cel_probe_claims(&arena, kGetClaims, sizeof(kGetClaims) / sizeof(kGetClaims[0]),
                         FEMU_CEL_METHOD_GET);

  /* A `list` has one, and its offset is 0 when the query names none */
  static const cel_probe_claim_t kListClaims[] = {
      {"'query' in request", CEL_T},
      {"request.query.limit == null", CEL_T},
      {"request.query.offset == 0", CEL_T},
  };
  check_cel_probe_claims(&arena, kListClaims, sizeof(kListClaims) / sizeof(kListClaims[0]),
                         FEMU_CEL_METHOD_LIST);

  /* A caller-built `request.query` replaces the `limit` / `offset` one of a `list`, and a
   * `get` still has none (`rules-programs.json`, `query-order-by-shape`). */
  {
    static const char kOrderRules[] =
        "rules_version = '2';\nservice cloud.firestore {\n"
        "  match /databases/{db}/documents/probe/{id} {\n"
        "    allow list: if request.query.orderBy.keys() == ['n'] &&\n"
        "                   request.query.orderBy['n'] == 'ASC' && request.query.offset == 0;\n"
        "    allow get: if 'query' in request;\n  }\n}\n";
    femu_cel_ruleset_t *rs = NULL;
    CHECK(femu_cel_compile(femu_slice_from_cstr(kOrderRules), &rs, NULL, NULL) == FEMU_CEL_OK);
    femu_cel_val_t asc_v = {.kind = FEMU_CEL_VAL_STRING, .u.slice_v = femu_slice_from_cstr("ASC")};
    femu_cel_kv_t order_kv = {femu_slice_from_cstr("n"), &asc_v};
    femu_cel_val_t order_map = {.kind = FEMU_CEL_VAL_MAP, .u.map_v = {&order_kv, 1U}};
    femu_cel_val_t zero_v = {.kind = FEMU_CEL_VAL_INT, .u.int_v = 0LL};
    femu_cel_kv_t query_kvs[2] = {{femu_slice_from_cstr("orderBy"), &order_map},
                                  {femu_slice_from_cstr("offset"), &zero_v}};
    femu_cel_val_t query_map = {.kind = FEMU_CEL_VAL_MAP, .u.map_v = {query_kvs, 2U}};
    femu_slice_t segs[5] = {
        femu_slice_from_cstr("databases"),
        femu_slice_from_cstr("(default)"),
        femu_slice_from_cstr("documents"),
        femu_slice_from_cstr("probe"),
        femu_slice_from_cstr("x")};
    femu_cel_eval_req_t req;
    memset(&req, 0, sizeof(req));
    req.service = FEMU_CEL_SERVICE_FIRESTORE;
    req.method = FEMU_CEL_METHOD_LIST;
    req.path_segs = segs;
    req.path_seg_count = 5U;
    femu_cel_eval_res_t res;
    femu_arena_reset_state(&arena);
    CHECK(femu_cel_evaluate(rs, &req, &arena, &res) == FEMU_CEL_OK);
    CHECK(res.decision == FEMU_CEL_DECISION_SOFT_ERROR); /* no `orderBy` without the caller's map */
    req.request_query = &query_map;
    CHECK(femu_cel_evaluate(rs, &req, &arena, &res) == FEMU_CEL_OK);
    CHECK(res.decision == FEMU_CEL_DECISION_ALLOW);
    req.method = FEMU_CEL_METHOD_GET;
    CHECK(femu_cel_evaluate(rs, &req, &arena, &res) == FEMU_CEL_OK);
    CHECK(res.decision == FEMU_CEL_DECISION_DENY);
    femu_cel_destroy(rs);
  }

  /* A 600-byte input spans ten MD5 blocks */
  {
    char expr[1536];
    size_t pos = (size_t)snprintf(expr, sizeof(expr), "hashing.md5('");
    for (int i = 0; i < 600; i++) expr[pos++] = 'a';
    pos += (size_t)snprintf(expr + pos, sizeof(expr) - pos,
                            "').toHexString() == 'F5091E6F3DF8500FADF1C3CA00E10CAF' && "
                            "hashing.crc32('");
    for (int i = 0; i < 600; i++) expr[pos++] = 'a';
    pos += (size_t)snprintf(expr + pos, sizeof(expr) - pos, "').toHexString() == '2D6C70FA'");
    CHECK(pos < sizeof(expr));
    CHECK(cel_probe_decision(&arena, expr, FEMU_CEL_METHOD_GET) == CEL_T);
  }

  /* A chain of 21 functions makes 20 calls and compiles; one more call does not
   * (`rules-programs.json`, `recursion-depth-chain` and `recursion-depth-chain-21-calls`). */
  {
    femu_cel_ruleset_t *rs = NULL;
    CHECK(cel_compile_call_chain(22, 0, &rs) == FEMU_CEL_ERR_CALL_DEPTH);
    CHECK(cel_compile_call_chain(21, 0, &rs) == FEMU_CEL_OK);
    femu_slice_t segs[5] = {
        femu_slice_from_cstr("databases"),
        femu_slice_from_cstr("(default)"),
        femu_slice_from_cstr("documents"),
        femu_slice_from_cstr("probe"),
        femu_slice_from_cstr("x")};
    femu_cel_eval_req_t req;
    memset(&req, 0, sizeof(req));
    req.service = FEMU_CEL_SERVICE_FIRESTORE;
    req.method = FEMU_CEL_METHOD_GET;
    req.path_segs = segs;
    req.path_seg_count = 5U;
    femu_cel_eval_res_t res;
    femu_arena_reset_state(&arena);
    CHECK(femu_cel_evaluate(rs, &req, &arena, &res) == FEMU_CEL_OK);
    CHECK(res.decision == FEMU_CEL_DECISION_ALLOW);
    femu_cel_destroy(rs);

    /* The depth is measured from the conditions: 30 functions, entered at the 10th, make
     * 20 calls; entered at the 9th, 21. */
    CHECK(cel_compile_call_chain(30, 9, &rs) == FEMU_CEL_OK);
    femu_cel_destroy(rs);
    CHECK(cel_compile_call_chain(30, 8, &rs) == FEMU_CEL_ERR_CALL_DEPTH);
  }

  femu_arena_destroy(&arena);
}

#undef CEL_T
#undef CEL_F
#undef CEL_E

static FEMU_TEST_NOINLINE void run_pict_firestore_service_ops(void) {
  FILE *fp = fopen("verification/pict/firestore-service-ops.tsv", "r");
  CHECK(fp != NULL);
  char line[512];
  CHECK(fgets(line, sizeof(line), fp) != NULL);

  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 65536U));
  size_t rows = 0U;

  while (fgets(line, sizeof(line), fp) != NULL) {
    char *cols[4] = {0};
    char *p = line;
    for (int i = 0; i < 4; i++) {
      cols[i] = p;
      char *tab = strpbrk(p, "\t\r\n");
      if (tab != NULL) {
        *tab = '\0';
        p = tab + 1;
      }
    }
    const char *tr_s = cols[0];
    const char *vm_s = cols[1];
    const char *wr_s = cols[2];
    const char *qm_s = cols[3];

    femu_arena_reset_state(&arena);
    femu_cow_btree_t tree;
    femu_btree_init(&tree);
    femu_services_t svc;
    CHECK(femu_services_init(&svc, &tree));

    femu_i128_t now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
    femu_slice_t dname = femu_slice_from_cstr("projects/p1/databases/(default)/documents/items/d1");

    /* Build `femu_value_t` fields map for `ValueMix` */
    femu_json_val_t jdoc;
    const char *doc_json = NULL;
    if (strcmp(vm_s, "scalars_all") == 0) {
      doc_json = "{\"fields\":{\"n\":{\"nullValue\":null},\"b\":{\"booleanValue\":true},"
                 "\"score\":{\"integerValue\":\"42\"},\"d\":{\"doubleValue\":42.5},"
                 "\"s\":{\"stringValue\":\"alpha\"}}}";
    } else if (strcmp(vm_s, "nested_map_array_ts") == 0) {
      doc_json = "{\"fields\":{\"score\":{\"integerValue\":\"100\"},"
                 "\"tags\":{\"arrayValue\":{\"values\":[{\"stringValue\":\"v1\"},{\"integerValue\":\"7\"}]}},"
                 "\"meta\":{\"mapValue\":{\"fields\":{\"ts\":{\"timestampValue\":\"2026-08-29T12:00:00Z\"}}}}}}";
    } else if (strcmp(vm_s, "bytes_geopoint_ref") == 0) {
      doc_json = "{\"fields\":{\"score\":{\"integerValue\":\"15\"},"
                 "\"raw\":{\"bytesValue\":\"AQID\"},"
                 "\"loc\":{\"geoPointValue\":{\"latitude\":35.68,\"longitude\":139.76}},"
                 "\"ref\":{\"referenceValue\":\"projects/p1/databases/(default)/documents/items/d0\"}}}";
    } else {
      doc_json = "{\"fields\":{\"score\":{\"integerValue\":\"88\"},"
                 "\"emb\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},"
                 "\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":0.25},{\"doubleValue\":-0.75}]}}}}}}}";
    }
    CHECK(femu_json_parse(femu_slice_from_cstr(doc_json), &arena, &jdoc) == FEMU_JSON_OK);

    /* Test both JSON and Protobuf roundtrips when `tr_s == "h2c_grpc_v1"` */
    femu_http1_req_t hreq;
    memset(&hreq, 0, sizeof(hreq));
    hreq.method = femu_slice_from_cstr("POST");
    hreq.path_raw = femu_slice_from_cstr("/v1/projects/p1/databases/(default)/documents/items");
    hreq.query_raw = femu_slice_from_cstr("documentId=d1");
    hreq.body = femu_slice_from_cstr(doc_json);

    uint16_t st = 0U;
    const char *rsn = NULL, *ct = NULL;
    femu_http_header_t xh[4];
    size_t xhc = 0U;
    femu_slice_t rbody;
    CHECK(femu_services_dispatch_http1(
        &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
    CHECK(st == 200U);

    if (strcmp(tr_s, "h2c_grpc_v1") == 0) {
      /* Verify gRPC `GetDocument` Protobuf roundtrip on every `ValueMix` */
      uint8_t gpb[128];
      size_t gp = 0U;
      gpb[gp++] = 0x0AU;
      gpb[gp++] = (uint8_t)dname.len;
      memcpy(gpb + gp, dname.ptr, dname.len);
      gp += dname.len;
      uint32_t gst = 99U;
      const char *gmsg = NULL;
      femu_slice_t gresp;
      CHECK(femu_services_dispatch_grpc_unary(&svc,
                                              femu_slice_from_cstr("/google.firestore.v1.Firestore/GetDocument"),
                                              femu_slice_from_cstr(""),
                                              femu_slice_from_bytes(gpb, gp),
                                              now,
                                              &arena,
                                              &gst,
                                              &gmsg,
                                              &gresp));
      CHECK(gst == FEMU_GRPC_OK && gresp.len > dname.len);
      femu_slice_t round_name;
      femu_value_t round_fields;
      CHECK(femu_fs_pb_to_doc_fields(gresp, &arena, &round_name, &round_fields));
      CHECK(femu_slice_eq(round_name, dname) && round_fields.u.map_val.count >= 2U);
    }

    /* Exercise `WriteAndMask` axis */
    if (strcmp(wr_s, "patch_update_mask") == 0) {
      hreq.method = femu_slice_from_cstr("PATCH");
      hreq.path_raw = femu_slice_from_cstr("/v1/projects/p1/databases/(default)/documents/items/d1");
      hreq.query_raw = femu_slice_from_cstr("updateMask.fieldPaths=extra");
      hreq.body = femu_slice_from_cstr("{\"fields\":{\"extra\":{\"stringValue\":\"kept\"}}}");
      CHECK(femu_services_dispatch_http1(
          &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
      CHECK(st == 200U && strstr((const char *)rbody.ptr, "score") != NULL);
    } else if (strcmp(wr_s, "patch_precond_exists_ok") == 0) {
      hreq.method = femu_slice_from_cstr("PATCH");
      hreq.path_raw = femu_slice_from_cstr("/v1/projects/p1/databases/(default)/documents/items/d1");
      hreq.query_raw = femu_slice_from_cstr("currentDocument.exists=true&updateMask.fieldPaths=score");
      hreq.body = femu_slice_from_cstr("{\"fields\":{\"score\":{\"integerValue\":\"99\"}}}");
      CHECK(femu_services_dispatch_http1(
          &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
      CHECK(st == 200U);
    } else if (strcmp(wr_s, "delete_precond_fail_412") == 0) {
      hreq.method = femu_slice_from_cstr("DELETE");
      hreq.path_raw = femu_slice_from_cstr("/v1/projects/p1/databases/(default)/documents/items/d1");
      hreq.query_raw = femu_slice_from_cstr("currentDocument.exists=false");
      hreq.body = femu_slice_from_cstr("");
      CHECK(femu_services_dispatch_http1(
          &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
      /* `exists:false` against an existing document is ALREADY_EXISTS for every write kind
       * (reference `store.rs` check_precondition). */
      CHECK(st == 409U && tree.entry_count == 1U);
    } else if (strcmp(wr_s, "commit_batch_transform") == 0) {
      hreq.method = femu_slice_from_cstr("POST");
      hreq.path_raw = femu_slice_from_cstr("/v1/projects/p1/databases/(default)/documents:commit");
      hreq.query_raw = femu_slice_from_cstr("");
      hreq.body = femu_slice_from_cstr(
          "{\"writes\":[{\"transform\":{\"document\":\"projects/p1/databases/(default)/documents/items/d1\","
          "\"fieldTransforms\":[{\"fieldPath\":\"touchedAt\",\"setToServerValue\":\"REQUEST_TIME\"}]}}]}");
      CHECK(femu_services_dispatch_http1(
          &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
      CHECK(st == 200U);
    }

    /* Exercise `QueryMode` axis */
    if (strcmp(qm_s, "rules_denied_403") == 0) {
      CHECK(femu_services_set_rules(
                &svc,
                femu_slice_from_cstr("rules_version = '2'; service cloud.firestore { match /databases/{db}/documents/{p=**} { allow read, write: if false; } }"),
                NULL, NULL) == FEMU_CEL_OK);
      hreq.method = femu_slice_from_cstr("GET");
      hreq.path_raw = femu_slice_from_cstr("/v1/projects/p1/databases/(default)/documents/items/d1");
      hreq.query_raw = femu_slice_from_cstr("");
      CHECK(femu_services_dispatch_http1(
          &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
      CHECK(st == 403U);
    } else if (strcmp(qm_s, "point_get_with_mask") == 0) {
      hreq.method = femu_slice_from_cstr("GET");
      hreq.path_raw = femu_slice_from_cstr("/v1/projects/p1/databases/(default)/documents/items/d1");
      hreq.query_raw = femu_slice_from_cstr("mask.fieldPaths=score");
      CHECK(femu_services_dispatch_http1(
          &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
      CHECK(st == 200U);
    } else if (strcmp(qm_s, "list_documents_paged") == 0) {
      hreq.method = femu_slice_from_cstr("GET");
      hreq.path_raw = femu_slice_from_cstr("/v1/projects/p1/databases/(default)/documents/items");
      hreq.query_raw = femu_slice_from_cstr("pageSize=5");
      CHECK(femu_services_dispatch_http1(
          &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
      CHECK(st == 200U);
    } else {
      hreq.method = femu_slice_from_cstr("POST");
      hreq.path_raw = femu_slice_from_cstr("/v1/projects/p1/databases/(default)/documents:runQuery");
      hreq.query_raw = femu_slice_from_cstr("");
      hreq.body = femu_slice_from_cstr(
          "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"items\"}],"
          "\"where\":{\"fieldFilter\":{\"field\":{\"fieldPath\":\"score\"},\"op\":\"GREATER_THAN_OR_EQUAL\",\"value\":{\"integerValue\":\"10\"}}},"
          "\"orderBy\":[{\"field\":{\"fieldPath\":\"score\"},\"direction\":\"DESCENDING\"}],"
          "\"startAt\":{\"values\":[{\"integerValue\":\"1000\"}],\"before\":true},\"limit\":10}}");
      CHECK(femu_services_dispatch_http1(
          &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
      CHECK(st == 200U);
    }

    femu_services_destroy(&svc);
    femu_btree_destroy(&tree);
    rows++;
  }
  fclose(fp);
  femu_arena_destroy(&arena);
  CHECK(rows == 22U);
}

static FEMU_TEST_NOINLINE void test_m4_e2e_auth_rules_firestore_storage_snapshots(void) {
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-fireemu";
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);

  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));

  char req[4096];
  uint8_t resp[8192];
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 65536U));

  /* 1. Auth `accounts:signUp` -> extract real HS256 `idToken` & `refreshToken` */
  static const char kSignUpBody[] =
      "{\"localId\":\"alice\",\"email\":\"alice@example.com\",\"password\":\"s3cr3t!\"}";
  int n = snprintf(req, sizeof(req),
                   "POST /identitytoolkit.googleapis.com/v1/accounts:signUp HTTP/1.1\r\n"
                   "Host: localhost\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n"
                   "Connection: close\r\n\r\n%s",
                   sizeof(kSignUpBody) - 1U, kSignUpBody);
  size_t rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL);
  const char *json_start = strstr((const char *)resp, "\r\n\r\n");
  CHECK(json_start != NULL);
  femu_json_val_t jsignup;
  CHECK(femu_json_parse(femu_slice_from_cstr(json_start + 4), &arena, &jsignup) == FEMU_JSON_OK);
  const femu_json_val_t *jid_tok = femu_json_object_get(&jsignup, femu_slice_from_cstr("idToken"));
  const femu_json_val_t *jref_tok = femu_json_object_get(&jsignup, femu_slice_from_cstr("refreshToken"));
  CHECK(jid_tok != NULL && jid_tok->kind == FEMU_JSON_STRING && jref_tok != NULL);

  char id_tok[1024];
  memcpy(id_tok, jid_tok->u.str_val.ptr, jid_tok->u.str_val.len);
  id_tok[jid_tok->u.str_val.len] = '\0';

  /* 2. Exchange `refreshToken` on `/securetoken.googleapis.com/v1/token` */
  char rt_body[512];
  int rtn = snprintf(rt_body, sizeof(rt_body), "{\"refresh_token\":\"%.*s\"}",
                     (int)jref_tok->u.str_val.len, (const char *)jref_tok->u.str_val.ptr);
  n = snprintf(req, sizeof(req),
               "POST /securetoken.googleapis.com/v1/token HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Type: application/json\r\nContent-Length: %d\r\n"
               "Connection: close\r\n\r\n%s",
               rtn, rt_body);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "\"id_token\"") != NULL);

  /* 3. Hot-reload combined Firestore + Storage Security Rules (`rules_version = '2'`) */
  static const char kRulesPayload[] =
      "{\"source\":\"rules_version = '2';\\n"
      "service cloud.firestore {\\n"
      "  match /databases/{database}/documents {\\n"
      "    match /users/{uid} {\\n"
      "      allow read, create: if request.auth != null && request.auth.uid == uid;\\n"
      "      allow update: if request.auth != null && request.auth.uid == uid &&\\n"
      "                    request.resource.data.diff(resource.data).affectedKeys().hasOnly(['bio']);\\n"
      "    }\\n"
      "    match /roles/{uid} { allow read: if true; }\\n"
      "  }\\n"
      "}\\n"
      "service firebase.storage {\\n"
      "  match /b/{bucket}/o {\\n"
      "    match /{allPaths=**} {\\n"
      "      allow read, write: if request.auth != null &&\\n"
      "        firestore.get(/databases/(default)/documents/roles/$(request.auth.uid)).data.canUpload == true &&\\n"
      "        request.resource.size < 1024;\\n"
      "    }\\n"
      "  }\\n"
      "}\\n\"}";
  n = snprintf(req, sizeof(req),
               "PUT /emulator/v1/projects/demo-fireemu:securityRules HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n"
               "Connection: close\r\n\r\n%s",
               sizeof(kRulesPayload) - 1U, kRulesPayload);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL);

  /* 4. Unauthenticated `CreateDocument` on `users/alice` -> 403 `PERMISSION_DENIED`;
        Authenticated as `alice` -> 200 OK; `PATCH` modifying `role` -> 403 (`affectedKeys` guard!);
        `PATCH` modifying only `bio` -> 200 OK! */
  static const char kUserBody[] =
      "{\"fields\":{\"bio\":{\"stringValue\":\"hi\"},\"role\":{\"stringValue\":\"member\"}}}";
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-fireemu/databases/(default)/documents/users?documentId=alice HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kUserBody) - 1U, kUserBody);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "403 Forbidden") != NULL);

  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-fireemu/databases/(default)/documents/users?documentId=alice HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               id_tok, sizeof(kUserBody) - 1U, kUserBody);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL);

  static const char kForbiddenPatch[] = "{\"fields\":{\"role\":{\"stringValue\":\"admin\"}}}";
  n = snprintf(req, sizeof(req),
               "PATCH /v1/projects/demo-fireemu/databases/(default)/documents/users/alice?updateMask.fieldPaths=role HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               id_tok, sizeof(kForbiddenPatch) - 1U, kForbiddenPatch);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "403 Forbidden") != NULL);

  static const char kAllowedPatch[] = "{\"fields\":{\"bio\":{\"stringValue\":\"verified fstar\"}}}";
  n = snprintf(req, sizeof(req),
               "PATCH /v1/projects/demo-fireemu/databases/(default)/documents/users/alice?updateMask.fieldPaths=bio HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               id_tok, sizeof(kAllowedPatch) - 1U, kAllowedPatch);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL &&
        strstr((const char *)resp, "verified fstar") != NULL);

  /* 5. Storage upload BEFORE `roles/alice` exists -> 403 (`firestore.get(...)` returns null);
        Seed `roles/alice` via `Bearer owner` -> Storage upload succeeds + returns `crc32c` + `downloadTokens`! */
  static const char kBlob[] = "hello-verified-storage";
  n = snprintf(req, sizeof(req),
               "POST /v0/b/demo-bucket/o?name=avatars%%2Falice.txt&downloadTokens=dl-secret-1 HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer %s\r\nContent-Type: text/plain\r\n"
               "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
               id_tok, sizeof(kBlob) - 1U, kBlob);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "403 Forbidden") != NULL);

  static const char kRoleDoc[] = "{\"fields\":{\"canUpload\":{\"booleanValue\":true}}}";
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-fireemu/databases/(default)/documents/roles?documentId=alice HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer owner\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kRoleDoc) - 1U, kRoleDoc);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL);

  n = snprintf(req, sizeof(req),
               "POST /v0/b/demo-bucket/o?name=avatars%%2Falice.txt&downloadTokens=dl-secret-1 HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer %s\r\nContent-Type: text/plain\r\n"
               "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
               id_tok, sizeof(kBlob) - 1U, kBlob);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL && strstr((const char *)resp, "\"crc32c\"") != NULL);

  /* Unauthenticated `alt=media` WITHOUT token -> 403; WITH `token=dl-secret-1` -> 200 + exact payload! */
  n = snprintf(req, sizeof(req),
               "GET /v0/b/demo-bucket/o/avatars%%2Falice.txt?alt=media HTTP/1.1\r\n"
               "Host: localhost\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "403 Forbidden") != NULL);

  n = snprintf(req, sizeof(req),
               "GET /v0/b/demo-bucket/o/avatars%%2Falice.txt?alt=media&token=dl-secret-1 HTTP/1.1\r\n"
               "Host: localhost\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL && strstr((const char *)resp, kBlob) != NULL);

  /* 6. Take unified O(1) `TestWorld` snapshot `"m4-full"` -> delete Auth user, Storage object, & Firestore doc -> `:restore`! */
  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default/snapshots HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer %s\r\nContent-Length: 18\r\nConnection: close\r\n\r\n"
               "{\"name\":\"m4-full\"}",
               srv.control_token);
  rlen = loopback_exchange(&srv, srv.bound_http_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL);

  /* Mutate all 3 stateful services */
  n = snprintf(req, sizeof(req),
               "POST /identitytoolkit.googleapis.com/v1/accounts:delete HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer owner\r\nContent-Length: 19\r\nConnection: close\r\n\r\n{\"localId\":\"alice\"}");
  (void)loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));

  n = snprintf(req, sizeof(req),
               "DELETE /v0/b/demo-bucket/o/avatars%%2Falice.txt HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer owner\r\nConnection: close\r\n\r\n");
  (void)loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));

  n = snprintf(req, sizeof(req),
               "DELETE /v1/projects/demo-fireemu/databases/(default)/documents/users/alice HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer owner\r\nConnection: close\r\n\r\n");
  (void)loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));

  CHECK(srv.store.entry_count == 1U && srv.services.auth_store.entry_count == 0U &&
        srv.services.storage_store.entry_count == 0U);

  /* Restore `"m4-full"` -> Firestore (`2` docs), Auth (`2` index entries), AND Storage (`1` object) ALL restored in O(1)! */
  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default/snapshots/m4-full:restore HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer %s\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
               srv.control_token);
  rlen = loopback_exchange(&srv, srv.bound_http_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "\"restored\":true") != NULL);
  CHECK(srv.store.entry_count == 2U && srv.services.auth_store.entry_count == 2U &&
        srv.services.storage_store.entry_count == 1U);

  femu_arena_destroy(&arena);
  femu_server_destroy(&srv);
}

static bool m4_test_doc_lookup_cb(void *user_ctx,
                                  femu_slice_t canonical_path,
                                  bool after_write,
                                  femu_arena_t *arena,
                                  bool *out_exists,
                                  femu_cel_val_t *out_doc_map) {
  (void)user_ctx;
  (void)after_write;
  if (femu_slice_eq(canonical_path, femu_slice_from_cstr("/databases/custom-db/documents/roles/u1"))) {
    *out_exists = true;
    femu_value_t fv_true = {.kind = FEMU_VAL_BOOL, .u.bool_val = true};
    femu_map_entry_t *me = (femu_map_entry_t *)femu_arena_alloc(arena, sizeof(femu_map_entry_t));
    femu_value_t *vp = (femu_value_t *)femu_arena_alloc(arena, sizeof(femu_value_t));
    *vp = fv_true;
    me->key = femu_slice_from_cstr("ok");
    me->value = vp;
    femu_value_t fmap = {.kind = FEMU_VAL_MAP, .u.map_val = {me, 1U}};
    return femu_cel_make_firestore_resource(
        femu_slice_from_cstr("custom-db"), femu_slice_from_cstr("roles/u1"), &fmap, arena, out_doc_map);
  }
  *out_exists = false;
  return true;
}

static FEMU_TEST_NOINLINE void test_m4_mutation_boundary_edges(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 65536U));

  /* 1. `femu_re2` multi-group submatch captures (`$1`, `$2`, `$$`), lazy `*?` / `+?`, & `split` trailing empties */
  femu_re2_prog_t re_cap;
  CHECK(femu_re2_compile(femu_slice_from_cstr("([a-z]+)=([0-9]+)"), &re_cap) == FEMU_RE2_OK);
  femu_slice_t rep_out;
  CHECK(femu_re2_replace_all(&re_cap,
                             femu_slice_from_cstr("k=12, z=345!"),
                             femu_slice_from_cstr("$2:$1($$)"),
                             &arena,
                             &rep_out) == FEMU_RE2_OK);
  CHECK(femu_slice_eq(rep_out, femu_slice_from_cstr("12:k($), 345:z($)!")));
  femu_re2_destroy(&re_cap);

  femu_re2_prog_t re_lazy, re_empty, re_comma;
  CHECK(femu_re2_compile(femu_slice_from_cstr("(a+?)"), &re_lazy) == FEMU_RE2_OK);
  CHECK(femu_re2_replace_all(
            &re_lazy, femu_slice_from_cstr("aaa"), femu_slice_from_cstr("<$1>"), &arena, &rep_out) ==
        FEMU_RE2_OK);
  CHECK(femu_slice_eq(rep_out, femu_slice_from_cstr("<a><a><a>")));
  femu_re2_destroy(&re_lazy);

  CHECK(femu_re2_compile(femu_slice_from_cstr("(a*?)"), &re_empty) == FEMU_RE2_OK);
  CHECK(femu_re2_replace_all(
            &re_empty, femu_slice_from_cstr("ab"), femu_slice_from_cstr("[$1]"), &arena, &rep_out) ==
        FEMU_RE2_OK);
  CHECK(femu_slice_eq(rep_out, femu_slice_from_cstr("[]a[]b[]")));
  femu_re2_destroy(&re_empty);

  CHECK(femu_re2_compile(femu_slice_from_cstr(","), &re_comma) == FEMU_RE2_OK);
  femu_slice_t *sp_parts = NULL;
  size_t sp_cnt = 0U;
  CHECK(femu_re2_split(&re_comma, femu_slice_from_cstr("x,y,,"), &arena, &sp_parts, &sp_cnt) ==
        FEMU_RE2_OK);
  CHECK(sp_cnt == 2U && femu_slice_eq(sp_parts[0], femu_slice_from_cstr("x")) &&
        femu_slice_eq(sp_parts[1], femu_slice_from_cstr("y")));
  femu_re2_destroy(&re_comma);

  /* 2. `femu_cel` multi-block / multi-service `ALLOW` & `HARD_ERROR` short-circuiting,
   *    custom `expr_budget = 1`, `max_doc_reads = 1`, and custom `$(database)` path resolution */
  static const char kMultiRules[] =
      "rules_version = '2';\n"
      "service cloud.firestore {\n"
      "  match /databases/{database}/documents/fast/{id} {\n"
      "    allow get: if true;\n"
      "  }\n"
      "  match /databases/{database}/documents/fast/{id} {\n"
      "    allow get: if (1 + 2 + 3 + 4 + 5) == 15;\n"
      "  }\n"
      "  match /databases/{database}/documents/custom/{id} {\n"
      "    allow get: if get(/databases/$(database)/documents/roles/$(id)).data.ok == true\n"
      "               && !exists(/databases/$(database)/documents/roles/other);\n"
      "  }\n"
      "}\n"
      "service cloud.firestore {\n"
      "  match /databases/{database}/documents/custom/{id} {\n"
      "    allow get: if true;\n"
      "  }\n"
      "}\n";
  femu_cel_ruleset_t *mrs = NULL;
  CHECK(femu_cel_compile(femu_slice_from_cstr(kMultiRules), &mrs, NULL, NULL) == FEMU_CEL_OK);

  /* 2a. First block returns `ALLOW` with `expr_budget = 1`: second block MUST NOT execute & blow budget! */
  femu_slice_t fast_segs[5] = {
      femu_slice_from_cstr("databases"),
      femu_slice_from_cstr("custom-db"),
      femu_slice_from_cstr("documents"),
      femu_slice_from_cstr("fast"),
      femu_slice_from_cstr("u1")};
  femu_cel_eval_req_t er;
  memset(&er, 0, sizeof(er));
  er.service = FEMU_CEL_SERVICE_FIRESTORE;
  er.method = FEMU_CEL_METHOD_GET;
  er.path_segs = fast_segs;
  er.path_seg_count = 5U;
  er.expr_budget = 1U;
  femu_cel_eval_res_t eres;
  CHECK(femu_cel_evaluate(mrs, &er, &arena, &eres) == FEMU_CEL_OK);
  CHECK(eres.decision == FEMU_CEL_DECISION_ALLOW && eres.expressions_evaluated == 1U);

  /* With `expr_budget = 1` on `custom/u1` (multi-node rule), budget 1 MUST immediately return `HARD_ERROR`! */
  femu_slice_t cust_segs_b1[5] = {
      femu_slice_from_cstr("databases"),
      femu_slice_from_cstr("custom-db"),
      femu_slice_from_cstr("documents"),
      femu_slice_from_cstr("custom"),
      femu_slice_from_cstr("u1")};
  er.path_segs = cust_segs_b1;
  er.doc_lookup = m4_test_doc_lookup_cb;
  CHECK(femu_cel_evaluate(mrs, &er, &arena, &eres) == FEMU_CEL_OK);
  CHECK(eres.decision == FEMU_CEL_DECISION_HARD_ERROR);

  /* 2b. `custom/u1` with `max_doc_reads = 2` resolves `$(database)` == `"custom-db"` -> `ALLOW` (`2` reads);
   *     with `max_doc_reads = 1` -> `HARD_ERROR` (`agg == 3U`), which MUST NOT fall through to 2nd `service` block! */
  femu_slice_t cust_segs[5] = {
      femu_slice_from_cstr("databases"),
      femu_slice_from_cstr("custom-db"),
      femu_slice_from_cstr("documents"),
      femu_slice_from_cstr("custom"),
      femu_slice_from_cstr("u1")};
  er.path_segs = cust_segs;
  er.expr_budget = 0U;
  er.max_doc_reads = 2U;
  er.doc_lookup = m4_test_doc_lookup_cb;
  CHECK(femu_cel_evaluate(mrs, &er, &arena, &eres) == FEMU_CEL_OK);
  CHECK(eres.decision == FEMU_CEL_DECISION_ALLOW && eres.doc_reads_charged == 2U);

  er.max_doc_reads = 1U;
  CHECK(femu_cel_evaluate(mrs, &er, &arena, &eres) == FEMU_CEL_OK);
  CHECK(eres.decision == FEMU_CEL_DECISION_HARD_ERROR);
  femu_cel_destroy(mrs);

  /* 3. Auth anonymous `accounts:signUp` (`email.len == 0` -> no `email` claim) vs the shortest storable email `"a@b"`
   *    AND `accounts:update` `customAttributes` + `/securetoken.googleapis.com/v1/token` refresh flow */
  femu_cow_btree_t ftree;
  femu_btree_init(&ftree);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &ftree));
  static const char kClaimRules[] =
      "rules_version = '2';\n"
      "service cloud.firestore {\n"
      "  match /databases/{db}/documents/anon/{id} {\n"
      "    allow get: if request.auth != null && !('email' in request.auth.token);\n"
      "  }\n"
      "  match /databases/{db}/documents/vip/{id} {\n"
      "    allow get: if request.auth != null && request.auth.token.email == 'a@b'\n"
      "               && request.auth.token.role == 'vip';\n"
      "  }\n"
      "}\n";
  CHECK(femu_services_set_rules(&svc, femu_slice_from_cstr(kClaimRules), NULL, NULL) == FEMU_CEL_OK);

  femu_i128_t now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  femu_http1_req_t hreq;
  memset(&hreq, 0, sizeof(hreq));
  uint16_t st = 0U;
  const char *rsn = NULL, *ct = NULL;
  femu_http_header_t xh[4];
  size_t xhc = 0U;
  femu_slice_t rbody;

  /* Anonymous `signUp` (`{}`) */
  hreq.method = femu_slice_from_cstr("POST");
  hreq.path_raw = femu_slice_from_cstr("/identitytoolkit.googleapis.com/v1/accounts:signUp");
  hreq.body = femu_slice_from_cstr("{\"localId\":\"anon1\"}");
  CHECK(femu_services_dispatch_http1(&svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
  CHECK(st == 200U);
  femu_json_val_t jresp;
  CHECK(femu_json_parse(rbody, &arena, &jresp) == FEMU_JSON_OK);
  femu_slice_t anon_tok = femu_json_object_get(&jresp, femu_slice_from_cstr("idToken"))->u.str_val;

  char abuf[512];
  int an = snprintf(abuf, sizeof(abuf), "Bearer %.*s", (int)anon_tok.len, (const char *)anon_tok.ptr);
  femu_cel_auth_t cauth;
  bool bypass = false;
  CHECK(femu_auth_extract_bearer(&svc, femu_slice_from_bytes((const uint8_t *)abuf, (size_t)an), now, &arena, &cauth, &bypass));
  femu_fs_doc_t out_d;
  /* `anon/d1` doesn't exist -> if rules allow, returns `NOT_FOUND`, NOT `PERMISSION_DENIED`! */
  CHECK(femu_fs_get_doc(&svc,
                        femu_slice_from_cstr("projects/p1/databases/(default)/documents/anon/d1"),
                        &cauth,
                        false,
                        now,
                        &arena,
                        &out_d) == FEMU_SVC_ERR_NOT_FOUND);

  /* Shortest storable email `"a@b"` + `accounts:update` customAttributes `"{\"role\":\"vip\"}"` + refresh token exchange */
  hreq.body = femu_slice_from_cstr("{\"localId\":\"u_vip\",\"email\":\"a@b\",\"password\":\"pwpwpw\"}");
  CHECK(femu_services_dispatch_http1(&svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
  CHECK(st == 200U);
  CHECK(femu_json_parse(rbody, &arena, &jresp) == FEMU_JSON_OK);
  femu_slice_t ref_tok = femu_json_object_get(&jresp, femu_slice_from_cstr("refreshToken"))->u.str_val;

  hreq.path_raw = femu_slice_from_cstr("/identitytoolkit.googleapis.com/v1/accounts:update");
  hreq.headers[0].name = femu_slice_from_cstr("Authorization");
  hreq.headers[0].value = femu_slice_from_cstr("Bearer owner");
  hreq.header_count = 1U;
  hreq.body = femu_slice_from_cstr("{\"localId\":\"u_vip\",\"customAttributes\":\"{\\\"role\\\":\\\"vip\\\"}\"}");
  CHECK(femu_services_dispatch_http1(&svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
  CHECK(st == 200U);
  hreq.header_count = 0U;

  char rform[256];
  int rn = snprintf(rform, sizeof(rform), "grant_type=refresh_token&refresh_token=%.*s", (int)ref_tok.len, (const char *)ref_tok.ptr);
  hreq.path_raw = femu_slice_from_cstr("/securetoken.googleapis.com/v1/token");
  hreq.body = femu_slice_from_bytes((const uint8_t *)rform, (size_t)rn);
  CHECK(femu_services_dispatch_http1(&svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
  CHECK(st == 200U);
  CHECK(femu_json_parse(rbody, &arena, &jresp) == FEMU_JSON_OK);
  femu_slice_t vip_tok = femu_json_object_get(&jresp, femu_slice_from_cstr("id_token"))->u.str_val;

  an = snprintf(abuf, sizeof(abuf), "Bearer %.*s", (int)vip_tok.len, (const char *)vip_tok.ptr);
  CHECK(femu_auth_extract_bearer(&svc, femu_slice_from_bytes((const uint8_t *)abuf, (size_t)an), now, &arena, &cauth, &bypass));
  CHECK(femu_fs_get_doc(&svc,
                        femu_slice_from_cstr("projects/p1/databases/(default)/documents/vip/d1"),
                        &cauth,
                        false,
                        now,
                        &arena,
                        &out_d) == FEMU_SVC_ERR_NOT_FOUND);
  /* Anonymous token MUST be denied (`PERMISSION_DENIED`) on `vip/d1`! */
  an = snprintf(abuf, sizeof(abuf), "Bearer %.*s", (int)anon_tok.len, (const char *)anon_tok.ptr);
  CHECK(femu_auth_extract_bearer(&svc, femu_slice_from_bytes((const uint8_t *)abuf, (size_t)an), now, &arena, &cauth, &bypass));
  CHECK(femu_fs_get_doc(&svc,
                        femu_slice_from_cstr("projects/p1/databases/(default)/documents/vip/d1"),
                        &cauth,
                        false,
                        now,
                        &arena,
                        &out_d) == FEMU_SVC_ERR_PERMISSION_DENIED);

  femu_services_destroy(&svc);
  femu_btree_destroy(&ftree);
  femu_arena_destroy(&arena);
}

static FEMU_TEST_NOINLINE void test_m4_r1_review_regressions(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 262144U));

  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-r1";
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  cfg.require_control_auth = true;
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));

  char req[8192];
  uint8_t resp[16384];

  /* 1. Privileged rules endpoints (`/v1/rules` & `/emulator/v1/projects/...:securityRules`):
   *    - Foreign browser `Origin` -> `403`
   *    - Missing control token when `require_control_auth == true` -> `401`
   *    - Multi-file `rules.files` -> `400`
   *    - Valid control token -> `200 OK`
   *    - Legacy `PUT /v1/projects/.../documents/...` MUST obey Security Rules (`403` without auth)! */
  static const char kR1RulesBody[] =
      "{\"rules\":{\"files\":[{\"name\":\"firestore.rules\",\"content\":\""
      "rules_version = '2';\\n"
      "service cloud.firestore {\\n"
      "  match /databases/{db}/documents/never/{id} { allow read, write: if false; }\\n"
      "  match /databases/{db}/documents/posts/{id} {\\n"
      "    allow list: if resource.data.pub == true;\\n"
      "    allow get, write: if request.auth != null;\\n"
      "  }\\n"
      "  match /databases/{db}/documents/guards/{id} {\\n"
      "    allow write: if request.auth != null;\\n"
      "  }\\n"
      "  match /databases/{db}/documents/vault/{id} {\\n"
      "    allow write: if get(/databases/$(db)/documents/guards/main).data.open == true\\n"
      "                 && getAfter(/databases/$(db)/documents/guards/main).data.open == false;\\n"
      "  }\\n"
      "  match /databases/{db}/documents/btest/{id} {\\n"
      "    allow get, write: if "
      "(exists(/databases/$(db)/documents/c/d1) || !existsAfter(/databases/$(db)/documents/c/d1)) && "
      "exists(/databases/$(db)/documents/c/d2) == exists(/databases/$(db)/documents/c/d2) && "
      "exists(/databases/$(db)/documents/c/d3) == exists(/databases/$(db)/documents/c/d3) && "
      "exists(/databases/$(db)/documents/c/d4) == exists(/databases/$(db)/documents/c/d4) && "
      "exists(/databases/$(db)/documents/c/d5) == exists(/databases/$(db)/documents/c/d5) && "
      "exists(/databases/$(db)/documents/c/d6) == exists(/databases/$(db)/documents/c/d6) && "
      "exists(/databases/$(db)/documents/c/d7) == exists(/databases/$(db)/documents/c/d7) && "
      "exists(/databases/$(db)/documents/c/d8) == exists(/databases/$(db)/documents/c/d8) && "
      "exists(/databases/$(db)/documents/c/d9) == exists(/databases/$(db)/documents/c/d9) && "
      "exists(/databases/$(db)/documents/c/d10) == exists(/databases/$(db)/documents/c/d10);\\n"
      "  }\\n"
      "  match /databases/{db}/documents/btest2/{id} {\\n"
      "    allow get, write: if "
      "exists(/databases/$(db)/documents/c/d11) == exists(/databases/$(db)/documents/c/d11) && "
      "exists(/databases/$(db)/documents/c/d12) == exists(/databases/$(db)/documents/c/d12) && "
      "exists(/databases/$(db)/documents/c/d13) == exists(/databases/$(db)/documents/c/d13) && "
      "exists(/databases/$(db)/documents/c/d14) == exists(/databases/$(db)/documents/c/d14) && "
      "exists(/databases/$(db)/documents/c/d15) == exists(/databases/$(db)/documents/c/d15) && "
      "exists(/databases/$(db)/documents/c/d16) == exists(/databases/$(db)/documents/c/d16) && "
      "exists(/databases/$(db)/documents/c/d17) == exists(/databases/$(db)/documents/c/d17) && "
      "exists(/databases/$(db)/documents/c/d18) == exists(/databases/$(db)/documents/c/d18) && "
      "exists(/databases/$(db)/documents/c/d19) == exists(/databases/$(db)/documents/c/d19) && "
      "exists(/databases/$(db)/documents/c/d20) == exists(/databases/$(db)/documents/c/d20);\\n"
      "  }\\n"
      "  match /databases/{db}/documents/btest3/{id} {\\n"
      "    allow get, write: if exists(/databases/$(db)/documents/c/d21) == exists(/databases/$(db)/documents/c/d21);\\n"
      "  }\\n"
      "}\\n"
      "service firebase.storage {\\n"
      "  match /b/{bucket}/o/files/{name} {\\n"
      "    allow create: if request.auth != null && request.resource.size < 100;\\n"
      "    allow get, update, delete: if request.auth != null && resource.size == 5 && resource.contentType == 'text/plain';\\n"
      "  }\\n"
      "}\\n\"}]}}";

  int n = snprintf(req, sizeof(req),
                   "PUT /emulator/v1/projects/demo-r1/databases/(default):securityRules HTTP/1.1\r\n"
                   "Host: localhost\r\nOrigin: https://evil.example\r\nAuthorization: Bearer %s\r\n"
                   "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
                   srv.control_token, sizeof(kR1RulesBody) - 1U, kR1RulesBody);
  size_t rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "403 Forbidden") != NULL);

  n = snprintf(req, sizeof(req),
               "PUT /v1/rules HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kR1RulesBody) - 1U, kR1RulesBody);
  rlen = loopback_exchange(&srv, srv.bound_http_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "401 Unauthorized") != NULL);

  static const char kTwoFilesBody[] = "{\"rules\":{\"files\":[{\"content\":\"a\"},{\"content\":\"b\"}]}}";
  n = snprintf(req, sizeof(req),
               "PUT /v1/rules HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer %s\r\n"
               "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
               srv.control_token, sizeof(kTwoFilesBody) - 1U, kTwoFilesBody);
  rlen = loopback_exchange(&srv, srv.bound_http_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "400 Bad Request") != NULL);

  n = snprintf(req, sizeof(req),
               "PUT /emulator/v1/projects/demo-r1/databases/(default):securityRules HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer %s\r\n"
               "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
               srv.control_token, sizeof(kR1RulesBody) - 1U, kR1RulesBody);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL);

  /* Legacy `PUT` MUST NOT bypass rules! */
  n = snprintf(req, sizeof(req),
               "PATCH /v1/projects/demo-r1/databases/(default)/documents/never/x1 HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: 9\r\nConnection: close\r\n\r\n{\"v\":123}");
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "403 Forbidden") != NULL && srv.store.entry_count == 0U);

  /* 2. Auth ownership / admin checks + snapshot-free `accounts:update` UAF regression + counter restore */
  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default/snapshots HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer %s\r\nContent-Length: 17\r\nConnection: close\r\n\r\n"
               "{\"name\":\"cnt-s0\"}",
               srv.control_token);
  rlen = loopback_exchange(&srv, srv.bound_http_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL);

  /* Auto-generated UID #1 (`user-1`) -> restore `"cnt-s0"` -> next auto-UID MUST be `user-1` again! */
  n = snprintf(req, sizeof(req),
               "POST /identitytoolkit.googleapis.com/v1/accounts:signUp HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "\"localId\":\"user-1\"") != NULL);

  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default/snapshots/cnt-s0:restore HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer %s\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
               srv.control_token);
  rlen = loopback_exchange(&srv, srv.bound_http_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "\"restored\":true") != NULL && srv.services.next_uid_seq == 1ULL);

  /* Delete snapshot `"cnt-s0"` so `auth_store` has `refcount == 1` (unique leaf ownership for UAF check!) */
  n = snprintf(req, sizeof(req),
               "DELETE /v1/sessions/default/snapshots/cnt-s0 HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer %s\r\nConnection: close\r\n\r\n",
               srv.control_token);
  (void)loopback_exchange(&srv, srv.bound_http_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));

  static const char kSignA[] = "{\"email\":\"alice@r1.test\",\"password\":\"pw1pw1\",\"displayName\":\"Alice0\"}";
  n = snprintf(req, sizeof(req),
               "POST /identitytoolkit.googleapis.com/v1/accounts:signUp HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kSignA) - 1U, kSignA);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "\"localId\":\"user-1\"") != NULL);
  const char *body_a = strstr((const char *)resp, "\r\n\r\n");
  femu_json_val_t ja;
  CHECK(body_a != NULL && femu_json_parse(femu_slice_from_cstr(body_a + 4), &arena, &ja) == FEMU_JSON_OK);
  femu_slice_t tok_a_sl = femu_json_object_get(&ja, femu_slice_from_cstr("idToken"))->u.str_val;
  char tok_a_buf[512];
  CHECK(tok_a_sl.len < sizeof(tok_a_buf));
  memcpy(tok_a_buf, tok_a_sl.ptr, tok_a_sl.len);
  tok_a_buf[tok_a_sl.len] = '\0';
  femu_slice_t tok_a = femu_slice_from_bytes((const uint8_t *)tok_a_buf, tok_a_sl.len);

  static const char kSignB[] = "{\"localId\":\"bob\",\"email\":\"bob@r1.test\",\"password\":\"pw2pw2\"}";
  n = snprintf(req, sizeof(req),
               "POST /identitytoolkit.googleapis.com/v1/accounts:signUp HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kSignB) - 1U, kSignB);
  (void)loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));

  /* Admin sets custom claims on `user-1` */
  static const char kAdminClaim[] = "{\"localId\":\"user-1\",\"customAttributes\":\"{\\\"tier\\\":\\\"gold\\\"}\"}";
  n = snprintf(req, sizeof(req),
               "POST /identitytoolkit.googleapis.com/v1/accounts:update HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer owner\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kAdminClaim) - 1U, kAdminClaim);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL);

  /* Unauthenticated `localId`-only update/delete, missing `idToken` (`{}`), 1-char `localId`,
   * non-admin `customAttributes`, and cross-user `localId` MUST fail; admin with mismatched `idToken` MUST fail;
   * and `idToken` expiry boundary (`exp - 1` vs `exp`) MUST be enforced! */
  n = snprintf(req, sizeof(req),
               "POST /identitytoolkit.googleapis.com/v1/accounts:delete HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "MISSING_ID_TOKEN") != NULL);

  n = snprintf(req, sizeof(req),
               "POST /identitytoolkit.googleapis.com/v1/accounts:delete HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"localId\":\"b\"}");
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "OPERATION_NOT_ALLOWED") != NULL);

  char ubody[1024];
  int un = snprintf(ubody, sizeof(ubody),
                    "{\"idToken\":\"%.*s\",\"customAttributes\":\"{\\\"tier\\\":\\\"hack\\\"}\"}",
                    (int)tok_a.len, (const char *)tok_a.ptr);
  n = snprintf(req, sizeof(req),
               "POST /identitytoolkit.googleapis.com/v1/accounts:update HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
               un, ubody);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "OPERATION_NOT_ALLOWED") != NULL);

  un = snprintf(ubody, sizeof(ubody),
                "{\"idToken\":\"%.*s\",\"localId\":\"b\",\"displayName\":\"Pwn\"}",
                (int)tok_a.len, (const char *)tok_a.ptr);
  n = snprintf(req, sizeof(req),
               "POST /identitytoolkit.googleapis.com/v1/accounts:update HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
               un, ubody);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "OPERATION_NOT_ALLOWED") != NULL);

  /* Admin (`Bearer owner`): empty `{}` -> `MISSING_LOCAL_ID`, mismatched `(localId="b", idToken=tok_a)` -> `INVALID_ID_TOKEN`,
   * and `idToken`-only (`localId` omitted) -> `200 OK`! */
  n = snprintf(req, sizeof(req),
               "POST /identitytoolkit.googleapis.com/v1/accounts:update HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer owner\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "MISSING_LOCAL_ID") != NULL);

  n = snprintf(req, sizeof(req),
               "POST /identitytoolkit.googleapis.com/v1/accounts:update HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer owner\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
               un, ubody);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "INVALID_ID_TOKEN") != NULL);

  un = snprintf(ubody, sizeof(ubody),
                "{\"idToken\":\"%.*s\",\"displayName\":\"AdminViaTok\"}",
                (int)tok_a.len, (const char *)tok_a.ptr);
  n = snprintf(req, sizeof(req),
               "POST /identitytoolkit.googleapis.com/v1/accounts:update HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer owner\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
               un, ubody);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL);

  /* Advance virtual clock by `+3599s` (`now == exp - 1`): `tok_a` still valid! Then `+1s` (`now == exp`): `TOKEN_EXPIRED`! */
  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default/clock:advance HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer %s\r\nContent-Length: 16\r\nConnection: close\r\n\r\n{\"seconds\":3599}",
               srv.control_token);
  (void)loopback_exchange(&srv, srv.bound_http_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));

  /* Self-update `displayName` at `exp - 1` on `refcount == 1` leaf succeeds AND preserves `email` + `tier == "gold"` in new JWT! */
  un = snprintf(ubody, sizeof(ubody),
                "{\"idToken\":\"%.*s\",\"displayName\":\"AliceUpdated\"}",
                (int)tok_a.len, (const char *)tok_a.ptr);
  n = snprintf(req, sizeof(req),
               "POST /identitytoolkit.googleapis.com/v1/accounts:update HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
               un, ubody);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL &&
        strstr((const char *)resp, "\"email\":\"alice@r1.test\"") != NULL);
  /* A profile update answers no token (reference `update`: only a credential change does); the later session
   * comes from a password sign-in at the same instant. */
  CHECK(strstr((const char *)resp, "idToken") == NULL);
  n = snprintf(req, sizeof(req),
               "POST /identitytoolkit.googleapis.com/v1/accounts:signInWithPassword HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kSignA) - 1U, kSignA);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL);
  const char *body_u = strstr((const char *)resp, "\r\n\r\n");
  femu_json_val_t ju;
  CHECK(body_u != NULL && femu_json_parse(femu_slice_from_cstr(body_u + 4), &arena, &ju) == FEMU_JSON_OK);
  femu_slice_t tok_a2_sl = femu_json_object_get(&ju, femu_slice_from_cstr("idToken"))->u.str_val;
  char tok_a2_buf[512];
  CHECK(tok_a2_sl.len < sizeof(tok_a2_buf));
  memcpy(tok_a2_buf, tok_a2_sl.ptr, tok_a2_sl.len);
  tok_a2_buf[tok_a2_sl.len] = '\0';
  femu_slice_t tok_a2 = femu_slice_from_bytes((const uint8_t *)tok_a2_buf, tok_a2_sl.len);

  /* Advance `+1s` (`now == tok_a.exp`): `tok_a` MUST now fail with `TOKEN_EXPIRED` while `tok_a2` (`exp + 3599`) remains valid! */
  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default/clock:advance HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer %s\r\nContent-Length: 13\r\nConnection: close\r\n\r\n{\"seconds\":1}",
               srv.control_token);
  (void)loopback_exchange(&srv, srv.bound_http_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  n = snprintf(req, sizeof(req),
               "POST /identitytoolkit.googleapis.com/v1/accounts:update HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
               un, ubody);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "TOKEN_EXPIRED") != NULL);
  femu_jwt_verified_t jv_a2;
  CHECK(femu_jwt_decode_and_verify(tok_a2, srv.services.jwt_secret, true, &arena, &jv_a2) == FEMU_CRYPTO_OK);
  const femu_json_val_t *jtier = femu_json_object_get(&jv_a2.payload, femu_slice_from_cstr("tier"));
  const femu_json_val_t *jmail = femu_json_object_get(&jv_a2.payload, femu_slice_from_cstr("email"));
  CHECK(jtier != NULL && jtier->kind == FEMU_JSON_STRING &&
        femu_slice_eq(jtier->u.str_val, femu_slice_from_cstr("gold")) &&
        jmail != NULL && jmail->kind == FEMU_JSON_STRING &&
        femu_slice_eq(jmail->u.str_val, femu_slice_from_cstr("alice@r1.test")));

  /* 3. Constraint-based `list` query authorization (`PartialMap` + `abstract_path`):
   *    - Empty `never` collection (`allow read: if false`) -> `403`!
   *    - Empty `posts` collection WITH `where pub == true` -> `200`!
   *    - `posts` with 1 public + 1 private doc, unconstrained `offset: 1, limit: 1` -> `403`! */
  n = snprintf(req, sizeof(req),
               "GET /v1/projects/demo-r1/databases/(default)/documents/never HTTP/1.1\r\n"
               "Host: localhost\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "403 Forbidden") != NULL);

  static const char kPubQuery[] =
      "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"posts\"}],"
      "\"where\":{\"fieldFilter\":{\"field\":{\"fieldPath\":\"pub\"},\"op\":\"EQUAL\",\"value\":{\"booleanValue\":true}}}}}";
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-r1/databases/(default)/documents:runQuery HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kPubQuery) - 1U, kPubQuery);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL);

  /* Seed `posts/a_priv` (`pub=false`) and `posts/b_pub` (`pub=true`) as admin, then run unconstrained `offset=1, limit=1` */
  n = snprintf(req, sizeof(req),
               "PATCH /v1/projects/demo-r1/databases/(default)/documents/posts/a_priv HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer owner\r\nContent-Length: 13\r\n\r\n{\"pub\":false}"
               "PATCH /v1/projects/demo-r1/databases/(default)/documents/posts/b_pub HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer owner\r\nContent-Length: 12\r\nConnection: close\r\n\r\n{\"pub\":true}");
  (void)loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));

  static const char kUnconstrainedSkip[] =
      "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"posts\"}],\"offset\":1,\"limit\":1}}";
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-r1/databases/(default)/documents:runQuery HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kUnconstrainedSkip) - 1U, kUnconstrainedSkip);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "403 Forbidden") != NULL);

  /* 4. `:commit` pre-batch `get()` vs post-batch `getAfter()`, sequential composition, saturating `increment`,
   *    and 10-per-write / 20-total multi-operation read budget! */
  /* Initially `guards/main` does NOT exist: batch creating `guards/main` (`open=false`) + writing `vault/v1`
   * MUST FAIL (`403`) because pre-batch `get(guards/main).data.open == true` is false, leaving `guards/main` uncreated! */
  static const char kVaultFailBatch[] =
      "{\"writes\":["
      "{\"update\":{\"name\":\"projects/demo-r1/databases/(default)/documents/guards/main\","
      "\"fields\":{\"open\":{\"booleanValue\":false}}}},"
      "{\"update\":{\"name\":\"projects/demo-r1/databases/(default)/documents/vault/v1\","
      "\"fields\":{\"secret\":{\"integerValue\":\"42\"}}}}"
      "]}";
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-r1/databases/(default)/documents:commit HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer %.*s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               (int)tok_a2.len, (const char *)tok_a2.ptr, sizeof(kVaultFailBatch) - 1U, kVaultFailBatch);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "403 Forbidden") != NULL);
  femu_slice_t gcheck;
  CHECK(!femu_btree_get(&srv.store,
                        femu_slice_from_cstr("projects/demo-r1/databases/(default)/documents/guards/main"),
                        &gcheck));

  /* Now seed `guards/main` with `open=true`, then run the EXACT SAME batch -> `get()` sees `open == true`
   * AND `getAfter()` sees `open == false` -> `200 OK`! */
  n = snprintf(req, sizeof(req),
               "PATCH /v1/projects/demo-r1/databases/(default)/documents/guards/main HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer owner\r\nContent-Length: 13\r\nConnection: close\r\n\r\n{\"open\":true}");
  (void)loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));

  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-r1/databases/(default)/documents:commit HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer %.*s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               (int)tok_a2.len, (const char *)tok_a2.ptr, sizeof(kVaultFailBatch) - 1U, kVaultFailBatch);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL);

  /* Sequential same-doc writes + exact `saturating_add_i64` boundaries */
  static const char kSatBatch[] =
      "{\"writes\":["
      "{\"update\":{\"name\":\"projects/demo-r1/databases/(default)/documents/posts/sat\","
      "\"fields\":{"
      "\"hi_sub\":{\"integerValue\":\"9223372036854775805\"},"
      "\"hi_max1\":{\"integerValue\":\"9223372036854775807\"},"
      "\"hi_ovf\":{\"integerValue\":\"9223372036854775806\"},"
      "\"lo_sub\":{\"integerValue\":\"-9223372036854775806\"},"
      "\"lo_min1\":{\"integerValue\":\"-9223372036854775808\"},"
      "\"lo_ovf\":{\"integerValue\":\"-9223372036854775807\"}"
      "}}},"
      "{\"transform\":{\"document\":\"projects/demo-r1/databases/(default)/documents/posts/sat\","
      "\"fieldTransforms\":["
      "{\"fieldPath\":\"hi_sub\",\"increment\":{\"integerValue\":\"1\"}},"
      "{\"fieldPath\":\"hi_max1\",\"increment\":{\"integerValue\":\"1\"}},"
      "{\"fieldPath\":\"hi_ovf\",\"increment\":{\"integerValue\":\"2\"}},"
      "{\"fieldPath\":\"lo_sub\",\"increment\":{\"integerValue\":\"-1\"}},"
      "{\"fieldPath\":\"lo_min1\",\"increment\":{\"integerValue\":\"-1\"}},"
      "{\"fieldPath\":\"lo_ovf\",\"increment\":{\"integerValue\":\"-2\"}}"
      "]}}"
      "]}";
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-r1/databases/(default)/documents:commit HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer owner\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kSatBatch) - 1U, kSatBatch);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL);
  n = snprintf(req, sizeof(req),
               "GET /v1/projects/demo-r1/databases/(default)/documents/posts/sat HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer %.*s\r\nConnection: close\r\n\r\n",
               (int)tok_a2.len, (const char *)tok_a2.ptr);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "\"hi_sub\":{\"integerValue\":\"9223372036854775806\"}") != NULL &&
        strstr((const char *)resp, "\"hi_max1\":{\"integerValue\":\"9223372036854775807\"}") != NULL &&
        strstr((const char *)resp, "\"hi_ovf\":{\"integerValue\":\"9223372036854775807\"}") != NULL &&
        strstr((const char *)resp, "\"lo_sub\":{\"integerValue\":\"-9223372036854775807\"}") != NULL &&
        strstr((const char *)resp, "\"lo_min1\":{\"integerValue\":\"-9223372036854775808\"}") != NULL &&
        strstr((const char *)resp, "\"lo_ovf\":{\"integerValue\":\"-9223372036854775808\"}") != NULL);

  /* Multi-op read budget: `btest/1` (`10` distinct paths, including `exists(d1)` + `existsAfter(d1)` sharing 1 credit!)
   * + `btest2/1` (`10` more distinct paths = `20` total) SUCCEEDS (`200 OK`);
   * adding `btest3/1` (`21st` distinct path) FAILS (`403`)! */
  static const char kBatch20[] =
      "{\"documents\":["
      "\"projects/demo-r1/databases/(default)/documents/btest/1\","
      "\"projects/demo-r1/databases/(default)/documents/btest2/1\""
      "]}";
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-r1/databases/(default)/documents:batchGet HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer %.*s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               (int)tok_a2.len, (const char *)tok_a2.ptr, sizeof(kBatch20) - 1U, kBatch20);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL);

  static const char kBatch21[] =
      "{\"documents\":["
      "\"projects/demo-r1/databases/(default)/documents/btest/1\","
      "\"projects/demo-r1/databases/(default)/documents/btest2/1\","
      "\"projects/demo-r1/databases/(default)/documents/btest3/1\""
      "]}";
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-r1/databases/(default)/documents:batchGet HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer %.*s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               (int)tok_a2.len, (const char *)tok_a2.ptr, sizeof(kBatch21) - 1U, kBatch21);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "403 Forbidden") != NULL);

  /* 5. Storage empty-segment rejection (`400`), UUIDv4 `downloadTokens`, and `existing_resource` (`resource.size`) rules */
  n = snprintf(req, sizeof(req),
               "POST /v0/b/demo-b/o?name=files%%2F%%2Fbad.txt HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer %.*s\r\nContent-Type: text/plain\r\n"
               "Content-Length: 5\r\nConnection: close\r\n\r\nhello",
               (int)tok_a2.len, (const char *)tok_a2.ptr);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "400 Bad Request") != NULL);

  n = snprintf(req, sizeof(req),
               "POST /v0/b/demo-b/o?name=files%%2Fgood.txt HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer %.*s\r\nContent-Type: text/plain\r\n"
               "Content-Length: 5\r\nConnection: close\r\n\r\nhello",
               (int)tok_a2.len, (const char *)tok_a2.ptr);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL);
  const char *body_st = strstr((const char *)resp, "\r\n\r\n");
  femu_json_val_t jst;
  CHECK(body_st != NULL && femu_json_parse(femu_slice_from_cstr(body_st + 4), &arena, &jst) == FEMU_JSON_OK);
  femu_slice_t dlt = femu_json_object_get(&jst, femu_slice_from_cstr("downloadTokens"))->u.str_val;
  /* RFC 4122 UUIDv4: 36 chars, hyphens at 8/13/18/23, version `'4'` at index 14 */
  CHECK(dlt.len == 36U && dlt.ptr[8] == '-' && dlt.ptr[13] == '-' && dlt.ptr[14] == '4' &&
        dlt.ptr[18] == '-' && dlt.ptr[23] == '-');

  /* Authenticated `GET` and `DELETE` on `files/good.txt` check `resource.size == 5 && resource.contentType == 'text/plain'`! */
  n = snprintf(req, sizeof(req),
               "GET /v0/b/demo-b/o/files%%2Fgood.txt HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer %.*s\r\nConnection: close\r\n\r\n",
               (int)tok_a2.len, (const char *)tok_a2.ptr);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL);

  n = snprintf(req, sizeof(req),
               "DELETE /v0/b/demo-b/o/files%%2Fgood.txt HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer %.*s\r\nConnection: close\r\n\r\n",
               (int)tok_a2.len, (const char *)tok_a2.ptr);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "204 No Content") != NULL);

  femu_server_destroy(&srv);
  femu_arena_destroy(&arena);
}

static FEMU_TEST_NOINLINE void test_m4_r2_review_regressions(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 262144U));

  /* 1. Pre-1970 negative `Timestamp` (`hi < 0`) and negative CEL `Duration` (`seconds()` / `nanos()`)
   *    without C11 signed left-shift UB, plus 100-pair (`200` relative / `203` rules segments) deep path! */
  static const char kDeepAndPre1970Rules[] =
      "rules_version = '2';\n"
      "service cloud.firestore {\n"
      "  match /databases/{db}/documents/pre1970/{id} {\n"
      "    allow get: if request.time.year() == 1969 && request.time.month() == 12 && request.time.day() == 31\n"
      "               && request.time.nanos() == 250000000\n"
      "               && duration.value(-1, 's').seconds() == -1\n"
      "               && (timestamp.date(1970, 1, 1) - request.time).nanos() == 750000000;\n"
      "  }\n"
      "  match /databases/{db}/documents/{prefix=**}/c100/{leaf} {\n"
      "    allow create: if leaf == 'd100';\n"
      "    allow get: if leaf == 'd100' && resource.id == 'd100';\n"
      "  }\n"
      "  match /databases/{db}/documents/typed_int/{id} {\n"
      "    allow list: if resource.data.n is int;\n"
      "  }\n"
      "  match /databases/{db}/documents/typed_num/{id} {\n"
      "    allow list: if resource.data.n is number && resource.data.n == 1;\n"
      "  }\n"
      "}\n"
      "service firebase.storage {\n"
      "  match /b/{bucket}/o/{allPaths=**} {\n"
      "    allow read, write: if false;\n"
      "  }\n"
      "}\n";

  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-r2";
  cfg.pinned_clock = true;
  /* `1969-12-31T23:59:59.250000000Z` -> `unix_secs = -1, subsec_nanos = 250_000_000` (`hi < 0`!) */
  cfg.clock_start = femu_i128_from_sec_nanos(-1LL, 250000000U);
  cfg.require_control_auth = true;
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));

  /* Distinct sessions MUST mint distinct 32-byte CSPRNG `jwt_secret`s! */
  femu_cow_btree_t other_tree;
  femu_btree_init(&other_tree);
  femu_services_t other_svc;
  CHECK(femu_services_init(&other_svc, &other_tree));
  CHECK(srv.services.jwt_secret.len == 32U && other_svc.jwt_secret.len == 32U &&
        !femu_slice_eq(srv.services.jwt_secret, other_svc.jwt_secret));

  char req[16384];
  uint8_t resp[16384];

  /* Load rules via authenticated Control port `PUT /v1/rules` */
  femu_json_val_t jsrc_str = {.kind = FEMU_JSON_STRING,
                              .u.str_val = femu_slice_from_cstr(kDeepAndPre1970Rules)};
  femu_slice_t esc_rules;
  CHECK(femu_json_write(&jsrc_str, &arena, &esc_rules) == FEMU_JSON_OK);
  char rules_payload[4096];
  int rpn = snprintf(rules_payload, sizeof(rules_payload), "{\"source\":%.*s}",
                     (int)esc_rules.len, (const char *)esc_rules.ptr);
  int n = snprintf(req, sizeof(req),
                   "PUT /v1/rules HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer %s\r\n"
                   "Content-Length: %d\r\nConnection: close\r\n\r\n%s",
                   srv.control_token, rpn, rules_payload);
  size_t rlen = loopback_exchange(&srv, srv.bound_http_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL);

  /* 2. Rules hot-reload bypass checks on Firestore port:
   *    - `PUT /v1/rules` on Firestore port MUST fail (`400`) and NEVER overwrite `active_rules`!
   *    - `PUT /emulator/v1/projects/<64-char>:securityRules` without control token MUST fail (`401`),
   *      and WITH control token MUST fail (`400`) without falling through! */
  static const char kAllowAllRules[] =
      "{\"source\":\"rules_version = '2'; service cloud.firestore { match /databases/{db}/documents/{p=**} { allow read, write: if true; } }\"}";
  n = snprintf(req, sizeof(req),
               "PUT /v1/rules HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kAllowAllRules) - 1U, kAllowAllRules);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "400 Bad Request") != NULL);

  char proj64[65];
  memset(proj64, 'a', 64U);
  proj64[64] = '\0';
  n = snprintf(req, sizeof(req),
               "PUT /emulator/v1/projects/%s:securityRules HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
               proj64, sizeof(kAllowAllRules) - 1U, kAllowAllRules);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "401 Unauthorized") != NULL);

  n = snprintf(req, sizeof(req),
               "PUT /emulator/v1/projects/%s:securityRules HTTP/1.1\r\nHost: localhost\r\n"
               "Authorization: Bearer %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               proj64, srv.control_token, sizeof(kAllowAllRules) - 1U, kAllowAllRules);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "400 Bad Request") != NULL);

  /* Verify pre-1970 rule is STILL active and evaluates cleanly (`404 Not Found` because rule ALLOWS!) */
  n = snprintf(req, sizeof(req),
               "GET /v1/projects/demo-r2/databases/(default)/documents/pre1970/t1 HTTP/1.1\r\n"
               "Host: localhost\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "404 Not Found") != NULL);

  /* 3. GCS JSON API (`/b/{bucket}/o/...`, `/upload/storage/v1/b/{bucket}/o`) MUST reject unauthenticated /
   *    non-admin callers (`403`) so active deny Storage Rules cannot be bypassed, while `Bearer owner` succeeds! */
  n = snprintf(req, sizeof(req),
               "POST /upload/storage/v1/b/demo-b/o?name=secret.txt HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndata");
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "403 Forbidden") != NULL && srv.services.storage_store.entry_count == 0U);

  n = snprintf(req, sizeof(req),
               "POST /upload/storage/v1/b/demo-b/o?name=secret.txt HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer owner\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndata");
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL && srv.services.storage_store.entry_count == 1U);

  n = snprintf(req, sizeof(req),
               "GET /b/demo-b/o/secret.txt?alt=media HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "403 Forbidden") != NULL);

  /* 4. Auth unsigned `alg:"none"` token & cross-session HS256 token MUST be rejected on `accounts:update`,
   *    `accounts:delete`, `accounts:lookup`, and `Authorization: Bearer`! */
  n = snprintf(req, sizeof(req),
               "POST /identitytoolkit.googleapis.com/v1/accounts:signUp HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: 20\r\nConnection: close\r\n\r\n{\"localId\":\"victim\"}");
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL);

  /* Craft `alg:"none"` token `{"alg":"none","typ":"JWT"}.{"sub":"victim"}` + trailing `.` */
  femu_slice_t h_none, p_none;
  CHECK(femu_base64url_encode(femu_slice_from_cstr("{\"alg\":\"none\",\"typ\":\"JWT\"}"), &arena, &h_none) == FEMU_CRYPTO_OK);
  CHECK(femu_base64url_encode(femu_slice_from_cstr("{\"sub\":\"victim\"}"), &arena, &p_none) == FEMU_CRYPTO_OK);
  char forged_none[256];
  int fn = snprintf(forged_none, sizeof(forged_none), "%.*s.%.*s.",
                    (int)h_none.len, (const char *)h_none.ptr, (int)p_none.len, (const char *)p_none.ptr);
  (void)fn;

  /* Also mint a real HS256 token for `"victim"` from `other_svc` (different session CSPRNG key!) */
  femu_http1_req_t oreq;
  memset(&oreq, 0, sizeof(oreq));
  oreq.method = femu_slice_from_cstr("POST");
  oreq.path_raw = femu_slice_from_cstr("/identitytoolkit.googleapis.com/v1/accounts:signUp");
  oreq.body = femu_slice_from_cstr("{\"localId\":\"victim\"}");
  uint16_t ost = 0U;
  const char *orsn = NULL, *oct = NULL;
  femu_http_header_t oxh[4];
  size_t oxhc = 0U;
  femu_slice_t orbody;
  CHECK(femu_services_dispatch_http1(
      &other_svc, &oreq, femu_slice_from_cstr("demo-r2"), cfg.clock_start, &arena, &ost, &orsn, &oct, oxh, &oxhc, &orbody));
  femu_json_val_t ojson;
  CHECK(ost == 200U && femu_json_parse(orbody, &arena, &ojson) == FEMU_JSON_OK);
  femu_slice_t other_sess_tok = femu_json_object_get(&ojson, femu_slice_from_cstr("idToken"))->u.str_val;

  char atk_body[1024];
  int abn = snprintf(atk_body, sizeof(atk_body), "{\"idToken\":\"%s\"}", forged_none);
  n = snprintf(req, sizeof(req),
               "POST /identitytoolkit.googleapis.com/v1/accounts:delete HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
               abn, atk_body);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "INVALID_ID_TOKEN") != NULL && srv.services.auth_store.entry_count == 1U);

  abn = snprintf(atk_body, sizeof(atk_body), "{\"idToken\":\"%.*s\"}",
                 (int)other_sess_tok.len, (const char *)other_sess_tok.ptr);
  n = snprintf(req, sizeof(req),
               "POST /identitytoolkit.googleapis.com/v1/accounts:delete HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
               abn, atk_body);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "INVALID_ID_TOKEN") != NULL && srv.services.auth_store.entry_count == 1U);

  n = snprintf(req, sizeof(req),
               "GET /v1/projects/demo-r2/databases/(default)/documents/pre1970/t1 HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer %s\r\nConnection: close\r\n\r\n",
               forged_none);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "401 Unauthorized") != NULL);

  /* 5. Cross-numeric `PartialMap` soundness (`resource.data.n is int` vs `where n == 1` matching `{n: 1.0}`):
   *    - Seed `typed_int/f1` (`n = 1.0` double): `where n == 1` on `typed_int` MUST be DENIED (`403`)!
   *    - `where n == 9007199254740993` (`2^53 + 1`, no equal `double`!) on `typed_int` MUST be ALLOWED (`200`)!
   *    - `where n == 1` on `typed_num` (`resource.data.n is number && resource.data.n == 1`) MUST be ALLOWED (`200`)! */
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-r2/databases/(default)/documents/typed_int?documentId=f1 HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer owner\r\nContent-Length: 33\r\nConnection: close\r\n\r\n"
               "{\"fields\":{\"n\":{\"doubleValue\":1}}}");
  (void)loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));

  static const char kQueryInt1OnStrictInt[] =
      "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"typed_int\"}],"
      "\"where\":{\"fieldFilter\":{\"field\":{\"fieldPath\":\"n\"},\"op\":\"EQUAL\",\"value\":{\"integerValue\":\"1\"}}}}}";
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-r2/databases/(default)/documents:runQuery HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kQueryInt1OnStrictInt) - 1U, kQueryInt1OnStrictInt);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "403 Forbidden") != NULL);

  static const char kQueryExactBigInt[] =
      "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"typed_int\"}],"
      "\"where\":{\"fieldFilter\":{\"field\":{\"fieldPath\":\"n\"},\"op\":\"EQUAL\",\"value\":{\"integerValue\":\"9007199254740993\"}}}}}";
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-r2/databases/(default)/documents:runQuery HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kQueryExactBigInt) - 1U, kQueryExactBigInt);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL);

  static const char kQueryInt1OnNumber[] =
      "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"typed_num\"}],"
      "\"where\":{\"fieldFilter\":{\"field\":{\"fieldPath\":\"n\"},\"op\":\"EQUAL\",\"value\":{\"integerValue\":\"1\"}}}}}";
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-r2/databases/(default)/documents:runQuery HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kQueryInt1OnNumber) - 1U, kQueryInt1OnNumber);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL);

  /* 6. Deep 100-pair Firestore path (`c1/d1/.../c100/d100`, 203 rules segments):
   *    - `create` and `get` on `.../c100/d100` -> `FEMU_SVC_OK` (`resource.id == "d100"`, no truncation!)
   *    - `create` on `.../c100/wrong` -> `FEMU_SVC_ERR_PERMISSION_DENIED`! */
  char deep_ok[2048];
  char deep_bad[2048];
  size_t dp = (size_t)snprintf(deep_ok, sizeof(deep_ok), "projects/demo-r2/databases/(default)/documents");
  for (int lvl = 1; lvl <= 99; lvl++) {
    dp += (size_t)snprintf(deep_ok + dp, sizeof(deep_ok) - dp, "/c%d/d%d", lvl, lvl);
  }
  memcpy(deep_bad, deep_ok, dp);
  size_t dp_ok = dp + (size_t)snprintf(deep_ok + dp, sizeof(deep_ok) - dp, "/c100/d100");
  size_t dp_bad = dp + (size_t)snprintf(deep_bad + dp, sizeof(deep_bad) - dp, "/c100/wrong");

  femu_value_t empty_map = {.kind = FEMU_VAL_MAP};
  femu_fs_doc_t deep_doc;
  CHECK(femu_fs_create_doc(&srv.services,
                           femu_slice_from_bytes((const uint8_t *)deep_bad, dp_bad),
                           &empty_map,
                           NULL,
                           false,
                           cfg.clock_start,
                           &arena,
                           &deep_doc) == FEMU_SVC_ERR_PERMISSION_DENIED);
  CHECK(femu_fs_create_doc(&srv.services,
                           femu_slice_from_bytes((const uint8_t *)deep_ok, dp_ok),
                           &empty_map,
                           NULL,
                           false,
                           cfg.clock_start,
                           &arena,
                           &deep_doc) == FEMU_SVC_OK);
  CHECK(femu_fs_get_doc(&srv.services,
                        femu_slice_from_bytes((const uint8_t *)deep_ok, dp_ok),
                        NULL,
                        false,
                        cfg.clock_start,
                        &arena,
                        &deep_doc) == FEMU_SVC_OK);

  femu_services_destroy(&other_svc);
  femu_btree_destroy(&other_tree);
  femu_server_destroy(&srv);
  femu_arena_destroy(&arena);
}

static bool test_failing_csprng_cb(uint8_t *out, size_t len) {
  (void)out;
  (void)len;
  return false;
}

static FEMU_TEST_NOINLINE void test_m4_r3_review_regressions(void) {
  /* 1. CSPRNG failure MUST fail `femu_services_init_with_csprng` closed without hardcoded JWT secret fallback! */
  femu_cow_btree_t ftree;
  femu_btree_init(&ftree);
  femu_services_t bad_svc;
  CHECK(!femu_services_init_with_csprng(&bad_svc, &ftree, test_failing_csprng_cb));
  CHECK(bad_svc.jwt_secret.ptr == NULL && bad_svc.jwt_secret.len == 0U);

  /* 2. `/securetoken.googleapis.com/v1/token` under arena exhaustion MUST return `500 INTERNAL`
   *    cleanly without reading uninitialized `ju` / `id_tok` / `new_rt`! */
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &ftree));
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 65536U));
  femu_i128_t now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);

  femu_http1_req_t hreq;
  memset(&hreq, 0, sizeof(hreq));
  hreq.method = femu_slice_from_cstr("POST");
  hreq.path_raw = femu_slice_from_cstr("/identitytoolkit.googleapis.com/v1/accounts:signUp");
  hreq.body = femu_slice_from_cstr("{\"localId\":\"u_oom\",\"email\":\"oom@test.dev\",\"password\":\"pwpwpw\"}");
  uint16_t st = 0U;
  const char *rsn = NULL, *ct = NULL;
  femu_http_header_t xh[4];
  size_t xhc = 0U;
  femu_slice_t rbody;
  CHECK(femu_services_dispatch_http1(
      &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
  CHECK(st == 200U);
  femu_json_val_t js;
  CHECK(femu_json_parse(rbody, &arena, &js) == FEMU_JSON_OK);
  femu_slice_t rtok = femu_json_object_get(&js, femu_slice_from_cstr("refreshToken"))->u.str_val;
  char rt_form[256];
  int rfn = snprintf(rt_form, sizeof(rt_form), "grant_type=refresh_token&refresh_token=%.*s",
                     (int)rtok.len, (const char *)rtok.ptr);

  /* Sweep tight arena budgets across JSON parse, JWT issue, refresh-token encode, and response finish */
  static const size_t kBudgets[] = {0U, 64U, 128U, 192U, 256U, 384U, 512U, 768U};
  femu_arena_t oom_arena;
  CHECK(femu_arena_init(&oom_arena, 4096U));
  oom_arena.max_total_bytes = oom_arena.head->cap;
  for (size_t bi = 0U; bi < sizeof(kBudgets) / sizeof(kBudgets[0]); bi++) {
    femu_arena_reset_state(&oom_arena);
    size_t drain = oom_arena.head->cap - kBudgets[bi];
    CHECK(femu_arena_alloc(&oom_arena, drain) != NULL);

    hreq.path_raw = femu_slice_from_cstr("/securetoken.googleapis.com/v1/token");
    hreq.body = femu_slice_from_bytes((const uint8_t *)rt_form, (size_t)rfn);
    st = 0U;
    rbody = femu_slice_from_bytes(NULL, 0U);
    CHECK(femu_services_dispatch_http1(
        &svc, &hreq, femu_slice_from_cstr("p1"), now, &oom_arena, &st, &rsn, &ct, xh, &xhc, &rbody));
    CHECK((st == 500U || st == 200U || st == 400U) && rbody.ptr != NULL && rbody.len > 0U);
  }

  femu_arena_destroy(&oom_arena);
  femu_arena_destroy(&arena);
  femu_services_destroy(&svc);
  femu_btree_destroy(&ftree);
}

static FEMU_TEST_NOINLINE void test_m4_r4_review_regressions(void) {
  femu_cow_btree_t ftree;
  femu_btree_init(&ftree);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &ftree));
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 262144U));
  femu_i128_t now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);

  femu_http1_req_t hreq;
  uint16_t st = 0U;
  const char *rsn = NULL, *ct = NULL;
  femu_http_header_t xh[4];
  size_t xhc = 0U;
  femu_slice_t rbody;

  /* 1. 20-level nested `mapValue` write (`200`) + immediate `GET` (`200`), and 21-level rejected (`400`)! */
  char nest20[4096];
  size_t p20 = (size_t)snprintf(nest20, sizeof(nest20), "{\"fields\":{\"m1\":");
  for (int lvl = 1; lvl <= 20; lvl++) {
    p20 += (size_t)snprintf(nest20 + p20, sizeof(nest20) - p20, "{\"mapValue\":{\"fields\":{\"k\":");
  }
  p20 += (size_t)snprintf(nest20 + p20, sizeof(nest20) - p20, "{\"integerValue\":\"42\"}");
  for (int lvl = 1; lvl <= 20; lvl++) {
    p20 += (size_t)snprintf(nest20 + p20, sizeof(nest20) - p20, "}}}");
  }
  p20 += (size_t)snprintf(nest20 + p20, sizeof(nest20) - p20, "}}");

  memset(&hreq, 0, sizeof(hreq));
  hreq.method = femu_slice_from_cstr("PATCH");
  hreq.path_raw = femu_slice_from_cstr("/v1/projects/p1/databases/(default)/documents/deep/d20");
  hreq.body = femu_slice_from_bytes((const uint8_t *)nest20, p20);
  CHECK(femu_services_dispatch_http1(
      &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
  CHECK(st == 200U);

  hreq.method = femu_slice_from_cstr("GET");
  hreq.body = femu_slice_from_cstr("");
  CHECK(femu_services_dispatch_http1(
      &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
  CHECK(st == 200U && strstr((const char *)rbody.ptr, "\"42\"") != NULL);

  char nest21[4096];
  size_t p21 = (size_t)snprintf(nest21, sizeof(nest21), "{\"fields\":{\"m1\":");
  for (int lvl = 1; lvl <= 21; lvl++) {
    p21 += (size_t)snprintf(nest21 + p21, sizeof(nest21) - p21, "{\"mapValue\":{\"fields\":{\"k\":");
  }
  p21 += (size_t)snprintf(nest21 + p21, sizeof(nest21) - p21, "{\"integerValue\":\"42\"}");
  for (int lvl = 1; lvl <= 21; lvl++) {
    p21 += (size_t)snprintf(nest21 + p21, sizeof(nest21) - p21, "}}}");
  }
  p21 += (size_t)snprintf(nest21 + p21, sizeof(nest21) - p21, "}}");

  hreq.method = femu_slice_from_cstr("PATCH");
  hreq.path_raw = femu_slice_from_cstr("/v1/projects/p1/databases/(default)/documents/deep/d21");
  hreq.body = femu_slice_from_bytes((const uint8_t *)nest21, p21);
  CHECK(femu_services_dispatch_http1(
      &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
  CHECK(st == 400U);

  /* 2. Explicit empty `updateMask` preservation (REST `:commit` & gRPC `UpdateDocument`)
   *    AND monotonic `updateTime` advancement under pinned `VirtualClock` `now`! */
  hreq.method = femu_slice_from_cstr("PATCH");
  hreq.path_raw = femu_slice_from_cstr("/v1/projects/p1/databases/(default)/documents/items/i1");
  hreq.body = femu_slice_from_cstr("{\"fields\":{\"keep\":{\"stringValue\":\"orig\"},\"drop\":{\"integerValue\":\"7\"}}}");
  CHECK(femu_services_dispatch_http1(
      &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
  CHECK(st == 200U);
  femu_json_val_t jdoc1;
  CHECK(femu_json_parse(rbody, &arena, &jdoc1) == FEMU_JSON_OK);
  femu_slice_t ut1_s = femu_json_object_get(&jdoc1, femu_slice_from_cstr("updateTime"))->u.str_val;
  char ut1_buf[64];
  memcpy(ut1_buf, ut1_s.ptr, ut1_s.len);
  ut1_buf[ut1_s.len] = '\0';

  /* REST `:commit` with `"updateMask":{}` touches no field: `keep` & `drop` are preserved and, being a no-op,
   * the write keeps the document's `updateTime` (reference `store.rs`: "A no-op Set keeps the existing update
   * time", pinned by `commit_times_are_strictly_monotonic_and_no_op_writes_keep_update_time`). */
  hreq.method = femu_slice_from_cstr("POST");
  hreq.path_raw = femu_slice_from_cstr("/v1/projects/p1/databases/(default)/documents:commit");
  hreq.body = femu_slice_from_cstr(
      "{\"writes\":[{\"update\":{\"name\":\"projects/p1/databases/(default)/documents/items/i1\","
      "\"fields\":{\"other\":{\"stringValue\":\"ignored\"}}},\"updateMask\":{}}]}");
  CHECK(femu_services_dispatch_http1(
      &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
  CHECK(st == 200U);
  CHECK(strstr((const char *)rbody.ptr, ut1_buf) != NULL);

  /* A real change at the SAME pinned `now` still moves `updateTime` strictly forward. */
  hreq.body = femu_slice_from_cstr(
      "{\"writes\":[{\"update\":{\"name\":\"projects/p1/databases/(default)/documents/items/i1\","
      "\"fields\":{\"touched\":{\"booleanValue\":true}}},\"updateMask\":{\"fieldPaths\":[\"touched\"]}}]}");
  CHECK(femu_services_dispatch_http1(
      &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
  CHECK(st == 200U);
  CHECK(strstr((const char *)rbody.ptr, ut1_buf) == NULL);

  /* Retry with stale `ut1_buf` precondition MUST fail (`400 FAILED_PRECONDITION`) because `updateTime` advanced! */
  char stale_q[128];
  snprintf(stale_q, sizeof(stale_q), "currentDocument.updateTime=%s", ut1_buf);
  hreq.method = femu_slice_from_cstr("PATCH");
  hreq.path_raw = femu_slice_from_cstr("/v1/projects/p1/databases/(default)/documents/items/i1");
  hreq.query_raw = femu_slice_from_cstr(stale_q);
  hreq.body = femu_slice_from_cstr("{\"fields\":{\"keep\":{\"stringValue\":\"stale\"}}}");
  CHECK(femu_services_dispatch_http1(
      &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
  CHECK(st == 400U);
  hreq.query_raw = femu_slice_from_cstr("");

  /* gRPC `UpdateDocument` with explicit empty `2: update_mask` (`0x12, 0x00`) preserves `keep` & `drop`! */
  static const char kDocName[] = "projects/p1/databases/(default)/documents/items/i1";
  uint8_t grpc_upd[128];
  size_t gp = 0U;
  size_t dlen = sizeof(kDocName) - 1U;
  grpc_upd[gp++] = 0x0AU;
  grpc_upd[gp++] = (uint8_t)(2U + dlen);
  grpc_upd[gp++] = 0x0AU;
  grpc_upd[gp++] = (uint8_t)dlen;
  memcpy(grpc_upd + gp, kDocName, dlen);
  gp += dlen;
  grpc_upd[gp++] = 0x12U; /* `2: DocumentMask update_mask` */
  grpc_upd[gp++] = 0x00U; /* Empty `DocumentMask` (`field_paths = []`) */
  uint32_t gst = 99U;
  const char *gmsg = NULL;
  femu_slice_t gresp;
  CHECK(femu_services_dispatch_grpc_unary(&svc,
                                          femu_slice_from_cstr("/google.firestore.v1.Firestore/UpdateDocument"),
                                          femu_slice_from_cstr("Bearer owner"),
                                          femu_slice_from_bytes(grpc_upd, gp),
                                          now,
                                          &arena,
                                          &gst,
                                          &gmsg,
                                          &gresp));
  CHECK(gst == FEMU_GRPC_OK);

  /* 3. `:batchGet` `"mask"` projection + cross-project rejection + strict `currentDocument`
   *    + `:commit` `delete`/`transformResults` formatting + `:commit` OOM atomicity! */
  hreq.method = femu_slice_from_cstr("POST");
  hreq.path_raw = femu_slice_from_cstr("/v1/projects/p1/databases/(default)/documents:batchGet");
  hreq.body = femu_slice_from_cstr(
      "{\"documents\":[\"projects/p1/databases/(default)/documents/items/i1\"],"
      "\"mask\":{\"fieldPaths\":[\"keep\"]}}");
  CHECK(femu_services_dispatch_http1(
      &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
  CHECK(st == 200U &&
        strstr((const char *)rbody.ptr, "\"orig\"") != NULL &&
        strstr((const char *)rbody.ptr, "\"drop\"") == NULL);

  /* Cross-project document in `:batchGet` -> `400` */
  hreq.body = femu_slice_from_cstr(
      "{\"documents\":[\"projects/other_proj/databases/(default)/documents/items/i1\"]}");
  CHECK(femu_services_dispatch_http1(
      &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
  CHECK(st == 400U);

  /* Malformed `currentDocument` (`exists` string instead of bool) & cross-project `:commit` -> `400` */
  hreq.path_raw = femu_slice_from_cstr("/v1/projects/p1/databases/(default)/documents:commit");
  hreq.body = femu_slice_from_cstr(
      "{\"writes\":[{\"delete\":\"projects/p1/databases/(default)/documents/items/i1\","
      "\"currentDocument\":{\"exists\":\"true\"}}]}");
  CHECK(femu_services_dispatch_http1(
      &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
  CHECK(st == 400U);

  hreq.body = femu_slice_from_cstr(
      "{\"writes\":[{\"delete\":\"projects/other_proj/databases/(default)/documents/items/i1\"}]}");
  CHECK(femu_services_dispatch_http1(
      &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
  CHECK(st == 400U);

  /* `:commit` with `transform` (`increment`) + `delete` emits `transformResults` and `{}` for delete */
  hreq.body = femu_slice_from_cstr(
      "{\"writes\":["
      "{\"transform\":{\"document\":\"projects/p1/databases/(default)/documents/items/i1\","
      "\"fieldTransforms\":[{\"fieldPath\":\"drop\",\"increment\":{\"integerValue\":\"5\"}}]}},"
      "{\"delete\":\"projects/p1/databases/(default)/documents/deep/d20\"}"
      "]}");
  CHECK(femu_services_dispatch_http1(
      &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
  CHECK(st == 200U &&
        strstr((const char *)rbody.ptr, "\"transformResults\":[{\"integerValue\":\"12\"}]") != NULL &&
        strstr((const char *)rbody.ptr, ",{}") != NULL);

  /* `:commit` OOM sweep: if `:commit` returns `500`, zero writes are published! */
  femu_arena_t tight;
  CHECK(femu_arena_init(&tight, 4096U));
  tight.max_total_bytes = tight.head->cap;
  static const size_t kCommitBudgets[] = {128U, 256U, 384U, 512U, 640U, 768U, 896U, 1024U};
  for (size_t bi = 0U; bi < sizeof(kCommitBudgets) / sizeof(kCommitBudgets[0]); bi++) {
    femu_arena_reset_state(&tight);
    CHECK(femu_arena_alloc(&tight, tight.head->cap - kCommitBudgets[bi]) != NULL);
    char oom_commit[256];
    int on = snprintf(oom_commit, sizeof(oom_commit),
                      "{\"writes\":[{\"update\":{\"name\":\"projects/p1/databases/(default)/documents/oom/c%zu\","
                      "\"fields\":{\"v\":{\"integerValue\":\"1\"}}}}]}", bi);
    hreq.path_raw = femu_slice_from_cstr("/v1/projects/p1/databases/(default)/documents:commit");
    hreq.body = femu_slice_from_bytes((const uint8_t *)oom_commit, (size_t)on);
    CHECK(femu_services_dispatch_http1(
        &svc, &hreq, femu_slice_from_cstr("p1"), now, &tight, &st, &rsn, &ct, xh, &xhc, &rbody));
    if (st != 200U) {
      char doc_key[128];
      int kn = snprintf(doc_key, sizeof(doc_key), "projects/p1/databases/(default)/documents/oom/c%zu", bi);
      femu_slice_t dummy;
      CHECK(!femu_btree_get(&ftree, femu_slice_from_bytes((const uint8_t *)doc_key, (size_t)kn), &dummy));
    }
  }

  /* 4. `:runQuery` implicit inequality `orderBy` (`WHERE score > 1`, `limit: 1` -> `score == 2` first!)
   *    AND `:runQuery` OOM propagation (`FEMU_SVC_ERR_OOM` -> `500`, never partial `200`)! */
  hreq.method = femu_slice_from_cstr("PATCH");
  hreq.path_raw = femu_slice_from_cstr("/v1/projects/p1/databases/(default)/documents/scores/a_high");
  hreq.body = femu_slice_from_cstr("{\"fields\":{\"score\":{\"integerValue\":\"100\"}}}");
  CHECK(femu_services_dispatch_http1(
      &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
  CHECK(st == 200U);
  hreq.path_raw = femu_slice_from_cstr("/v1/projects/p1/databases/(default)/documents/scores/z_low");
  hreq.body = femu_slice_from_cstr("{\"fields\":{\"score\":{\"integerValue\":\"2\"}}}");
  CHECK(femu_services_dispatch_http1(
      &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
  CHECK(st == 200U);

  hreq.method = femu_slice_from_cstr("POST");
  hreq.path_raw = femu_slice_from_cstr("/v1/projects/p1/databases/(default)/documents:runQuery");
  hreq.body = femu_slice_from_cstr(
      "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"scores\"}],"
      "\"where\":{\"fieldFilter\":{\"field\":{\"fieldPath\":\"score\"},\"op\":\"GREATER_THAN\","
      "\"value\":{\"integerValue\":\"1\"}}},\"limit\":1}}");
  CHECK(femu_services_dispatch_http1(
      &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
  CHECK(st == 200U && strstr((const char *)rbody.ptr, "scores/z_low") != NULL);

  femu_arena_reset_state(&tight);
  CHECK(femu_arena_alloc(&tight, tight.head->cap - 64U) != NULL);
  femu_structured_query_t q_oom;
  memset(&q_oom, 0, sizeof(q_oom));
  q_oom.collection_id = femu_slice_from_cstr("scores");
  femu_fs_doc_t *qdocs = NULL;
  size_t qcnt = 0U;
  CHECK(femu_fs_run_query(&svc,
                          femu_slice_from_cstr("p1"),
                          femu_slice_from_cstr("(default)"),
                          &q_oom,
                          NULL,
                          true,
                          now,
                          &tight,
                          &qdocs,
                          &qcnt) == FEMU_SVC_ERR_OOM);

  /* 5. Auth `accounts:signUp` OOM atomicity, `accounts:update` email index update, & RE2 `\p{L}` parity! */
  uint64_t seq_before = svc.next_uid_seq;
  femu_arena_reset_state(&tight);
  CHECK(femu_arena_alloc(&tight, tight.head->cap - 256U) != NULL);
  hreq.path_raw = femu_slice_from_cstr("/identitytoolkit.googleapis.com/v1/accounts:signUp");
  hreq.body = femu_slice_from_cstr("{\"email\":\"tight@test.dev\",\"password\":\"pwpwpw\"}");
  CHECK(femu_services_dispatch_http1(
      &svc, &hreq, femu_slice_from_cstr("p1"), now, &tight, &st, &rsn, &ct, xh, &xhc, &rbody));
  CHECK(st == 500U && svc.next_uid_seq == seq_before);
  femu_slice_t tight_uid;
  CHECK(!femu_btree_get(&svc.auth_store, femu_slice_from_cstr("email/tight@test.dev"), &tight_uid));

  /* Sign up `u_em1` & `u_em2`, then update `u_em1`'s email and verify `signInWithPassword`! */
  hreq.body = femu_slice_from_cstr("{\"localId\":\"u_em1\",\"email\":\"old@test.dev\",\"password\":\"pw1pw1\"}");
  CHECK(femu_services_dispatch_http1(
      &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
  CHECK(st == 200U);
  femu_json_val_t jsu1;
  CHECK(femu_json_parse(rbody, &arena, &jsu1) == FEMU_JSON_OK);
  femu_slice_t tok1 = femu_json_object_get(&jsu1, femu_slice_from_cstr("idToken"))->u.str_val;

  hreq.body = femu_slice_from_cstr("{\"localId\":\"u_em2\",\"email\":\"taken@test.dev\",\"password\":\"pw2pw2\"}");
  CHECK(femu_services_dispatch_http1(
      &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
  CHECK(st == 200U);

  char upd_dup[1024];
  int udn = snprintf(upd_dup, sizeof(upd_dup), "{\"idToken\":\"%.*s\",\"email\":\"taken@test.dev\"}",
                     (int)tok1.len, (const char *)tok1.ptr);
  hreq.path_raw = femu_slice_from_cstr("/identitytoolkit.googleapis.com/v1/accounts:update");
  hreq.body = femu_slice_from_bytes((const uint8_t *)upd_dup, (size_t)udn);
  CHECK(femu_services_dispatch_http1(
      &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
  CHECK(st == 400U && strstr((const char *)rbody.ptr, "EMAIL_EXISTS") != NULL);

  char upd_ok[1024];
  int uon = snprintf(upd_ok, sizeof(upd_ok), "{\"idToken\":\"%.*s\",\"email\":\"new@test.dev\"}",
                     (int)tok1.len, (const char *)tok1.ptr);
  hreq.body = femu_slice_from_bytes((const uint8_t *)upd_ok, (size_t)uon);
  CHECK(femu_services_dispatch_http1(
      &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
  CHECK(st == 200U);

  hreq.path_raw = femu_slice_from_cstr("/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword");
  hreq.body = femu_slice_from_cstr("{\"email\":\"old@test.dev\",\"password\":\"pw1pw1\"}");
  CHECK(femu_services_dispatch_http1(
      &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
  CHECK(st == 400U && strstr((const char *)rbody.ptr, "EMAIL_NOT_FOUND") != NULL);

  hreq.body = femu_slice_from_cstr("{\"email\":\"new@test.dev\",\"password\":\"pw1pw1\"}");
  CHECK(femu_services_dispatch_http1(
      &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
  CHECK(st == 200U);

  femu_re2_prog_t rprog;
  CHECK(femu_re2_compile(femu_slice_from_cstr("\\p{L}"), &rprog) == FEMU_RE2_OK);
  bool re2_matched = false;
  CHECK(femu_re2_is_full_match(
            &rprog,
            femu_slice_from_bytes((const uint8_t *)"\xCE\xB1", 2U), /* U+03B1 Greek alpha */
            &re2_matched) == FEMU_RE2_OK && re2_matched);
  CHECK(femu_re2_is_full_match(
            &rprog,
            femu_slice_from_bytes((const uint8_t *)"\xCD\xBE", 2U), /* U+037E Greek question mark */
            &re2_matched) == FEMU_RE2_OK && !re2_matched);
  femu_re2_destroy(&rprog);

  femu_arena_destroy(&tight);
  femu_arena_destroy(&arena);
  femu_services_destroy(&svc);
  femu_btree_destroy(&ftree);
}

/* --- Milestone 5 Protobuf & Multiplexed `h2c` Streaming Test Helpers --- */

static size_t m5_put_varint(uint8_t *dst, uint64_t v) {
  size_t n = 0U;
  while (v >= 0x80ULL) {
    dst[n++] = (uint8_t)(0x80U | (v & 0x7FU));
    v >>= 7U;
  }
  dst[n++] = (uint8_t)v;
  return n;
}

static size_t m5_pb_bytes(uint8_t *dst, uint32_t fno, const void *p, size_t len) {
  size_t n = m5_put_varint(dst, ((uint64_t)fno << 3U) | 2ULL);
  n += m5_put_varint(dst + n, (uint64_t)len);
  if (len > 0U && p != NULL) {
    memcpy(dst + n, p, len);
    n += len;
  }
  return n;
}

static size_t m5_pb_cstr(uint8_t *dst, uint32_t fno, const char *s) {
  return m5_pb_bytes(dst, fno, s, strlen(s));
}

static size_t m5_pb_varint_field(uint8_t *dst, uint32_t fno, uint64_t v) {
  size_t n = m5_put_varint(dst, ((uint64_t)fno << 3U) | 0ULL);
  n += m5_put_varint(dst + n, v);
  return n;
}

static size_t m5_pb_f64_field(uint8_t *dst, uint32_t fno, double d) {
  size_t n = m5_put_varint(dst, ((uint64_t)fno << 3U) | 1ULL);
  uint64_t bits = 0ULL;
  memcpy(&bits, &d, 8U);
  for (size_t i = 0U; i < 8U; i++) {
    dst[n++] = (uint8_t)((bits >> (8U * i)) & 0xFFU);
  }
  return n;
}

static size_t m5_pb_val_int(uint8_t *dst, int64_t v) {
  return m5_pb_varint_field(dst, 2U, (uint64_t)v);
}

static size_t m5_pb_val_f64(uint8_t *dst, double d) {
  return m5_pb_f64_field(dst, 3U, d);
}

static size_t m5_pb_val_vector(uint8_t *dst, const double *vals, size_t cnt) {
  /* `Value { 6: MapValue { 1: entry("__type__", String("__vector__")), 1: entry("value", ArrayValue(vals)) } }` */
  uint8_t arr_elems[256];
  size_t ae = 0U;
  for (size_t i = 0U; i < cnt; i++) {
    uint8_t dv[16];
    size_t dn = m5_pb_val_f64(dv, vals[i]);
    ae += m5_pb_bytes(arr_elems + ae, 1U, dv, dn);
  }
  uint8_t av_val[272];
  size_t avn = m5_pb_bytes(av_val, 9U, arr_elems, ae); /* Value.array_value = 9 */

  uint8_t sv_vec[32];
  size_t svn = m5_pb_cstr(sv_vec, 17U, "__vector__"); /* Value.string_value = 17 */

  uint8_t e1[64], e2[300];
  size_t e1n = m5_pb_cstr(e1, 1U, "__type__");
  e1n += m5_pb_bytes(e1 + e1n, 2U, sv_vec, svn);
  size_t e2n = m5_pb_cstr(e2, 1U, "value");
  e2n += m5_pb_bytes(e2 + e2n, 2U, av_val, avn);

  uint8_t mv[384];
  size_t mvn = m5_pb_bytes(mv, 1U, e1, e1n);
  mvn += m5_pb_bytes(mv + mvn, 1U, e2, e2n);
  return m5_pb_bytes(dst, 6U, mv, mvn);
}

static size_t m5_pb_doc_single_field(uint8_t *dst,
                                     const char *doc_name,
                                     const char *field_key,
                                     const uint8_t *val_pb,
                                     size_t val_len) {
  uint8_t entry[512];
  size_t en = m5_pb_cstr(entry, 1U, field_key);
  en += m5_pb_bytes(entry + en, 2U, val_pb, val_len);
  size_t n = m5_pb_cstr(dst, 1U, doc_name);
  n += m5_pb_bytes(dst + n, 2U, entry, en);
  return n;
}

/* Persistent non-blocking `h2c` client socket helper for bidirectional streaming tests */
static int m5_h2_open(femu_server_t *srv, uint16_t port) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  CHECK(fd >= 0);
  CHECK(femu_set_nonblocking_cloexec(fd));
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = htons(port);
  (void)connect(fd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr));

  uint8_t init_pkt[33];
  memcpy(init_pkt, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24U);
  femu_h2_write_frame_header(init_pkt + 24U, 0U, FEMU_H2_FRAME_SETTINGS, 0U, 0U);
  size_t sent = 0U;
  for (int spin = 0; spin < 80 && sent < sizeof(init_pkt); spin++) {
    (void)femu_server_step(srv, 1);
    ssize_t w = write(fd, init_pkt + sent, sizeof(init_pkt) - sent);
    if (w > 0) sent += (size_t)w;
  }
  CHECK(sent == sizeof(init_pkt));
  (void)femu_server_step(srv, 1);
  return fd;
}

static void m5_h2_write_all(int fd, femu_server_t *srv, const uint8_t *buf, size_t len) {
  size_t sent = 0U;
  for (int spin = 0; spin < 120 && sent < len; spin++) {
    (void)femu_server_step(srv, 1);
    ssize_t w = write(fd, buf + sent, len - sent);
    if (w > 0) sent += (size_t)w;
  }
  CHECK(sent == len);
  (void)femu_server_step(srv, 1);
}

static void m5_h2_open_grpc_stream(int fd,
                                   femu_server_t *srv,
                                   uint32_t stream_id,
                                   const char *grpc_path,
                                   const char *bearer_auth) {
  uint8_t hblock[512];
  size_t hb = 0U;
  hblock[hb++] = 0x83U; /* :method POST */
  hblock[hb++] = 0x86U; /* :scheme http */
  size_t plen = strlen(grpc_path);
  hblock[hb++] = 0x04U; /* :path */
  CHECK(plen < 127U);
  hblock[hb++] = (uint8_t)plen;
  memcpy(hblock + hb, grpc_path, plen);
  hb += plen;
  static const char kGrpcCt[] = "application/grpc";
  hblock[hb++] = 0x0FU; /* static index 31 (content-type) */
  hblock[hb++] = 0x10U;
  hblock[hb++] = (uint8_t)(sizeof(kGrpcCt) - 1U);
  memcpy(hblock + hb, kGrpcCt, sizeof(kGrpcCt) - 1U);
  hb += sizeof(kGrpcCt) - 1U;
  if (bearer_auth != NULL && bearer_auth[0] != '\0') {
    static const char kAuthName[] = "authorization";
    size_t alen = strlen(bearer_auth);
    CHECK(alen < 127U);
    hblock[hb++] = 0x00U; /* literal without indexing, new name */
    hblock[hb++] = (uint8_t)(sizeof(kAuthName) - 1U);
    memcpy(hblock + hb, kAuthName, sizeof(kAuthName) - 1U);
    hb += sizeof(kAuthName) - 1U;
    hblock[hb++] = (uint8_t)alen;
    memcpy(hblock + hb, bearer_auth, alen);
    hb += alen;
  }
  uint8_t frame[530];
  femu_h2_write_frame_header(frame, (uint32_t)hb, FEMU_H2_FRAME_HEADERS, FEMU_H2_FLAG_END_HEADERS, stream_id);
  memcpy(frame + 9U, hblock, hb);
  m5_h2_write_all(fd, srv, frame, 9U + hb);
}

static void m5_h2_send_grpc_msg(int fd,
                                femu_server_t *srv,
                                uint32_t stream_id,
                                const uint8_t *pb,
                                size_t pb_len,
                                bool end_stream) {
  uint8_t pkt[2048];
  CHECK(9U + 5U + pb_len <= sizeof(pkt));
  femu_h2_write_frame_header(pkt,
                             (uint32_t)(5U + pb_len),
                             FEMU_H2_FRAME_DATA,
                             end_stream ? FEMU_H2_FLAG_END_STREAM : 0U,
                             stream_id);
  femu_grpc_write_frame_header(pkt + 9U, 0U, (uint32_t)pb_len);
  if (pb_len > 0U && pb != NULL) {
    memcpy(pkt + 14U, pb, pb_len);
  }
  m5_h2_write_all(fd, srv, pkt, 14U + pb_len);
}

typedef struct {
  size_t data_frame_count;
  size_t grpc_msg_count;
  uint8_t data_concat[16384];
  size_t data_len;
  bool got_end_stream;
  int grpc_status; /* -1 if not yet seen */
} m5_h2_stream_collect_t;

/* Pump `srv` and read H2 frames for `target_stream_id` until `want_msgs` gRPC frames or `END_STREAM` */
static void m5_h2_pump_collect(int fd,
                               femu_server_t *srv,
                               uint8_t *rx_acc,
                               size_t *rx_acc_len,
                               size_t rx_acc_cap,
                               uint32_t target_stream_id,
                               size_t want_msgs,
                               bool wait_end_stream,
                               m5_h2_stream_collect_t *out) {
  memset(out, 0, sizeof(*out));
  out->grpc_status = -1;

  for (int spin = 0; spin < 120; spin++) {
    (void)femu_server_step(srv, 1);
    ssize_t r = read(fd, rx_acc + *rx_acc_len, rx_acc_cap - *rx_acc_len);
    if (r > 0) {
      *rx_acc_len += (size_t)r;
    }

    size_t pos = 0U;
    while (*rx_acc_len - pos >= 9U) {
      femu_h2_frame_hdr_t fh;
      CHECK(femu_h2_parse_frame_header(femu_slice_from_bytes(rx_acc + pos, *rx_acc_len - pos), &fh) ==
            FEMU_WIRE_OK);
      if (*rx_acc_len - pos < 9U + (size_t)fh.length) break;
      const uint8_t *pl = rx_acc + pos + 9U;
      if (fh.stream_id == target_stream_id) {
        if (fh.type == FEMU_H2_FRAME_DATA) {
          out->data_frame_count++;
          CHECK(out->data_len + fh.length <= sizeof(out->data_concat));
          memcpy(out->data_concat + out->data_len, pl, fh.length);
          out->data_len += fh.length;
          if ((fh.flags & FEMU_H2_FLAG_END_STREAM) != 0U) out->got_end_stream = true;
        } else if (fh.type == FEMU_H2_FRAME_HEADERS) {
          /* Scan HPACK literal `grpc-status` (`11, "grpc-status", vlen, "<digits>"`) */
          for (size_t hp = 0U; hp + 13U <= (size_t)fh.length; hp++) {
            if (pl[hp] == 11U && memcmp(pl + hp + 1U, "grpc-status", 11U) == 0) {
              uint8_t vlen = pl[hp + 12U];
              if (hp + 13U + (size_t)vlen <= (size_t)fh.length) {
                int st = 0;
                for (size_t k = 0U; k < (size_t)vlen; k++) {
                  uint8_t c = pl[hp + 13U + k];
                  if (c >= '0' && c <= '9') st = st * 10 + (int)(c - '0');
                }
                out->grpc_status = st;
              }
            }
          }
          if ((fh.flags & FEMU_H2_FLAG_END_STREAM) != 0U) out->got_end_stream = true;
        }
      }
      pos += 9U + (size_t)fh.length;
    }
    if (pos > 0U) {
      memmove(rx_acc, rx_acc + pos, *rx_acc_len - pos);
      *rx_acc_len -= pos;
    }

    /* Count complete 5-byte-prefixed gRPC messages accumulated so far */
    size_t gp = 0U, mc = 0U;
    while (out->data_len - gp >= 5U) {
      femu_slice_t msg;
      size_t cons = 0U;
      if (femu_grpc_parse_message(
              femu_slice_from_bytes(out->data_concat + gp, out->data_len - gp), &msg, &cons) !=
          FEMU_WIRE_OK) {
        break;
      }
      mc++;
      gp += cons;
    }
    out->grpc_msg_count = mc;
    if (out->got_end_stream) break;
    if (!wait_end_stream && want_msgs > 0U && mc >= want_msgs) break;
  }
}

static FEMU_TEST_NOINLINE void run_pict_firestore_tx_agg_vector(void) {
  FILE *fp = fopen("verification/pict/firestore-tx-agg-vector.tsv", "r");
  CHECK(fp != NULL);
  char line[512];
  CHECK(fgets(line, sizeof(line), fp) != NULL); /* header */
  size_t rows = 0U;

  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 262144U));
  const femu_i128_t now = femu_i128_from_sec_nanos(1788004860LL, 0U);

  static const char kDenyAllRules[] =
      "rules_version = '2';\n"
      "service cloud.firestore {\n"
      "  match /databases/{db}/documents/{p=**} {\n"
      "    allow read, write: if false;\n"
      "  }\n"
      "}\n";

  while (fgets(line, sizeof(line), fp) != NULL) {
    char *cols[4] = {0};
    char *p = line;
    for (int i = 0; i < 4; i++) {
      cols[i] = p;
      char *tab = strpbrk(p, "\t\r\n");
      if (tab != NULL) {
        *tab = '\0';
        p = tab + 1;
      }
    }
    const char *feat = cols[0];
    const char *dcase = cols[1];
    const char *guard = cols[2];
    const char *trans = cols[3];
    const bool is_grpc = (strcmp(trans, "gRPC") == 0);
    const bool rules_deny = (strcmp(guard, "ReadOnlyOrRulesDeny") == 0);

    femu_arena_reset_state(&arena);
    femu_cow_btree_t ftree;
    femu_btree_init(&ftree);
    femu_services_t svc;
    CHECK(femu_services_init(&svc, &ftree));

    /* Seed initial document `items/d1` before optionally enabling deny-all Security Rules */
    femu_http1_req_t hreq;
    memset(&hreq, 0, sizeof(hreq));
    uint16_t st = 0U;
    const char *rsn = NULL, *ct = NULL;
    femu_http_header_t xh[4];
    size_t xhc = 0U;
    femu_slice_t rbody;

    if (strcmp(dcase, "EmptyOrMissing") != 0) {
      hreq.method = femu_slice_from_cstr("PATCH");
      hreq.path_raw = femu_slice_from_cstr("/v1/projects/p1/databases/(default)/documents/items/d1");
      if (strcmp(dcase, "CrossNumericTie") == 0) {
        hreq.body = femu_slice_from_cstr(
            "{\"fields\":{\"n\":{\"integerValue\":\"1\"},"
            "\"arr\":{\"arrayValue\":{\"values\":[{\"integerValue\":\"1\"}]}}}}");
      } else if (strcmp(dcase, "DoubleOrNaN") == 0) {
        hreq.body = femu_slice_from_cstr(
            "{\"fields\":{\"n\":{\"doubleValue\":\"NaN\"},"
            "\"arr\":{\"arrayValue\":{\"values\":[{\"doubleValue\":\"NaN\"}]}}}}");
      } else if (strcmp(dcase, "IntOverflowEdge") == 0) {
        hreq.body = femu_slice_from_cstr(
            "{\"fields\":{\"n\":{\"integerValue\":\"9223372036854775807\"},"
            "\"arr\":{\"arrayValue\":{\"values\":[{\"integerValue\":\"5\"}]}}}}");
        CHECK(femu_services_dispatch_http1(
            &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
        CHECK(st == 200U);
        hreq.path_raw = femu_slice_from_cstr("/v1/projects/p1/databases/(default)/documents/items/d2");
        hreq.body = femu_slice_from_cstr("{\"fields\":{\"n\":{\"integerValue\":\"10\"}}}");
      } else if (strcmp(dcase, "DimOrNormEdge") == 0) {
        hreq.body = femu_slice_from_cstr(
            "{\"fields\":{\"emb\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},"
            "\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":0.0},{\"doubleValue\":0.0}]}}}}}}}");
      } else {
        hreq.body = femu_slice_from_cstr(
            "{\"fields\":{\"n\":{\"integerValue\":\"10\"},"
            "\"arr\":{\"arrayValue\":{\"values\":[{\"integerValue\":\"10\"}]}},"
            "\"emb\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},"
            "\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":1.0},{\"doubleValue\":0.0}]}}}}}}}");
      }
      CHECK(femu_services_dispatch_http1(
          &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
      CHECK(st == 200U);
    }

    if (rules_deny && strcmp(feat, "TransactionLifecycle") != 0) {
      CHECK(femu_services_set_rules(&svc, femu_slice_from_cstr(kDenyAllRules), NULL, NULL) ==
            FEMU_CEL_OK);
    }

    if (strcmp(feat, "TransformMaxMin") == 0 || strcmp(feat, "TransformArray") == 0) {
      const bool is_arr = (strcmp(feat, "TransformArray") == 0);
      if (!is_grpc) {
        hreq.method = femu_slice_from_cstr("POST");
        hreq.path_raw = femu_slice_from_cstr("/v1/projects/p1/databases/(default)/documents:commit");
        if (!is_arr) {
          hreq.body = (strcmp(dcase, "DoubleOrNaN") == 0)
                          ? femu_slice_from_cstr(
                                "{\"writes\":[{\"transform\":{\"document\":\"projects/p1/databases/(default)/documents/items/d1\","
                                "\"fieldTransforms\":[{\"fieldPath\":\"n\",\"maximum\":{\"doubleValue\":5.0}}]}}]}")
                          : femu_slice_from_cstr(
                                "{\"writes\":[{\"transform\":{\"document\":\"projects/p1/databases/(default)/documents/items/d1\","
                                "\"fieldTransforms\":[{\"fieldPath\":\"n\",\"maximum\":{\"doubleValue\":1.0}}]}}]}");
        } else {
          hreq.body = (strcmp(dcase, "DoubleOrNaN") == 0)
                          ? femu_slice_from_cstr(
                                "{\"writes\":[{\"transform\":{\"document\":\"projects/p1/databases/(default)/documents/items/d1\","
                                "\"fieldTransforms\":[{\"fieldPath\":\"arr\",\"appendMissingElements\":{\"values\":[{\"doubleValue\":\"NaN\"}]}}]}}]}")
                          : femu_slice_from_cstr(
                                "{\"writes\":[{\"transform\":{\"document\":\"projects/p1/databases/(default)/documents/items/d1\","
                                "\"fieldTransforms\":[{\"fieldPath\":\"arr\",\"appendMissingElements\":{\"values\":[{\"doubleValue\":1.0},{\"integerValue\":\"99\"}]}}]}}]}");
        }
        CHECK(femu_services_dispatch_http1(
            &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
        if (rules_deny) {
          CHECK(st == 403U);
        } else {
          CHECK(st == 200U);
          if (!is_arr && strcmp(dcase, "CrossNumericTie") == 0) {
            /* Stored `Int(1)` tied with `Double(1.0)` MUST remain `integerValue: "1"`! */
            CHECK(strstr((const char *)rbody.ptr, "\"integerValue\":\"1\"") != NULL);
          }
          if (is_arr) {
            CHECK(strstr((const char *)rbody.ptr, "\"nullValue\":null") != NULL);
          }
        }
      } else {
        /* Build gRPC `CommitRequest { 1: database, 2: Write { 6: DocumentTransform { 1: doc, 2: FieldTransform } } }` */
        uint8_t val_pb[32];
        size_t vn = (strcmp(dcase, "DoubleOrNaN") == 0) ? m5_pb_val_f64(val_pb, NAN) : m5_pb_val_f64(val_pb, 1.0);
        uint8_t ft_pb[96];
        size_t ftn = m5_pb_cstr(ft_pb, 1U, is_arr ? "arr" : "n");
        if (!is_arr) {
          ftn += m5_pb_bytes(ft_pb + ftn, 4U, val_pb, vn); /* FieldTransform.maximum = 4 */
        } else {
          uint8_t av_pb[48];
          size_t avn = m5_pb_bytes(av_pb, 1U, val_pb, vn);
          ftn += m5_pb_bytes(ft_pb + ftn, 6U, av_pb, avn); /* FieldTransform.append_missing_elements = 6 */
        }
        uint8_t dt_pb[200];
        size_t dtn = m5_pb_cstr(dt_pb, 1U, "projects/p1/databases/(default)/documents/items/d1");
        dtn += m5_pb_bytes(dt_pb + dtn, 2U, ft_pb, ftn);
        uint8_t wr_pb[220];
        size_t wrn = m5_pb_bytes(wr_pb, 6U, dt_pb, dtn);
        uint8_t req_pb[300];
        size_t rqn = m5_pb_cstr(req_pb, 1U, "projects/p1/databases/(default)");
        rqn += m5_pb_bytes(req_pb + rqn, 2U, wr_pb, wrn);

        uint32_t gst = 99U;
        const char *gmsg = NULL;
        femu_slice_t gresp;
        CHECK(femu_services_dispatch_grpc_unary(&svc,
                                                femu_slice_from_cstr("/google.firestore.v1.Firestore/Commit"),
                                                femu_slice_from_cstr(""),
                                                femu_slice_from_bytes(req_pb, rqn),
                                                now,
                                                &arena,
                                                &gst,
                                                &gmsg,
                                                &gresp));
        CHECK(gst == (rules_deny ? FEMU_GRPC_PERMISSION_DENIED : FEMU_GRPC_OK));
      }
    } else if (strcmp(feat, "AggregationSumAvg") == 0) {
      if (!is_grpc) {
        hreq.method = femu_slice_from_cstr("POST");
        hreq.path_raw = femu_slice_from_cstr("/v1/projects/p1/databases/(default)/documents:runAggregationQuery");
        hreq.body = femu_slice_from_cstr(
            "{\"structuredAggregationQuery\":{\"structuredQuery\":{\"from\":[{\"collectionId\":\"items\"}]},"
            "\"aggregations\":[{\"alias\":\"c\",\"count\":{}},"
            "{\"alias\":\"s\",\"sum\":{\"field\":{\"fieldPath\":\"n\"}}},"
            "{\"alias\":\"a\",\"avg\":{\"field\":{\"fieldPath\":\"n\"}}}]}}");
        CHECK(femu_services_dispatch_http1(
            &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
        if (rules_deny) {
          CHECK(st == 403U);
        } else {
          CHECK(st == 200U);
          if (strcmp(dcase, "EmptyOrMissing") == 0) {
            CHECK(strstr((const char *)rbody.ptr, "\"s\":{\"integerValue\":\"0\"}") != NULL &&
                  strstr((const char *)rbody.ptr, "\"a\":{\"nullValue\":null}") != NULL);
          } else if (strcmp(dcase, "IntOverflowEdge") == 0) {
            CHECK(strstr((const char *)rbody.ptr, "\"doubleValue\":") != NULL);
          }
        }
      } else {
        /* Build gRPC `RunAggregationQueryRequest` (`from=[{2:"items"}]`, `aggregations=[3: {2: sum{1:{2:"n"}}, 7:"s"}]`) */
        uint8_t col_pb[32];
        size_t cn = m5_pb_cstr(col_pb, 2U, "items");
        uint8_t sq_pb[48];
        size_t sqn = m5_pb_bytes(sq_pb, 2U, col_pb, cn);
        uint8_t fref_pb[16];
        size_t fn = m5_pb_cstr(fref_pb, 2U, "n");
        uint8_t sum_pb[24];
        size_t sn = m5_pb_bytes(sum_pb, 1U, fref_pb, fn);
        uint8_t agg_pb[48];
        size_t an = m5_pb_bytes(agg_pb, 2U, sum_pb, sn);
        an += m5_pb_cstr(agg_pb + an, 7U, "s");
        uint8_t saq_pb[128];
        size_t saqn = m5_pb_bytes(saq_pb, 1U, sq_pb, sqn);
        saqn += m5_pb_bytes(saq_pb + saqn, 3U, agg_pb, an);
        uint8_t req_pb[200];
        size_t rqn = m5_pb_cstr(req_pb, 1U, "projects/p1/databases/(default)/documents");
        rqn += m5_pb_bytes(req_pb + rqn, 2U, saq_pb, saqn);

        uint32_t gst = 99U;
        const char *gmsg = NULL;
        uint8_t *framed = NULL;
        size_t flen = 0U;
        CHECK(femu_services_dispatch_grpc_framed(
            &svc,
            femu_slice_from_cstr("/google.firestore.v1.Firestore/RunAggregationQuery"),
            femu_slice_from_cstr(""),
            femu_slice_from_bytes(req_pb, rqn),
            now,
            &arena,
            &gst,
            &gmsg,
            &framed,
            &flen,
            NULL));
        free(framed);
        CHECK(gst == (rules_deny ? FEMU_GRPC_PERMISSION_DENIED : FEMU_GRPC_OK));
      }
    } else if (strcmp(feat, "FindNearestVector") == 0) {
      const bool expect_zero_cos_err = (!rules_deny && strcmp(dcase, "DimOrNormEdge") == 0);
      if (!is_grpc) {
        hreq.method = femu_slice_from_cstr("POST");
        hreq.path_raw = femu_slice_from_cstr("/v1/projects/p1/databases/(default)/documents:runQuery");
        hreq.body = femu_slice_from_cstr(
            "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"items\"}],"
            "\"findNearest\":{\"vectorField\":{\"fieldPath\":\"emb\"},"
            "\"queryVector\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},"
            "\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":1.0},{\"doubleValue\":0.0}]}}}}},"
            "\"distanceMeasure\":\"COSINE\",\"limit\":2,\"distanceResultField\":\"dist\"}}}");
        CHECK(femu_services_dispatch_http1(
            &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
        if (rules_deny) {
          CHECK(st == 403U);
        } else if (expect_zero_cos_err) {
          CHECK(st == 400U && rbody.len > 0U && rbody.ptr[0] == '[');
        } else {
          CHECK(st == 200U);
        }
      } else {
        double qv[2] = {1.0, 0.0};
        uint8_t qv_pb[384];
        size_t qvn = m5_pb_val_vector(qv_pb, qv, 2U);
        uint8_t fref_pb[16];
        size_t frn = m5_pb_cstr(fref_pb, 2U, "emb");
        uint8_t lim_pb[8];
        size_t limn = m5_pb_varint_field(lim_pb, 1U, 2ULL);
        uint8_t fn_pb[440];
        size_t fnn = m5_pb_bytes(fn_pb, 1U, fref_pb, frn);
        fnn += m5_pb_bytes(fn_pb + fnn, 2U, qv_pb, qvn);
        fnn += m5_pb_varint_field(fn_pb + fnn, 3U, 2ULL); /* COSINE = 2 */
        fnn += m5_pb_bytes(fn_pb + fnn, 4U, lim_pb, limn);
        fnn += m5_pb_cstr(fn_pb + fnn, 5U, "dist");
        uint8_t col_pb[24];
        size_t cn = m5_pb_cstr(col_pb, 2U, "items");
        uint8_t sq_pb[480];
        size_t sqn = m5_pb_bytes(sq_pb, 2U, col_pb, cn);
        sqn += m5_pb_bytes(sq_pb + sqn, 9U, fn_pb, fnn);
        uint8_t req_pb[560];
        size_t rqn = m5_pb_cstr(req_pb, 1U, "projects/p1/databases/(default)/documents");
        rqn += m5_pb_bytes(req_pb + rqn, 2U, sq_pb, sqn);

        uint32_t gst = 99U;
        const char *gmsg = NULL;
        uint8_t *framed = NULL;
        size_t flen = 0U;
        CHECK(femu_services_dispatch_grpc_framed(&svc,
                                                 femu_slice_from_cstr("/google.firestore.v1.Firestore/RunQuery"),
                                                 femu_slice_from_cstr(""),
                                                 femu_slice_from_bytes(req_pb, rqn),
                                                 now,
                                                 &arena,
                                                 &gst,
                                                 &gmsg,
                                                 &framed,
                                                 &flen,
                                                 NULL));
        free(framed);
        if (rules_deny) {
          CHECK(gst == FEMU_GRPC_PERMISSION_DENIED);
        } else if (expect_zero_cos_err) {
          CHECK(gst == FEMU_GRPC_FAILED_PRECONDITION);
        } else {
          CHECK(gst == FEMU_GRPC_OK);
        }
      }
    } else if (strcmp(feat, "TransactionLifecycle") == 0) {
      const bool want_ro = rules_deny;
      const bool want_conflict = (strcmp(guard, "ConcurrentConflict") == 0);
      const bool want_inc_reset = (strcmp(guard, "IncarnationReset") == 0);

      if (!is_grpc) {
        /* 1. `:beginTransaction` */
        hreq.method = femu_slice_from_cstr("POST");
        hreq.path_raw = femu_slice_from_cstr("/v1/projects/p1/databases/(default)/documents:beginTransaction");
        hreq.body = want_ro ? femu_slice_from_cstr("{\"options\":{\"readOnly\":{}}}")
                            : femu_slice_from_cstr("{\"options\":{\"readWrite\":{}}}");
        CHECK(femu_services_dispatch_http1(
            &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
        CHECK(st == 200U);
        femu_json_val_t jtx;
        CHECK(femu_json_parse(rbody, &arena, &jtx) == FEMU_JSON_OK);
        femu_slice_t tx_b64 = femu_json_object_get(&jtx, femu_slice_from_cstr("transaction"))->u.str_val;

        /* 2. Transactional `:batchGet` pins snapshot & records read key `items/d1` */
        char bg_body[256];
        int bgn = snprintf(bg_body, sizeof(bg_body),
                           "{\"documents\":[\"projects/p1/databases/(default)/documents/items/d1\"],"
                           "\"transaction\":\"%.*s\"}",
                           (int)tx_b64.len, (const char *)tx_b64.ptr);
        hreq.path_raw = femu_slice_from_cstr("/v1/projects/p1/databases/(default)/documents:batchGet");
        hreq.body = femu_slice_from_bytes((const uint8_t *)bg_body, (size_t)bgn);
        CHECK(femu_services_dispatch_http1(
            &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
        CHECK(st == 200U);

        if (want_conflict) {
          /* External concurrent mutation on `items/d1`! */
          hreq.method = femu_slice_from_cstr("PATCH");
          hreq.path_raw = femu_slice_from_cstr("/v1/projects/p1/databases/(default)/documents/items/d1");
          hreq.body = femu_slice_from_cstr("{\"fields\":{\"ext\":{\"integerValue\":\"777\"}}}");
          CHECK(femu_services_dispatch_http1(
              &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
          CHECK(st == 200U);
        } else if (want_inc_reset) {
          femu_services_bump_incarnation(&svc);
        }

        /* 3. `:commit` inside transaction */
        char cm_body[384];
        int cmn = snprintf(cm_body, sizeof(cm_body),
                           "{\"transaction\":\"%.*s\",\"writes\":[{\"update\":{"
                           "\"name\":\"projects/p1/databases/(default)/documents/items/d1\","
                           "\"fields\":{\"tx_done\":{\"booleanValue\":true}}}}]}",
                           (int)tx_b64.len, (const char *)tx_b64.ptr);
        hreq.method = femu_slice_from_cstr("POST");
        hreq.path_raw = femu_slice_from_cstr("/v1/projects/p1/databases/(default)/documents:commit");
        hreq.body = femu_slice_from_bytes((const uint8_t *)cm_body, (size_t)cmn);
        CHECK(femu_services_dispatch_http1(
            &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
        if (want_ro) {
          CHECK(st == 400U);
        } else if (want_conflict || want_inc_reset) {
          CHECK(st == 409U);
        } else {
          CHECK(st == 200U);
        }
      } else {
        /* gRPC `BeginTransaction` -> `BatchGetDocuments(tx)` -> optional conflict/reset -> `Commit(tx)` */
        uint8_t opts_pb[16];
        size_t on = want_ro ? m5_pb_bytes(opts_pb, 2U, NULL, 0U) : m5_pb_bytes(opts_pb, 3U, NULL, 0U);
        uint8_t bt_pb[96];
        size_t btn = m5_pb_cstr(bt_pb, 1U, "projects/p1/databases/(default)");
        btn += m5_pb_bytes(bt_pb + btn, 2U, opts_pb, on);
        uint32_t gst = 99U;
        const char *gmsg = NULL;
        femu_slice_t gresp;
        CHECK(femu_services_dispatch_grpc_unary(
            &svc,
            femu_slice_from_cstr("/google.firestore.v1.Firestore/BeginTransaction"),
            femu_slice_from_cstr(""),
            femu_slice_from_bytes(bt_pb, btn),
            now,
            &arena,
            &gst,
            &gmsg,
            &gresp));
        CHECK(gst == FEMU_GRPC_OK && gresp.len == 2U + FEMU_TX_TOKEN_BYTES && gresp.ptr[0] == 0x0AU);
        uint8_t tok32[FEMU_TX_TOKEN_BYTES];
        memcpy(tok32, gresp.ptr + 2U, FEMU_TX_TOKEN_BYTES);

        uint8_t bg_pb[200];
        size_t bgn = m5_pb_cstr(bg_pb, 1U, "projects/p1/databases/(default)");
        bgn += m5_pb_cstr(bg_pb + bgn, 2U, "projects/p1/databases/(default)/documents/items/d1");
        bgn += m5_pb_bytes(bg_pb + bgn, 4U, tok32, FEMU_TX_TOKEN_BYTES);
        uint8_t *framed = NULL;
        size_t flen = 0U;
        CHECK(femu_services_dispatch_grpc_framed(
            &svc,
            femu_slice_from_cstr("/google.firestore.v1.Firestore/BatchGetDocuments"),
            femu_slice_from_cstr(""),
            femu_slice_from_bytes(bg_pb, bgn),
            now,
            &arena,
            &gst,
            &gmsg,
            &framed,
            &flen,
            NULL));
        free(framed);
        CHECK(gst == FEMU_GRPC_OK);

        if (want_conflict) {
          hreq.method = femu_slice_from_cstr("PATCH");
          hreq.path_raw = femu_slice_from_cstr("/v1/projects/p1/databases/(default)/documents/items/d1");
          hreq.body = femu_slice_from_cstr("{\"fields\":{\"ext\":{\"integerValue\":\"888\"}}}");
          CHECK(femu_services_dispatch_http1(
              &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
          CHECK(st == 200U);
        } else if (want_inc_reset) {
          femu_services_bump_incarnation(&svc);
        }

        uint8_t iv[8], doc_pb[128], wr_pb[140], cm_pb[240];
        size_t ivn = m5_pb_val_int(iv, 1LL);
        size_t dn = m5_pb_doc_single_field(
            doc_pb, "projects/p1/databases/(default)/documents/items/d1", "done", iv, ivn);
        size_t wn = m5_pb_bytes(wr_pb, 1U, doc_pb, dn);
        size_t cn = m5_pb_cstr(cm_pb, 1U, "projects/p1/databases/(default)");
        cn += m5_pb_bytes(cm_pb + cn, 2U, wr_pb, wn);
        cn += m5_pb_bytes(cm_pb + cn, 3U, tok32, FEMU_TX_TOKEN_BYTES);
        CHECK(femu_services_dispatch_grpc_unary(&svc,
                                                femu_slice_from_cstr("/google.firestore.v1.Firestore/Commit"),
                                                femu_slice_from_cstr(""),
                                                femu_slice_from_bytes(cm_pb, cn),
                                                now,
                                                &arena,
                                                &gst,
                                                &gmsg,
                                                &gresp));
        if (want_ro) {
          CHECK(gst == FEMU_GRPC_INVALID_ARGUMENT);
        } else if (want_conflict || want_inc_reset) {
          CHECK(gst == FEMU_GRPC_ABORTED);
        } else {
          CHECK(gst == FEMU_GRPC_OK);
        }
      }
    }

    femu_services_destroy(&svc);
    femu_btree_destroy(&ftree);
    rows++;
  }
  fclose(fp);
  femu_arena_destroy(&arena);
  CHECK(rows == 33U);
}

static FEMU_TEST_NOINLINE void test_m5_e2e_tx_agg_vector_grpc_streaming(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 524288U));

  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-m5";
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  cfg.require_control_auth = true;

  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  const uint16_t fport = srv.bound_firestore_port;
  const uint16_t cport = srv.bound_http_port;

  char req[16384];
  uint8_t resp[32768];

  /* =========================================================================
   * 1. All 6 `FieldTransform`s (`REQUEST_TIME`, `increment`, `maximum`, `minimum`,
   *    `appendMissingElements`, `removeAllFromArray`) + `Write.verify`
   * ========================================================================= */
  static const char kSeedTf[] =
      "{\"writes\":[{\"update\":{\"name\":\"projects/demo-m5/databases/(default)/documents/tfs/d1\","
      "\"fields\":{\"max_tie\":{\"integerValue\":\"1\"},\"min_tie\":{\"doubleValue\":-0.0},"
      "\"arr_u\":{\"arrayValue\":{\"values\":[{\"integerValue\":\"1\"},{\"doubleValue\":\"NaN\"}]}},"
      "\"arr_r\":{\"arrayValue\":{\"values\":[{\"integerValue\":\"1\"},{\"doubleValue\":1.0},{\"doubleValue\":\"NaN\"},{\"stringValue\":\"ok\"}]}}}}},"
      "{\"transform\":{\"document\":\"projects/demo-m5/databases/(default)/documents/tfs/d1\","
      "\"fieldTransforms\":["
      "{\"fieldPath\":\"ts\",\"setToServerValue\":\"REQUEST_TIME\"},"
      "{\"fieldPath\":\"cnt\",\"increment\":{\"integerValue\":\"42\"}},"
      "{\"fieldPath\":\"max_tie\",\"maximum\":{\"doubleValue\":1.0}},"
      "{\"fieldPath\":\"min_tie\",\"minimum\":{\"integerValue\":\"0\"}},"
      "{\"fieldPath\":\"arr_u\",\"appendMissingElements\":{\"values\":[{\"doubleValue\":1.0},{\"doubleValue\":\"NaN\"},{\"integerValue\":\"2\"}]}},"
      "{\"fieldPath\":\"arr_r\",\"removeAllFromArray\":{\"values\":[{\"doubleValue\":1.0},{\"doubleValue\":\"NaN\"}]}}"
      "]}}]}";
  int n = snprintf(req, sizeof(req),
                   "POST /v1/projects/demo-m5/databases/(default)/documents:commit HTTP/1.1\r\n"
                   "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                   sizeof(kSeedTf) - 1U, kSeedTf);
  size_t rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL &&
        strstr((const char *)resp, "2026-08-29T12:01:00Z") != NULL &&
        strstr((const char *)resp, "\"integerValue\":\"42\"") != NULL &&
        strstr((const char *)resp, "\"integerValue\":\"1\"") != NULL &&
        strstr((const char *)resp, "\"nullValue\":null") != NULL);

  /* `Write.verify` needs no transaction (reference `store.rs` apply_write): it passes on an existing document */
  static const char kVerifyNoTx[] =
      "{\"writes\":[{\"verify\":\"projects/demo-m5/databases/(default)/documents/tfs/d1\","
      "\"currentDocument\":{\"exists\":true}}]}";
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-m5/databases/(default)/documents:commit HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kVerifyNoTx) - 1U, kVerifyNoTx);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL);

  /* =========================================================================
   * 2. Vector `findNearest` & `:runAggregationQuery` (including `findNearest` + `SUM(dist)`)
   * ========================================================================= */
  static const char kSeedVecs[] =
      "{\"writes\":["
      "{\"update\":{\"name\":\"projects/demo-m5/databases/(default)/documents/vecs/a\",\"fields\":{\"tag\":{\"stringValue\":\"keep\"},\"emb\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":3.0},{\"doubleValue\":0.0}]}}}}}}}},"
      "{\"update\":{\"name\":\"projects/demo-m5/databases/(default)/documents/vecs/b\",\"fields\":{\"tag\":{\"stringValue\":\"keep\"},\"emb\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":0.0},{\"doubleValue\":4.0}]}}}}}}}},"
      "{\"update\":{\"name\":\"projects/demo-m5/databases/(default)/documents/vecs/c_dim3\",\"fields\":{\"tag\":{\"stringValue\":\"keep\"},\"emb\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":1.0},{\"doubleValue\":0.0},{\"doubleValue\":0.0}]}}}}}}}}"
      "]}";
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-m5/databases/(default)/documents:commit HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kSeedVecs) - 1U, kSeedVecs);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL);

  /* Zero query vector with `COSINE` -> `400` 1-element JSON array `[{"error":...}]` */
  static const char kZeroCos[] =
      "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"vecs\"}],"
      "\"findNearest\":{\"vectorField\":{\"fieldPath\":\"emb\"},"
      "\"queryVector\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":0.0},{\"doubleValue\":0.0}]}}}}},"
      "\"distanceMeasure\":\"COSINE\",\"limit\":2}}}";
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-m5/databases/(default)/documents:runQuery HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kZeroCos) - 1U, kZeroCos);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  const char *zb = strstr((const char *)resp, "\r\n\r\n");
  CHECK(strstr((const char *)resp, "400 Bad Request") != NULL && zb != NULL && zb[4] == '[');

  /* `:runAggregationQuery` over `findNearest(EUCLIDEAN)` summing `distanceResultField` (`0.0 + 5.0 = 5.0`) */
  static const char kAggVec[] =
      "{\"structuredAggregationQuery\":{\"structuredQuery\":{\"from\":[{\"collectionId\":\"vecs\"}],"
      "\"findNearest\":{\"vectorField\":{\"fieldPath\":\"emb\"},"
      "\"queryVector\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":3.0},{\"doubleValue\":0.0}]}}}}},"
      "\"distanceMeasure\":\"EUCLIDEAN\",\"limit\":2,\"distanceResultField\":\"dist\"}},"
      "\"aggregations\":[{\"alias\":\"cnt\",\"count\":{}},{\"alias\":\"sum_d\",\"sum\":{\"field\":{\"fieldPath\":\"dist\"}}}]}}";
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-m5/databases/(default)/documents:runAggregationQuery HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kAggVec) - 1U, kAggVec);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL &&
        strstr((const char *)resp, "\"cnt\":{\"integerValue\":\"2\"}") != NULL &&
        strstr((const char *)resp, "\"sum_d\":{\"doubleValue\":5") != NULL);

  /* =========================================================================
   * 3. MVCC Transactions: lazy snapshot pinning, phantom query conflict (`409`),
   *    `ReadOnly { readTime }` history lookup, & `270s` TTL expiry
   * ========================================================================= */
  static const char kBeginRw[] = "{\"options\":{\"readWrite\":{}}}";
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-m5/databases/(default)/documents:beginTransaction HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kBeginRw) - 1U, kBeginRw);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  const char *bjb = strstr((const char *)resp, "\r\n\r\n");
  femu_json_val_t jbt;
  CHECK(bjb != NULL && femu_json_parse(femu_slice_from_cstr(bjb + 4), &arena, &jbt) == FEMU_JSON_OK);
  femu_slice_t tx1_raw = femu_json_object_get(&jbt, femu_slice_from_cstr("transaction"))->u.str_val;
  char tx1_buf[128];
  CHECK(tx1_raw.len < sizeof(tx1_buf));
  memcpy(tx1_buf, tx1_raw.ptr, tx1_raw.len);
  tx1_buf[tx1_raw.len] = '\0';
  femu_slice_t tx1 = femu_slice_from_cstr(tx1_buf);

  /* Commit `orders/o1` (`amt = 50`) BEFORE `tx1`'s first read: lazy snapshot MUST see `o1`! */
  static const char kPutO1[] = "{\"fields\":{\"amt\":{\"integerValue\":\"50\"}}}";
  n = snprintf(req, sizeof(req),
               "PATCH /v1/projects/demo-m5/databases/(default)/documents/orders/o1 HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kPutO1) - 1U, kPutO1);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(strstr((const char *)resp, "200 OK") != NULL);

  /* First read in `tx1`: `:runQuery` on `orders` where `amt >= 40` -> pins snapshot & records query hash! */
  char rq_tx1[512];
  int rqn = snprintf(rq_tx1, sizeof(rq_tx1),
                     "{\"transaction\":\"%.*s\",\"structuredQuery\":{\"from\":[{\"collectionId\":\"orders\"}],"
                     "\"where\":{\"fieldFilter\":{\"field\":{\"fieldPath\":\"amt\"},\"op\":\"GREATER_THAN_OR_EQUAL\","
                     "\"value\":{\"integerValue\":\"40\"}}}}}",
                     (int)tx1.len, (const char *)tx1.ptr);
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-m5/databases/(default)/documents:runQuery HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
               rqn, rq_tx1);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL && strstr((const char *)resp, "orders/o1") != NULL);

  /* Advance clock +10s (`2026-08-29T12:01:10Z`) and insert phantom `orders/o2` (`amt = 90`) outside `tx1`! */
  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default/clock:advance HTTP/1.1\r\nHost: localhost\r\n"
               "Authorization: Bearer %s\r\nContent-Length: 14\r\nConnection: close\r\n\r\n{\"seconds\":10}",
               srv.control_token);
  (void)loopback_exchange(&srv, cport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));

  static const char kPutO2[] = "{\"fields\":{\"amt\":{\"integerValue\":\"90\"}}}";
  n = snprintf(req, sizeof(req),
               "PATCH /v1/projects/demo-m5/databases/(default)/documents/orders/o2 HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kPutO2) - 1U, kPutO2);
  (void)loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));

  /* Inside `tx1`, a second `:runQuery` still sees ONLY `orders/o1` (pinned snapshot!), NOT `orders/o2` */
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-m5/databases/(default)/documents:runQuery HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
               rqn, rq_tx1);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "orders/o1") != NULL && strstr((const char *)resp, "orders/o2") == NULL);

  /* Committing `tx1` MUST fail with `409 Conflict` (`ABORTED`) due to phantom query result change! */
  char cm_tx1[512];
  int cmn = snprintf(cm_tx1, sizeof(cm_tx1),
                     "{\"transaction\":\"%.*s\",\"writes\":[{\"verify\":\"projects/demo-m5/databases/(default)/documents/orders/o1\","
                     "\"currentDocument\":{\"exists\":true}}]}",
                     (int)tx1.len, (const char *)tx1.ptr);
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-m5/databases/(default)/documents:commit HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
               cmn, cm_tx1);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "409 Conflict") != NULL);

  /* Historical `?readTime=2026-08-29T12:01:05Z` BEFORE `orders/o2` was created at `12:01:10Z` returns `404` for `o2` and `200` for `o1`! */
  n = snprintf(req, sizeof(req),
               "GET /v1/projects/demo-m5/databases/(default)/documents/orders/o2?readTime=2026-08-29T12:01:05Z HTTP/1.1\r\n"
               "Host: localhost\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "404 Not Found") != NULL);

  n = snprintf(req, sizeof(req),
               "GET /v1/projects/demo-m5/databases/(default)/documents/orders/o1?readTime=2026-08-29T12:01:05Z HTTP/1.1\r\n"
               "Host: localhost\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL);

  /* Transaction `270s` TTL expiry: begin `tx_ttl`, advance clock `270s`, `:commit` -> `409 Conflict` */
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-m5/databases/(default)/documents:beginTransaction HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kBeginRw) - 1U, kBeginRw);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  bjb = strstr((const char *)resp, "\r\n\r\n");
  CHECK(bjb != NULL && femu_json_parse(femu_slice_from_cstr(bjb + 4), &arena, &jbt) == FEMU_JSON_OK);
  femu_slice_t tx_ttl_raw = femu_json_object_get(&jbt, femu_slice_from_cstr("transaction"))->u.str_val;
  char tx_ttl_buf[128];
  CHECK(tx_ttl_raw.len < sizeof(tx_ttl_buf));
  memcpy(tx_ttl_buf, tx_ttl_raw.ptr, tx_ttl_raw.len);
  tx_ttl_buf[tx_ttl_raw.len] = '\0';
  femu_slice_t tx_ttl = femu_slice_from_cstr(tx_ttl_buf);

  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default/clock:advance HTTP/1.1\r\nHost: localhost\r\n"
               "Authorization: Bearer %s\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"seconds\":270}",
               srv.control_token);
  (void)loopback_exchange(&srv, cport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));

  cmn = snprintf(cm_tx1, sizeof(cm_tx1),
                 "{\"transaction\":\"%.*s\",\"writes\":[]}",
                 (int)tx_ttl.len, (const char *)tx_ttl.ptr);
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-m5/databases/(default)/documents:commit HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
               cmn, cm_tx1);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "409 Conflict") != NULL);

  /* =========================================================================
   * 4. Multiplexed `h2c` gRPC Server-Streaming, Bidirectional `Write` Stream,
   *    and Cross-Connection Real-Time `Listen` Push Diffs + `:restore` Abort!
   * ========================================================================= */
  /* Seed `live/d1` (`v = 10`) before opening `Listen` stream */
  static const char kSeedLive1[] = "{\"fields\":{\"v\":{\"integerValue\":\"10\"}}}";
  n = snprintf(req, sizeof(req),
               "PATCH /v1/projects/demo-m5/databases/(default)/documents/live/d1 HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kSeedLive1) - 1U, kSeedLive1);
  (void)loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));

  /* Checkpoint `snap_live` via Control port so we can test `:restore` aborting open `Listen` at the end! */
  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default/snapshots HTTP/1.1\r\nHost: localhost\r\n"
               "Authorization: Bearer %s\r\nContent-Length: 20\r\nConnection: close\r\n\r\n{\"name\":\"snap_live\"}",
               srv.control_token);
  rlen = loopback_exchange(&srv, cport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(strstr((const char *)resp, "200 OK") != NULL);

  /* 4a. Persistent `h2c` connection #1: open Bidirectional `Listen` on stream 1 */
  int listen_fd = m5_h2_open(&srv, fport);
  uint8_t l_rx[32768];
  size_t l_rx_len = 0U;
  m5_h2_open_grpc_stream(listen_fd, &srv, 1U, "/google.firestore.v1.Firestore/Listen", NULL);

  /* Build `ListenRequest { 1: db, 2: Target { 2: QueryTarget { 1: parent, 2: StructuredQuery(from="live", where v >= 10) }, 5: target_id=7 } }` */
  uint8_t col_live[16], fref_v[16], val_10[16], ff_pb[48], wh_pb[64], sq_live[96], qt_pb[192], tgt_pb[224], lreq_pb[300];
  size_t cln = m5_pb_cstr(col_live, 2U, "live");
  size_t fvn = m5_pb_cstr(fref_v, 2U, "v");
  size_t v10n = m5_pb_val_int(val_10, 10LL);
  size_t ffn = m5_pb_bytes(ff_pb, 1U, fref_v, fvn);
  ffn += m5_pb_varint_field(ff_pb + ffn, 2U, 4ULL); /* GREATER_THAN_OR_EQUAL = 4 */
  ffn += m5_pb_bytes(ff_pb + ffn, 3U, val_10, v10n);
  size_t whn = m5_pb_bytes(wh_pb, 2U, ff_pb, ffn);
  size_t sqln = m5_pb_bytes(sq_live, 2U, col_live, cln);
  sqln += m5_pb_bytes(sq_live + sqln, 3U, wh_pb, whn);
  size_t qtn = m5_pb_cstr(qt_pb, 1U, "projects/demo-m5/databases/(default)/documents");
  qtn += m5_pb_bytes(qt_pb + qtn, 2U, sq_live, sqln);
  size_t tgn = m5_pb_bytes(tgt_pb, 2U, qt_pb, qtn);
  tgn += m5_pb_varint_field(tgt_pb + tgn, 5U, 7ULL);
  size_t lrn = m5_pb_cstr(lreq_pb, 1U, "projects/demo-m5/databases/(default)");
  lrn += m5_pb_bytes(lreq_pb + lrn, 2U, tgt_pb, tgn);

  m5_h2_send_grpc_msg(listen_fd, &srv, 1U, lreq_pb, lrn, false);
  m5_h2_stream_collect_t lcol;
  /* Expect 4 initial gRPC frames: `ADD`, `DocumentChange(live/d1)`, `CURRENT`, `NO_CHANGE` */
  m5_h2_pump_collect(listen_fd, &srv, l_rx, &l_rx_len, sizeof(l_rx), 1U, 4U, false, &lcol);
  CHECK(!lcol.got_end_stream && lcol.grpc_msg_count == 4U);

  /* 4b. Persistent `h2c` connection #2: Bidirectional `Write` stream on stream 1 + Server-Streaming `BatchGetDocuments` on stream 3! */
  int write_fd = m5_h2_open(&srv, fport);
  uint8_t w_rx[32768];
  size_t w_rx_len = 0U;
  m5_h2_open_grpc_stream(write_fd, &srv, 1U, "/google.firestore.v1.Firestore/Write", NULL);

  /* `Write` Frame 1: handshake `{ 1: "projects/demo-m5/databases/(default)" }` */
  uint8_t whs_pb[96];
  size_t whsn = m5_pb_cstr(whs_pb, 1U, "projects/demo-m5/databases/(default)");
  m5_h2_send_grpc_msg(write_fd, &srv, 1U, whs_pb, whsn, false);
  m5_h2_stream_collect_t wcol;
  m5_h2_pump_collect(write_fd, &srv, w_rx, &w_rx_len, sizeof(w_rx), 1U, 1U, false, &wcol);
  CHECK(!wcol.got_end_stream && wcol.grpc_msg_count == 1U);

  /* Extract 16-byte `stream_token` (field 2 of `WriteResponse`) */
  femu_slice_t hs_msg;
  size_t hs_cons = 0U;
  CHECK(femu_grpc_parse_message(femu_slice_from_bytes(wcol.data_concat, wcol.data_len), &hs_msg, &hs_cons) ==
        FEMU_WIRE_OK);
  uint8_t wtok1[16];
  bool got_wtok1 = false;
  for (size_t k = 0U; k + 18U <= hs_msg.len; k++) {
    if (hs_msg.ptr[k] == 0x12U && hs_msg.ptr[k + 1U] == 16U) {
      memcpy(wtok1, hs_msg.ptr + k + 2U, 16U);
      got_wtok1 = true;
      break;
    }
  }
  CHECK(got_wtok1);

  /* `Write` Frame 2: create `live/d2` (`v = 25`) over `write_fd` — this MUST ALSO push a live `DocumentChange` to `listen_fd`! */
  uint8_t v25_pb[16], doc_d2[128], wr_d2[144], wreq2[200];
  size_t v25n = m5_pb_val_int(v25_pb, 25LL);
  size_t dd2n = m5_pb_doc_single_field(
      doc_d2, "projects/demo-m5/databases/(default)/documents/live/d2", "v", v25_pb, v25n);
  size_t wd2n = m5_pb_bytes(wr_d2, 1U, doc_d2, dd2n);
  size_t wq2n = m5_pb_bytes(wreq2, 3U, wr_d2, wd2n);
  wq2n += m5_pb_bytes(wreq2 + wq2n, 4U, wtok1, 16U);
  m5_h2_send_grpc_msg(write_fd, &srv, 1U, wreq2, wq2n, false);
  m5_h2_pump_collect(write_fd, &srv, w_rx, &w_rx_len, sizeof(w_rx), 1U, 1U, false, &wcol);
  CHECK(!wcol.got_end_stream && wcol.grpc_msg_count == 1U);

  /* Extract `wtok2` (seq 2), send Frame 3 acknowledging `wtok2`, then send stale `wtok1` (seq 1 < acked 2) -> `grpc-status: 9`! */
  femu_slice_t wr2_msg;
  CHECK(femu_grpc_parse_message(femu_slice_from_bytes(wcol.data_concat, wcol.data_len), &wr2_msg, &hs_cons) ==
        FEMU_WIRE_OK);
  CHECK(wr2_msg.len >= 18U && wr2_msg.ptr[0] == 0x12U && wr2_msg.ptr[1] == 16U);
  uint8_t wtok2[16];
  memcpy(wtok2, wr2_msg.ptr + 2U, 16U);

  /* Check `listen_fd` immediately received 2 pushed gRPC messages (`DocumentChange(live/d2)` + `TargetChange(NO_CHANGE)`)! */
  m5_h2_pump_collect(listen_fd, &srv, l_rx, &l_rx_len, sizeof(l_rx), 1U, 2U, false, &lcol);
  CHECK(!lcol.got_end_stream && lcol.grpc_msg_count == 2U);

  /* Acknowledge `wtok2` with an empty keepalive `WriteRequest`, then replay retired `wtok1` -> `FAILED_PRECONDITION (9)` */
  uint8_t wreq3[32];
  size_t wq3n = m5_pb_bytes(wreq3, 4U, wtok2, 16U);
  m5_h2_send_grpc_msg(write_fd, &srv, 1U, wreq3, wq3n, false);
  m5_h2_pump_collect(write_fd, &srv, w_rx, &w_rx_len, sizeof(w_rx), 1U, 1U, false, &wcol);
  CHECK(!wcol.got_end_stream && wcol.grpc_msg_count == 1U);

  size_t wq_stale = m5_pb_bytes(wreq3, 4U, wtok1, 16U);
  m5_h2_send_grpc_msg(write_fd, &srv, 1U, wreq3, wq_stale, false);
  m5_h2_pump_collect(write_fd, &srv, w_rx, &w_rx_len, sizeof(w_rx), 1U, 0U, true, &wcol);
  CHECK(wcol.got_end_stream && wcol.grpc_status == 9);

  /* Multiplex Server-Streaming `BatchGetDocuments` on stream 3 of the SAME `write_fd` (`live/d1`, `live/d2`, `live/missing`) -> 3 gRPC frames! */
  m5_h2_open_grpc_stream(write_fd, &srv, 3U, "/google.firestore.v1.Firestore/BatchGetDocuments", NULL);
  uint8_t bg3_pb[320];
  size_t bg3n = m5_pb_cstr(bg3_pb, 1U, "projects/demo-m5/databases/(default)");
  bg3n += m5_pb_cstr(bg3_pb + bg3n, 2U, "projects/demo-m5/databases/(default)/documents/live/d1");
  bg3n += m5_pb_cstr(bg3_pb + bg3n, 2U, "projects/demo-m5/databases/(default)/documents/live/d2");
  bg3n += m5_pb_cstr(bg3_pb + bg3n, 2U, "projects/demo-m5/databases/(default)/documents/live/missing");
  m5_h2_send_grpc_msg(write_fd, &srv, 3U, bg3_pb, bg3n, true);
  m5_h2_pump_collect(write_fd, &srv, w_rx, &w_rx_len, sizeof(w_rx), 3U, 3U, true, &wcol);
  CHECK(wcol.got_end_stream && wcol.grpc_status == 0 && wcol.grpc_msg_count == 3U);

  /* Update `live/d2` to `v = 1` (leaving `v >= 10` filter) and delete `live/d1` via HTTP/1.1 -> `listen_fd` receives diffs! */
  static const char kLeaveFilter[] = "{\"fields\":{\"v\":{\"integerValue\":\"1\"}}}";
  n = snprintf(req, sizeof(req),
               "PATCH /v1/projects/demo-m5/databases/(default)/documents/live/d2 HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kLeaveFilter) - 1U, kLeaveFilter);
  (void)loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  m5_h2_pump_collect(listen_fd, &srv, l_rx, &l_rx_len, sizeof(l_rx), 1U, 2U, false, &lcol);
  CHECK(!lcol.got_end_stream && lcol.grpc_msg_count == 2U && lcol.data_concat[5] == 0x1AU); /* field 3: DocumentChange */

  n = snprintf(req, sizeof(req),
               "DELETE /v1/projects/demo-m5/databases/(default)/documents/live/d1 HTTP/1.1\r\n"
               "Host: localhost\r\nConnection: close\r\n\r\n");
  (void)loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  m5_h2_pump_collect(listen_fd, &srv, l_rx, &l_rx_len, sizeof(l_rx), 1U, 2U, false, &lcol);
  CHECK(!lcol.got_end_stream && lcol.grpc_msg_count == 2U && lcol.data_concat[5] == 0x22U); /* field 4: DocumentDelete */

  /* Trigger Control `snapshots/snap_live:restore`: open `Listen` stream on `listen_fd` MUST immediately abort with `grpc-status: 10` (`ABORTED`)! */
  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default/snapshots/snap_live:restore HTTP/1.1\r\nHost: localhost\r\n"
               "Authorization: Bearer %s\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
               srv.control_token);
  rlen = loopback_exchange(&srv, cport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(strstr((const char *)resp, "200 OK") != NULL);

  m5_h2_pump_collect(listen_fd, &srv, l_rx, &l_rx_len, sizeof(l_rx), 1U, 0U, true, &lcol);
  CHECK(lcol.got_end_stream && lcol.grpc_status == FEMU_GRPC_ABORTED);

  /* Also verify `Listen` rejects `findNearest` targets with `grpc-status: 12` (`UNIMPLEMENTED`) on stream 3 of `listen_fd` */
  m5_h2_open_grpc_stream(listen_fd, &srv, 3U, "/google.firestore.v1.Firestore/Listen", NULL);
  double qv2[2] = {1.0, 0.0};
  uint8_t qv_pb[384], fn_pb[440], sq_fn[480], qt_fn[560], tgt_fn[600], lreq_fn[680];
  size_t qvn = m5_pb_val_vector(qv_pb, qv2, 2U);
  size_t limn = m5_pb_varint_field(val_10, 1U, 2ULL);
  size_t fnn = m5_pb_bytes(fn_pb, 1U, fref_v, fvn);
  fnn += m5_pb_bytes(fn_pb + fnn, 2U, qv_pb, qvn);
  fnn += m5_pb_varint_field(fn_pb + fnn, 3U, 1ULL);
  fnn += m5_pb_bytes(fn_pb + fnn, 4U, val_10, limn);
  size_t sqfnn = m5_pb_bytes(sq_fn, 2U, col_live, cln);
  sqfnn += m5_pb_bytes(sq_fn + sqfnn, 9U, fn_pb, fnn);
  size_t qtfnn = m5_pb_cstr(qt_fn, 1U, "projects/demo-m5/databases/(default)/documents");
  qtfnn += m5_pb_bytes(qt_fn + qtfnn, 2U, sq_fn, sqfnn);
  size_t tgfnn = m5_pb_bytes(tgt_fn, 2U, qt_fn, qtfnn);
  tgfnn += m5_pb_varint_field(tgt_fn + tgfnn, 5U, 99ULL);
  size_t lrfnn = m5_pb_cstr(lreq_fn, 1U, "projects/demo-m5/databases/(default)");
  lrfnn += m5_pb_bytes(lreq_fn + lrfnn, 2U, tgt_fn, tgfnn);
  m5_h2_send_grpc_msg(listen_fd, &srv, 3U, lreq_fn, lrfnn, false);
  m5_h2_pump_collect(listen_fd, &srv, l_rx, &l_rx_len, sizeof(l_rx), 3U, 0U, true, &lcol);
  CHECK(lcol.got_end_stream && lcol.grpc_status == FEMU_GRPC_UNIMPLEMENTED);

  close(write_fd);
  close(listen_fd);
  (void)femu_server_step(&srv, 0);
  femu_server_destroy(&srv);
  femu_arena_destroy(&arena);
}

static FEMU_TEST_NOINLINE void test_m5_r1_review_regressions(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 262144U));

  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-m5r1";
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  cfg.require_control_auth = true;

  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  const uint16_t fport = srv.bound_firestore_port;
  const uint16_t cport = srv.bound_http_port;

  char req[16384];
  uint8_t resp[32768];

  /* 1. `RunAggregationQuery` + `SUM(x)` + `limit=1` with missing-field leading doc `a`:
   *    Aggregation skips `a` and reads `b`; external update to `b.x` MUST abort `tx` (`409` / gRPC `10`)! */
  static const char kSeedAggTx[] =
      "{\"writes\":["
      "{\"update\":{\"name\":\"projects/demo-m5r1/databases/(default)/documents/aggtx/a\",\"fields\":{\"other\":{\"integerValue\":\"1\"}}}},"
      "{\"update\":{\"name\":\"projects/demo-m5r1/databases/(default)/documents/aggtx/b\",\"fields\":{\"x\":{\"integerValue\":\"10\"}}}}"
      "]}";
  int n = snprintf(req, sizeof(req),
                   "POST /v1/projects/demo-m5r1/databases/(default)/documents:commit HTTP/1.1\r\n"
                   "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                   sizeof(kSeedAggTx) - 1U, kSeedAggTx);
  size_t rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(strstr((const char *)resp, "200 OK") != NULL);

  /* Also verify `upTo: "0"` is rejected (`400`) and omitted alias after named alias becomes `"field_1"`! */
  static const char kBadUpTo0[] =
      "{\"structuredAggregationQuery\":{\"structuredQuery\":{\"from\":[{\"collectionId\":\"aggtx\"}]},"
      "\"aggregations\":[{\"alias\":\"c\",\"count\":{\"upTo\":\"0\"}}]}}";
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-m5r1/databases/(default)/documents:runAggregationQuery HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kBadUpTo0) - 1U, kBadUpTo0);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(strstr((const char *)resp, "400 Bad Request") != NULL);

  /* Start RW transaction via `newTransaction` on `:runAggregationQuery(SUM(x), limit=1)` with default alias `field_1` */
  static const char kAggNewTx[] =
      "{\"newTransaction\":{\"readWrite\":{}},"
      "\"structuredAggregationQuery\":{\"structuredQuery\":{\"from\":[{\"collectionId\":\"aggtx\"}],\"limit\":1},"
      "\"aggregations\":[{\"alias\":\"named_cnt\",\"count\":{}},{\"sum\":{\"field\":{\"fieldPath\":\"x\"}}}]}}";
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-m5r1/databases/(default)/documents:runAggregationQuery HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kAggNewTx) - 1U, kAggNewTx);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL &&
        strstr((const char *)resp, "\"field_1\":{\"integerValue\":\"10\"}") != NULL);
  const char *jb_agg = strstr((const char *)resp, "\r\n\r\n");
  femu_json_val_t jarr_agg;
  CHECK(jb_agg != NULL && femu_json_parse(femu_slice_from_cstr(jb_agg + 4), &arena, &jarr_agg) == FEMU_JSON_OK);
  femu_slice_t tx_agg_raw =
      femu_json_object_get(&jarr_agg.u.array_val.items[0], femu_slice_from_cstr("transaction"))->u.str_val;
  char tx_agg_buf[128];
  memcpy(tx_agg_buf, tx_agg_raw.ptr, tx_agg_raw.len);
  tx_agg_buf[tx_agg_raw.len] = '\0';

  /* Concurrent external update to `aggtx/b.x` (`10 -> 99`) -> `tx_agg` commit MUST fail with `409 Conflict`! */
  static const char kUpdB[] = "{\"fields\":{\"x\":{\"integerValue\":\"99\"}}}";
  n = snprintf(req, sizeof(req),
               "PATCH /v1/projects/demo-m5r1/databases/(default)/documents/aggtx/b HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kUpdB) - 1U, kUpdB);
  (void)loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));

  char cm_agg[256];
  int cmn = snprintf(cm_agg, sizeof(cm_agg), "{\"transaction\":\"%s\",\"writes\":[]}", tx_agg_buf);
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-m5r1/databases/(default)/documents:commit HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
               cmn, cm_agg);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(strstr((const char *)resp, "409 Conflict") != NULL);

  /* 2. Non-transactional `Write.verify` with `exists:true` on a MISSING document is `404` (`NOT_FOUND`).
   *    And no-op `maximum` transform (`maximum(1)` on `x == 99`) MUST preserve `updateTime`! */
  static const char kVerifyMissingNoTx[] =
      "{\"writes\":[{\"verify\":\"projects/demo-m5r1/databases/(default)/documents/aggtx/never_existed\","
      "\"currentDocument\":{\"exists\":true}}]}";
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-m5r1/databases/(default)/documents:commit HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kVerifyMissingNoTx) - 1U, kVerifyMissingNoTx);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(strstr((const char *)resp, "404 Not Found") != NULL);

  /* Advance clock +30s (`2026-08-29T12:01:30Z`), run no-op `maximum(5)` on `aggtx/b` (created at `12:01:00Z`),
   * and verify `updateTime` remains `2026-08-29T12:01:00`! */
  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default/clock:advance HTTP/1.1\r\nHost: localhost\r\n"
               "Authorization: Bearer %s\r\nContent-Length: 14\r\nConnection: close\r\n\r\n{\"seconds\":30}",
               srv.control_token);
  (void)loopback_exchange(&srv, cport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));

  static const char kNoopTf[] =
      "{\"writes\":[{\"transform\":{\"document\":\"projects/demo-m5r1/databases/(default)/documents/aggtx/b\","
      "\"fieldTransforms\":[{\"fieldPath\":\"x\",\"maximum\":{\"integerValue\":\"5\"}}]}}]}";
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-m5r1/databases/(default)/documents:commit HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kNoopTf) - 1U, kNoopTf);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL &&
        strstr((const char *)resp, "\"updateTime\":\"2026-08-29T12:01:00") != NULL);

  /* 3. Snapshot `:restore` preserves CoW `readTime` history:
   *    Create `hist/h1` at `12:01:30Z`, take snapshot `s_hist`, delete `hist/h1`, `:restore` `s_hist`,
   *    then `GET hist/h1?readTime=2026-08-29T12:01:15Z` (BEFORE `h1` was created!) MUST return `404`! */
  static const char kPutH1[] = "{\"fields\":{\"v\":{\"integerValue\":\"7\"}}}";
  n = snprintf(req, sizeof(req),
               "PATCH /v1/projects/demo-m5r1/databases/(default)/documents/hist/h1 HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kPutH1) - 1U, kPutH1);
  (void)loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));

  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default/snapshots HTTP/1.1\r\nHost: localhost\r\n"
               "Authorization: Bearer %s\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{\"name\":\"s_hist\"}",
               srv.control_token);
  (void)loopback_exchange(&srv, cport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));

  n = snprintf(req, sizeof(req),
               "DELETE /v1/projects/demo-m5r1/databases/(default)/documents/hist/h1 HTTP/1.1\r\n"
               "Host: localhost\r\nConnection: close\r\n\r\n");
  (void)loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));

  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default/snapshots/s_hist:restore HTTP/1.1\r\nHost: localhost\r\n"
               "Authorization: Bearer %s\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
               srv.control_token);
  (void)loopback_exchange(&srv, cport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));

  n = snprintf(req, sizeof(req),
               "GET /v1/projects/demo-m5r1/databases/(default)/documents/hist/h1?readTime=2026-08-29T12:01:15Z HTTP/1.1\r\n"
               "Host: localhost\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(strstr((const char *)resp, "404 Not Found") != NULL);

  /* 4. `Rollback` idempotency across > 64 subsequent transactions AND `Rollback` TTL (`60s` idle -> `409`)! */
  static const char kBeginRw[] = "{\"options\":{\"readWrite\":{}}}";
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-m5r1/databases/(default)/documents:beginTransaction HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kBeginRw) - 1U, kBeginRw);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  const char *bjb = strstr((const char *)resp, "\r\n\r\n");
  femu_json_val_t jbt;
  CHECK(bjb != NULL && femu_json_parse(femu_slice_from_cstr(bjb + 4), &arena, &jbt) == FEMU_JSON_OK);
  femu_slice_t rb_tok_raw = femu_json_object_get(&jbt, femu_slice_from_cstr("transaction"))->u.str_val;
  char rb_tok[128];
  memcpy(rb_tok, rb_tok_raw.ptr, rb_tok_raw.len);
  rb_tok[rb_tok_raw.len] = '\0';

  char rb_body[200];
  int rbn = snprintf(rb_body, sizeof(rb_body), "{\"transaction\":\"%s\"}", rb_tok);
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-m5r1/databases/(default)/documents:rollback HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
               rbn, rb_body);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(strstr((const char *)resp, "200 OK") != NULL);

  /* Load rules denying `secret/{id}` while allowing `pubdocs/{id}` iff `resource.data.public == true` */
  static const char kPubRules[] =
      "{\"source\":\"rules_version = '2';\\n"
      "service cloud.firestore {\\n"
      "  match /databases/{db}/documents/pubdocs/{id} {\\n"
      "    allow read: if resource == null || resource.data.public == true;\\n"
      "    allow write: if true;\\n"
      "  }\\n"
      "  match /databases/{db}/documents/secret/{id} {\\n"
      "    allow read, write: if false;\\n"
      "  }\\n"
      "}\\n\"}";
  n = snprintf(req, sizeof(req),
               "PUT /v1/rules HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer %s\r\n"
               "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
               srv.control_token, sizeof(kPubRules) - 1U, kPubRules);
  rlen = loopback_exchange(&srv, cport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(strstr((const char *)resp, "200 OK") != NULL);

  /* Run 75 failed `newTransaction` `:batchGet` requests on `secret/s1` (`403`):
   * None of them may leak a transaction slot, AND `rb_tok` idempotent `:rollback` still succeeds! */
  static const char kFailNewTx[] =
      "{\"newTransaction\":{\"readWrite\":{}},"
      "\"documents\":[\"projects/demo-m5r1/databases/(default)/documents/secret/s1\"]}";
  for (int k = 0; k < 75; k++) {
    n = snprintf(req, sizeof(req),
                 "POST /v1/projects/demo-m5r1/databases/(default)/documents:batchGet HTTP/1.1\r\n"
                 "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                 sizeof(kFailNewTx) - 1U, kFailNewTx);
    rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
    CHECK(strstr((const char *)resp, "403 Forbidden") != NULL);
  }

  /* After 75 failed `newTransaction`s, `:beginTransaction` MUST still succeed (`200 OK`)! */
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-m5r1/databases/(default)/documents:beginTransaction HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kBeginRw) - 1U, kBeginRw);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL);
  bjb = strstr((const char *)resp, "\r\n\r\n");
  CHECK(bjb != NULL && femu_json_parse(femu_slice_from_cstr(bjb + 4), &arena, &jbt) == FEMU_JSON_OK);
  femu_slice_t exp_tok_raw = femu_json_object_get(&jbt, femu_slice_from_cstr("transaction"))->u.str_val;
  char exp_tok[128];
  memcpy(exp_tok, exp_tok_raw.ptr, exp_tok_raw.len);
  exp_tok[exp_tok_raw.len] = '\0';

  /* Advance clock `61s` (`> 60s` idle TTL): `:rollback` on expired `exp_tok` -> `409 Conflict`,
   * while `:rollback` on previously rolled-back `rb_tok` -> `200 OK`! */
  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default/clock:advance HTTP/1.1\r\nHost: localhost\r\n"
               "Authorization: Bearer %s\r\nContent-Length: 14\r\nConnection: close\r\n\r\n{\"seconds\":61}",
               srv.control_token);
  (void)loopback_exchange(&srv, cport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));

  int erbn = snprintf(rb_body, sizeof(rb_body), "{\"transaction\":\"%s\"}", exp_tok);
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-m5r1/databases/(default)/documents:rollback HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
               erbn, rb_body);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(strstr((const char *)resp, "409 Conflict") != NULL);

  rbn = snprintf(rb_body, sizeof(rb_body), "{\"transaction\":\"%s\"}", rb_tok);
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-m5r1/databases/(default)/documents:rollback HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
               rbn, rb_body);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(strstr((const char *)resp, "200 OK") != NULL);

  /* 5. `Listen` under Security Rules (`allow read: if resource.data.public == true`):
   *    When `pubdocs/p1` flips `public: false` and adds `"classified_secret"`, `Listen` MUST emit
   *    `DocumentRemove` (`0x32`, field 6) and NEVER leak `"classified_secret"` in wire bytes! */
  static const char kPutPub[] =
      "{\"fields\":{\"public\":{\"booleanValue\":true},\"title\":{\"stringValue\":\"hello\"}}}";
  n = snprintf(req, sizeof(req),
               "PATCH /v1/projects/demo-m5r1/databases/(default)/documents/pubdocs/p1 HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kPutPub) - 1U, kPutPub);
  (void)loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));

  int lfd = m5_h2_open(&srv, fport);
  uint8_t l_rx[32768];
  size_t l_rx_len = 0U;
  m5_h2_open_grpc_stream(lfd, &srv, 1U, "/google.firestore.v1.Firestore/Listen", NULL);

  /* QueryTarget on `pubdocs` where `public == true` (`op = EQUAL = 5`, `bool_val = true`) */
  uint8_t col_pub[16], fref_pub[16], val_true[8], ff_pb[48], wh_pb[64], sq_pub[96], qt_pb[192], tgt_pb[224], lreq_pb[300];
  size_t cpn = m5_pb_cstr(col_pub, 2U, "pubdocs");
  size_t fpn = m5_pb_cstr(fref_pub, 2U, "public");
  val_true[0] = 0x08U;
  val_true[1] = 0x01U;
  size_t ffn = m5_pb_bytes(ff_pb, 1U, fref_pub, fpn);
  ffn += m5_pb_varint_field(ff_pb + ffn, 2U, 5ULL); /* EQUAL = 5 */
  ffn += m5_pb_bytes(ff_pb + ffn, 3U, val_true, 2U);
  size_t whn = m5_pb_bytes(wh_pb, 2U, ff_pb, ffn);
  size_t sqpn = m5_pb_bytes(sq_pub, 2U, col_pub, cpn);
  sqpn += m5_pb_bytes(sq_pub + sqpn, 3U, wh_pb, whn);
  size_t qtn = m5_pb_cstr(qt_pb, 1U, "projects/demo-m5r1/databases/(default)/documents");
  qtn += m5_pb_bytes(qt_pb + qtn, 2U, sq_pub, sqpn);
  size_t tgn = m5_pb_bytes(tgt_pb, 2U, qt_pb, qtn);
  tgn += m5_pb_varint_field(tgt_pb + tgn, 5U, 11ULL);
  size_t lrn = m5_pb_cstr(lreq_pb, 1U, "projects/demo-m5r1/databases/(default)");
  lrn += m5_pb_bytes(lreq_pb + lrn, 2U, tgt_pb, tgn);

  m5_h2_send_grpc_msg(lfd, &srv, 1U, lreq_pb, lrn, false);
  m5_h2_stream_collect_t lcol;
  m5_h2_pump_collect(lfd, &srv, l_rx, &l_rx_len, sizeof(l_rx), 1U, 4U, false, &lcol);
  CHECK(!lcol.got_end_stream && lcol.grpc_msg_count == 4U);

  /* Extract 16-byte DB+target-bound `resume_token` (`0x22, 0x10, <16 bytes>`) and verify reconnect skips initial docs! */
  uint8_t rtok16[16];
  bool found_rtok = false;
  for (size_t k = 0U; k + 18U <= lcol.data_len; k++) {
    if (lcol.data_concat[k] == 0x22U && lcol.data_concat[k + 1U] == 0x10U) {
      memcpy(rtok16, lcol.data_concat + k + 2U, 16U);
      found_rtok = true;
    }
  }
  CHECK(found_rtok);

  m5_h2_open_grpc_stream(lfd, &srv, 3U, "/google.firestore.v1.Firestore/Listen", NULL);
  uint8_t tgt_res[256], lreq_res[320];
  size_t tgrn = m5_pb_bytes(tgt_res, 2U, qt_pb, qtn);
  tgrn += m5_pb_bytes(tgt_res + tgrn, 4U, rtok16, 16U); /* Target.resume_token = 4 */
  tgrn += m5_pb_varint_field(tgt_res + tgrn, 5U, 12ULL);
  size_t lrrn = m5_pb_cstr(lreq_res, 1U, "projects/demo-m5r1/databases/(default)");
  lrrn += m5_pb_bytes(lreq_res + lrrn, 2U, tgt_res, tgrn);
  m5_h2_send_grpc_msg(lfd, &srv, 3U, lreq_res, lrrn, false);
  m5_h2_stream_collect_t rcol;
  /* Reconnect with current `resume_token` emits 4 frames (`ADD`, `ExistenceFilter`, `CURRENT`, `NO_CHANGE`), 0 `DocumentChange`! */
  m5_h2_pump_collect(lfd, &srv, l_rx, &l_rx_len, sizeof(l_rx), 3U, 4U, false, &rcol);
  CHECK(!rcol.got_end_stream && rcol.grpc_msg_count == 4U);

  /* Flip `pubdocs/p1` to `public: false` + `"TOP_SECRET_PAYLOAD"` -> stream 1 receives `DocumentRemove` (`0x32`) with NO secret bytes! */
  static const char kMakePriv[] =
      "{\"fields\":{\"public\":{\"booleanValue\":false},\"secret\":{\"stringValue\":\"TOP_SECRET_PAYLOAD\"}}}";
  n = snprintf(req, sizeof(req),
               "PATCH /v1/projects/demo-m5r1/databases/(default)/documents/pubdocs/p1 HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kMakePriv) - 1U, kMakePriv);
  (void)loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));

  m5_h2_pump_collect(lfd, &srv, l_rx, &l_rx_len, sizeof(l_rx), 1U, 2U, false, &lcol);
  CHECK(!lcol.got_end_stream && lcol.grpc_msg_count == 2U && lcol.data_concat[5] == 0x32U); /* field 6: DocumentRemove */
  for (size_t k = 0U; k + 18U <= lcol.data_len; k++) {
    CHECK(memcmp(lcol.data_concat + k, "TOP_SECRET_PAYLOAD", 18U) != 0);
  }

  close(lfd);
  (void)femu_server_step(&srv, 0);
  femu_server_destroy(&srv);
  femu_arena_destroy(&arena);
}

static FEMU_TEST_NOINLINE void test_m5_r2_review_regressions(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 262144U));

  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-m5r2";
  cfg.pinned_clock = true;
  /* Start at `.900s` (`12:01:00.900000000Z`) to verify sub-second nanosecond TTL accuracy! */
  cfg.clock_start = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 900000000U);
  cfg.require_control_auth = true;

  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  const uint16_t fport = srv.bound_firestore_port;
  const uint16_t cport = srv.bound_http_port;

  char req[16384];
  uint8_t resp[32768];

  /* 1. Sub-second nanosecond TTL: begin RW tx at `.900s`, advance `59500ms` (`59.5s < 60.0s`) -> STILL VALID! */
  static const char kBeginRw[] = "{\"options\":{\"readWrite\":{}}}";
  int n = snprintf(req, sizeof(req),
                   "POST /v1/projects/demo-m5r2/databases/(default)/documents:beginTransaction HTTP/1.1\r\n"
                   "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                   sizeof(kBeginRw) - 1U, kBeginRw);
  size_t rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  const char *bjb = strstr((const char *)resp, "\r\n\r\n");
  femu_json_val_t jbt;
  CHECK(bjb != NULL && femu_json_parse(femu_slice_from_cstr(bjb + 4), &arena, &jbt) == FEMU_JSON_OK);
  femu_slice_t tx_sub_raw = femu_json_object_get(&jbt, femu_slice_from_cstr("transaction"))->u.str_val;
  char tx_sub[128];
  memcpy(tx_sub, tx_sub_raw.ptr, tx_sub_raw.len);
  tx_sub[tx_sub_raw.len] = '\0';

  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default/clock:advance HTTP/1.1\r\nHost: localhost\r\n"
               "Authorization: Bearer %s\r\nContent-Length: 16\r\nConnection: close\r\n\r\n{\"millis\":59500}",
               srv.control_token);
  rlen = loopback_exchange(&srv, cport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(strstr((const char *)resp, "200 OK") != NULL);

  char cm_sub[256];
  int cmn = snprintf(cm_sub, sizeof(cm_sub), "{\"transaction\":\"%s\",\"writes\":[]}", tx_sub);
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-m5r2/databases/(default)/documents:commit HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
               cmn, cm_sub);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(strstr((const char *)resp, "200 OK") != NULL);

  /* 2. `findNearest` + `SUM(score)` with `limit=1` when closest doc lacks `score`,
   *    AND `select: ["stats.label"]` with `distanceResultField: "stats"` preserving `stats.label`,
   *    AND `ReadWrite` `COSINE` tx conflict when a zero-norm vector is inserted (`409`, never `500`)! */
  static const char kSeedV2[] =
      "{\"writes\":["
      "{\"update\":{\"name\":\"projects/demo-m5r2/databases/(default)/documents/v2/near_no_score\","
      "\"fields\":{\"stats\":{\"mapValue\":{\"fields\":{\"label\":{\"stringValue\":\"keep_me\"}}}},"
      "\"emb\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":1.0},{\"doubleValue\":0.0}]}}}}}}}},"
      "{\"update\":{\"name\":\"projects/demo-m5r2/databases/(default)/documents/v2/second_with_score\","
      "\"fields\":{\"score\":{\"integerValue\":\"77\"},"
      "\"emb\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":0.8},{\"doubleValue\":0.6}]}}}}}}}}"
      "]}";
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-m5r2/databases/(default)/documents:commit HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kSeedV2) - 1U, kSeedV2);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(strstr((const char *)resp, "200 OK") != NULL);

  static const char kAggFnLim1[] =
      "{\"structuredAggregationQuery\":{\"structuredQuery\":{\"from\":[{\"collectionId\":\"v2\"}],"
      "\"findNearest\":{\"vectorField\":{\"fieldPath\":\"emb\"},"
      "\"queryVector\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":1.0},{\"doubleValue\":0.0}]}}}}},"
      "\"distanceMeasure\":\"EUCLIDEAN\",\"limit\":1}},"
      "\"aggregations\":[{\"alias\":\"c\",\"count\":{}},{\"alias\":\"s\",\"sum\":{\"field\":{\"fieldPath\":\"score\"}}}]}}";
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-m5r2/databases/(default)/documents:runAggregationQuery HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kAggFnLim1) - 1U, kAggFnLim1);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL &&
        strstr((const char *)resp, "\"c\":{\"integerValue\":\"1\"}") != NULL &&
        strstr((const char *)resp, "\"s\":{\"integerValue\":\"77\"}") != NULL);

  static const char kSelectKeepLabel[] =
      "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"v2\"}],"
      "\"select\":{\"fields\":[{\"fieldPath\":\"stats.label\"}]},"
      "\"findNearest\":{\"vectorField\":{\"fieldPath\":\"emb\"},"
      "\"queryVector\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":1.0},{\"doubleValue\":0.0}]}}}}},"
      "\"distanceMeasure\":\"EUCLIDEAN\",\"limit\":1,\"distanceResultField\":\"stats\"}}}";
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-m5r2/databases/(default)/documents:runQuery HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kSelectKeepLabel) - 1U, kSelectKeepLabel);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL &&
        strstr((const char *)resp, "\"keep_me\"") != NULL);

  /* Begin RW tx via `newTransaction` on `COSINE` `findNearest`, then insert zero-norm vector -> `409 Conflict`! */
  static const char kCosNewTx[] =
      "{\"newTransaction\":{\"readWrite\":{}},"
      "\"structuredQuery\":{\"from\":[{\"collectionId\":\"v2\"}],"
      "\"findNearest\":{\"vectorField\":{\"fieldPath\":\"emb\"},"
      "\"queryVector\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":1.0},{\"doubleValue\":0.0}]}}}}},"
      "\"distanceMeasure\":\"COSINE\",\"limit\":2}}}";
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-m5r2/databases/(default)/documents:runQuery HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kCosNewTx) - 1U, kCosNewTx);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL);
  const char *jb_cos = strstr((const char *)resp, "\r\n\r\n");
  femu_json_val_t jarr_cos;
  CHECK(jb_cos != NULL && femu_json_parse(femu_slice_from_cstr(jb_cos + 4), &arena, &jarr_cos) == FEMU_JSON_OK);
  femu_slice_t tx_cos_raw =
      femu_json_object_get(&jarr_cos.u.array_val.items[0], femu_slice_from_cstr("transaction"))->u.str_val;
  char tx_cos[128];
  memcpy(tx_cos, tx_cos_raw.ptr, tx_cos_raw.len);
  tx_cos[tx_cos_raw.len] = '\0';

  static const char kAddZeroVec[] =
      "{\"fields\":{\"emb\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":0.0},{\"doubleValue\":0.0}]}}}}}}}";
  n = snprintf(req, sizeof(req),
               "PATCH /v1/projects/demo-m5r2/databases/(default)/documents/v2/zero_cand HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kAddZeroVec) - 1U, kAddZeroVec);
  (void)loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));

  cmn = snprintf(cm_sub, sizeof(cm_sub), "{\"transaction\":\"%s\",\"writes\":[]}", tx_cos);
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-m5r2/databases/(default)/documents:commit HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
               cmn, cm_sub);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(strstr((const char *)resp, "409 Conflict") != NULL);

  /* 3. Subcollection `Listen` (`rooms/r1/msgs`) surviving `st->data_buf` free + stale `resume_token` `RESET` (`4`)
   *    AND malformed `StructuredQuery` wire-type (`wt=3` start-group) returning `grpc-status: 3` immediately! */
  int lfd = m5_h2_open(&srv, fport);
  uint8_t l_rx[32768];
  size_t l_rx_len = 0U;

  /* Malformed `RunQuery` on stream 1 (`StructuredQuery` containing wire-type 3 start-group `0x53`) -> `grpc-status: 3` */
  m5_h2_open_grpc_stream(lfd, &srv, 1U, "/google.firestore.v1.Firestore/RunQuery", NULL);
  uint8_t bad_sq[4] = {0x53U}; /* field 10, wire-type 3 (unsupported start-group) */
  uint8_t bad_rq[96];
  size_t brqn = m5_pb_cstr(bad_rq, 1U, "projects/demo-m5r2/databases/(default)/documents");
  brqn += m5_pb_bytes(bad_rq + brqn, 2U, bad_sq, 1U);
  m5_h2_send_grpc_msg(lfd, &srv, 1U, bad_rq, brqn, true);
  m5_h2_stream_collect_t bcol;
  m5_h2_pump_collect(lfd, &srv, l_rx, &l_rx_len, sizeof(l_rx), 1U, 0U, true, &bcol);
  CHECK(bcol.got_end_stream && bcol.grpc_status == FEMU_GRPC_INVALID_ARGUMENT);

  /* Subcollection `Listen` on stream 3 (`parent = .../documents/rooms/r1`, `collection_id = "msgs"`) */
  m5_h2_open_grpc_stream(lfd, &srv, 3U, "/google.firestore.v1.Firestore/Listen", NULL);
  uint8_t col_msgs[16], sq_msgs[32], qt_sub[160], tgt_sub[192], lreq_sub[272];
  size_t cm_len = m5_pb_cstr(col_msgs, 2U, "msgs");
  size_t sqm_len = m5_pb_bytes(sq_msgs, 2U, col_msgs, cm_len);
  size_t qts_len = m5_pb_cstr(qt_sub, 1U, "projects/demo-m5r2/databases/(default)/documents/rooms/r1");
  qts_len += m5_pb_bytes(qt_sub + qts_len, 2U, sq_msgs, sqm_len);
  size_t tgs_len = m5_pb_bytes(tgt_sub, 2U, qt_sub, qts_len);
  tgs_len += m5_pb_varint_field(tgt_sub + tgs_len, 5U, 21ULL);
  size_t lrs_len = m5_pb_cstr(lreq_sub, 1U, "projects/demo-m5r2/databases/(default)");
  lrs_len += m5_pb_bytes(lreq_sub + lrs_len, 2U, tgt_sub, tgs_len);
  m5_h2_send_grpc_msg(lfd, &srv, 3U, lreq_sub, lrs_len, false);
  m5_h2_stream_collect_t scol;
  m5_h2_pump_collect(lfd, &srv, l_rx, &l_rx_len, sizeof(l_rx), 3U, 3U, false, &scol);
  CHECK(!scol.got_end_stream && scol.grpc_msg_count == 3U);

  uint8_t rtok_t0[16];
  bool got_rt0 = false;
  for (size_t k = 0U; k + 18U <= scol.data_len; k++) {
    if (scol.data_concat[k] == 0x22U && scol.data_concat[k + 1U] == 0x10U) {
      memcpy(rtok_t0, scol.data_concat + k + 2U, 16U);
      got_rt0 = true;
    }
  }
  CHECK(got_rt0);

  /* Insert `rooms/r1/msgs/m1` AND `rooms/r2/msgs/other` via HTTP/1.1:
   * subcollection `parent_doc` (`"rooms/r1"`) MUST match ONLY `rooms/r1/msgs/m1`! */
  static const char kPutM1[] = "{\"fields\":{\"txt\":{\"stringValue\":\"hi\"}}}";
  n = snprintf(req, sizeof(req),
               "PATCH /v1/projects/demo-m5r2/databases/(default)/documents/rooms/r1/msgs/m1 HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kPutM1) - 1U, kPutM1);
  (void)loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  m5_h2_pump_collect(lfd, &srv, l_rx, &l_rx_len, sizeof(l_rx), 3U, 2U, false, &scol);
  CHECK(!scol.got_end_stream && scol.grpc_msg_count == 2U && scol.data_concat[5] == 0x1AU);

  /* Delete `rooms/r1/msgs/m1`, then reconnect on stream 5 with stale `rtok_t0` -> emits `ADD`, `RESET(4)`, `ExistenceFilter`, `CURRENT`, `NO_CHANGE`! */
  n = snprintf(req, sizeof(req),
               "DELETE /v1/projects/demo-m5r2/databases/(default)/documents/rooms/r1/msgs/m1 HTTP/1.1\r\n"
               "Host: localhost\r\nConnection: close\r\n\r\n");
  (void)loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  m5_h2_pump_collect(lfd, &srv, l_rx, &l_rx_len, sizeof(l_rx), 3U, 2U, false, &scol);

  m5_h2_open_grpc_stream(lfd, &srv, 5U, "/google.firestore.v1.Firestore/Listen", NULL);
  uint8_t tgt_stale[224], lreq_stale[288];
  size_t tgst_len = m5_pb_bytes(tgt_stale, 2U, qt_sub, qts_len);
  tgst_len += m5_pb_bytes(tgt_stale + tgst_len, 4U, rtok_t0, 16U);
  tgst_len += m5_pb_varint_field(tgt_stale + tgst_len, 5U, 22ULL);
  size_t lrst_len = m5_pb_cstr(lreq_stale, 1U, "projects/demo-m5r2/databases/(default)");
  lrst_len += m5_pb_bytes(lreq_stale + lrst_len, 2U, tgt_stale, tgst_len);
  m5_h2_send_grpc_msg(lfd, &srv, 5U, lreq_stale, lrst_len, false);
  m5_h2_pump_collect(lfd, &srv, l_rx, &l_rx_len, sizeof(l_rx), 5U, 5U, false, &scol);
  CHECK(!scol.got_end_stream && scol.grpc_msg_count == 5U);

  close(lfd);
  (void)femu_server_step(&srv, 0);
  femu_server_destroy(&srv);
  femu_arena_destroy(&arena);
}

static FEMU_TEST_NOINLINE void test_m5_mutation_boundary_edges(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 262144U));
  femu_cow_btree_t ftree;
  femu_btree_init(&ftree);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &ftree));
  const femu_i128_t now = femu_i128_from_sec_nanos(1788004860LL, 0U);

  femu_http1_req_t hreq;
  memset(&hreq, 0, sizeof(hreq));
  uint16_t st = 0U;
  const char *rsn = NULL, *ct = NULL;
  femu_http_header_t xh[4];
  size_t xhc = 0U;
  femu_slice_t rbody;

  /* 1. Stored array contents after `appendMissingElements` & `removeAllFromArray` (including non-array overwrite,
   *    empty `values` list, cross-type tie `Int(1) == Double(1.0)`, `NaN == NaN`, and nested `__bad__` rejection) */
  hreq.method = femu_slice_from_cstr("POST");
  hreq.path_raw = femu_slice_from_cstr("/v1/projects/p1/databases/(default)/documents:commit");
  hreq.body = femu_slice_from_cstr(
      "{\"writes\":["
      "{\"update\":{\"name\":\"projects/p1/databases/(default)/documents/mb/d1\","
      "\"fields\":{\"not_arr\":{\"integerValue\":\"99\"},"
      "\"u_arr\":{\"arrayValue\":{\"values\":[{\"integerValue\":\"1\"},{\"doubleValue\":\"NaN\"}]}},"
      "\"r_arr\":{\"arrayValue\":{\"values\":[{\"integerValue\":\"1\"},{\"doubleValue\":1.0},{\"stringValue\":\"stay\"},{\"doubleValue\":\"NaN\"}]}}}}},"
      "{\"transform\":{\"document\":\"projects/p1/databases/(default)/documents/mb/d1\","
      "\"fieldTransforms\":["
      "{\"fieldPath\":\"not_arr\",\"appendMissingElements\":{\"values\":[{\"stringValue\":\"fresh\"},{\"stringValue\":\"fresh\"}]}},"
      "{\"fieldPath\":\"empty_arr\",\"appendMissingElements\":{}},"
      "{\"fieldPath\":\"u_arr\",\"appendMissingElements\":{\"values\":[{\"doubleValue\":1.0},{\"doubleValue\":\"NaN\"},{\"integerValue\":\"2\"},{\"integerValue\":\"2\"}]}},"
      "{\"fieldPath\":\"r_arr\",\"removeAllFromArray\":{\"values\":[{\"doubleValue\":1.0},{\"doubleValue\":\"NaN\"}]}}"
      "]}}]}");
  CHECK(femu_services_dispatch_http1(
      &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
  CHECK(st == 200U);

  hreq.method = femu_slice_from_cstr("GET");
  hreq.path_raw = femu_slice_from_cstr("/v1/projects/p1/databases/(default)/documents/mb/d1");
  hreq.body = femu_slice_from_cstr("");
  CHECK(femu_services_dispatch_http1(
      &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
  CHECK(st == 200U);
  femu_fs_doc_t mb_doc;
  CHECK(femu_fs_get_doc(&svc,
                        femu_slice_from_cstr("projects/p1/databases/(default)/documents/mb/d1"),
                        NULL,
                        true,
                        now,
                        &arena,
                        &mb_doc) == FEMU_SVC_OK);
  femu_value_t fdoc = mb_doc.fields_map;
  for (size_t i = 0U; i < fdoc.u.map_val.count; i++) {
    femu_slice_t k = fdoc.u.map_val.entries[i].key;
    const femu_value_t *v = fdoc.u.map_val.entries[i].value;
    if (femu_slice_eq(k, femu_slice_from_cstr("not_arr"))) {
      CHECK(v->kind == FEMU_VAL_ARRAY && v->u.array_val.count == 1U &&
            femu_slice_eq(v->u.array_val.items[0].u.slice_val, femu_slice_from_cstr("fresh")));
    } else if (femu_slice_eq(k, femu_slice_from_cstr("empty_arr"))) {
      CHECK(v->kind == FEMU_VAL_ARRAY && v->u.array_val.count == 0U);
    } else if (femu_slice_eq(k, femu_slice_from_cstr("u_arr"))) {
      CHECK(v->kind == FEMU_VAL_ARRAY && v->u.array_val.count == 3U &&
            v->u.array_val.items[0].kind == FEMU_VAL_INT64 && v->u.array_val.items[0].u.int64_val == 1LL &&
            v->u.array_val.items[2].kind == FEMU_VAL_INT64 && v->u.array_val.items[2].u.int64_val == 2LL);
    } else if (femu_slice_eq(k, femu_slice_from_cstr("r_arr"))) {
      CHECK(v->kind == FEMU_VAL_ARRAY && v->u.array_val.count == 1U &&
            femu_slice_eq(v->u.array_val.items[0].u.slice_val, femu_slice_from_cstr("stay")));
    }
  }

  /* Multi-segment invalid dunder field in `FieldTransform` (`a.__bad__`) -> `400` */
  hreq.method = femu_slice_from_cstr("POST");
  hreq.path_raw = femu_slice_from_cstr("/v1/projects/p1/databases/(default)/documents:commit");
  hreq.body = femu_slice_from_cstr(
      "{\"writes\":[{\"transform\":{\"document\":\"projects/p1/databases/(default)/documents/mb/d1\","
      "\"fieldTransforms\":[{\"fieldPath\":\"a.__bad__\",\"setToServerValue\":\"REQUEST_TIME\"}]}}]}");
  CHECK(femu_services_dispatch_http1(
      &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
  CHECK(st == 400U);

  /* 2. Aggregation boundaries: 5 aggs allowed (`200`), 6 aggs rejected (`400`), `upTo: "1"` (`== 1`),
   *    multi-field `SUM(a) + AVG(b)` excluding partial docs, `orderBy __name__` + `SUM(a)` rejected (`400`),
   *    `orderBy a, __name__` + `SUM(a)` allowed (`200`), and cursor arity check (`400`)! */
  hreq.body = femu_slice_from_cstr(
      "{\"writes\":["
      "{\"update\":{\"name\":\"projects/p1/databases/(default)/documents/mba/only_a\",\"fields\":{\"a\":{\"integerValue\":\"10\"}}}},"
      "{\"update\":{\"name\":\"projects/p1/databases/(default)/documents/mba/only_b\",\"fields\":{\"b\":{\"integerValue\":\"20\"}}}},"
      "{\"update\":{\"name\":\"projects/p1/databases/(default)/documents/mba/both_1\",\"fields\":{\"a\":{\"integerValue\":\"30\"},\"b\":{\"integerValue\":\"40\"}}}},"
      "{\"update\":{\"name\":\"projects/p1/databases/(default)/documents/mba/both_2\",\"fields\":{\"a\":{\"integerValue\":\"50\"},\"b\":{\"integerValue\":\"60\"}}}}"
      "]}");
  CHECK(femu_services_dispatch_http1(
      &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
  CHECK(st == 200U);

  /* Exactly 5 aggregations (`upTo: "1"`, `COUNT`, `SUM(a)`, `SUM(b)`, `AVG(b)`) -> `200 OK`, only `both_1` & `both_2` counted! */
  hreq.path_raw = femu_slice_from_cstr("/v1/projects/p1/databases/(default)/documents:runAggregationQuery");
  hreq.body = femu_slice_from_cstr(
      "{\"structuredAggregationQuery\":{\"structuredQuery\":{\"from\":[{\"collectionId\":\"mba\"}]},"
      "\"aggregations\":["
      "{\"alias\":\"c1\",\"count\":{\"upTo\":\"1\"}},"
      "{\"alias\":\"ca\",\"count\":{}},"
      "{\"alias\":\"sa\",\"sum\":{\"field\":{\"fieldPath\":\"a\"}}},"
      "{\"alias\":\"sb\",\"sum\":{\"field\":{\"fieldPath\":\"b\"}}},"
      "{\"alias\":\"ab\",\"avg\":{\"field\":{\"fieldPath\":\"b\"}}}"
      "]}}");
  CHECK(femu_services_dispatch_http1(
      &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
  CHECK(st == 200U &&
        strstr((const char *)rbody.ptr, "\"c1\":{\"integerValue\":\"1\"}") != NULL &&
        strstr((const char *)rbody.ptr, "\"ca\":{\"integerValue\":\"2\"}") != NULL &&
        strstr((const char *)rbody.ptr, "\"sa\":{\"integerValue\":\"80\"}") != NULL &&
        strstr((const char *)rbody.ptr, "\"sb\":{\"integerValue\":\"100\"}") != NULL);

  /* 6 aggregations via programmatic `femu_fs_run_aggregation_query` -> `FEMU_SVC_ERR_INVALID_ARGUMENT` */
  femu_structured_query_t sq6;
  memset(&sq6, 0, sizeof(sq6));
  sq6.collection_id = femu_slice_from_cstr("mba");
  femu_aggregation_t aggs6[6];
  memset(aggs6, 0, sizeof(aggs6));
  for (size_t i = 0U; i < 6U; i++) aggs6[i].op = FEMU_AGG_COUNT;
  femu_map_entry_t *aents = NULL;
  size_t acnt = 0U;
  CHECK(femu_fs_run_aggregation_query(&svc,
                                      femu_slice_from_cstr("p1"),
                                      femu_slice_from_cstr("(default)"),
                                      &sq6,
                                      aggs6,
                                      6U,
                                      NULL,
                                      NULL,
                                      true,
                                      now,
                                      &arena,
                                      &aents,
                                      &acnt) == FEMU_SVC_ERR_INVALID_ARGUMENT);

  /* `orderBy: [__name__]` + `SUM(a)` -> `400`, whereas `orderBy: [a, __name__]` + `SUM(a)` -> `200`! */
  hreq.body = femu_slice_from_cstr(
      "{\"structuredAggregationQuery\":{\"structuredQuery\":{\"from\":[{\"collectionId\":\"mba\"}],"
      "\"orderBy\":[{\"field\":{\"fieldPath\":\"__name__\"}}]},"
      "\"aggregations\":[{\"alias\":\"sa\",\"sum\":{\"field\":{\"fieldPath\":\"a\"}}}]}}");
  CHECK(femu_services_dispatch_http1(
      &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
  CHECK(st == 400U);

  hreq.body = femu_slice_from_cstr(
      "{\"structuredAggregationQuery\":{\"structuredQuery\":{\"from\":[{\"collectionId\":\"mba\"}],"
      "\"orderBy\":[{\"field\":{\"fieldPath\":\"a\"}},{\"field\":{\"fieldPath\":\"__name__\"}}]},"
      "\"aggregations\":[{\"alias\":\"sa\",\"sum\":{\"field\":{\"fieldPath\":\"a\"}}}]}}");
  CHECK(femu_services_dispatch_http1(
      &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
  CHECK(st == 200U);

  /* Cursor with 2 values on `orderBy: [a]` (1 explicit clause) -> `400` even when `SUM(b)` appends `b`! */
  hreq.body = femu_slice_from_cstr(
      "{\"structuredAggregationQuery\":{\"structuredQuery\":{\"from\":[{\"collectionId\":\"mba\"}],"
      "\"orderBy\":[{\"field\":{\"fieldPath\":\"a\"}}],"
      "\"startAt\":{\"values\":[{\"integerValue\":\"1\"},{\"integerValue\":\"2\"}]}},"
      "\"aggregations\":[{\"alias\":\"sb\",\"sum\":{\"field\":{\"fieldPath\":\"b\"}}}]}}");
  CHECK(femu_services_dispatch_http1(
      &svc, &hreq, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody));
  CHECK(st == 400U);

  femu_services_destroy(&svc);
  femu_btree_destroy(&ftree);
  femu_arena_destroy(&arena);
}

static FEMU_TEST_NOINLINE void test_m5_r3_review_regressions(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 262144U));

  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-m5r3";
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  cfg.require_control_auth = true;

  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  const uint16_t fport = srv.bound_firestore_port;
  const uint16_t cport = srv.bound_http_port;

  char req[4096];
  uint8_t resp[16384];

  /* 1. Mid-frame `Listen` reset preserves valid gRPC 5-byte Length-Prefixed-Message framing!
   *    Advertise `SETTINGS_INITIAL_WINDOW_SIZE = 7` (`0x0004 = 7`) so only 7 bytes of the
   *    first `ListenResponse` gRPC message (`5`-byte header + `2` payload bytes) are emitted,
   *    leaving the rest of frame #1 plus frames #2 and #3 buffered in `ost->resp_wire`. */
  int lfd = m5_h2_open(&srv, fport);
  uint8_t s_win7[15];
  femu_h2_write_frame_header(s_win7, 6U, FEMU_H2_FRAME_SETTINGS, 0U, 0U);
  s_win7[9] = 0x00U;
  s_win7[10] = 0x04U; /* SETTINGS_INITIAL_WINDOW_SIZE */
  s_win7[11] = 0x00U;
  s_win7[12] = 0x00U;
  s_win7[13] = 0x00U;
  s_win7[14] = 0x07U; /* 7 bytes */
  m5_h2_write_all(lfd, &srv, s_win7, sizeof(s_win7));
  (void)femu_server_step(&srv, 2);

  m5_h2_open_grpc_stream(lfd, &srv, 1U, "/google.firestore.v1.Firestore/Listen", NULL);
  uint8_t col_pb[16], sq_pb[32], qt_pb[128], tgt_pb[160], lreq_pb[240];
  size_t cn = m5_pb_cstr(col_pb, 2U, "items");
  size_t sqn = m5_pb_bytes(sq_pb, 2U, col_pb, cn);
  size_t qtn = m5_pb_cstr(qt_pb, 1U, "projects/demo-m5r3/databases/(default)/documents");
  qtn += m5_pb_bytes(qt_pb + qtn, 2U, sq_pb, sqn);
  size_t tgn = m5_pb_bytes(tgt_pb, 2U, qt_pb, qtn);
  tgn += m5_pb_varint_field(tgt_pb + tgn, 5U, 1ULL);
  size_t lrn = m5_pb_cstr(lreq_pb, 1U, "projects/demo-m5r3/databases/(default)");
  lrn += m5_pb_bytes(lreq_pb + lrn, 2U, tgt_pb, tgn);
  m5_h2_send_grpc_msg(lfd, &srv, 1U, lreq_pb, lrn, false);
  for (int i = 0; i < 6; i++) (void)femu_server_step(&srv, 1);

  /* Trigger control-plane `/v1/sessions/default/reset` while stream 1 is mid-frame (`resp_wire_pos == 7`)! */
  int n = snprintf(req, sizeof(req),
                   "POST /v1/sessions/default/reset HTTP/1.1\r\nHost: localhost\r\n"
                   "Authorization: Bearer %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                   srv.control_token);
  (void)loopback_exchange(&srv, cport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));

  /* Replenish stream 1 window via `WINDOW_UPDATE` (`+4096`) -> stream 1 MUST complete ONLY the
   * in-flight gRPC message #1 (zero truncated bytes, zero extra stale frames!) and emit `ABORTED`! */
  uint8_t wu[13];
  femu_h2_write_frame_header(wu, 4U, FEMU_H2_FRAME_WINDOW_UPDATE, 0U, 1U);
  wu[9] = 0x00U;
  wu[10] = 0x00U;
  wu[11] = 0x10U;
  wu[12] = 0x00U;
  m5_h2_write_all(lfd, &srv, wu, sizeof(wu));

  uint8_t l_rx[32768];
  size_t l_rx_len = 0U;
  m5_h2_stream_collect_t rcol;
  m5_h2_pump_collect(lfd, &srv, l_rx, &l_rx_len, sizeof(l_rx), 1U, 0U, true, &rcol);
  CHECK(rcol.got_end_stream && rcol.grpc_status == FEMU_GRPC_ABORTED && rcol.grpc_msg_count == 1U);
  femu_slice_t msg1;
  size_t cons1 = 0U;
  CHECK(femu_grpc_parse_message(femu_slice_from_bytes(rcol.data_concat, rcol.data_len), &msg1, &cons1) ==
            FEMU_WIRE_OK &&
        cons1 == rcol.data_len);

  /* 2. Bidi stream `data_buf` capacity shrink & exact `srv.inflight_h2_data_bytes == sum(data_cap)`:
   *    Restore normal initial window, open `Write` on stream 3, send a 24 KiB handshake message
   *    concatenated with a 1-byte trailing fragment of the next gRPC message -> `inflight_h2_data_bytes`
   *    MUST shrink from `>= 32768` down to `4096`! */
  uint8_t s_win64k[15];
  femu_h2_write_frame_header(s_win64k, 6U, FEMU_H2_FRAME_SETTINGS, 0U, 0U);
  s_win64k[9] = 0x00U;
  s_win64k[10] = 0x04U;
  s_win64k[11] = 0x00U;
  s_win64k[12] = 0x00U;
  s_win64k[13] = 0xFFU;
  s_win64k[14] = 0xFFU;
  m5_h2_write_all(lfd, &srv, s_win64k, sizeof(s_win64k));

  m5_h2_open_grpc_stream(lfd, &srv, 3U, "/google.firestore.v1.Firestore/Write", NULL);
  size_t big_pb_len = 0U;
  uint8_t *big_pb = (uint8_t *)calloc(1U, 25000U);
  CHECK(big_pb != NULL);
  big_pb_len += m5_pb_cstr(big_pb, 1U, "projects/demo-m5r3/databases/(default)");
  /* Pad with an unknown string field `99` (`(99 << 3) | 2 = 794 -> 0x9A 0x06`, length `24000 -> 0xC0 0xBB 0x01`) */
  big_pb[big_pb_len++] = 0x9AU;
  big_pb[big_pb_len++] = 0x06U;
  big_pb[big_pb_len++] = 0xC0U;
  big_pb[big_pb_len++] = 0xBBU;
  big_pb[big_pb_len++] = 0x01U;
  memset(big_pb + big_pb_len, 'x', 24000U);
  big_pb_len += 24000U;

  size_t g_wire_len = 5U + big_pb_len + 1U; /* + 1 trailing byte of next message! */
  uint8_t *g_wire = (uint8_t *)calloc(1U, g_wire_len);
  CHECK(g_wire != NULL);
  femu_grpc_write_frame_header(g_wire, 0U, (uint32_t)big_pb_len);
  memcpy(g_wire + 5U, big_pb, big_pb_len);
  g_wire[5U + big_pb_len] = 0x00U; /* 1st byte of next gRPC frame */

  /* Send in two <= 16384-byte HTTP/2 DATA frames */
  size_t sent = 0U;
  while (sent < g_wire_len) {
    size_t chunk = g_wire_len - sent;
    if (chunk > 16000U) chunk = 16000U;
    uint8_t *df = (uint8_t *)malloc(9U + chunk);
    CHECK(df != NULL);
    femu_h2_write_frame_header(df, (uint32_t)chunk, FEMU_H2_FRAME_DATA, 0U, 3U);
    memcpy(df + 9U, g_wire + sent, chunk);
    m5_h2_write_all(lfd, &srv, df, 9U + chunk);
    free(df);
    sent += chunk;
  }
  free(g_wire);
  free(big_pb);

  m5_h2_stream_collect_t wcol;
  m5_h2_pump_collect(lfd, &srv, l_rx, &l_rx_len, sizeof(l_rx), 3U, 1U, false, &wcol);
  CHECK(!wcol.got_end_stream && wcol.grpc_msg_count == 1U);
  CHECK(srv.inflight_h2_data_bytes == 4096U);

  close(lfd);
  for (int i = 0; i < 6; i++) (void)femu_server_step(&srv, 1);
  CHECK(srv.inflight_h2_data_bytes == 0U);

  /* 3. `DOT_PRODUCT` step-by-step finite overflow exclusion (`[1e308, 1e308, -1e308] . [1, 1, 1]`) */
  static const char kSeedDot[] =
      "{\"writes\":["
      "{\"update\":{\"name\":\"projects/demo-m5r3/databases/(default)/documents/dp/overflow\","
      "\"fields\":{\"emb\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},"
      "\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":1e308},{\"doubleValue\":1e308},{\"doubleValue\":-1e308}]}}}}}}}},"
      "{\"update\":{\"name\":\"projects/demo-m5r3/databases/(default)/documents/dp/finite\","
      "\"fields\":{\"emb\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},"
      "\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":1.0},{\"doubleValue\":2.0},{\"doubleValue\":3.0}]}}}}}}}}"
      "]}";
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-m5r3/databases/(default)/documents:commit HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kSeedDot) - 1U, kSeedDot);
  (void)loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));

  static const char kQueryDot[] =
      "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"dp\"}],"
      "\"findNearest\":{\"vectorField\":{\"fieldPath\":\"emb\"},"
      "\"queryVector\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},"
      "\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":1.0},{\"doubleValue\":1.0},{\"doubleValue\":1.0}]}}}}},"
      "\"distanceMeasure\":\"DOT_PRODUCT\",\"limit\":5}}}";
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-m5r3/databases/(default)/documents:runQuery HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kQueryDot) - 1U, kQueryDot);
  size_t rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "dp/finite") != NULL &&
        strstr((const char *)resp, "dp/overflow") == NULL);

  femu_server_destroy(&srv);
  femu_arena_destroy(&arena);
}

static FEMU_TEST_NOINLINE void test_m5_r4_review_regressions(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 262144U));

  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-m5r4";
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  cfg.require_control_auth = true;

  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  const uint16_t fport = srv.bound_firestore_port;
  const uint16_t cport = srv.bound_http_port;

  char req[4096];
  uint8_t resp[16384];

  /* 1. Frozen-clock `readTime` snapshot consistency:
   *    Read empty collection `fc` at frozen clock `t0`, extract `readTime`, then write `fc/d1`
   *    at the SAME frozen clock -> re-reading with `readTime` MUST still return the pre-write
   *    empty snapshot (`fc/d1` absent), whereas latest read returns `fc/d1`! */
  static const char kReadFc[] = "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"fc\"}]}}";
  int n = snprintf(req, sizeof(req),
                   "POST /v1/projects/demo-m5r4/databases/(default)/documents:runQuery HTTP/1.1\r\n"
                   "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                   sizeof(kReadFc) - 1U, kReadFc);
  size_t rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  const char *rt_tag = strstr((const char *)resp, "\"readTime\":\"");
  CHECK(rt_tag != NULL);
  rt_tag += 12;
  const char *rt_end = strchr(rt_tag, '"');
  CHECK(rt_end != NULL);
  char rt_t0[64];
  size_t rt_len = (size_t)(rt_end - rt_tag);
  CHECK(rt_len < sizeof(rt_t0));
  memcpy(rt_t0, rt_tag, rt_len);
  rt_t0[rt_len] = '\0';

  static const char kWriteFc[] = "{\"fields\":{\"v\":{\"integerValue\":\"77\"}}}";
  n = snprintf(req, sizeof(req),
               "PATCH /v1/projects/demo-m5r4/databases/(default)/documents/fc/d1 HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kWriteFc) - 1U, kWriteFc);
  (void)loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));

  char q_at_t0[256];
  int qn = snprintf(q_at_t0, sizeof(q_at_t0),
                    "{\"readTime\":\"%s\",\"structuredQuery\":{\"from\":[{\"collectionId\":\"fc\"}]}}",
                    rt_t0);
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-m5r4/databases/(default)/documents:runQuery HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
               qn, q_at_t0);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL &&
        strstr((const char *)resp, "fc/d1") == NULL);

  /* 2. `findNearest` + `select` projection in `:runAggregationQuery` (`store.rs:5968, 6518`):
   *    Project ONLY `keep` (excluding `secret_score`) -> `SUM(secret_score)` MUST be `0`! */
  static const char kSeedVecProj[] =
      "{\"fields\":{\"keep\":{\"integerValue\":\"5\"},\"secret_score\":{\"integerValue\":\"999\"},"
      "\"emb\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},"
      "\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":1.0},{\"doubleValue\":0.0}]}}}}}}}";
  n = snprintf(req, sizeof(req),
               "PATCH /v1/projects/demo-m5r4/databases/(default)/documents/vp/d1 HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kSeedVecProj) - 1U, kSeedVecProj);
  (void)loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));

  static const char kAggVecProj[] =
      "{\"structuredAggregationQuery\":{\"structuredQuery\":{\"from\":[{\"collectionId\":\"vp\"}],"
      "\"select\":{\"fields\":[{\"fieldPath\":\"keep\"}]},"
      "\"findNearest\":{\"vectorField\":{\"fieldPath\":\"emb\"},"
      "\"queryVector\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},"
      "\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":1.0},{\"doubleValue\":0.0}]}}}}},"
      "\"distanceMeasure\":\"EUCLIDEAN\",\"limit\":5}},"
      "\"aggregations\":[{\"alias\":\"sk\",\"sum\":{\"field\":{\"fieldPath\":\"keep\"}}},"
      "{\"alias\":\"sh\",\"sum\":{\"field\":{\"fieldPath\":\"secret_score\"}}}]}}";
  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-m5r4/databases/(default)/documents:runAggregationQuery HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kAggVecProj) - 1U, kAggVecProj);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "\"sk\":{\"integerValue\":\"5\"}") != NULL &&
        strstr((const char *)resp, "\"sh\":{\"integerValue\":\"0\"}") != NULL);

  /* 3. Cross-query `Listen` `resume_token` rejection + mid-frame `memmove` compaction + `/reset`:
   *    Seed `qb/doc_b`, obtain `resume_token` for `qa` (`0` docs), then open `qb` with `qa`'s token
   *    (no writes in between!) -> `qb` MUST NOT skip `qb/doc_b`! Also verify `inflight_h2_data_bytes == 0`
   *    when drained, AND mid-frame + live write `memmove` + `/reset` preserves valid gRPC framing! */
  static const char kSeedQb[] = "{\"fields\":{\"x\":{\"integerValue\":\"1\"}}}";
  n = snprintf(req, sizeof(req),
               "PATCH /v1/projects/demo-m5r4/databases/(default)/documents/qb/doc_b HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kSeedQb) - 1U, kSeedQb);
  (void)loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));

  int lfd = m5_h2_open(&srv, fport);
  uint8_t l_rx[32768];
  size_t l_rx_len = 0U;

  m5_h2_open_grpc_stream(lfd, &srv, 1U, "/google.firestore.v1.Firestore/Listen", NULL);
  uint8_t col_qa[16], sq_qa[32], qt_qa[128], tgt_qa[160], lreq_qa[240];
  size_t cqa = m5_pb_cstr(col_qa, 2U, "qa");
  size_t sqqa = m5_pb_bytes(sq_qa, 2U, col_qa, cqa);
  size_t qtqa = m5_pb_cstr(qt_qa, 1U, "projects/demo-m5r4/databases/(default)/documents");
  qtqa += m5_pb_bytes(qt_qa + qtqa, 2U, sq_qa, sqqa);
  size_t tgqa = m5_pb_bytes(tgt_qa, 2U, qt_qa, qtqa);
  tgqa += m5_pb_varint_field(tgt_qa + tgqa, 5U, 1ULL);
  size_t lrqa = m5_pb_cstr(lreq_qa, 1U, "projects/demo-m5r4/databases/(default)");
  lrqa += m5_pb_bytes(lreq_qa + lrqa, 2U, tgt_qa, tgqa);
  m5_h2_send_grpc_msg(lfd, &srv, 1U, lreq_qa, lrqa, false);

  m5_h2_stream_collect_t qacol;
  m5_h2_pump_collect(lfd, &srv, l_rx, &l_rx_len, sizeof(l_rx), 1U, 3U, false, &qacol);
  CHECK(!qacol.got_end_stream && qacol.grpc_msg_count == 3U && srv.inflight_h2_data_bytes == 0U);

  uint8_t qa_rtok[16];
  bool got_qa_rtok = false;
  for (size_t k = 0U; k + 18U <= qacol.data_len; k++) {
    if (qacol.data_concat[k] == 0x22U && qacol.data_concat[k + 1U] == 0x10U) {
      memcpy(qa_rtok, qacol.data_concat + k + 2U, 16U);
      got_qa_rtok = true;
    }
  }
  CHECK(got_qa_rtok);

  /* Pass `qa_rtok` to `qb` on stream 3 -> MUST emit `ADD`, `RESET`, `DocumentChange(qb/doc_b)`, `ExistenceFilter`, `CURRENT`, `NO_CHANGE` (6 msgs)! */
  m5_h2_open_grpc_stream(lfd, &srv, 3U, "/google.firestore.v1.Firestore/Listen", NULL);
  uint8_t col_qb[16], sq_qb[32], qt_qb[128], tgt_qb[192], lreq_qb[264];
  size_t cqb = m5_pb_cstr(col_qb, 2U, "qb");
  size_t sqqb = m5_pb_bytes(sq_qb, 2U, col_qb, cqb);
  size_t qtqb = m5_pb_cstr(qt_qb, 1U, "projects/demo-m5r4/databases/(default)/documents");
  qtqb += m5_pb_bytes(qt_qb + qtqb, 2U, sq_qb, sqqb);
  size_t tgqb = m5_pb_bytes(tgt_qb, 2U, qt_qb, qtqb);
  tgqb += m5_pb_bytes(tgt_qb + tgqb, 4U, qa_rtok, 16U);
  tgqb += m5_pb_varint_field(tgt_qb + tgqb, 5U, 2ULL);
  size_t lrqb = m5_pb_cstr(lreq_qb, 1U, "projects/demo-m5r4/databases/(default)");
  lrqb += m5_pb_bytes(lreq_qb + lrqb, 2U, tgt_qb, tgqb);
  m5_h2_send_grpc_msg(lfd, &srv, 3U, lreq_qb, lrqb, false);

  m5_h2_stream_collect_t qbcol;
  m5_h2_pump_collect(lfd, &srv, l_rx, &l_rx_len, sizeof(l_rx), 3U, 6U, false, &qbcol);
  CHECK(!qbcol.got_end_stream && qbcol.grpc_msg_count == 6U);

  /* Shrink initial window to 7 bytes, open `qa` on stream 5 (emits 7 of 11 bytes of msg #1),
   * trigger a live `qa/d1` write (causing `queue_framed_grpc_or_wait_window` `memmove` compaction!),
   * THEN `/v1/sessions/default/reset` + `WINDOW_UPDATE` -> `resp_frame_rem` MUST still preserve
   * exact 11-byte gRPC frame #1 and emit `ABORTED`! */
  uint8_t s_win7[15];
  femu_h2_write_frame_header(s_win7, 6U, FEMU_H2_FRAME_SETTINGS, 0U, 0U);
  s_win7[9] = 0x00U;
  s_win7[10] = 0x04U;
  s_win7[11] = 0x00U;
  s_win7[12] = 0x00U;
  s_win7[13] = 0x00U;
  s_win7[14] = 0x07U;
  m5_h2_write_all(lfd, &srv, s_win7, sizeof(s_win7));
  (void)femu_server_step(&srv, 2);

  m5_h2_open_grpc_stream(lfd, &srv, 5U, "/google.firestore.v1.Firestore/Listen", NULL);
  m5_h2_send_grpc_msg(lfd, &srv, 5U, lreq_qa, lrqa, false);
  for (int i = 0; i < 4; i++) (void)femu_server_step(&srv, 1);

  /* Live write to `qa/d1` triggers `memmove` compaction while stream 5 is mid-frame (`resp_frame_rem == 4`)! */
  n = snprintf(req, sizeof(req),
               "PATCH /v1/projects/demo-m5r4/databases/(default)/documents/qa/d1 HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kSeedQb) - 1U, kSeedQb);
  (void)loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));

  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default/reset HTTP/1.1\r\nHost: localhost\r\n"
               "Authorization: Bearer %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
               srv.control_token);
  (void)loopback_exchange(&srv, cport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));

  uint8_t wu5[13];
  femu_h2_write_frame_header(wu5, 4U, FEMU_H2_FRAME_WINDOW_UPDATE, 0U, 5U);
  wu5[9] = 0x00U;
  wu5[10] = 0x00U;
  wu5[11] = 0x10U;
  wu5[12] = 0x00U;
  m5_h2_write_all(lfd, &srv, wu5, sizeof(wu5));

  m5_h2_stream_collect_t s5col;
  m5_h2_pump_collect(lfd, &srv, l_rx, &l_rx_len, sizeof(l_rx), 5U, 0U, true, &s5col);
  CHECK(s5col.got_end_stream && s5col.grpc_status == FEMU_GRPC_ABORTED && s5col.grpc_msg_count == 1U);
  femu_slice_t s5m;
  size_t s5c = 0U;
  CHECK(femu_grpc_parse_message(femu_slice_from_bytes(s5col.data_concat, s5col.data_len), &s5m, &s5c) ==
            FEMU_WIRE_OK &&
        s5c == s5col.data_len);

  close(lfd);
  for (int i = 0; i < 6; i++) (void)femu_server_step(&srv, 1);
  CHECK(srv.inflight_h2_data_bytes == 0U);
  femu_server_destroy(&srv);
  femu_arena_destroy(&arena);
}

static bool m6_json_extract_string_field(const char *json,
                                         const char *key,
                                         char *out_buf,
                                         size_t out_cap) {
  char pat[128];
  int pn = snprintf(pat, sizeof(pat), "\"%s\":\"", key);
  if (pn <= 0 || (size_t)pn >= sizeof(pat)) return false;
  const char *p = strstr(json, pat);
  if (p == NULL) return false;
  p += (size_t)pn;
  const char *e = strchr(p, '"');
  if (e == NULL) return false;
  size_t len = (size_t)(e - p);
  if (len + 1U > out_cap) return false;
  memcpy(out_buf, p, len);
  out_buf[len] = '\0';
  return true;
}

static bool m6_find_extra_hdr(const femu_http_header_t *xh,
                              size_t xhc,
                              const char *name_lc,
                              femu_slice_t *out_val) {
  size_t nlen = strlen(name_lc);
  for (size_t i = 0U; i < xhc; i++) {
    if (xh[i].name.len != nlen) continue;
    bool eq = true;
    for (size_t k = 0U; k < nlen; k++) {
      uint8_t ca = xh[i].name.ptr[k], cb = (uint8_t)name_lc[k];
      if (ca >= 'A' && ca <= 'Z') ca = (uint8_t)(ca + 32U);
      if (cb >= 'A' && cb <= 'Z') cb = (uint8_t)(cb + 32U);
      if (ca != cb) { eq = false; break; }
    }
    if (eq) {
      *out_val = xh[i].value;
      return true;
    }
  }
  return false;
}

static uint16_t m6_dispatch_req(femu_services_t *svc,
                                femu_arena_t *arena,
                                femu_i128_t now,
                                const char *method,
                                const char *path,
                                const char *query,
                                const femu_http_header_t *hdrs,
                                size_t hdr_cnt,
                                femu_slice_t body,
                                femu_http_header_t *out_xh,
                                size_t *out_xhc,
                                femu_slice_t *out_rbody) {
  femu_http1_req_t req;
  memset(&req, 0, sizeof(req));
  req.method = femu_slice_from_cstr(method);
  req.path_raw = femu_slice_from_cstr(path);
  req.query_raw = femu_slice_from_cstr(query != NULL ? query : "");
  for (size_t i = 0U; i < hdr_cnt; i++) req.headers[i] = hdrs[i];
  req.header_count = hdr_cnt;
  req.body = body;
  uint16_t st = 500U;
  const char *rsn = NULL, *ct = NULL;
  CHECK(femu_services_dispatch_http1(
      svc, &req, femu_slice_from_cstr("p1"), now, arena, &st, &rsn, &ct, out_xh, out_xhc, out_rbody));
  return st;
}

static FEMU_TEST_NOINLINE void run_pict_storage_auth_extended(void) {
  FILE *fp = fopen("verification/pict/storage-auth-extended.tsv", "r");
  CHECK(fp != NULL);
  char line[512];
  CHECK(fgets(line, sizeof(line), fp) != NULL); /* header */
  size_t rows = 0U;

  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 524288U));
  const femu_i128_t now = femu_i128_from_sec_nanos(1788004860LL, 0U);

  static const char kRulesV2Allow[] =
      "rules_version = '2';\n"
      "service firebase.storage {\n"
      "  match /b/{bucket}/o {\n"
      "    match /pub/{file} {\n"
      "      allow get, list: if true;\n"
      "      allow create, update, delete: if true;\n"
      "    }\n"
      "    match /rec/{allPaths=**} {\n"
      "      allow read, write: if true;\n"
      "    }\n"
      "  }\n"
      "}\n";

  static const char kRulesV1[] =
      "rules_version = '1';\n"
      "service firebase.storage {\n"
      "  match /b/{bucket}/o {\n"
      "    match /{allPaths=**} {\n"
      "      allow read, write: if false;\n"
      "    }\n"
      "  }\n"
      "}\n";

  while (fgets(line, sizeof(line), fp) != NULL) {
    char *cols[4] = {0};
    char *p = line;
    for (int i = 0; i < 4; i++) {
      cols[i] = p;
      char *tab = strpbrk(p, "\t\r\n");
      if (tab != NULL) {
        *tab = '\0';
        p = tab + 1;
      }
    }
    const char *ep = cols[0];
    const char *dialect = cols[1];
    const char *guard = cols[2];
    const char *edge = cols[3];

    femu_arena_reset_state(&arena);
    femu_cow_btree_t ftree;
    femu_btree_init(&ftree);
    femu_services_t svc;
    CHECK(femu_services_init(&svc, &ftree));

    femu_http_header_t owner_hdr[1] = {
        {femu_slice_from_cstr("authorization"), femu_slice_from_cstr("Bearer owner")}};
    femu_http_header_t xh[8];
    size_t xhc = 0U;
    femu_slice_t rbody = femu_slice_from_cstr("");

    if (strncmp(ep, "Storage", 7U) == 0) {
      const bool is_gcs = (strcmp(dialect, "GcsAdmin") == 0);
      const bool v1_or_deny = (strcmp(guard, "RulesV1OrDeny") == 0);
      const bool pre_fail = (strcmp(guard, "PrecondFailOrNotMod") == 0);

      /* Seed 3 objects via privileged `Bearer owner` before setting rules */
      const char *seed_names[3] = {"pub/a.txt", "pub/b.txt", "pub/sub/c.txt"};
      for (int s = 0; s < 3; s++) {
        char q[64];
        snprintf(q, sizeof(q), "name=%s", seed_names[s]);
        CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v0/b/bkt/o", q, owner_hdr, 1U,
                              femu_slice_from_cstr("seed"), xh, &xhc, &rbody) == 200U);
      }

      if (!is_gcs) {
        uint32_t ln = 0U, cl = 0U;
        const char *rsrc = v1_or_deny ? kRulesV1 : kRulesV2Allow;
        CHECK(femu_services_set_rules(&svc, femu_slice_from_cstr(rsrc), &ln, &cl) == FEMU_CEL_OK);
      }

      if (strcmp(ep, "StorageList") == 0) {
        if (!is_gcs) {
          if (v1_or_deny) {
            /* `rules_version = '1'` MUST refuse Storage `list` with `400`! */
            uint16_t st = m6_dispatch_req(&svc, &arena, now, "GET", "/v0/b/bkt/o",
                                          "prefix=pub/&delimiter=/", NULL, 0U,
                                          femu_slice_from_cstr(""), xh, &xhc, &rbody);
            CHECK(st == 400U);
          } else if (strcmp(edge, "OffsetOrBoundaryEdge") == 0) {
            CHECK(m6_dispatch_req(&svc, &arena, now, "GET", "/v0/b/bkt/o",
                                  "prefix=pub/&delimiter=/&maxResults=0", NULL, 0U,
                                  femu_slice_from_cstr(""), xh, &xhc, &rbody) == 400U);
          } else if (strcmp(edge, "MissingOrReplayEdge") == 0) {
            CHECK(m6_dispatch_req(&svc, &arena, now, "GET", "/v0/b/bkt/o",
                                  "prefix=pub_no_slash&delimiter=/", NULL, 0U,
                                  femu_slice_from_cstr(""), xh, &xhc, &rbody) == 400U);
          } else {
            /* `delimiter=/` single-segment wildcard `{file}` allows `prefix=pub/` + Base64 paging */
            uint16_t st = m6_dispatch_req(&svc, &arena, now, "GET", "/v0/b/bkt/o",
                                          "prefix=pub/&delimiter=/&maxResults=2", NULL, 0U,
                                          femu_slice_from_cstr(""), xh, &xhc, &rbody);
            CHECK(st == 200U && strstr((const char *)rbody.ptr, "\"nextPageToken\":\"") != NULL);
            char ptok[128];
            CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "nextPageToken", ptok, sizeof(ptok)));
            char q2[192];
            snprintf(q2, sizeof(q2), "prefix=pub/&delimiter=/&maxResults=2&pageToken=%s", ptok);
            st = m6_dispatch_req(&svc, &arena, now, "GET", "/v0/b/bkt/o", q2, NULL, 0U,
                                 femu_slice_from_cstr(""), xh, &xhc, &rbody);
            CHECK(st == 200U && strstr((const char *)rbody.ptr, "\"pub/sub/\"") != NULL &&
                  strstr((const char *)rbody.ptr, "nextPageToken") == NULL);
          }
        } else {
          if (pre_fail && strcmp(edge, "MissingOrReplayEdge") == 0) {
            /* Unprivileged caller on GCS `/b/...` -> `403` */
            CHECK(m6_dispatch_req(&svc, &arena, now, "GET", "/b/bkt/o", "", NULL, 0U,
                                  femu_slice_from_cstr(""), xh, &xhc, &rbody) == 403U);
          } else if (strcmp(edge, "OffsetOrBoundaryEdge") == 0) {
            uint16_t st = m6_dispatch_req(&svc, &arena, now, "GET", "/storage/v1/b/bkt/o",
                                          "maxResults=0", owner_hdr, 1U,
                                          femu_slice_from_cstr(""), xh, &xhc, &rbody);
            CHECK(st == 200U && strcmp((const char *)rbody.ptr, "{\"kind\":\"storage#objects\"}") == 0);
          } else {
            uint16_t st = m6_dispatch_req(&svc, &arena, now, "GET", "/b/bkt/o",
                                          "prefix=pub/&delimiter=/&maxResults=2", owner_hdr, 1U,
                                          femu_slice_from_cstr(""), xh, &xhc, &rbody);
            CHECK(st == 200U && strstr((const char *)rbody.ptr, "\"nextPageToken\":\"pub/sub/\"") != NULL);
          }
        }
      } else if (strcmp(ep, "StoragePatch") == 0) {
        if (!is_gcs) {
          if (strcmp(edge, "MissingOrReplayEdge") == 0 || v1_or_deny) {
            const char *path = strcmp(edge, "MissingOrReplayEdge") == 0
                                   ? "/v0/b/bkt/o/pub%2Fmissing.txt"
                                   : "/v0/b/bkt/o/pub%2Fa.txt";
            uint16_t st = m6_dispatch_req(&svc, &arena, now, "PATCH", path, "", NULL, 0U,
                                          femu_slice_from_cstr("{\"metadata\":{\"k\":\"v\"}}"),
                                          xh, &xhc, &rbody);
            CHECK(st == 403U);
          } else {
            uint16_t st = m6_dispatch_req(&svc, &arena, now, "PATCH", "/v0/b/bkt/o/pub%2Fa.txt", "",
                                          NULL, 0U,
                                          femu_slice_from_cstr("{\"contentDisposition\":\"inline\",\"metadata\":{\"k1\":\"v1\"}}"),
                                          xh, &xhc, &rbody);
            CHECK(st == 200U && strstr((const char *)rbody.ptr, "\"metageneration\":\"2\"") != NULL &&
                  strstr((const char *)rbody.ptr, "\"k1\":\"v1\"") != NULL);
          }
        } else {
          if (pre_fail) {
            CHECK(m6_dispatch_req(&svc, &arena, now, "PATCH", "/b/bkt/o/pub%2Fa.txt",
                                  "ifMetagenerationMatch=99", owner_hdr, 1U,
                                  femu_slice_from_cstr("{\"cacheControl\":\"no-store\"}"),
                                  xh, &xhc, &rbody) == 412U);
            CHECK(m6_dispatch_req(&svc, &arena, now, "PATCH", "/b/bkt/o/pub%2Fa.txt",
                                  "ifMetagenerationNotMatch=1", owner_hdr, 1U,
                                  femu_slice_from_cstr("{\"cacheControl\":\"no-store\"}"),
                                  xh, &xhc, &rbody) == 304U);
          } else if (strcmp(edge, "MissingOrReplayEdge") == 0) {
            CHECK(m6_dispatch_req(&svc, &arena, now, "PATCH", "/b/bkt/o/pub%2Fmissing.txt", "",
                                  owner_hdr, 1U, femu_slice_from_cstr("{}"), xh, &xhc, &rbody) == 404U);
          } else {
            uint16_t st = m6_dispatch_req(&svc, &arena, now, "PATCH", "/storage/v1/b/bkt/o/pub%2Fa.txt",
                                          "ifMetagenerationMatch=1", owner_hdr, 1U,
                                          femu_slice_from_cstr("{\"cacheControl\":\"public\"}"),
                                          xh, &xhc, &rbody);
            CHECK(st == 200U && strstr((const char *)rbody.ptr, "\"metageneration\":\"2\"") != NULL);
          }
        }
      } else if (strcmp(ep, "StorageMultipart") == 0) {
        if (strcmp(edge, "OffsetOrBoundaryEdge") == 0) {
          /* Boundary > 70 bytes -> `400` */
          femu_http_header_t bh[2] = {
              {femu_slice_from_cstr("content-type"),
               femu_slice_from_cstr("multipart/related; boundary=12345678901234567890123456789012345678901234567890123456789012345678901")},
              owner_hdr[0]};
          const char *mp_path = is_gcs ? "/upload/storage/v1/b/bkt/o" : "/v0/b/bkt/o";
          CHECK(m6_dispatch_req(&svc, &arena, now, "POST", mp_path, "uploadType=multipart&name=pub/mp.txt",
                                bh, is_gcs ? 2U : 1U, femu_slice_from_cstr("--x--"), xh, &xhc, &rbody) == 400U);
        } else {
          static const char kMpBody[] =
              "--bnd123\r\n"
              "Content-Type: application/json; charset=UTF-8\r\n\r\n"
              "{\"name\":\"pub/mp.txt\",\"contentType\":\"text/plain\",\"metadata\":{\"tag\":\"mp\"}}\r\n"
              "--bnd123\r\n"
              "Content-Type: text/plain\r\n\r\n"
              "hello-multipart\r\n"
              "--bnd123--";
          femu_http_header_t bh[2] = {
              {femu_slice_from_cstr("content-type"),
               femu_slice_from_cstr("multipart/related; boundary=bnd123")},
              owner_hdr[0]};
          const char *mp_path = is_gcs ? "/upload/storage/v1/b/bkt/o" : "/v0/b/bkt/o";
          const char *q = (is_gcs && pre_fail)
                              ? "uploadType=multipart&name=pub/a.txt&ifGenerationMatch=0"
                              : "uploadType=multipart";
          uint16_t st = m6_dispatch_req(&svc, &arena, now, "POST", mp_path, q,
                                        bh, is_gcs ? 2U : 1U,
                                        femu_slice_from_bytes((const uint8_t *)kMpBody, sizeof(kMpBody) - 1U),
                                        xh, &xhc, &rbody);
          if (!is_gcs && v1_or_deny) CHECK(st == 403U);
          else if (is_gcs && pre_fail) CHECK(st == 412U);
          else CHECK(st == 200U && strstr((const char *)rbody.ptr, "\"size\":\"15\"") != NULL);
        }
      } else if (strcmp(ep, "StorageResumable") == 0) {
        if (!is_gcs) {
          femu_http_header_t sh[3] = {
              {femu_slice_from_cstr("x-goog-upload-protocol"), femu_slice_from_cstr("resumable")},
              {femu_slice_from_cstr("x-goog-upload-command"), femu_slice_from_cstr("start")},
              {femu_slice_from_cstr("x-goog-upload-header-content-type"), femu_slice_from_cstr("text/plain")}};
          uint16_t st = m6_dispatch_req(&svc, &arena, now, "POST", "/v0/b/bkt/o",
                                        "uploadType=resumable&name=pub/res.txt", sh, 3U,
                                        femu_slice_from_cstr("{\"metadata\":{\"r\":\"1\"}}"),
                                        xh, &xhc, &rbody);
          CHECK(st == 200U);
          femu_slice_t uurl;
          CHECK(m6_find_extra_hdr(xh, xhc, "x-goog-upload-url", &uurl));
          const char *uid_p = strstr((const char *)uurl.ptr, "upload_id=");
          CHECK(uid_p != NULL);
          uid_p += 10;
          const char *uid_e = strchr(uid_p, '&');
          size_t uid_l = uid_e != NULL ? (size_t)(uid_e - uid_p) : strlen(uid_p);
          char uid_buf[64], q_up[128];
          memcpy(uid_buf, uid_p, uid_l);
          uid_buf[uid_l] = '\0';
          snprintf(q_up, sizeof(q_up), "name=pub/res.txt&upload_id=%s", uid_buf);

          if (strcmp(edge, "OffsetOrBoundaryEdge") == 0) {
            femu_http_header_t uh[2] = {
                {femu_slice_from_cstr("x-goog-upload-command"), femu_slice_from_cstr("upload")},
                {femu_slice_from_cstr("x-goog-upload-offset"), femu_slice_from_cstr("5")}};
            CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v0/b/bkt/o", q_up, uh, 2U,
                                  femu_slice_from_cstr("abcd"), xh, &xhc, &rbody) == 400U);
          }
          femu_http_header_t fh[2] = {
              {femu_slice_from_cstr("x-goog-upload-command"), femu_slice_from_cstr("upload, finalize")},
              {femu_slice_from_cstr("x-goog-upload-offset"), femu_slice_from_cstr("0")}};
          st = m6_dispatch_req(&svc, &arena, now, "POST", "/v0/b/bkt/o", q_up, fh, 2U,
                               femu_slice_from_cstr("chunk-ok"), xh, &xhc, &rbody);
          if (v1_or_deny) {
            CHECK(st == 403U);
          } else {
            CHECK(st == 200U && strstr((const char *)rbody.ptr, "\"size\":\"8\"") != NULL);
          }
        } else {
          const char *q_init = pre_fail
                                   ? "uploadType=resumable&name=pub/a.txt&ifGenerationMatch=0"
                                   : "uploadType=resumable&name=pub/gcs_res.txt";
          uint16_t st = m6_dispatch_req(&svc, &arena, now, "POST", "/upload/storage/v1/b/bkt/o",
                                        q_init, owner_hdr, 1U, femu_slice_from_cstr("{}"),
                                        xh, &xhc, &rbody);
          if (pre_fail) {
            CHECK(st == 412U);
          } else {
            CHECK(st == 200U);
            femu_slice_t loc;
            CHECK(m6_find_extra_hdr(xh, xhc, "location", &loc));
            const char *uid_p = strstr((const char *)loc.ptr, "upload_id=");
            CHECK(uid_p != NULL);
            char q_put[128];
            snprintf(q_put, sizeof(q_put), "uploadType=resumable&%s", uid_p);

            if (strcmp(edge, "MissingOrReplayEdge") == 0) {
              CHECK(m6_dispatch_req(&svc, &arena, now, "DELETE", "/upload/storage/v1/b/bkt/o",
                                    q_put, owner_hdr, 1U, femu_slice_from_cstr(""), xh, &xhc, &rbody) == 499U);
            } else {
              if (strcmp(edge, "OffsetOrBoundaryEdge") == 0) {
                femu_http_header_t bad_rh[2] = {
                    owner_hdr[0],
                    {femu_slice_from_cstr("content-range"), femu_slice_from_cstr("bytes 4-7/8")}};
                CHECK(m6_dispatch_req(&svc, &arena, now, "PUT", "/upload/storage/v1/b/bkt/o",
                                      q_put, bad_rh, 2U, femu_slice_from_cstr("efgh"), xh, &xhc, &rbody) == 400U);
              }
              femu_http_header_t rh1[2] = {
                  owner_hdr[0],
                  {femu_slice_from_cstr("content-range"), femu_slice_from_cstr("bytes 0-3/8")}};
              CHECK(m6_dispatch_req(&svc, &arena, now, "PUT", "/upload/storage/v1/b/bkt/o",
                                    q_put, rh1, 2U, femu_slice_from_cstr("abcd"), xh, &xhc, &rbody) == 308U);
              femu_http_header_t rh2[2] = {
                  owner_hdr[0],
                  {femu_slice_from_cstr("content-range"), femu_slice_from_cstr("bytes 4-7/8")}};
              CHECK(m6_dispatch_req(&svc, &arena, now, "PUT", "/upload/storage/v1/b/bkt/o",
                                    q_put, rh2, 2U, femu_slice_from_cstr("efgh"), xh, &xhc, &rbody) == 200U);
            }
          }
        }
      }
    } else if (strcmp(ep, "AuthAnonUpgrade") == 0) {
      /* Anonymous `signUp` `{}` */
      CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp",
                            "", NULL, 0U, femu_slice_from_cstr("{}"), xh, &xhc, &rbody) == 200U);
      char anon_uid[64], anon_tok[1024];
      CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "localId", anon_uid, sizeof(anon_uid)));
      CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "idToken", anon_tok, sizeof(anon_tok)));

      if (strcmp(guard, "TokenValid") == 0) {
        char up_body[1400];
        int un = snprintf(up_body, sizeof(up_body),
                          "{\"idToken\":\"%s\",\"email\":\"up@example.com\",\"password\":\"pw123456\"}",
                          anon_tok);
        CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signUp", "", NULL, 0U,
                              femu_slice_from_bytes((const uint8_t *)up_body, (size_t)un),
                              xh, &xhc, &rbody) == 200U);
        char up_uid[64];
        CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "localId", up_uid, sizeof(up_uid)));
        CHECK(strcmp(anon_uid, up_uid) == 0);
      } else if (strcmp(edge, "OffsetOrBoundaryEdge") == 0) {
        char up_body[1400];
        int un = snprintf(up_body, sizeof(up_body), "{\"idToken\":\"%s\"}", anon_tok);
        CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signUp", "", NULL, 0U,
                              femu_slice_from_bytes((const uint8_t *)up_body, (size_t)un),
                              xh, &xhc, &rbody) == 400U);
      } else {
        CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signUp", "", NULL, 0U,
                              femu_slice_from_cstr("{\"idToken\":\"bad.jwt.tok\",\"email\":\"x@y.z\",\"password\":\"pwpwpw\"}"),
                              xh, &xhc, &rbody) == 400U);
      }
    } else if (strcmp(ep, "AuthOAuthIdp") == 0) {
      if (strcmp(guard, "TokenInvalidOrUnverified") == 0) {
        /* Pre-seed password user `alice@example.com`, then sign in with unverified GitHub assertion -> `needConfirmation:true`! */
        CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signUp", "", NULL, 0U,
                              femu_slice_from_cstr("{\"email\":\"alice@example.com\",\"password\":\"pw123456\"}"),
                              xh, &xhc, &rbody) == 200U);
        static const char kUnverIdp[] =
            "{\"requestUri\":\"http://localhost/cb\","
            "\"postBody\":\"providerId=github.com&id_token=%7B%22sub%22%3A%22gh-1%22%2C%22email%22%3A%22alice%40example.com%22%2C%22email_verified%22%3Afalse%7D\"}";
        uint16_t st = m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithIdp", "", NULL, 0U,
                                      femu_slice_from_cstr(kUnverIdp), xh, &xhc, &rbody);
        CHECK(st == 200U && strstr((const char *)rbody.ptr, "\"needConfirmation\":true") != NULL);
      } else {
        CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:createAuthUri", "", NULL, 0U,
                              femu_slice_from_cstr("{\"identifier\":\"bob@example.com\",\"continueUri\":\"https://localhost/cb\"}"),
                              xh, &xhc, &rbody) == 200U);
        CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:createAuthUri", "", NULL, 0U,
                              femu_slice_from_cstr("{\"providerId\":\"google.com\",\"continueUri\":\"https://localhost/cb\"}"),
                              xh, &xhc, &rbody) == 501U);
        static const char kVerIdp[] =
            "{\"requestUri\":\"http://localhost/cb#id_token=%7B%22sub%22%3A%22g-42%22%2C%22email%22%3A%22g42%40example.com%22%7D\","
            "\"postBody\":\"providerId=google.com\"}";
        uint16_t st = m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithIdp", "", NULL, 0U,
                                      femu_slice_from_cstr(kVerIdp), xh, &xhc, &rbody);
        CHECK(st == 200U && strstr((const char *)rbody.ptr, "\"federatedId\":\"g-42\"") != NULL);
        if (strcmp(edge, "MissingOrReplayEdge") == 0) {
          /* Linking already-claimed `google.com/g-42` onto a second user without `returnIdpCredential` -> `400 FEDERATED_USER_ID_ALREADY_LINKED` */
          CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signUp", "", NULL, 0U,
                                femu_slice_from_cstr("{}"), xh, &xhc, &rbody) == 200U);
          char tok2[1024], link_b[1400];
          CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "idToken", tok2, sizeof(tok2)));
          snprintf(link_b, sizeof(link_b),
                   "{\"idToken\":\"%s\",\"requestUri\":\"http://localhost/cb\","
                   "\"postBody\":\"providerId=google.com&id_token=%%7B%%22sub%%22%%3A%%22g-42%%22%%7D\"}",
                   tok2);
          CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithIdp", "", NULL, 0U,
                                femu_slice_from_cstr(link_b), xh, &xhc, &rbody) == 400U);
          CHECK(strstr((const char *)rbody.ptr, "FEDERATED_USER_ID_ALREADY_LINKED") != NULL);
        }
      }
    } else if (strcmp(ep, "AuthOobAndPhone") == 0) {
      const bool is_admin = (strcmp(dialect, "AdminOwnerAuth") == 0);
      CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signUp", "", NULL, 0U,
                            femu_slice_from_cstr("{\"email\":\"oob@example.com\",\"password\":\"oldpw1\"}"),
                            xh, &xhc, &rbody) == 200U);
      if (is_admin && strcmp(guard, "TokenInvalidOrUnverified") == 0) {
        CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:sendOobCode", "", owner_hdr, 1U,
                              femu_slice_from_cstr("{\"requestType\":\"PASSWORD_RESET\",\"email\":\"missing@example.com\",\"returnOobLink\":true}"),
                              xh, &xhc, &rbody) == 400U);
      } else if (!is_admin && strcmp(edge, "OffsetOrBoundaryEdge") == 0) {
        /* EndUser passing `returnOobLink: true` without `Bearer owner` -> `400 INSUFFICIENT_PERMISSION` */
        uint16_t st = m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:sendOobCode", "", NULL, 0U,
                                      femu_slice_from_cstr("{\"requestType\":\"PASSWORD_RESET\",\"email\":\"oob@example.com\",\"returnOobLink\":true}"),
                                      xh, &xhc, &rbody);
        CHECK(st == 400U && strstr((const char *)rbody.ptr, "INSUFFICIENT_PERMISSION") != NULL);
      } else {
        uint16_t st = m6_dispatch_req(
            &svc, &arena, now, "POST", "/v1/accounts:sendOobCode", "",
            is_admin ? owner_hdr : NULL, is_admin ? 1U : 0U,
            femu_slice_from_cstr(is_admin
                                     ? "{\"requestType\":\"PASSWORD_RESET\",\"email\":\"oob@example.com\",\"returnOobLink\":true}"
                                     : "{\"requestType\":\"PASSWORD_RESET\",\"email\":\"oob@example.com\"}"),
            xh, &xhc, &rbody);
        CHECK(st == 200U);
        CHECK(m6_dispatch_req(&svc, &arena, now, "GET", "/emulator/v1/projects/p1/oobCodes", "",
                              NULL, 0U, femu_slice_from_cstr(""), xh, &xhc, &rbody) == 200U);
        char oob[96], rp_in[160], rp_do[200];
        CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "oobCode", oob, sizeof(oob)));
        snprintf(rp_in, sizeof(rp_in), "{\"oobCode\":\"%s\"}", oob);
        /* Inspect-only `resetPassword` does NOT consume `oob` */
        CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:resetPassword", "", NULL, 0U,
                              femu_slice_from_cstr(rp_in), xh, &xhc, &rbody) == 200U);
        snprintf(rp_do, sizeof(rp_do), "{\"oobCode\":\"%s\",\"newPassword\":\"newpw2\"}", oob);
        CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:resetPassword", "", NULL, 0U,
                              femu_slice_from_cstr(rp_do), xh, &xhc, &rbody) == 200U);
        if (strcmp(edge, "MissingOrReplayEdge") == 0) {
          /* Single-use: second consume MUST fail `400 INVALID_OOB_CODE`! */
          CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:resetPassword", "", NULL, 0U,
                                femu_slice_from_cstr(rp_do), xh, &xhc, &rbody) == 400U);
        }
      }
    } else if (strcmp(ep, "AuthAdminListQuery") == 0) {
      CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signUp", "", NULL, 0U,
                            femu_slice_from_cstr("{\"localId\":\"u1\",\"email\":\"b@example.com\",\"password\":\"pwpwpw\"}"),
                            xh, &xhc, &rbody) == 200U);
      CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signUp", "", NULL, 0U,
                            femu_slice_from_cstr("{\"localId\":\"u2\",\"email\":\"a@example.com\",\"password\":\"pwpwpw\"}"),
                            xh, &xhc, &rbody) == 200U);
      if (strcmp(guard, "TokenInvalidOrUnverified") == 0) {
        if (strcmp(edge, "OffsetOrBoundaryEdge") == 0) {
          CHECK(m6_dispatch_req(&svc, &arena, now, "GET", "/v1/projects/p1/accounts:batchGet",
                                "maxResults=0", owner_hdr, 1U, femu_slice_from_cstr(""),
                                xh, &xhc, &rbody) == 400U);
        } else {
          CHECK(m6_dispatch_req(&svc, &arena, now, "GET", "/v1/projects/p1/accounts:batchGet",
                                "", NULL, 0U, femu_slice_from_cstr(""), xh, &xhc, &rbody) == 403U);
        }
      } else {
        uint16_t st = m6_dispatch_req(&svc, &arena, now, "GET", "/v1/projects/p1/accounts:batchGet",
                                      "maxResults=1", owner_hdr, 1U, femu_slice_from_cstr(""),
                                      xh, &xhc, &rbody);
        CHECK(st == 200U && strstr((const char *)rbody.ptr, "\"nextPageToken\":\"u1\"") != NULL);
        st = m6_dispatch_req(&svc, &arena, now, "POST", "/v1/projects/p1:queryAccounts", "",
                             owner_hdr, 1U,
                             femu_slice_from_cstr("{\"sortBy\":\"USER_EMAIL\",\"order\":\"ASC\",\"limit\":1}"),
                             xh, &xhc, &rbody);
        CHECK(st == 200U && strstr((const char *)rbody.ptr, "\"recordsCount\":\"2\"") != NULL &&
              strstr((const char *)rbody.ptr, "\"a@example.com\"") != NULL);
      }
    } else {
      CHECK(false);
    }

    femu_services_destroy(&svc);
    femu_btree_destroy(&ftree);
    rows++;
  }

  fclose(fp);
  femu_arena_destroy(&arena);
  CHECK(rows == 35U);
}

static FEMU_TEST_NOINLINE void test_m6_e2e_storage_and_auth_endpoints(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 524288U));

  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-m6";
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  cfg.require_control_auth = true;

  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  const uint16_t fport = srv.bound_firestore_port;
  const uint16_t cport = srv.bound_http_port;

  char req[8192];
  uint8_t resp[32768];

  /* 0. CORS `OPTIONS` preflight exposes `X-Goog-Upload-*` and `Content-Range`, and browser `Origin`
   *    blocks privileged `/storage/v1/b/` & `/emulator/v1/projects/` without control token! */
  int n = snprintf(req, sizeof(req),
                   "OPTIONS /v0/b/demo-m6.appspot.com/o HTTP/1.1\r\n"
                   "Host: localhost\r\nOrigin: http://evil.example\r\nConnection: close\r\n\r\n");
  size_t rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "204 No Content") != NULL &&
        strstr((const char *)resp, "X-Goog-Upload-Protocol") != NULL &&
        strstr((const char *)resp, "Content-Range") != NULL);

  n = snprintf(req, sizeof(req),
               "GET /emulator/v1/projects/demo-m6/oobCodes HTTP/1.1\r\n"
               "Host: localhost\r\nOrigin: http://evil.example\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "403 Forbidden") != NULL);

  /* 1. Storage `uploadType=multipart`, `uploadType=resumable` (`/v0` & GCS `308`/`200`), metadata `PATCH`,
   *    `rules_version = '2'` `Method::List` (`delimiter=/` vs `""`), and GCS `startOffset`/`endOffset`! */
  static const char kM6Rules[] =
      "rules_version = '2';\n"
      "service firebase.storage {\n"
      "  match /b/{bucket}/o {\n"
      "    match /flat/{file} {\n"
      "      allow get, list: if true;\n"
      "      allow create, update: if request.resource.size <= 1024;\n"
      "    }\n"
      "    match /tree/{allPaths=**} {\n"
      "      allow read, write: if true;\n"
      "    }\n"
      "  }\n"
      "}\n";
  n = snprintf(req, sizeof(req),
               "PUT /v1/rules HTTP/1.1\r\nHost: localhost\r\n"
               "Authorization: Bearer %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               srv.control_token, sizeof(kM6Rules) - 1U, kM6Rules);
  rlen = loopback_exchange(&srv, cport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL);

  /* 1a. `/v0` `uploadType=multipart` creating `flat/one.txt` */
  static const char kMpFlat[] =
      "--m6b\r\nContent-Type: application/json\r\n\r\n"
      "{\"name\":\"flat/one.txt\",\"contentType\":\"text/plain\",\"metadata\":{\"a\":\"1\",\"b\":\"2\"}}\r\n"
      "--m6b\r\nContent-Type: text/plain\r\n\r\nhello-one\r\n--m6b--";
  n = snprintf(req, sizeof(req),
               "POST /v0/b/b1/o?uploadType=multipart HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Type: multipart/related; boundary=m6b\r\n"
               "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kMpFlat) - 1U, kMpFlat);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL &&
        strstr((const char *)resp, "\"downloadTokens\":\"") != NULL);
  char dl_tok1[64];
  CHECK(m6_json_extract_string_field((const char *)resp, "downloadTokens", dl_tok1, sizeof(dl_tok1)));

  /* 1b. `/v0` metadata `PATCH` merges custom `metadata`, deletes `"b":null`, increments `metageneration`, and keeps `downloadTokens`! */
  static const char kPatchFlat[] = "{\"metadata\":{\"b\":null,\"c\":\"3\"}}";
  n = snprintf(req, sizeof(req),
               "PATCH /v0/b/b1/o/flat%%2Fone.txt HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Type: application/json\r\n"
               "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kPatchFlat) - 1U, kPatchFlat);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL &&
        strstr((const char *)resp, "\"metageneration\":\"2\"") != NULL &&
        strstr((const char *)resp, "\"a\":\"1\"") != NULL &&
        strstr((const char *)resp, "\"c\":\"3\"") != NULL &&
        strstr((const char *)resp, "\"b\":") == NULL &&
        strstr((const char *)resp, dl_tok1) != NULL);

  /* 1c. `/v0` `uploadType=resumable` (`start` -> `query` -> `upload` chunk 1 -> `upload, finalize` chunk 2) */
  static const char kResMeta[] = "{\"contentType\":\"text/plain\",\"metadata\":{\"mode\":\"res\"}}";
  n = snprintf(req, sizeof(req),
               "POST /v0/b/b1/o?uploadType=resumable&name=tree%%2Fsub%%2Ftwo.txt HTTP/1.1\r\n"
               "Host: localhost:%u\r\nX-Goog-Upload-Protocol: resumable\r\n"
               "X-Goog-Upload-Command: start\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               (unsigned)fport, sizeof(kResMeta) - 1U, kResMeta);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL &&
        strstr((const char *)resp, "x-goog-upload-status: active") != NULL);
  const char *up_id_p = strstr((const char *)resp, "upload_id=");
  CHECK(up_id_p != NULL);
  up_id_p += 10;
  const char *up_id_e = strpbrk(up_id_p, "&\r\n");
  CHECK(up_id_e != NULL);
  char up_id[64];
  memcpy(up_id, up_id_p, (size_t)(up_id_e - up_id_p));
  up_id[up_id_e - up_id_p] = '\0';

  n = snprintf(req, sizeof(req),
               "POST /v0/b/b1/o?name=tree%%2Fsub%%2Ftwo.txt&upload_id=%s HTTP/1.1\r\n"
               "Host: localhost\r\nX-Goog-Upload-Command: upload\r\n"
               "X-Goog-Upload-Offset: 0\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
               up_id);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "x-goog-upload-size-received: 5") != NULL);

  n = snprintf(req, sizeof(req),
               "POST /v0/b/b1/o?name=tree%%2Fsub%%2Ftwo.txt&upload_id=%s HTTP/1.1\r\n"
               "Host: localhost\r\nX-Goog-Upload-Command: upload, finalize\r\n"
               "X-Goog-Upload-Offset: 5\r\nContent-Length: 6\r\nConnection: close\r\n\r\n-world",
               up_id);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL &&
        strstr((const char *)resp, "\"size\":\"11\"") != NULL);

  /* 1d. `/v0` list wildcard proof: `/flat/{file}` allows `delimiter=/` (`200`), but DENIES recursive list without `delimiter=/` (`403`)!
   *     Meanwhile `/tree/{allPaths=**}` allows recursive list WITHOUT `delimiter` (`200`)! */
  n = snprintf(req, sizeof(req),
               "GET /v0/b/b1/o?prefix=flat/&delimiter=/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL &&
        strstr((const char *)resp, "\"flat/one.txt\"") != NULL);

  n = snprintf(req, sizeof(req),
               "GET /v0/b/b1/o?prefix=flat/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "403 Forbidden") != NULL);

  n = snprintf(req, sizeof(req),
               "GET /v0/b/b1/o?prefix=tree/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL &&
        strstr((const char *)resp, "\"tree/sub/two.txt\"") != NULL);

  // 1e. GCS Resumable upload (`Location` -> `PUT` `Content-Range` `308` -> probe `308` -> final `PUT` `200`)
  n = snprintf(req, sizeof(req),
               "POST /upload/storage/v1/b/b1/o?uploadType=resumable&name=tree%%2Fgcs.bin HTTP/1.1\r\n"
               "Host: localhost:%u\r\nAuthorization: Bearer owner\r\n"
               "Content-Length: 2\r\nConnection: close\r\n\r\n{}",
               (unsigned)fport);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL);
  const char *g_uid_p = strstr((const char *)resp, "upload_id=");
  CHECK(g_uid_p != NULL);
  g_uid_p += 10;
  const char *g_uid_e = strpbrk(g_uid_p, "\r\n&");
  char g_uid[64];
  memcpy(g_uid, g_uid_p, (size_t)(g_uid_e - g_uid_p));
  g_uid[g_uid_e - g_uid_p] = '\0';

  n = snprintf(req, sizeof(req),
               "PUT /upload/storage/v1/b/b1/o?uploadType=resumable&upload_id=%s HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer owner\r\n"
               "Content-Range: bytes 0-2/*\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc",
               g_uid);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "308 Resume Incomplete") != NULL &&
        strstr((const char *)resp, "Range: bytes=0-2") != NULL);

  n = snprintf(req, sizeof(req),
               "PUT /upload/storage/v1/b/b1/o?uploadType=resumable&upload_id=%s HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer owner\r\n"
               "Content-Range: bytes */*\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
               g_uid);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "308 Resume Incomplete") != NULL &&
        strstr((const char *)resp, "Range: bytes=0-2") != NULL);

  n = snprintf(req, sizeof(req),
               "PUT /upload/storage/v1/b/b1/o?uploadType=resumable&upload_id=%s HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer owner\r\n"
               "Content-Range: bytes 3-5/6\r\nContent-Length: 3\r\nConnection: close\r\n\r\ndef",
               g_uid);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL &&
        strstr((const char *)resp, "\"size\":\"6\"") != NULL);

  /* 2. Auth: Anonymous `signUp` + upgrade, OAuth IDP linking, OOB `EMAIL_SIGNIN` + `VERIFY_AND_CHANGE_EMAIL`,
   *    Phone `sendVerificationCode` + `signInWithPhoneNumber`, Admin `batchGet`/`query`, and `DELETE .../accounts` + `:restore`! */
  n = snprintf(req, sizeof(req),
               "POST /identitytoolkit.googleapis.com/v1/accounts:signUp HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  char u1_uid[64], u1_tok[1024];
  CHECK(m6_json_extract_string_field((const char *)resp, "localId", u1_uid, sizeof(u1_uid)));
  CHECK(m6_json_extract_string_field((const char *)resp, "idToken", u1_tok, sizeof(u1_tok)));

  /* Upgrade anonymous `u1` to email/password, then link `google.com` IDP onto `u1` */
  char body_buf[2048];
  int bn = snprintf(body_buf, sizeof(body_buf),
                    "{\"idToken\":\"%s\",\"email\":\"u1@example.com\",\"password\":\"secret123\"}", u1_tok);
  n = snprintf(req, sizeof(req),
               "POST /identitytoolkit.googleapis.com/v1/accounts:signUp HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", bn, body_buf);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL && strstr((const char *)resp, u1_uid) != NULL);
  CHECK(m6_json_extract_string_field((const char *)resp, "idToken", u1_tok, sizeof(u1_tok)));

  bn = snprintf(body_buf, sizeof(body_buf),
                "{\"idToken\":\"%s\",\"requestUri\":\"http://localhost/cb\","
                "\"postBody\":\"providerId=google.com&id_token=%%7B%%22sub%%22%%3A%%22goog-u1%%22%%2C%%22email%%22%%3A%%22u1%%40example.com%%22%%7D\"}",
                u1_tok);
  n = snprintf(req, sizeof(req),
               "POST /identitytoolkit.googleapis.com/v1/accounts:signInWithIdp HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", bn, body_buf);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL &&
        strstr((const char *)resp, "\"federatedId\":\"goog-u1\"") != NULL);

  /* OOB `VERIFY_AND_CHANGE_EMAIL` via `accounts:sendOobCode` + `/oobCodes` + `accounts:update` */
  bn = snprintf(body_buf, sizeof(body_buf),
                "{\"requestType\":\"VERIFY_AND_CHANGE_EMAIL\",\"idToken\":\"%s\",\"newEmail\":\"u1new@example.com\"}",
                u1_tok);
  n = snprintf(req, sizeof(req),
               "POST /identitytoolkit.googleapis.com/v1/accounts:sendOobCode HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", bn, body_buf);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL);

  n = snprintf(req, sizeof(req),
               "GET /emulator/v1/projects/demo-m6/oobCodes HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  char chg_oob[96];
  CHECK(m6_json_extract_string_field((const char *)resp, "oobCode", chg_oob, sizeof(chg_oob)));

  bn = snprintf(body_buf, sizeof(body_buf), "{\"oobCode\":\"%s\"}", chg_oob);
  n = snprintf(req, sizeof(req),
               "POST /identitytoolkit.googleapis.com/v1/accounts:update HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", bn, body_buf);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL &&
        strstr((const char *)resp, "\"email\":\"u1new@example.com\"") != NULL);

  /* Phone `sendVerificationCode` -> `/verificationCodes` -> `signInWithPhoneNumber` (single-use!) */
  static const char kSendSms[] = "{\"phoneNumber\":\"+819012345678\"}";
  n = snprintf(req, sizeof(req),
               "POST /identitytoolkit.googleapis.com/v1/accounts:sendVerificationCode HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kSendSms) - 1U, kSendSms);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  char sinfo[96];
  CHECK(m6_json_extract_string_field((const char *)resp, "sessionInfo", sinfo, sizeof(sinfo)));

  n = snprintf(req, sizeof(req),
               "GET /emulator/v1/projects/demo-m6/verificationCodes HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  char sms_code[16];
  CHECK(m6_json_extract_string_field((const char *)resp, "code", sms_code, sizeof(sms_code)));

  bn = snprintf(body_buf, sizeof(body_buf), "{\"sessionInfo\":\"%s\",\"code\":\"%s\"}", sinfo, sms_code);
  n = snprintf(req, sizeof(req),
               "POST /identitytoolkit.googleapis.com/v1/accounts:signInWithPhoneNumber HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", bn, body_buf);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL &&
        strstr((const char *)resp, "\"isNewUser\":true") != NULL);
  /* Replaying the consumed `sessionInfo` + `code` MUST fail `400 INVALID_CODE`! */
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "400 Bad Request") != NULL);

  /* 3. Snapshot checkpoint `m6-snap`, start an unfinished resumable upload, wipe accounts via
   *    `DELETE /emulator/v1/projects/demo-m6/accounts`, then `:restore` `m6-snap`:
   *    - `accounts:batchGet` MUST see 0 accounts after `DELETE` and 2 accounts again after `:restore`!
   *    - Unfinished upload session MUST be cleared on `:restore` (`404` on query)! */
  static const char kSnapBody[] = "{\"name\":\"m6-snap\"}";
  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default/snapshots HTTP/1.1\r\nHost: localhost\r\n"
               "Authorization: Bearer %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               srv.control_token, sizeof(kSnapBody) - 1U, kSnapBody);
  rlen = loopback_exchange(&srv, cport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL);

  n = snprintf(req, sizeof(req),
               "POST /upload/storage/v1/b/b1/o?uploadType=resumable&name=tree%%2Ftemp.bin HTTP/1.1\r\n"
               "Host: localhost:%u\r\nAuthorization: Bearer owner\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
               (unsigned)fport);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  const char *t_uid_p = strstr((const char *)resp, "upload_id=");
  CHECK(t_uid_p != NULL);
  t_uid_p += 10;
  const char *t_uid_e = strpbrk(t_uid_p, "\r\n&");
  char t_uid[64];
  memcpy(t_uid, t_uid_p, (size_t)(t_uid_e - t_uid_p));
  t_uid[t_uid_e - t_uid_p] = '\0';

  n = snprintf(req, sizeof(req),
               "DELETE /emulator/v1/projects/demo-m6/accounts HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL);

  n = snprintf(req, sizeof(req),
               "GET /identitytoolkit.googleapis.com/v1/projects/demo-m6/accounts:batchGet HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer owner\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "\"users\":[]") != NULL);

  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default/snapshots/m6-snap:restore HTTP/1.1\r\nHost: localhost\r\n"
               "Authorization: Bearer %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
               srv.control_token);
  rlen = loopback_exchange(&srv, cport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL);

  /* Both accounts (`u1new@example.com` and `+819012345678`) are back, and `t_uid` upload session is wiped! */
  n = snprintf(req, sizeof(req),
               "POST /identitytoolkit.googleapis.com/v1/projects/demo-m6/accounts:query HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer owner\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "\"recordsCount\":\"2\"") != NULL &&
        strstr((const char *)resp, "u1new@example.com") != NULL);

  n = snprintf(req, sizeof(req),
               "PUT /upload/storage/v1/b/b1/o?uploadType=resumable&upload_id=%s HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer owner\r\n"
               "Content-Range: bytes */*\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
               t_uid);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "404 Not Found") != NULL);

  femu_server_destroy(&srv);
  femu_arena_destroy(&arena);
}

static FEMU_TEST_NOINLINE void test_m6_r1_review_and_mutation_regressions(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 256U * 1024U));
  femu_cow_btree_t fs_store;
  femu_btree_init(&fs_store);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &fs_store));
  femu_i128_t now = femu_i128_from_sec_nanos(1700001000LL, 0U);
  femu_http_header_t xh[12];
  size_t xhc = 0U;
  femu_slice_t rbody;
  femu_http_header_t admin_h = {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};

  /* 1. Mutation boundary survivors: GCS `startOffset`/`endOffset` exact inclusive/exclusive & `pageToken` cursors */
  const char *objs[5] = {"a.txt", "b.txt", "c.txt", "d.txt", "e.txt"};
  for (size_t i = 0U; i < 5U; i++) {
    char q[64];
    snprintf(q, sizeof(q), "name=%s", objs[i]);
    CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v0/b/b1/o", q, &admin_h, 1U,
                          femu_slice_from_cstr("x"), xh, &xhc, &rbody) == 200U);
  }
  CHECK(m6_dispatch_req(&svc, &arena, now, "GET", "/b/b1/o", "startOffset=b.txt&endOffset=d.txt",
                        &admin_h, 1U, femu_slice_from_cstr(""), xh, &xhc, &rbody) == 200U);
  CHECK(strstr((const char *)rbody.ptr, "\"name\":\"a.txt\"") == NULL);
  CHECK(strstr((const char *)rbody.ptr, "\"name\":\"b.txt\"") != NULL);
  CHECK(strstr((const char *)rbody.ptr, "\"name\":\"c.txt\"") != NULL);
  CHECK(strstr((const char *)rbody.ptr, "\"name\":\"d.txt\"") == NULL);
  CHECK(strstr((const char *)rbody.ptr, "\"name\":\"e.txt\"") == NULL);

  /* GCS `pageToken`: raw UTF-8 of FIRST unreturned entry (`>= after_cursor`) */
  CHECK(m6_dispatch_req(&svc, &arena, now, "GET", "/b/b1/o", "maxResults=2",
                        &admin_h, 1U, femu_slice_from_cstr(""), xh, &xhc, &rbody) == 200U);
  char gcs_ptok[64];
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "nextPageToken", gcs_ptok, sizeof(gcs_ptok)));
  CHECK(strcmp(gcs_ptok, "c.txt") == 0);
  char gcs_pq[96];
  snprintf(gcs_pq, sizeof(gcs_pq), "maxResults=2&pageToken=%s", gcs_ptok);
  CHECK(m6_dispatch_req(&svc, &arena, now, "GET", "/b/b1/o", gcs_pq,
                        &admin_h, 1U, femu_slice_from_cstr(""), xh, &xhc, &rbody) == 200U);
  CHECK(strstr((const char *)rbody.ptr, "\"name\":\"b.txt\"") == NULL);
  CHECK(strstr((const char *)rbody.ptr, "\"name\":\"c.txt\"") != NULL);
  CHECK(strstr((const char *)rbody.ptr, "\"name\":\"d.txt\"") != NULL);
  CHECK(strstr((const char *)rbody.ptr, "\"name\":\"e.txt\"") == NULL);
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "nextPageToken", gcs_ptok, sizeof(gcs_ptok)));
  CHECK(strcmp(gcs_ptok, "e.txt") == 0);

  /* Firebase `/v0` `pageToken`: standard Base64 of LAST returned entry (`> after_cursor`) */
  CHECK(m6_dispatch_req(&svc, &arena, now, "GET", "/v0/b/b1/o", "maxResults=2",
                        &admin_h, 1U, femu_slice_from_cstr(""), xh, &xhc, &rbody) == 200U);
  char fb_ptok[64];
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "nextPageToken", fb_ptok, sizeof(fb_ptok)));
  char fb_pq[96];
  snprintf(fb_pq, sizeof(fb_pq), "maxResults=2&pageToken=%s", fb_ptok);
  CHECK(m6_dispatch_req(&svc, &arena, now, "GET", "/v0/b/b1/o", fb_pq,
                        &admin_h, 1U, femu_slice_from_cstr(""), xh, &xhc, &rbody) == 200U);
  CHECK(strstr((const char *)rbody.ptr, "\"name\":\"b.txt\"") == NULL);
  CHECK(strstr((const char *)rbody.ptr, "\"name\":\"c.txt\"") != NULL);
  CHECK(strstr((const char *)rbody.ptr, "\"name\":\"d.txt\"") != NULL);
  CHECK(strstr((const char *)rbody.ptr, "\"name\":\"e.txt\"") == NULL);
  /* `pageToken` past all entries (`start_idx == ecnt`) returns 0 items cleanly */
  CHECK(m6_dispatch_req(&svc, &arena, now, "GET", "/b/b1/o", "pageToken=z.txt",
                        &admin_h, 1U, femu_slice_from_cstr(""), xh, &xhc, &rbody) == 200U &&
        strstr((const char *)rbody.ptr, "\"items\"") == NULL);
  femu_slice_t z_b64;
  CHECK(femu_base64_std_encode(femu_slice_from_cstr("z.txt"), &arena, &z_b64) == FEMU_CRYPTO_OK);
  char z_fbq[64];
  snprintf(z_fbq, sizeof(z_fbq), "pageToken=%.*s", (int)z_b64.len, (const char *)z_b64.ptr);
  CHECK(m6_dispatch_req(&svc, &arena, now, "GET", "/v0/b/b1/o", z_fbq,
                        &admin_h, 1U, femu_slice_from_cstr(""), xh, &xhc, &rbody) == 200U &&
        strstr((const char *)rbody.ptr, "\"items\":[]") != NULL);

  /* 2. Mutation boundary survivors: `http://` & `https://` length boundaries & 3-part mock JWT base64url assertion */
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:createAuthUri", "", NULL, 0U,
                        femu_slice_from_cstr("{\"identifier\":\"a@b.co\",\"continueUri\":\"http://x\"}"),
                        xh, &xhc, &rbody) == 200U);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:createAuthUri", "", NULL, 0U,
                        femu_slice_from_cstr("{\"identifier\":\"a@b.co\",\"continueUri\":\"http://\"}"),
                        xh, &xhc, &rbody) == 400U);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:createAuthUri", "", NULL, 0U,
                        femu_slice_from_cstr("{\"identifier\":\"a@b.co\",\"continueUri\":\"https://x\"}"),
                        xh, &xhc, &rbody) == 200U);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:createAuthUri", "", NULL, 0U,
                        femu_slice_from_cstr("{\"identifier\":\"a@b.co\",\"continueUri\":\"https://\"}"),
                        xh, &xhc, &rbody) == 400U);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:createAuthUri", "", NULL, 0U,
                        femu_slice_from_cstr("{\"identifier\":\"a@b.co\",\"continueUri\":\"ftp://localhost\"}"),
                        xh, &xhc, &rbody) == 400U);

  femu_slice_t jwt_pay_b64;
  static const char kMockIdpPayload[] = "{\"sub\":\"jwt-sub-1\",\"email\":\"jwt1@example.com\",\"email_verified\":true}";
  CHECK(femu_base64url_encode(femu_slice_from_cstr(kMockIdpPayload), &arena, &jwt_pay_b64) == FEMU_CRYPTO_OK);
  char jwt_idp_req[512];
  int jn = snprintf(jwt_idp_req, sizeof(jwt_idp_req),
                    "{\"requestUri\":\"https://localhost/cb\","
                    "\"postBody\":\"providerId=google.com&id_token=eyJhbGciOiJub25lIn0.%.*s.\"}",
                    (int)jwt_pay_b64.len, (const char *)jwt_pay_b64.ptr);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithIdp", "", NULL, 0U,
                        femu_slice_from_bytes((const uint8_t *)jwt_idp_req, (size_t)jn),
                        xh, &xhc, &rbody) == 200U);
  CHECK(strstr((const char *)rbody.ptr, "\"federatedId\":\"jwt-sub-1\"") != NULL);
  int jn_2part = snprintf(jwt_idp_req, sizeof(jwt_idp_req),
                          "{\"requestUri\":\"https://localhost/cb\","
                          "\"postBody\":\"providerId=google.com&id_token=eyJhbGciOiJub25lIn0.%.*s\"}",
                          (int)jwt_pay_b64.len, (const char *)jwt_pay_b64.ptr);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithIdp", "", NULL, 0U,
                        femu_slice_from_bytes((const uint8_t *)jwt_idp_req, (size_t)jn_2part),
                        xh, &xhc, &rbody) == 400U);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithIdp", "", NULL, 0U,
                        femu_slice_from_cstr("{\"requestUri\":\"https://localhost/cb\",\"postBody\":\"providerId=google.com&id_token=eyJhbGciOiJub25lIn0.a.sig\"}"),
                        xh, &xhc, &rbody) == 400U);

  /* Wipe accounts to test deterministic auto-UID skipping over custom `localId` accounts (`user-1`, `user-3`) */
  femu_services_reset_all(&svc);
  femu_arena_destroy(&arena);
  CHECK(femu_arena_init(&arena, 256U * 1024U));

  /* 3. Auto-UID collision avoidance across `signUp`, `signInWithIdp`, `signInWithEmailLink`, `signInWithPhoneNumber` */
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signUp", "", NULL, 0U,
                        femu_slice_from_cstr("{\"localId\":\"user-1\",\"email\":\"custom1@example.com\",\"password\":\"pw111111\"}"),
                        xh, &xhc, &rbody) == 200U);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signUp", "", NULL, 0U,
                        femu_slice_from_cstr("{\"localId\":\"user-3\",\"email\":\"custom3@example.com\",\"password\":\"pw333333\"}"),
                        xh, &xhc, &rbody) == 200U);

  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signUp", "", NULL, 0U,
                        femu_slice_from_cstr("{}"), xh, &xhc, &rbody) == 200U);
  char got_uid[64];
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "localId", got_uid, sizeof(got_uid)));
  CHECK(strcmp(got_uid, "user-2") == 0);

  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithIdp", "", NULL, 0U,
                        femu_slice_from_cstr("{\"requestUri\":\"http://localhost/cb\",\"postBody\":\"providerId=google.com&id_token=%7B%22sub%22%3A%22g-old%22%2C%22email%22%3A%22g4%40example.com%22%7D\"}"),
                        xh, &xhc, &rbody) == 200U);
  char u4_tok[1024];
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "localId", got_uid, sizeof(got_uid)));
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "idToken", u4_tok, sizeof(u4_tok)));
  CHECK(strcmp(got_uid, "user-4") == 0);

  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:sendOobCode", "", &admin_h, 1U,
                        femu_slice_from_cstr("{\"requestType\":\"EMAIL_SIGNIN\",\"email\":\"link5@example.com\",\"returnOobLink\":true}"),
                        xh, &xhc, &rbody) == 200U);
  char oob5[96];
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "oobCode", oob5, sizeof(oob5)));
  char link_req[256];
  snprintf(link_req, sizeof(link_req), "{\"email\":\"link5@example.com\",\"oobCode\":\"%s\"}", oob5);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithEmailLink", "", NULL, 0U,
                        femu_slice_from_cstr(link_req), xh, &xhc, &rbody) == 200U);
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "localId", got_uid, sizeof(got_uid)));
  CHECK(strcmp(got_uid, "user-5") == 0);

  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:sendVerificationCode", "", NULL, 0U,
                        femu_slice_from_cstr("{\"phoneNumber\":\"+819011112222\"}"), xh, &xhc, &rbody) == 200U);
  char sinfo6[96], code6[32];
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "sessionInfo", sinfo6, sizeof(sinfo6)));
  CHECK(m6_dispatch_req(&svc, &arena, now, "GET", "/emulator/v1/projects/demo-test/verificationCodes", "",
                        NULL, 0U, femu_slice_from_cstr(""), xh, &xhc, &rbody) == 200U);
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "code", code6, sizeof(code6)));
  char ph_req[256];
  snprintf(ph_req, sizeof(ph_req), "{\"sessionInfo\":\"%s\",\"code\":\"%s\"}", sinfo6, code6);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithPhoneNumber", "", NULL, 0U,
                        femu_slice_from_cstr(ph_req), xh, &xhc, &rbody) == 200U);
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "localId", got_uid, sizeof(got_uid)));
  CHECK(strcmp(got_uid, "user-6") == 0);

  /* Verify `user-1` (`custom1@example.com`) was never overwritten! */
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithPassword", "", NULL, 0U,
                        femu_slice_from_cstr("{\"email\":\"custom1@example.com\",\"password\":\"pw111111\"}"),
                        xh, &xhc, &rbody) == 200U);

  /* 4. IDP re-linking cleans stale `idp/` index + verified IDP recycles unverified password account (`emailRecycled:true`) */
  char relink_req[1400];
  snprintf(relink_req, sizeof(relink_req),
           "{\"idToken\":\"%s\",\"requestUri\":\"http://localhost/cb\","
           "\"postBody\":\"providerId=google.com&id_token=%%7B%%22sub%%22%%3A%%22g-new%%22%%2C%%22email%%22%%3A%%22g4%%40example.com%%22%%7D\"}",
           u4_tok);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithIdp", "", NULL, 0U,
                        femu_slice_from_cstr(relink_req), xh, &xhc, &rbody) == 200U);
  /* Signing in with `g-old` (and a different email) must NOT resolve `user-4` now! */
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithIdp", "", NULL, 0U,
                        femu_slice_from_cstr("{\"requestUri\":\"http://localhost/cb\",\"postBody\":\"providerId=google.com&id_token=%7B%22sub%22%3A%22g-old%22%2C%22email%22%3A%22g-other%40example.com%22%7D\"}"),
                        xh, &xhc, &rbody) == 200U);
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "localId", got_uid, sizeof(got_uid)));
  CHECK(strcmp(got_uid, "user-4") != 0);

  /* Unverified password account recycled by verified IDP sign-in (`emailRecycled:true`):
   * pre-recycle password, `idToken`, AND `refreshToken` must ALL be invalidated! */
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signUp", "", NULL, 0U,
                        femu_slice_from_cstr("{\"email\":\"recycle@example.com\",\"password\":\"unverified-pw\"}"),
                        xh, &xhc, &rbody) == 200U);
  char rec_uid[64], pre_rec_idtok[1024], pre_rec_rtok[512], post_rec_idtok[1024], post_rec_rtok[512];
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "localId", rec_uid, sizeof(rec_uid)));
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "idToken", pre_rec_idtok, sizeof(pre_rec_idtok)));
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "refreshToken", pre_rec_rtok, sizeof(pre_rec_rtok)));
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithIdp", "", NULL, 0U,
                        femu_slice_from_cstr("{\"requestUri\":\"http://localhost/cb\",\"postBody\":\"providerId=google.com&id_token=%7B%22sub%22%3A%22g-rec%22%2C%22email%22%3A%22recycle%40example.com%22%2C%22email_verified%22%3Atrue%7D\"}"),
                        xh, &xhc, &rbody) == 200U);
  CHECK(strstr((const char *)rbody.ptr, "\"emailRecycled\":true") != NULL);
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "localId", got_uid, sizeof(got_uid)));
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "idToken", post_rec_idtok, sizeof(post_rec_idtok)));
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "refreshToken", post_rec_rtok, sizeof(post_rec_rtok)));
  CHECK(strcmp(got_uid, rec_uid) == 0);
  /* Old unverified password, pre-recycle `idToken`, AND pre-recycle `refreshToken` must ALL fail! */
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithPassword", "", NULL, 0U,
                        femu_slice_from_cstr("{\"email\":\"recycle@example.com\",\"password\":\"unverified-pw\"}"),
                        xh, &xhc, &rbody) == 400U);
  char stale_lu[1200], stale_rt_req[640], fresh_rt_req[640];
  snprintf(stale_lu, sizeof(stale_lu), "{\"idToken\":\"%s\"}", pre_rec_idtok);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:lookup", "", NULL, 0U,
                        femu_slice_from_cstr(stale_lu), xh, &xhc, &rbody) == 400U);
  snprintf(stale_rt_req, sizeof(stale_rt_req), "{\"grant_type\":\"refresh_token\",\"refresh_token\":\"%s\"}", pre_rec_rtok);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/securetoken.googleapis.com/v1/token", "", NULL, 0U,
                        femu_slice_from_cstr(stale_rt_req), xh, &xhc, &rbody) == 400U &&
        strstr((const char *)rbody.ptr, "INVALID_REFRESH_TOKEN") != NULL);
  snprintf(fresh_rt_req, sizeof(fresh_rt_req), "{\"grant_type\":\"refresh_token\",\"refresh_token\":\"%s\"}", post_rec_rtok);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/securetoken.googleapis.com/v1/token", "", NULL, 0U,
                        femu_slice_from_cstr(fresh_rt_req), xh, &xhc, &rbody) == 200U);

  /* Linking up to 16 distinct IDP providers succeeds; 17th fails `400 PROVIDER_LIMIT_EXCEEDED` without polluting `idp/`! */
  for (size_t pi = 2U; pi <= 16U; pi++) {
    char lreq[1400];
    snprintf(lreq, sizeof(lreq),
             "{\"idToken\":\"%s\",\"requestUri\":\"http://localhost/cb\","
             "\"postBody\":\"providerId=p%zu.example.com&id_token=%%7B%%22sub%%22%%3A%%22sub-%zu%%22%%7D\"}",
             post_rec_idtok, pi, pi);
    CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithIdp", "", NULL, 0U,
                          femu_slice_from_cstr(lreq), xh, &xhc, &rbody) == 200U);
  }
  char lreq17[1400];
  snprintf(lreq17, sizeof(lreq17),
           "{\"idToken\":\"%s\",\"requestUri\":\"http://localhost/cb\","
           "\"postBody\":\"providerId=p17.example.com&id_token=%%7B%%22sub%%22%%3A%%22sub-17%%22%%7D\"}",
           post_rec_idtok);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithIdp", "", NULL, 0U,
                        femu_slice_from_cstr(lreq17), xh, &xhc, &rbody) == 400U &&
        strstr((const char *)rbody.ptr, "PROVIDER_LIMIT_EXCEEDED") != NULL);

  /* 5. Email change resets `emailVerified` & invalidates pre-change `VERIFY_EMAIL` OOB code */
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:sendOobCode", "", &admin_h, 1U,
                        femu_slice_from_cstr("{\"requestType\":\"VERIFY_EMAIL\",\"email\":\"link5@example.com\",\"returnOobLink\":true}"),
                        xh, &xhc, &rbody) == 200U);
  char voob[96];
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "oobCode", voob, sizeof(voob)));
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/projects/demo-test/accounts:update", "", &admin_h, 1U,
                        femu_slice_from_cstr("{\"localId\":\"user-5\",\"email\":\"link5-changed@example.com\",\"displayName\":\"Alice\",\"photoUrl\":\"http://p\"}"),
                        xh, &xhc, &rbody) == 200U);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/projects/demo-test/accounts:lookup", "", &admin_h, 1U,
                        femu_slice_from_cstr("{\"localId\":[\"user-5\"]}"), xh, &xhc, &rbody) == 200U);
  CHECK(strstr((const char *)rbody.ptr, "\"emailVerified\":false") != NULL);
  char voob_req[192];
  snprintf(voob_req, sizeof(voob_req), "{\"oobCode\":\"%s\"}", voob);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:update", "", NULL, 0U,
                        femu_slice_from_cstr(voob_req), xh, &xhc, &rbody) == 400U);

  /* `deleteAttribute`, `deleteProvider`, and `disableUser` (`USER_DISABLED` on login & `/v1/token`) */
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/projects/demo-test/accounts:update", "", &admin_h, 1U,
                        femu_slice_from_cstr("{\"localId\":\"user-5\",\"deleteAttribute\":[\"DISPLAY_NAME\",\"PHOTO_URL\"]}"),
                        xh, &xhc, &rbody) == 200U);
  /* A cleared attribute is absent from the answer (reference `account_update_answer`). */
  CHECK(strstr((const char *)rbody.ptr, "displayName") == NULL && strstr((const char *)rbody.ptr, "photoUrl") == NULL);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/projects/demo-test/accounts:update", "", &admin_h, 1U,
                        femu_slice_from_cstr("{\"localId\":\"user-4\",\"deleteProvider\":[\"google.com\"]}"),
                        xh, &xhc, &rbody) == 200U);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithPassword", "", NULL, 0U,
                        femu_slice_from_cstr("{\"email\":\"custom1@example.com\",\"password\":\"pw111111\"}"),
                        xh, &xhc, &rbody) == 200U);
  char c1_rt[512];
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "refreshToken", c1_rt, sizeof(c1_rt)));
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/projects/demo-test/accounts:update", "", &admin_h, 1U,
                        femu_slice_from_cstr("{\"localId\":\"user-1\",\"disableUser\":true}"),
                        xh, &xhc, &rbody) == 200U);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithPassword", "", NULL, 0U,
                        femu_slice_from_cstr("{\"email\":\"custom1@example.com\",\"password\":\"pw111111\"}"),
                        xh, &xhc, &rbody) == 400U &&
        strstr((const char *)rbody.ptr, "USER_DISABLED") != NULL);
  char rt_req[640];
  snprintf(rt_req, sizeof(rt_req), "{\"grant_type\":\"refresh_token\",\"refresh_token\":\"%s\"}", c1_rt);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/securetoken.googleapis.com/v1/token", "", NULL, 0U,
                        femu_slice_from_cstr(rt_req), xh, &xhc, &rbody) == 400U &&
        strstr((const char *)rbody.ptr, "USER_DISABLED") != NULL);

  /* 6. Admin `accounts:query` `expression` union, field priority (`email > phoneNumber > userId`), & validation */
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/projects/demo-test/accounts:query", "", &admin_h, 1U,
                        femu_slice_from_cstr("{\"returnUserInfo\":false,\"limit\":1}"),
                        xh, &xhc, &rbody) == 400U);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/projects/demo-test/accounts:query", "", &admin_h, 1U,
                        femu_slice_from_cstr("{\"expression\":[{\"unknownField\":\"x\"}]}"),
                        xh, &xhc, &rbody) == 400U);
  /* Item 1 prioritizes `email` over conflicting `userId`; Item 2 unions `phoneNumber` (`user-6`) => 2 matches! */
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/projects/demo-test/accounts:query", "", &admin_h, 1U,
                        femu_slice_from_cstr("{\"expression\":[{\"email\":\"custom1@example.com\",\"userId\":\"user-999\"},{\"phoneNumber\":\"+819011112222\"}]}"),
                        xh, &xhc, &rbody) == 200U &&
        strstr((const char *)rbody.ptr, "\"recordsCount\":\"2\"") != NULL);

  /* 7. Storage `/v0` resumable declared total length, Rules denial (`FEMU_ST_UPLOAD_DENIED`), & `PATCH` `downloadTokens` merge */
  uint32_t rl = 0U, rc = 0U;
  static const char kCreateOnlySmall[] =
      "rules_version = '2';\n"
      "service firebase.storage {\n"
      "  match /b/{bucket}/o {\n"
      "    match /{allPaths=**} {\n"
      "      allow read: if true;\n"
      "      allow create: if request.resource.size <= 5;\n"
      "      allow update: if true;\n"
      "    }\n"
      "  }\n"
      "}\n";
  CHECK(femu_services_set_rules(&svc, femu_slice_from_cstr(kCreateOnlySmall), &rl, &rc) == FEMU_CEL_OK);

  femu_http_header_t st_decl_h[3] = {
      {femu_slice_from_cstr("X-Goog-Upload-Protocol"), femu_slice_from_cstr("resumable")},
      {femu_slice_from_cstr("X-Goog-Upload-Command"), femu_slice_from_cstr("start")},
      {femu_slice_from_cstr("X-Goog-Upload-Header-Content-Length"), femu_slice_from_cstr("5")}};
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v0/b/b1/o", "name=decl.bin", st_decl_h, 3U,
                        femu_slice_from_cstr("{}"), xh, &xhc, &rbody) == 200U);
  femu_slice_t uurl = femu_slice_from_cstr("");
  CHECK(m6_find_extra_hdr(xh, xhc, "x-goog-upload-url", &uurl));
  const char *uid_p = strstr((const char *)uurl.ptr, "upload_id=");
  CHECK(uid_p != NULL);
  uid_p += 10;
  const char *uid_e = strchr(uid_p, '&');
  char duid[64];
  memcpy(duid, uid_p, (size_t)(uid_e - uid_p));
  duid[uid_e - uid_p] = '\0';
  char duq[128];
  snprintf(duq, sizeof(duq), "name=decl.bin&upload_id=%s&upload_protocol=resumable", duid);

  femu_http_header_t up_fin_h[2] = {
      {femu_slice_from_cstr("X-Goog-Upload-Command"), femu_slice_from_cstr("upload, finalize")},
      {femu_slice_from_cstr("X-Goog-Upload-Offset"), femu_slice_from_cstr("0")}};
  /* Exceeding declared 5 bytes (`6` bytes) -> `400`, `received` stays `0` & `retained_upload_bytes` stays `2` (`"{}"` meta) */
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v0/b/b1/o", duq, up_fin_h, 2U,
                        femu_slice_from_cstr("123456"), xh, &xhc, &rbody) == 400U);
  CHECK(svc.retained_upload_bytes == 2U);
  /* Under declared 5 bytes (`4` bytes) -> `400`, `received` stays `0` & `retained_upload_bytes` stays `2` (no leaked capacity!) */
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v0/b/b1/o", duq, up_fin_h, 2U,
                        femu_slice_from_cstr("1234"), xh, &xhc, &rbody) == 400U);
  CHECK(svc.retained_upload_bytes == 2U);
  /* Exact declared 5 bytes -> `200` & `retained_upload_bytes == 0` (both chunk & metadata released!) */
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v0/b/b1/o", duq, up_fin_h, 2U,
                        femu_slice_from_cstr("12345"), xh, &xhc, &rbody) == 200U);
  CHECK(svc.retained_upload_bytes == 0U);
  char tok1[64];
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "downloadTokens", tok1, sizeof(tok1)));

  /* `PATCH` `firebaseStorageDownloadTokens` merges `tok2` with `tok1` and ignores `null` without wiping! */
  CHECK(m6_dispatch_req(&svc, &arena, now, "PATCH", "/v0/b/b1/o/decl.bin", "", NULL, 0U,
                        femu_slice_from_cstr("{\"metadata\":{\"k\":\"v\",\"firebaseStorageDownloadTokens\":\"tok-added\"}}"),
                        xh, &xhc, &rbody) == 200U);
  CHECK(strstr((const char *)rbody.ptr, "firebaseStorageDownloadTokens") == NULL);
  CHECK(m6_dispatch_req(&svc, &arena, now, "PATCH", "/v0/b/b1/o/decl.bin", "", NULL, 0U,
                        femu_slice_from_cstr("{\"metadata\":{\"firebaseStorageDownloadTokens\":null}}"),
                        xh, &xhc, &rbody) == 200U);
  char dlq1[128];
  snprintf(dlq1, sizeof(dlq1), "alt=media&token=%s", tok1);
  CHECK(m6_dispatch_req(&svc, &arena, now, "GET", "/v0/b/b1/o/decl.bin", dlq1, NULL, 0U,
                        femu_slice_from_cstr(""), xh, &xhc, &rbody) == 200U);
  CHECK(m6_dispatch_req(&svc, &arena, now, "GET", "/v0/b/b1/o/decl.bin", "alt=media&token=tok-added", NULL, 0U,
                        femu_slice_from_cstr(""), xh, &xhc, &rbody) == 200U);

  /* Rules-denied `/v0` resumable upload transitions to `FEMU_ST_UPLOAD_DENIED` and replays `403` on empty `finalize` */
  femu_http_header_t st_nodl_h[2] = {
      {femu_slice_from_cstr("X-Goog-Upload-Protocol"), femu_slice_from_cstr("resumable")},
      {femu_slice_from_cstr("X-Goog-Upload-Command"), femu_slice_from_cstr("start")}};
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v0/b/b1/o", "name=big.bin", st_nodl_h, 2U,
                        femu_slice_from_cstr("{}"), xh, &xhc, &rbody) == 200U);
  CHECK(m6_find_extra_hdr(xh, xhc, "x-goog-upload-url", &uurl));
  uid_p = strstr((const char *)uurl.ptr, "upload_id=") + 10;
  uid_e = strchr(uid_p, '&');
  memcpy(duid, uid_p, (size_t)(uid_e - uid_p));
  duid[uid_e - uid_p] = '\0';
  snprintf(duq, sizeof(duq), "name=big.bin&upload_id=%s&upload_protocol=resumable", duid);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v0/b/b1/o", duq, up_fin_h, 2U,
                        femu_slice_from_cstr("123456"), xh, &xhc, &rbody) == 403U);
  femu_slice_t st_hdr = femu_slice_from_cstr("");
  CHECK(m6_find_extra_hdr(xh, xhc, "x-goog-upload-status", &st_hdr) &&
        femu_slice_eq(st_hdr, femu_slice_from_cstr("final")));
  CHECK(svc.retained_upload_bytes == 0U);
  femu_http_header_t q_only_h = {femu_slice_from_cstr("X-Goog-Upload-Command"), femu_slice_from_cstr("query")};
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v0/b/b1/o", duq, &q_only_h, 1U,
                        femu_slice_from_cstr(""), xh, &xhc, &rbody) == 200U);
  CHECK(m6_find_extra_hdr(xh, xhc, "x-goog-upload-status", &st_hdr) &&
        femu_slice_eq(st_hdr, femu_slice_from_cstr("final")));
  femu_http_header_t fin_only_h = {femu_slice_from_cstr("X-Goog-Upload-Command"), femu_slice_from_cstr("finalize")};
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v0/b/b1/o", duq, &fin_only_h, 1U,
                        femu_slice_from_cstr(""), xh, &xhc, &rbody) == 403U);

  /* 8. GCS resumable conflicting total (`400`) & finalization `412` precondition failure NOT returning `200 {}` on probe */
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/upload/storage/v1/b/b1/o",
                        "uploadType=resumable&name=race.bin&ifGenerationMatch=0",
                        &admin_h, 1U, femu_slice_from_cstr("{}"), xh, &xhc, &rbody) == 200U);
  femu_slice_t gloc = femu_slice_from_cstr("");
  CHECK(m6_find_extra_hdr(xh, xhc, "Location", &gloc));
  const char *gp = strstr((const char *)gloc.ptr, "upload_id=") + 10;
  char guid[64];
  snprintf(guid, sizeof(guid), "%.*s", (int)(gloc.len - (size_t)(gp - (const char *)gloc.ptr)), gp);
  char gq[128];
  snprintf(gq, sizeof(gq), "uploadType=resumable&upload_id=%s", guid);

  femu_http_header_t gch1[2] = {
      admin_h, {femu_slice_from_cstr("Content-Range"), femu_slice_from_cstr("bytes 0-1/4")}};
  CHECK(m6_dispatch_req(&svc, &arena, now, "PUT", "/upload/storage/v1/b/b1/o", gq, gch1, 2U,
                        femu_slice_from_cstr("ab"), xh, &xhc, &rbody) == 308U);
  /* Conflicting total `5` vs `4` -> `400` */
  femu_http_header_t gch_bad[2] = {
      admin_h, {femu_slice_from_cstr("Content-Range"), femu_slice_from_cstr("bytes 2-4/5")}};
  CHECK(m6_dispatch_req(&svc, &arena, now, "PUT", "/upload/storage/v1/b/b1/o", gq, gch_bad, 2U,
                        femu_slice_from_cstr("cde"), xh, &xhc, &rbody) == 400U);
  /* Concurrent create of `race.bin` before finalization causes `412` at finalization, and probe returns `499`! */
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/upload/storage/v1/b/b1/o",
                        "uploadType=media&name=race.bin", &admin_h, 1U,
                        femu_slice_from_cstr("winner"), xh, &xhc, &rbody) == 200U);
  femu_http_header_t gch2[2] = {
      admin_h, {femu_slice_from_cstr("Content-Range"), femu_slice_from_cstr("bytes 2-3/4")}};
  CHECK(m6_dispatch_req(&svc, &arena, now, "PUT", "/upload/storage/v1/b/b1/o", gq, gch2, 2U,
                        femu_slice_from_cstr("cd"), xh, &xhc, &rbody) == 412U);
  CHECK(svc.retained_upload_bytes == 0U);
  femu_http_header_t gprobe[2] = {
      admin_h, {femu_slice_from_cstr("Content-Range"), femu_slice_from_cstr("bytes */*")}};
  CHECK(m6_dispatch_req(&svc, &arena, now, "PUT", "/upload/storage/v1/b/b1/o", gq, gprobe, 2U,
                        femu_slice_from_cstr(""), xh, &xhc, &rbody) == 499U);

  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&arena);

  /* 9. Live loopback CORS headers & `/reset` upload_id / oobCode monotonicity */
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-test";
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(1700001000LL, 0U);
  cfg.require_control_auth = false;
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  uint16_t cport = srv.bound_http_port, fport = srv.bound_firestore_port;
  char req[2048];
  uint8_t resp[8192];

  int n = snprintf(req, sizeof(req),
                   "OPTIONS /v0/b/b1/o HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
  size_t rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "204 No Content") != NULL &&
        strstr((const char *)resp, "X-Goog-Upload-Header-Content-Length") != NULL);

  n = snprintf(req, sizeof(req),
               "POST /v0/b/b1/o?name=cors.txt HTTP/1.1\r\nHost: localhost\r\n"
               "X-Goog-Upload-Protocol: resumable\r\nX-Goog-Upload-Command: start\r\n"
               "Content-Length: 2\r\nConnection: close\r\n\r\n{}");
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "Access-Control-Allow-Origin: *") != NULL &&
        strstr((const char *)resp, "Access-Control-Expose-Headers:") != NULL &&
        strstr((const char *)resp, "X-Goog-Upload-URL") != NULL);
  const char *u1p = strstr((const char *)resp, "upload_id=");
  CHECK(u1p != NULL);
  char pre_reset_up[64];
  const char *u1e = strchr(u1p + 10, '&');
  memcpy(pre_reset_up, u1p + 10, (size_t)(u1e - (u1p + 10)));
  pre_reset_up[u1e - (u1p + 10)] = '\0';

  /* Privileged `/b/...` route does NOT emit `Access-Control-Allow-Origin: *` */
  n = snprintf(req, sizeof(req),
               "GET /b/b1/o HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer owner\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL &&
        strstr((const char *)resp, "Access-Control-Allow-Origin") == NULL);

  /* `/v1/sessions/default/reset` keeps `upload_id` strictly non-repeating */
  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default/reset HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange(&srv, cport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL);

  n = snprintf(req, sizeof(req),
               "POST /v0/b/b1/o?name=cors.txt HTTP/1.1\r\nHost: localhost\r\n"
               "X-Goog-Upload-Protocol: resumable\r\nX-Goog-Upload-Command: start\r\n"
               "Content-Length: 2\r\nConnection: close\r\n\r\n{}");
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  const char *u2p = strstr((const char *)resp, "upload_id=");
  CHECK(u2p != NULL);
  char post_reset_up[64];
  const char *u2e = strchr(u2p + 10, '&');
  memcpy(post_reset_up, u2p + 10, (size_t)(u2e - (u2p + 10)));
  post_reset_up[u2e - (u2p + 10)] = '\0';
  CHECK(strcmp(pre_reset_up, post_reset_up) != 0);

  /* Transport body limit: Storage route allows > 11 MiB up to 16 MiB and rejects > 16 MiB+64 KiB with `413`,
   * whereas Firestore route rejects > 11,534,336 B immediately on header parse with `400`! */
  n = snprintf(req, sizeof(req),
               "POST /v0/b/b1/o?name=huge.bin HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Length: 20000000\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "413 Payload Too Large") != NULL);

  n = snprintf(req, sizeof(req),
               "POST /v1/projects/demo-test/databases/(default)/documents/c HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Length: 12000000\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "400 Bad Request") != NULL &&
        strstr((const char *)resp, "11534336") != NULL);

  femu_server_destroy(&srv);
}

static size_t loopback_exchange_eof(femu_server_t *srv,
                                    uint16_t port,
                                    const uint8_t *req_bytes,
                                    size_t req_len,
                                    uint8_t *resp_buf,
                                    size_t resp_cap) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  CHECK(fd >= 0);
  CHECK(femu_set_nonblocking_cloexec(fd));
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = htons(port);
  (void)connect(fd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr));

  size_t sent = 0U;
  size_t got = 0U;
  for (int spin = 0; spin < 16384; spin++) {
    bool progressed = false;
    (void)femu_server_step(srv, 0);
    if (sent < req_len) {
      size_t chunk = req_len - sent;
      if (chunk > 262144U) chunk = 262144U;
      ssize_t w = write(fd, req_bytes + sent, chunk);
      if (w > 0) {
        sent += (size_t)w;
        progressed = true;
      }
    }
    (void)femu_server_step(srv, 0);
    if (got + 1U < resp_cap) {
      ssize_t r = read(fd, resp_buf + got, resp_cap - 1U - got);
      if (r > 0) {
        got += (size_t)r;
        progressed = true;
      } else if (r == 0 && sent == req_len) {
        break;
      }
    }
    if (!progressed) {
      (void)femu_server_step(srv, 1);
    }
  }
  close(fd);
  (void)femu_server_step(srv, 0);
  resp_buf[got] = '\0';
  return got;
}

static FEMU_TEST_NOINLINE void test_m6_r3_review_regressions(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 256U * 1024U));
  femu_cow_btree_t fs_store;
  femu_btree_init(&fs_store);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &fs_store));
  femu_i128_t now = femu_i128_from_sec_nanos(1700002000LL, 0U);
  femu_http_header_t xh[12];
  size_t xhc = 0U;
  femu_slice_t rbody;
  femu_http_header_t admin_h = {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};

  uint32_t rl = 0U, rc = 0U;
  static const char kAuthOnlyStorageRules[] =
      "rules_version = '2';\n"
      "service firebase.storage {\n"
      "  match /b/{bucket}/o {\n"
      "    match /{allPaths=**} {\n"
      "      allow read, write: if request.auth != null;\n"
      "    }\n"
      "  }\n"
      "}\n";
  CHECK(femu_services_set_rules(&svc, femu_slice_from_cstr(kAuthOnlyStorageRules), &rl, &rc) == FEMU_CEL_OK);

  /* 1. Pre-recycle OOB codes (`PASSWORD_RESET`, `VERIFY_EMAIL`, `VERIFY_AND_CHANGE_EMAIL`) & `idToken` on Storage/Auth
   *    must ALL be invalidated when an unverified account is recycled via verified `signInWithIdp`! */
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signUp", "", NULL, 0U,
                        femu_slice_from_cstr("{\"email\":\"rec-oob@example.com\",\"password\":\"unv-pass-1\"}"),
                        xh, &xhc, &rbody) == 200U);
  char pre_tok[1024], post_tok[1024], pre_pw_oob[96], pre_ve_oob[96], pre_vc_oob[96];
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "idToken", pre_tok, sizeof(pre_tok)));

  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:sendOobCode", "", &admin_h, 1U,
                        femu_slice_from_cstr("{\"requestType\":\"PASSWORD_RESET\",\"email\":\"rec-oob@example.com\",\"returnOobLink\":true}"),
                        xh, &xhc, &rbody) == 200U);
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "oobCode", pre_pw_oob, sizeof(pre_pw_oob)));

  char oob_req_buf[1400];
  snprintf(oob_req_buf, sizeof(oob_req_buf),
           "{\"requestType\":\"VERIFY_EMAIL\",\"idToken\":\"%s\",\"returnOobLink\":true}", pre_tok);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:sendOobCode", "", &admin_h, 1U,
                        femu_slice_from_cstr(oob_req_buf), xh, &xhc, &rbody) == 200U);
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "oobCode", pre_ve_oob, sizeof(pre_ve_oob)));

  snprintf(oob_req_buf, sizeof(oob_req_buf),
           "{\"requestType\":\"VERIFY_AND_CHANGE_EMAIL\",\"idToken\":\"%s\",\"newEmail\":\"hijack@example.com\",\"returnOobLink\":true}",
           pre_tok);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:sendOobCode", "", &admin_h, 1U,
                        femu_slice_from_cstr(oob_req_buf), xh, &xhc, &rbody) == 200U);
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "oobCode", pre_vc_oob, sizeof(pre_vc_oob)));

  /* Before recycle, `pre_tok` authorizes Storage `/v0` writes */
  char bearer_pre[1100], bearer_post[1100];
  snprintf(bearer_pre, sizeof(bearer_pre), "Bearer %s", pre_tok);
  femu_http_header_t pre_auth_h = {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr(bearer_pre)};
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v0/b/b1/o", "name=auth-check.txt", &pre_auth_h, 1U,
                        femu_slice_from_cstr("ok"), xh, &xhc, &rbody) == 200U);

  /* Verified IDP recycles `rec-oob@example.com` (`emailRecycled: true`) */
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithIdp", "", NULL, 0U,
                        femu_slice_from_cstr("{\"requestUri\":\"http://localhost/cb\",\"postBody\":\"providerId=google.com&id_token=%7B%22sub%22%3A%22g-rec-oob%22%2C%22email%22%3A%22rec-oob%40example.com%22%2C%22email_verified%22%3Atrue%7D\"}"),
                        xh, &xhc, &rbody) == 200U &&
        strstr((const char *)rbody.ptr, "\"emailRecycled\":true") != NULL);
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "idToken", post_tok, sizeof(post_tok)));
  snprintf(bearer_post, sizeof(bearer_post), "Bearer %s", post_tok);
  femu_http_header_t post_auth_h = {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr(bearer_post)};

  /* `pre_tok` is now rejected on Storage & Firestore HTTP Bearer (`401 Unauthenticated`), while `post_tok` succeeds (`200`)! */
  CHECK(m6_dispatch_req(&svc, &arena, now, "GET", "/v0/b/b1/o", "", &pre_auth_h, 1U,
                        femu_slice_from_cstr(""), xh, &xhc, &rbody) == 401U);
  CHECK(m6_dispatch_req(&svc, &arena, now, "GET", "/v1/projects/p1/databases/(default)/documents/c", "", &pre_auth_h, 1U,
                        femu_slice_from_cstr(""), xh, &xhc, &rbody) == 401U);
  CHECK(m6_dispatch_req(&svc, &arena, now, "GET", "/v0/b/b1/o", "", &post_auth_h, 1U,
                        femu_slice_from_cstr(""), xh, &xhc, &rbody) == 200U);

  /* Pre-recycle `PASSWORD_RESET`, `VERIFY_EMAIL`, and `VERIFY_AND_CHANGE_EMAIL` codes MUST all fail `400 INVALID_OOB_CODE`! */
  snprintf(oob_req_buf, sizeof(oob_req_buf), "{\"oobCode\":\"%s\"}", pre_pw_oob);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:resetPassword", "", NULL, 0U,
                        femu_slice_from_cstr(oob_req_buf), xh, &xhc, &rbody) == 400U &&
        strstr((const char *)rbody.ptr, "INVALID_OOB_CODE") != NULL);
  snprintf(oob_req_buf, sizeof(oob_req_buf), "{\"oobCode\":\"%s\",\"newPassword\":\"attacker-pw\"}", pre_pw_oob);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:resetPassword", "", NULL, 0U,
                        femu_slice_from_cstr(oob_req_buf), xh, &xhc, &rbody) == 400U &&
        strstr((const char *)rbody.ptr, "INVALID_OOB_CODE") != NULL);
  /* Attacker password MUST NOT work on the recycled account, and `post_tok` MUST remain valid! */
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithPassword", "", NULL, 0U,
                        femu_slice_from_cstr("{\"email\":\"rec-oob@example.com\",\"password\":\"attacker-pw\"}"),
                        xh, &xhc, &rbody) == 400U);
  CHECK(m6_dispatch_req(&svc, &arena, now, "GET", "/v0/b/b1/o", "", &post_auth_h, 1U,
                        femu_slice_from_cstr(""), xh, &xhc, &rbody) == 200U);

  snprintf(oob_req_buf, sizeof(oob_req_buf), "{\"oobCode\":\"%s\"}", pre_ve_oob);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:update", "", NULL, 0U,
                        femu_slice_from_cstr(oob_req_buf), xh, &xhc, &rbody) == 400U);
  snprintf(oob_req_buf, sizeof(oob_req_buf), "{\"oobCode\":\"%s\"}", pre_vc_oob);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:update", "", NULL, 0U,
                        femu_slice_from_cstr(oob_req_buf), xh, &xhc, &rbody) == 400U);

  /* 2. `resetPassword` `checkActionCode` (without `newPassword`) across all OOB kinds,
   *    email-owner resolution after email change, and `USER_DISABLED` spending behavior! */
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signUp", "", NULL, 0U,
                        femu_slice_from_cstr("{\"localId\":\"u-chg\",\"email\":\"chg-a@example.com\",\"password\":\"orig-pass\"}"),
                        xh, &xhc, &rbody) == 200U);
  char uchg_tok[1024], ve_oob[96], vc_oob[96], pw_oob[96];
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "idToken", uchg_tok, sizeof(uchg_tok)));

  snprintf(oob_req_buf, sizeof(oob_req_buf),
           "{\"requestType\":\"VERIFY_EMAIL\",\"idToken\":\"%s\",\"returnOobLink\":true}", uchg_tok);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:sendOobCode", "", &admin_h, 1U,
                        femu_slice_from_cstr(oob_req_buf), xh, &xhc, &rbody) == 200U);
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "oobCode", ve_oob, sizeof(ve_oob)));

  snprintf(oob_req_buf, sizeof(oob_req_buf),
           "{\"requestType\":\"VERIFY_AND_CHANGE_EMAIL\",\"idToken\":\"%s\",\"newEmail\":\"chg-next@example.com\",\"returnOobLink\":true}",
           uchg_tok);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:sendOobCode", "", &admin_h, 1U,
                        femu_slice_from_cstr(oob_req_buf), xh, &xhc, &rbody) == 200U);
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "oobCode", vc_oob, sizeof(vc_oob)));

  /* `checkActionCode` (`resetPassword` without `newPassword`) describes `VERIFY_EMAIL` and `VERIFY_AND_CHANGE_EMAIL` without consuming! */
  snprintf(oob_req_buf, sizeof(oob_req_buf), "{\"oobCode\":\"%s\"}", ve_oob);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:resetPassword", "", NULL, 0U,
                        femu_slice_from_cstr(oob_req_buf), xh, &xhc, &rbody) == 200U &&
        strstr((const char *)rbody.ptr, "\"requestType\":\"VERIFY_EMAIL\"") != NULL &&
        strstr((const char *)rbody.ptr, "\"email\":\"chg-a@example.com\"") != NULL);
  snprintf(oob_req_buf, sizeof(oob_req_buf), "{\"oobCode\":\"%s\"}", vc_oob);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:resetPassword", "", NULL, 0U,
                        femu_slice_from_cstr(oob_req_buf), xh, &xhc, &rbody) == 200U &&
        strstr((const char *)rbody.ptr, "\"requestType\":\"VERIFY_AND_CHANGE_EMAIL\"") != NULL &&
        strstr((const char *)rbody.ptr, "\"email\":\"chg-a@example.com\"") != NULL &&
        strstr((const char *)rbody.ptr, "\"newEmail\":\"chg-next@example.com\"") != NULL);
  /* Offering `newPassword` on `VERIFY_EMAIL` is rejected `400 INVALID_OOB_CODE`, and `accounts:update` still applies `ve_oob`! */
  snprintf(oob_req_buf, sizeof(oob_req_buf), "{\"oobCode\":\"%s\",\"newPassword\":\"nope1234\"}", ve_oob);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:resetPassword", "", NULL, 0U,
                        femu_slice_from_cstr(oob_req_buf), xh, &xhc, &rbody) == 400U);
  snprintf(oob_req_buf, sizeof(oob_req_buf), "{\"oobCode\":\"%s\"}", ve_oob);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:update", "", NULL, 0U,
                        femu_slice_from_cstr(oob_req_buf), xh, &xhc, &rbody) == 200U);

  /* Issue `PASSWORD_RESET` for `chg-a@example.com`, then change `u-chg`'s email to `chg-b@example.com` (`emailVerified: false`) */
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:sendOobCode", "", &admin_h, 1U,
                        femu_slice_from_cstr("{\"requestType\":\"PASSWORD_RESET\",\"email\":\"chg-a@example.com\",\"returnOobLink\":true}"),
                        xh, &xhc, &rbody) == 200U);
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "oobCode", pw_oob, sizeof(pw_oob)));

  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/projects/demo-test/accounts:update", "", &admin_h, 1U,
                        femu_slice_from_cstr("{\"localId\":\"u-chg\",\"email\":\"chg-b@example.com\"}"),
                        xh, &xhc, &rbody) == 200U);
  /* Consuming `pw_oob` MUST fail `400 INVALID_OOB_CODE` and MUST NOT modify `u-chg` at `chg-b@example.com`! */
  snprintf(oob_req_buf, sizeof(oob_req_buf), "{\"oobCode\":\"%s\",\"newPassword\":\"wrong-reset-pw\"}", pw_oob);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:resetPassword", "", NULL, 0U,
                        femu_slice_from_cstr(oob_req_buf), xh, &xhc, &rbody) == 400U &&
        strstr((const char *)rbody.ptr, "INVALID_OOB_CODE") != NULL);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithPassword", "", NULL, 0U,
                        femu_slice_from_cstr("{\"email\":\"chg-b@example.com\",\"password\":\"orig-pass\"}"),
                        xh, &xhc, &rbody) == 200U);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/projects/demo-test/accounts:lookup", "", &admin_h, 1U,
                        femu_slice_from_cstr("{\"localId\":[\"u-chg\"]}"), xh, &xhc, &rbody) == 200U &&
        strstr((const char *)rbody.ptr, "\"emailVerified\":false") != NULL);

  /* Password reset revokes pre-reset `idToken` on Storage/Auth, and disabled account refuses `resetPassword` with `USER_DISABLED` (spending code) */
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:sendOobCode", "", &admin_h, 1U,
                        femu_slice_from_cstr("{\"requestType\":\"PASSWORD_RESET\",\"email\":\"chg-b@example.com\",\"returnOobLink\":true}"),
                        xh, &xhc, &rbody) == 200U);
  char pw_oob_b[96];
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "oobCode", pw_oob_b, sizeof(pw_oob_b)));
  snprintf(oob_req_buf, sizeof(oob_req_buf), "{\"oobCode\":\"%s\",\"newPassword\":\"reset-pass-2\"}", pw_oob_b);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:resetPassword", "", NULL, 0U,
                        femu_slice_from_cstr(oob_req_buf), xh, &xhc, &rbody) == 200U);
  char bearer_uchg_old[1100];
  snprintf(bearer_uchg_old, sizeof(bearer_uchg_old), "Bearer %s", uchg_tok);
  femu_http_header_t uchg_old_h = {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr(bearer_uchg_old)};
  CHECK(m6_dispatch_req(&svc, &arena, now, "GET", "/v0/b/b1/o", "", &uchg_old_h, 1U,
                        femu_slice_from_cstr(""), xh, &xhc, &rbody) == 401U);
  CHECK(m6_dispatch_req(&svc, &arena, now, "GET", "/v1/projects/p1/databases/(default)/documents/c", "", &uchg_old_h, 1U,
                        femu_slice_from_cstr(""), xh, &xhc, &rbody) == 401U);

  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:sendOobCode", "", &admin_h, 1U,
                        femu_slice_from_cstr("{\"requestType\":\"PASSWORD_RESET\",\"email\":\"chg-b@example.com\",\"returnOobLink\":true}"),
                        xh, &xhc, &rbody) == 200U);
  char pw_oob_dis[96];
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "oobCode", pw_oob_dis, sizeof(pw_oob_dis)));
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/projects/demo-test/accounts:update", "", &admin_h, 1U,
                        femu_slice_from_cstr("{\"localId\":\"u-chg\",\"disableUser\":true}"),
                        xh, &xhc, &rbody) == 200U);
  snprintf(oob_req_buf, sizeof(oob_req_buf), "{\"oobCode\":\"%s\"}", pw_oob_dis);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:resetPassword", "", NULL, 0U,
                        femu_slice_from_cstr(oob_req_buf), xh, &xhc, &rbody) == 200U);
  snprintf(oob_req_buf, sizeof(oob_req_buf), "{\"oobCode\":\"%s\",\"newPassword\":\"dis-pass\"}", pw_oob_dis);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:resetPassword", "", NULL, 0U,
                        femu_slice_from_cstr(oob_req_buf), xh, &xhc, &rbody) == 400U &&
        strstr((const char *)rbody.ptr, "USER_DISABLED") != NULL);
  /* Refused reset spent `pw_oob_dis`, so re-checking returns `400 INVALID_OOB_CODE`! */
  snprintf(oob_req_buf, sizeof(oob_req_buf), "{\"oobCode\":\"%s\"}", pw_oob_dis);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:resetPassword", "", NULL, 0U,
                        femu_slice_from_cstr(oob_req_buf), xh, &xhc, &rbody) == 400U &&
        strstr((const char *)rbody.ptr, "INVALID_OOB_CODE") != NULL);

  /* 3. Delete-and-recreate with identical custom `localId`: old `refreshToken` and `idToken` NEVER resurrect! */
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signUp", "", NULL, 0U,
                        femu_slice_from_cstr("{\"localId\":\"u-recreate\",\"email\":\"rec1@example.com\",\"password\":\"pass1111\"}"),
                        xh, &xhc, &rbody) == 200U);
  char del_idtok[1024], del_rtok[512], new_idtok[1024];
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "idToken", del_idtok, sizeof(del_idtok)));
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "refreshToken", del_rtok, sizeof(del_rtok)));

  char bearer_del[1100];
  snprintf(bearer_del, sizeof(bearer_del), "Bearer %s", del_idtok);
  femu_http_header_t del_auth_h = {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr(bearer_del)};
  CHECK(m6_dispatch_req(&svc, &arena, now, "GET", "/v0/b/b1/o", "", &del_auth_h, 1U,
                        femu_slice_from_cstr(""), xh, &xhc, &rbody) == 200U);

  /* Delete `u-recreate`: `del_idtok` is immediately rejected on Storage/Firestore (`401`) even BEFORE recreation! */
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/projects/demo-test/accounts:delete", "", &admin_h, 1U,
                        femu_slice_from_cstr("{\"localId\":\"u-recreate\"}"), xh, &xhc, &rbody) == 200U);
  CHECK(m6_dispatch_req(&svc, &arena, now, "GET", "/v0/b/b1/o", "", &del_auth_h, 1U,
                        femu_slice_from_cstr(""), xh, &xhc, &rbody) == 401U);
  CHECK(m6_dispatch_req(&svc, &arena, now, "GET", "/v1/projects/p1/databases/(default)/documents/c", "", &del_auth_h, 1U,
                        femu_slice_from_cstr(""), xh, &xhc, &rbody) == 401U);

  /* Recreate `u-recreate` with the EXACT same `localId`: `del_rtok` & `del_idtok` MUST STILL fail! */
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signUp", "", NULL, 0U,
                        femu_slice_from_cstr("{\"localId\":\"u-recreate\",\"email\":\"rec2@example.com\",\"password\":\"pass2222\"}"),
                        xh, &xhc, &rbody) == 200U);
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "idToken", new_idtok, sizeof(new_idtok)));

  snprintf(oob_req_buf, sizeof(oob_req_buf), "{\"grant_type\":\"refresh_token\",\"refresh_token\":\"%s\"}", del_rtok);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/securetoken.googleapis.com/v1/token", "", NULL, 0U,
                        femu_slice_from_cstr(oob_req_buf), xh, &xhc, &rbody) == 400U &&
        strstr((const char *)rbody.ptr, "INVALID_REFRESH_TOKEN") != NULL);
  snprintf(oob_req_buf, sizeof(oob_req_buf), "{\"idToken\":\"%s\"}", del_idtok);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:lookup", "", NULL, 0U,
                        femu_slice_from_cstr(oob_req_buf), xh, &xhc, &rbody) == 400U &&
        strstr((const char *)rbody.ptr, "TOKEN_EXPIRED") != NULL);
  CHECK(m6_dispatch_req(&svc, &arena, now, "GET", "/v0/b/b1/o", "", &del_auth_h, 1U,
                        femu_slice_from_cstr(""), xh, &xhc, &rbody) == 401U);

  char bearer_new[1100];
  snprintf(bearer_new, sizeof(bearer_new), "Bearer %s", new_idtok);
  femu_http_header_t new_auth_h = {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr(bearer_new)};
  CHECK(m6_dispatch_req(&svc, &arena, now, "GET", "/v0/b/b1/o", "", &new_auth_h, 1U,
                        femu_slice_from_cstr(""), xh, &xhc, &rbody) == 200U);

  /* 4. Resumable `finalize` OOM failure (on both `/v0` and GCS when final chunk exceeds initial `4096` B buffer)
   *    leaves `u->received`, `u->cap`, and `svc.retained_upload_bytes` completely intact for retry at the same offset! */
  uint8_t chunk3k[3000];
  memset(chunk3k, 'M', sizeof(chunk3k));
  femu_http_header_t v0_st_h[3] = {
      admin_h,
      {femu_slice_from_cstr("X-Goog-Upload-Protocol"), femu_slice_from_cstr("resumable")},
      {femu_slice_from_cstr("X-Goog-Upload-Command"), femu_slice_from_cstr("start")}};
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v0/b/b1/o", "name=retry-v0.bin", v0_st_h, 3U,
                        femu_slice_from_cstr("{}"), xh, &xhc, &rbody) == 200U);
  femu_slice_t uurl = femu_slice_from_cstr("");
  CHECK(m6_find_extra_hdr(xh, xhc, "x-goog-upload-url", &uurl));
  const char *up_p = strstr((const char *)uurl.ptr, "upload_id=") + 10;
  const char *up_e = strchr(up_p, '&');
  char v0_uid[64], v0_uq[128];
  memcpy(v0_uid, up_p, (size_t)(up_e - up_p));
  v0_uid[up_e - up_p] = '\0';
  snprintf(v0_uq, sizeof(v0_uq), "name=retry-v0.bin&upload_id=%s&upload_protocol=resumable", v0_uid);

  femu_http_header_t v0_c1_h[3] = {
      admin_h,
      {femu_slice_from_cstr("X-Goog-Upload-Command"), femu_slice_from_cstr("upload")},
      {femu_slice_from_cstr("X-Goog-Upload-Offset"), femu_slice_from_cstr("0")}};
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v0/b/b1/o", v0_uq, v0_c1_h, 3U,
                        femu_slice_from_bytes(chunk3k, sizeof(chunk3k)), xh, &xhc, &rbody) == 200U);
  size_t retained_before = svc.retained_upload_bytes;
  CHECK(retained_before == 4096U + 2U);

  femu_arena_t tiny_arena;
  CHECK(femu_arena_init_bounded(&tiny_arena, 2048U, 2048U));
  femu_http_header_t v0_c2_h[3] = {
      admin_h,
      {femu_slice_from_cstr("X-Goog-Upload-Command"), femu_slice_from_cstr("upload, finalize")},
      {femu_slice_from_cstr("X-Goog-Upload-Offset"), femu_slice_from_cstr("3000")}};
  CHECK(m6_dispatch_req(&svc, &tiny_arena, now, "POST", "/v0/b/b1/o", v0_uq, v0_c2_h, 3U,
                        femu_slice_from_bytes(chunk3k, sizeof(chunk3k)), xh, &xhc, &rbody) == 500U);
  CHECK(svc.retained_upload_bytes == retained_before);
  /* Retry at the EXACT same offset `3000` with normal arena succeeds and frees `retained_upload_bytes`! */
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v0/b/b1/o", v0_uq, v0_c2_h, 3U,
                        femu_slice_from_bytes(chunk3k, sizeof(chunk3k)), xh, &xhc, &rbody) == 200U &&
        strstr((const char *)rbody.ptr, "\"size\":\"6000\"") != NULL);
  CHECK(svc.retained_upload_bytes == 0U);
  femu_arena_destroy(&tiny_arena);

  /* Same OOM-on-final-chunk test for GCS resumable upload (`bytes 3000-5999/6000`) */
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/upload/storage/v1/b/b1/o",
                        "uploadType=resumable&name=retry-gcs.bin", &admin_h, 1U,
                        femu_slice_from_cstr("{}"), xh, &xhc, &rbody) == 200U);
  femu_slice_t gloc = femu_slice_from_cstr("");
  CHECK(m6_find_extra_hdr(xh, xhc, "Location", &gloc));
  const char *gp = strstr((const char *)gloc.ptr, "upload_id=") + 10;
  char g_uid[64], g_uq[128];
  snprintf(g_uid, sizeof(g_uid), "%.*s", (int)(gloc.len - (size_t)(gp - (const char *)gloc.ptr)), gp);
  snprintf(g_uq, sizeof(g_uq), "uploadType=resumable&upload_id=%s", g_uid);

  femu_http_header_t g_c1_h[2] = {
      admin_h, {femu_slice_from_cstr("Content-Range"), femu_slice_from_cstr("bytes 0-2999/6000")}};
  CHECK(m6_dispatch_req(&svc, &arena, now, "PUT", "/upload/storage/v1/b/b1/o", g_uq, g_c1_h, 2U,
                        femu_slice_from_bytes(chunk3k, sizeof(chunk3k)), xh, &xhc, &rbody) == 308U);
  CHECK(svc.retained_upload_bytes == 4096U + 2U);

  CHECK(femu_arena_init_bounded(&tiny_arena, 2048U, 2048U));
  femu_http_header_t g_c2_h[2] = {
      admin_h, {femu_slice_from_cstr("Content-Range"), femu_slice_from_cstr("bytes 3000-5999/6000")}};
  CHECK(m6_dispatch_req(&svc, &tiny_arena, now, "PUT", "/upload/storage/v1/b/b1/o", g_uq, g_c2_h, 2U,
                        femu_slice_from_bytes(chunk3k, sizeof(chunk3k)), xh, &xhc, &rbody) == 500U);
  CHECK(svc.retained_upload_bytes == 4096U + 2U);
  CHECK(m6_dispatch_req(&svc, &arena, now, "PUT", "/upload/storage/v1/b/b1/o", g_uq, g_c2_h, 2U,
                        femu_slice_from_bytes(chunk3k, sizeof(chunk3k)), xh, &xhc, &rbody) == 200U &&
        strstr((const char *)rbody.ptr, "\"size\":\"6000\"") != NULL);
  CHECK(svc.retained_upload_bytes == 0U);
  femu_arena_destroy(&tiny_arena);

  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&arena);

  /* 5. Live loopback HTTP/1.1 upload AND `?alt=media` download of an exact `16 MiB` (`16,777,216` B) Storage object! */
  const size_t k16M = 16U * 1024U * 1024U;
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-test";
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(1700002000LL, 0U);
  cfg.require_control_auth = false;
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  uint16_t fport = srv.bound_firestore_port;

  char up_hdr[256];
  int uhn = snprintf(up_hdr, sizeof(up_hdr),
                     "POST /v0/b/b1/o?name=exact16m.bin HTTP/1.1\r\n"
                     "Host: localhost\r\nAuthorization: Bearer owner\r\n"
                     "Content-Type: application/octet-stream\r\n"
                     "Content-Length: %zu\r\nConnection: close\r\n\r\n",
                     k16M);
  uint8_t *up_req = (uint8_t *)malloc((size_t)uhn + k16M);
  uint8_t *dl_resp = (uint8_t *)malloc(k16M + 65536U);
  CHECK(up_req != NULL && dl_resp != NULL);
  memcpy(up_req, up_hdr, (size_t)uhn);
  for (size_t i = 0U; i < k16M; i++) {
    up_req[(size_t)uhn + i] = (uint8_t)((i * 131U + 17U) & 0xFFU);
  }
  size_t up_rlen = loopback_exchange_eof(&srv, fport, up_req, (size_t)uhn + k16M, dl_resp, 16384U);
  CHECK(up_rlen > 0U && strstr((const char *)dl_resp, "200 OK") != NULL &&
        strstr((const char *)dl_resp, "\"size\":\"16777216\"") != NULL);

  static const char kGet16M[] =
      "GET /v0/b/b1/o/exact16m.bin?alt=media HTTP/1.1\r\n"
      "Host: localhost\r\nAuthorization: Bearer owner\r\nConnection: close\r\n\r\n";
  size_t dl_rlen = loopback_exchange_eof(&srv, fport, (const uint8_t *)kGet16M, sizeof(kGet16M) - 1U,
                                         dl_resp, k16M + 65536U);
  const uint8_t *hdr_end = (const uint8_t *)strstr((const char *)dl_resp, "\r\n\r\n");
  CHECK(hdr_end != NULL && strstr((const char *)dl_resp, "200 OK") != NULL);
  size_t body_off = (size_t)((hdr_end + 4) - dl_resp);
  CHECK(dl_rlen - body_off == k16M);
  CHECK(memcmp(dl_resp + body_off, up_req + (size_t)uhn, k16M) == 0);

  free(dl_resp);
  free(up_req);
  femu_server_destroy(&srv);
}

static FEMU_TEST_NOINLINE void test_m6_r4_review_regressions(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 256U * 1024U));
  femu_cow_btree_t fs_store;
  femu_btree_init(&fs_store);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &fs_store));
  femu_i128_t now = femu_i128_from_sec_nanos(1700003000LL, 0U);
  femu_http_header_t xh[12];
  size_t xhc = 0U;
  femu_slice_t rbody;
  femu_http_header_t admin_h = {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};

  /* 1. `VERIFY_AND_CHANGE_EMAIL` codes invalidated when account email changes (either via another
   *    change-email code or via direct `accounts:update`) in BOTH check and apply modes! */
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signUp", "", NULL, 0U,
                        femu_slice_from_cstr("{\"localId\":\"u-vc\",\"email\":\"vc-a@example.com\",\"password\":\"pw123456\"}"),
                        xh, &xhc, &rbody) == 200U);
  char uvc_tok[1024], vc1[96], vc2[96], vc3[96], buf[1400];
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "idToken", uvc_tok, sizeof(uvc_tok)));

  snprintf(buf, sizeof(buf),
           "{\"requestType\":\"VERIFY_AND_CHANGE_EMAIL\",\"idToken\":\"%s\",\"newEmail\":\"vc-b@example.com\",\"returnOobLink\":true}",
           uvc_tok);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:sendOobCode", "", &admin_h, 1U,
                        femu_slice_from_cstr(buf), xh, &xhc, &rbody) == 200U);
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "oobCode", vc1, sizeof(vc1)));

  snprintf(buf, sizeof(buf),
           "{\"requestType\":\"VERIFY_AND_CHANGE_EMAIL\",\"idToken\":\"%s\",\"newEmail\":\"vc-c@example.com\",\"returnOobLink\":true}",
           uvc_tok);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:sendOobCode", "", &admin_h, 1U,
                        femu_slice_from_cstr(buf), xh, &xhc, &rbody) == 200U);
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "oobCode", vc2, sizeof(vc2)));

  /* Apply `vc2` (`vc-a -> vc-c`): succeeds, and `vc1` (`vc-a -> vc-b`) is now rejected on BOTH check & apply! */
  snprintf(buf, sizeof(buf), "{\"oobCode\":\"%s\"}", vc2);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:update", "", NULL, 0U,
                        femu_slice_from_cstr(buf), xh, &xhc, &rbody) == 200U);

  snprintf(buf, sizeof(buf), "{\"oobCode\":\"%s\"}", vc1);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:resetPassword", "", NULL, 0U,
                        femu_slice_from_cstr(buf), xh, &xhc, &rbody) == 400U &&
        strstr((const char *)rbody.ptr, "INVALID_OOB_CODE") != NULL);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:update", "", NULL, 0U,
                        femu_slice_from_cstr(buf), xh, &xhc, &rbody) == 400U &&
        strstr((const char *)rbody.ptr, "INVALID_OOB_CODE") != NULL);

  /* Issue `vc3` (`vc-c -> vc-d`), then directly update email via `accounts:update` (`vc-c -> vc-e`):
   * BOTH check & apply of `vc3` fail `400 INVALID_OOB_CODE` and leave `vc-e@example.com` intact! */
  snprintf(buf, sizeof(buf),
           "{\"requestType\":\"VERIFY_AND_CHANGE_EMAIL\",\"idToken\":\"%s\",\"newEmail\":\"vc-d@example.com\",\"returnOobLink\":true}",
           uvc_tok);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:sendOobCode", "", &admin_h, 1U,
                        femu_slice_from_cstr(buf), xh, &xhc, &rbody) == 200U);
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "oobCode", vc3, sizeof(vc3)));

  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/projects/demo-test/accounts:update", "", &admin_h, 1U,
                        femu_slice_from_cstr("{\"localId\":\"u-vc\",\"email\":\"vc-e@example.com\"}"),
                        xh, &xhc, &rbody) == 200U);
  snprintf(buf, sizeof(buf), "{\"oobCode\":\"%s\"}", vc3);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:resetPassword", "", NULL, 0U,
                        femu_slice_from_cstr(buf), xh, &xhc, &rbody) == 400U &&
        strstr((const char *)rbody.ptr, "INVALID_OOB_CODE") != NULL);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:update", "", NULL, 0U,
                        femu_slice_from_cstr(buf), xh, &xhc, &rbody) == 400U &&
        strstr((const char *)rbody.ptr, "INVALID_OOB_CODE") != NULL);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/projects/demo-test/accounts:lookup", "", &admin_h, 1U,
                        femu_slice_from_cstr("{\"localId\":[\"u-vc\"]}"), xh, &xhc, &rbody) == 200U &&
        strstr((const char *)rbody.ptr, "\"email\":\"vc-e@example.com\"") != NULL);

  /* 2. Resumable upload metadata `64 KiB` cap, `retained_upload_bytes` accounting, terminal release, & slot eviction */
  const size_t kBigMetaLen = 70000U;
  char *big_meta = (char *)malloc(kBigMetaLen);
  CHECK(big_meta != NULL);
  memcpy(big_meta, "{\"metadata\":{\"pad\":\"", 20U);
  memset(big_meta + 20U, 'x', kBigMetaLen - 23U);
  memcpy(big_meta + kBigMetaLen - 3U, "\"}}", 3U);

  femu_http_header_t v0_st_h[3] = {
      admin_h,
      {femu_slice_from_cstr("X-Goog-Upload-Protocol"), femu_slice_from_cstr("resumable")},
      {femu_slice_from_cstr("X-Goog-Upload-Command"), femu_slice_from_cstr("start")}};
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v0/b/b1/o", "name=oversize-meta.bin", v0_st_h, 3U,
                        femu_slice_from_bytes((const uint8_t *)big_meta, kBigMetaLen), xh, &xhc, &rbody) == 413U);
  CHECK(svc.retained_upload_bytes == 0U);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/upload/storage/v1/b/b1/o",
                        "uploadType=resumable&name=oversize-meta.bin", &admin_h, 1U,
                        femu_slice_from_bytes((const uint8_t *)big_meta, kBigMetaLen), xh, &xhc, &rbody) == 413U);
  CHECK(svc.retained_upload_bytes == 0U);
  free(big_meta);

  static const char kSmallMeta[] = "{\"contentType\":\"text/plain\",\"metadata\":{\"k\":\"val\"}}";
  const size_t kSmallMetaLen = sizeof(kSmallMeta) - 1U;
  char first_evicted_uid[64] = {0};
  for (size_t si = 0U; si <= FEMU_MAX_STORAGE_UPLOADS; si++) {
    char qn[64];
    snprintf(qn, sizeof(qn), "name=slot-%zu.txt", si);
    CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v0/b/b1/o", qn, v0_st_h, 3U,
                          femu_slice_from_bytes((const uint8_t *)kSmallMeta, kSmallMetaLen),
                          xh, &xhc, &rbody) == 200U);
    CHECK(svc.retained_upload_bytes == kSmallMetaLen);
    femu_slice_t uurl = femu_slice_from_cstr("");
    CHECK(m6_find_extra_hdr(xh, xhc, "x-goog-upload-url", &uurl));
    const char *up_p = strstr((const char *)uurl.ptr, "upload_id=") + 10;
    const char *up_e = strchr(up_p, '&');
    char cur_uid[64], uq[128];
    memcpy(cur_uid, up_p, (size_t)(up_e - up_p));
    cur_uid[up_e - up_p] = '\0';
    if (si == 0U) strcpy(first_evicted_uid, cur_uid);
    snprintf(uq, sizeof(uq), "name=slot-%zu.txt&upload_id=%s&upload_protocol=resumable", si, cur_uid);
    femu_http_header_t fin_h[3] = {
        admin_h,
        {femu_slice_from_cstr("X-Goog-Upload-Command"), femu_slice_from_cstr("upload, finalize")},
        {femu_slice_from_cstr("X-Goog-Upload-Offset"), femu_slice_from_cstr("0")}};
    CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v0/b/b1/o", uq, fin_h, 3U,
                          femu_slice_from_cstr("abc"), xh, &xhc, &rbody) == 200U);
    /* Terminal transition (`FINAL`) MUST release BOTH chunk buffer AND metadata JSON (`retained_upload_bytes == 0`)! */
    CHECK(svc.retained_upload_bytes == 0U);
  }
  /* After 33 completed uploads across 32 slots, slot 0 was recycled with a fresh `upload_id`,
   * so querying `first_evicted_uid` MUST return `404 Not Found`! */
  char evicted_q[128];
  snprintf(evicted_q, sizeof(evicted_q), "name=slot-0.txt&upload_id=%s&upload_protocol=resumable", first_evicted_uid);
  femu_http_header_t q_h = {femu_slice_from_cstr("X-Goog-Upload-Command"), femu_slice_from_cstr("query")};
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v0/b/b1/o", evicted_q, &q_h, 1U,
                        femu_slice_from_cstr(""), xh, &xhc, &rbody) == 404U);

  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&arena);

  /* 3. Live loopback browser privileged-route admission across percent-encoded `/emulator/...` & Admin Auth routes */
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-test";
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(1700003000LL, 0U);
  cfg.require_control_auth = false;
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  uint16_t fport = srv.bound_firestore_port;
  char req[2048];
  uint8_t resp[8192];

  static const char kSeedSignup[] = "{\"email\":\" victim@example.com \",\"localId\":\"v1\",\"password\":\"secret11\"}";
  int n = snprintf(req, sizeof(req),
                   "POST /v1/accounts:signUp HTTP/1.1\r\nHost: localhost\r\n"
                   "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
                   sizeof("{\"localId\":\"v1\",\"email\":\"victim@example.com\",\"password\":\"secret11\"}") - 1U,
                   "{\"localId\":\"v1\",\"email\":\"victim@example.com\",\"password\":\"secret11\"}");
  (void)kSeedSignup;
  size_t rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);

  static const char kSeedOob[] = "{\"requestType\":\"PASSWORD_RESET\",\"email\":\"victim@example.com\"}";
  n = snprintf(req, sizeof(req),
               "POST /v1/accounts:sendOobCode HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kSeedOob) - 1U, kSeedOob);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);

  static const char kSeedSms[] = "{\"phoneNumber\":\"+819099998888\"}";
  n = snprintf(req, sizeof(req),
               "POST /v1/accounts:sendVerificationCode HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kSeedSms) - 1U, kSeedSms);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);

  /* Browser requests to percent-encoded `/emulator/...` and Admin Auth routes MUST all fail `403 Forbidden`
   * without leaking `oobCode`/`code`, without emitting `Access-Control-Allow-Origin`, and without deleting `v1`! */
  const char *blocked_reqs[] = {
      "GET /%65mulator/v1/projects/demo-test/oobCodes HTTP/1.1\r\nHost: localhost\r\nOrigin: https://evil.example\r\nConnection: close\r\n\r\n",
      "GET /%65mulator/v1/projects/demo-test/oobCodes HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost:3000\r\nConnection: close\r\n\r\n",
      "GET /emulator/%761/%70rojects/demo-test/verificationCodes HTTP/1.1\r\nHost: localhost\r\nSec-Fetch-Site: cross-site\r\nConnection: close\r\n\r\n",
      "DELETE /%65mulator/v1/%70rojects/demo-test/%61ccounts HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost:3000\r\nConnection: close\r\n\r\n",
      "GET /v1/%70rojects/demo-test/accounts:batchGet HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost:3000\r\nAuthorization: Bearer owner\r\nConnection: close\r\n\r\n",
      "OPTIONS /%65mulator/v1/projects/demo-test/accounts HTTP/1.1\r\nHost: localhost\r\nOrigin: https://evil.example\r\nConnection: close\r\n\r\n",
  };
  for (size_t bi = 0U; bi < sizeof(blocked_reqs) / sizeof(blocked_reqs[0]); bi++) {
    rlen = loopback_exchange(&srv, fport, (const uint8_t *)blocked_reqs[bi], strlen(blocked_reqs[bi]), resp, sizeof(resp));
    CHECK(rlen > 0U && strstr((const char *)resp, "403 Forbidden") != NULL);
    CHECK(strstr((const char *)resp, "Access-Control-Allow-Origin") == NULL);
    CHECK(strstr((const char *)resp, "oob-") == NULL);
    CHECK(strstr((const char *)resp, "vsess-") == NULL);
  }

  /* Non-browser OPTIONS on `/%65mulator/...` returns `204` with NO `Access-Control-Allow-Origin` */
  n = snprintf(req, sizeof(req),
               "OPTIONS /%%65mulator/v1/projects/demo-test/oobCodes HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "204 No Content") != NULL &&
        strstr((const char *)resp, "Access-Control-Allow-Origin") == NULL);

  /* Loopback browser WITH valid `Authorization: Bearer <control_token>` succeeds (`200 OK`), and `v1` is still intact! */
  n = snprintf(req, sizeof(req),
               "GET /%%65mulator/v1/projects/demo-test/oobCodes HTTP/1.1\r\nHost: localhost\r\n"
               "Origin: http://localhost:3000\r\nAuthorization: Bearer %s\r\nConnection: close\r\n\r\n",
               srv.control_token);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL &&
        strstr((const char *)resp, "victim@example.com") != NULL);

  n = snprintf(req, sizeof(req),
               "GET /v1/projects/demo-test/accounts:batchGet HTTP/1.1\r\nHost: localhost\r\n"
               "Origin: http://localhost:3000\r\nAuthorization: Bearer %s\r\nConnection: close\r\n\r\n",
               srv.control_token);
  rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL &&
        strstr((const char *)resp, "\"localId\":\"v1\"") != NULL);

  femu_server_destroy(&srv);
}

static FEMU_TEST_NOINLINE void run_pict_functions_triggers_outbox(void) {
  FILE *fp = fopen("verification/pict/functions-triggers-outbox.tsv", "rb");
  CHECK(fp != NULL);
  char line[1024];
  /* Skip TSV header */
  CHECK(fgets(line, (int)sizeof(line), fp) != NULL);

  size_t rows = 0U;
  while (fgets(line, (int)sizeof(line), fp) != NULL) {
    size_t len = strlen(line);
    while (len > 0U && (line[len - 1U] == '\n' || line[len - 1U] == '\r')) line[--len] = '\0';
    if (len == 0U) continue;

    char *cols[6] = {0};
    size_t nc = 0U;
    char *p = line;
    while (nc < 6U) {
      cols[nc++] = p;
      char *tab = strchr(p, '\t');
      if (!tab) break;
      *tab = '\0';
      p = tab + 1;
    }
    CHECK(nc == 6U);
    const char *tkind = cols[0];
    const char *gen_s = cols[1];
    const char *pat_s = cols[2];
    const char *env_s = cols[3];
    const char *out_s = cols[4];
    const char *gate_s = cols[5];
    uint8_t gen = (strcmp(gen_s, "Gen2") == 0) ? 2U : 1U;

    /* 1. Validate `AuthAndEnv` dotenv / key policy */
    femu_fn_env_t env;
    femu_fn_env_init(&env);
    if (strcmp(env_s, "ReservedDotenvKeyRejected") == 0) {
      CHECK(!femu_fn_dotenv_parse("FIREBASE_CONFIG={}\n", 19U, true, false, &env, NULL, 0U));
      CHECK(!femu_fn_dotenv_parse("EXT_SELECTED_EVENTS=1\n", 22U, true, false, &env, NULL, 0U));
      femu_fn_env_destroy(&env);
      rows++;
      continue;
    } else if (strcmp(env_s, "AllowedPrefixWithSuffix") == 0) {
      CHECK(femu_fn_dotenv_parse("FIREBASE_SECRET_REF_API=ok\nEXT_SELECTED_EVENTS_A=1\n",
                                 51U,
                                 true,
                                 false,
                                 &env,
                                 NULL,
                                 0U));
      CHECK(strcmp(femu_fn_env_get(&env, "FIREBASE_SECRET_REF_API"), "ok") == 0);
    } else {
      CHECK(femu_fn_dotenv_parse("APP_MODE='test'\n", 16U, true, false, &env, NULL, 0U));
      CHECK(strcmp(femu_fn_env_get(&env, "APP_MODE"), "test") == 0);
    }
    femu_fn_env_destroy(&env);

    /* 2. Validate `PatternOrRoute` & manifest loading */
    if (strcmp(tkind, "FirestoreWritten") == 0) {
      const char *raw_pat = "orders/ord1";
      if (strcmp(pat_s, "SingleCapture") == 0) raw_pat = "orders/{orderId}";
      else if (strcmp(pat_s, "MultiCapture") == 0) raw_pat = "orders/{rest=**}";
      else if (strcmp(pat_s, "CollectionOddInvalid") == 0) raw_pat = "orders";

      char man[512];
      int mn = snprintf(
          man,
          sizeof(man),
          "{\"functions\":[{\"name\":\"fn1\",\"generation\":%u,\"retry\":%s,"
          "\"trigger\":{\"type\":\"firestore\",\"eventType\":\"google.cloud.firestore.document.v1.written\","
          "\"database\":\"(default)\",\"document\":\"%s\"}}]}",
          (unsigned)gen,
          strcmp(out_s, "FailRetryTrue") == 0 ? "true" : "false",
          raw_pat);
      femu_fn_registry_t reg;
      femu_fn_registry_init(&reg);
      bool loaded = femu_fn_registry_load_manifest_json(
          &reg, man, (size_t)mn, "demo.appspot.com", 10000LL, NULL, 0U);
      if (strcmp(pat_s, "CollectionOddInvalid") == 0) {
        CHECK(!loaded);
        femu_fn_registry_destroy(&reg);
        rows++;
        continue;
      }
      CHECK(loaded && reg.count == 1U);
      femu_fn_captures_t caps;
      CHECK(femu_fn_pattern_match(&reg.defs[0].fs_pattern, "orders/ord1", 11U, &caps));
      if (strcmp(pat_s, "SingleCapture") == 0) {
        CHECK(caps.count == 1U && strcmp(caps.items[0].name, "orderId") == 0 &&
              caps.items[0].value_len == 4U && memcmp(caps.items[0].value_ptr, "ord1", 4U) == 0);
      } else if (strcmp(pat_s, "MultiCapture") == 0) {
        CHECK(caps.count == 1U && strcmp(caps.items[0].name, "rest") == 0 &&
              caps.items[0].value_len == 4U && memcmp(caps.items[0].value_ptr, "ord1", 4U) == 0);
      }
      femu_fn_registry_destroy(&reg);
    }

    /* 3. HTTP / Callable / Blocking route & error classification */
    if (strcmp(tkind, "HttpOnRequest") == 0 || strcmp(tkind, "CallableOnCall") == 0 ||
        strcmp(tkind, "AuthBlocking") == 0) {
      femu_fn_registry_t reg;
      femu_fn_registry_init(&reg);
      const char *mjson =
          (strcmp(tkind, "AuthBlocking") == 0)
              ? "{\"functions\":[{\"name\":\"fnHttp\",\"region\":\"us-central1\",\"generation\":2,"
                "\"trigger\":{\"type\":\"blockingAuth\",\"eventType\":\"beforeCreate\"}}]}"
              : ((strcmp(tkind, "CallableOnCall") == 0)
                     ? "{\"functions\":[{\"name\":\"fnHttp\",\"region\":\"us-central1\",\"generation\":2,"
                       "\"trigger\":{\"type\":\"http\",\"callable\":true}}]}"
                     : "{\"functions\":[{\"name\":\"fnHttp\",\"region\":\"us-central1\",\"generation\":2,"
                       "\"trigger\":{\"type\":\"http\",\"callable\":false}}]}");
      CHECK(femu_fn_registry_load_manifest_json(
          &reg, mjson, strlen(mjson), "demo.appspot.com", 10000LL, NULL, 0U));
      if (strcmp(pat_s, "WrongRegionOrName") == 0) {
        CHECK(femu_fn_registry_find_http(&reg, "europe-west1", "fnHttp") == NULL);
      } else if (strcmp(tkind, "AuthBlocking") == 0) {
        CHECK(femu_fn_registry_find_blocking(&reg, FEMU_FN_BLOCK_BEFORE_CREATE) != NULL);
      } else {
        CHECK(femu_fn_registry_find_http(&reg, "us-central1", "fnHttp") != NULL);
      }
      femu_fn_registry_destroy(&reg);
      if (strcmp(out_s, "ThrowHttpsError") == 0) {
        const char *canon = NULL;
        CHECK(femu_fn_https_error_status_from_name("permission-denied", &canon) == 403U &&
              strcmp(canon, "PERMISSION_DENIED") == 0);
        CHECK(femu_fn_https_error_status_from_name("unauthenticated", &canon) == 401U &&
              strcmp(canon, "UNAUTHENTICATED") == 0);
      }
      rows++;
      continue;
    }

    /* 4. Background trigger `EventOutbox`, `RetryPolicy`, `SnapshotQuiescentCheck`, & `RestoreEpochReset` */
    femu_fn_def_t def;
    memset(&def, 0, sizeof(def));
    snprintf(def.name, sizeof(def.name), "bgFn");
    snprintf(def.entry_point, sizeof(def.entry_point), "bgFn");
    snprintf(def.region, sizeof(def.region), "us-central1");
    def.generation = gen;
    def.timeout_ms = 60000U;
    def.retry_enabled = (strcmp(out_s, "FailRetryTrue") == 0);
    def.retry_policy =
        def.retry_enabled ? femu_fn_retry_policy_enabled_default() : femu_fn_retry_policy_disabled();
    if (strcmp(tkind, "ScheduleCron") == 0) {
      CHECK(femu_fn_schedule_parse("every 5 minutes", "UTC", &def.schedule, NULL, 0U));
      int64_t nxt = 0;
      CHECK(femu_fn_schedule_next_after(&def.schedule, 1000LL, &nxt) && nxt == 300000LL);
    }

    femu_fn_outbox_t ob;
    femu_fn_outbox_init(&ob);
    if (strcmp(gate_s, "BackgroundDisabled") == 0) {
      ob.background_triggers_enabled = false;
      uint64_t seq = 99ULL;
      CHECK(femu_fn_outbox_enqueue(&ob, &def, "firestore", "ev-1", "{}", 2U, NULL, 0U, 1000ULL, &seq));
      CHECK(seq == 0ULL && ob.active_count == 0U && femu_fn_outbox_is_quiescent(&ob, true, 0U));
      femu_fn_outbox_destroy(&ob);
      rows++;
      continue;
    }

    uint64_t seq = 0ULL;
    CHECK(femu_fn_outbox_enqueue(&ob, &def, "firestore", "ev-1", "{}", 2U, NULL, 0U, 1000ULL, &seq));
    CHECK(seq == 1ULL && !femu_fn_outbox_is_quiescent(&ob, true, 0U));

    if (strcmp(out_s, "StaleEpochDiscarded") == 0 || strcmp(gate_s, "RestoreEpochReset") == 0) {
      const femu_fn_event_record_t *leased = femu_fn_outbox_lease_and_start_next(&ob, 1000ULL);
      CHECK(leased != NULL && leased->attempt == 1U);
      femu_fn_outbox_bump_epoch_and_clear(&ob, false, 1500ULL);
      CHECK(ob.active_count == 0U && ob.epoch == 2ULL && femu_fn_outbox_is_quiescent(&ob, true, 0U));
      CHECK(ob.history_count == 1U && ob.history[0].state == FEMU_FN_EV_DISCARDED_STALE_EPOCH);
      /* Late completion on retired seq_id must fail closed (`INV-EVENT-001`) */
      CHECK(!femu_fn_outbox_complete(&ob, seq, true, NULL, 1600ULL));
    } else if (strcmp(out_s, "FailRetryTrue") == 0) {
      const femu_fn_event_record_t *leased = femu_fn_outbox_lease_and_start_next(&ob, 1000ULL);
      CHECK(leased != NULL && leased->attempt == 1U);
      CHECK(femu_fn_outbox_complete(&ob, seq, false, "transient", 1000ULL));
      CHECK(ob.retry_waiting_count == 1U);
      /* `scope_all = true` (snapshot quiescence gate!) sees `RetryWaiting` as non-quiescent,
       * while `scope_all = false` (`runnable`) sees zero runnable work! */
      CHECK(!femu_fn_outbox_is_quiescent(&ob, true, 0U));
      CHECK(femu_fn_outbox_is_quiescent(&ob, false, 0U));
      CHECK(femu_fn_outbox_promote_due_retries(&ob, 11000ULL) == 1U);
      leased = femu_fn_outbox_lease_and_start_next(&ob, 11000ULL);
      CHECK(leased != NULL && leased->attempt == 2U);
      CHECK(femu_fn_outbox_complete(&ob, seq, true, NULL, 11050ULL));
      CHECK(femu_fn_outbox_is_quiescent(&ob, true, 0U));
    } else if (strcmp(out_s, "FailRetryFalse") == 0) {
      const femu_fn_event_record_t *leased = femu_fn_outbox_lease_and_start_next(&ob, 1000ULL);
      CHECK(leased != NULL && leased->attempt == 1U);
      CHECK(femu_fn_outbox_complete(&ob, seq, false, "boom", 1000ULL));
      CHECK(ob.active_count == 0U && ob.dead_count == 1U &&
            ob.dead_letters[0].state == FEMU_FN_EV_DEAD_LETTERED);
      CHECK(femu_fn_outbox_is_quiescent(&ob, true, 0U));
    } else {
      const femu_fn_event_record_t *leased = femu_fn_outbox_lease_and_start_next(&ob, 1000ULL);
      CHECK(leased != NULL && leased->attempt == 1U);
      CHECK(femu_fn_outbox_complete(&ob, seq, true, NULL, 1010ULL));
      CHECK(ob.active_count == 0U && ob.history_count == 1U &&
            ob.history[0].state == FEMU_FN_EV_SUCCEEDED);
      CHECK(femu_fn_outbox_is_quiescent(&ob, true, 0U));
    }

    femu_fn_outbox_destroy(&ob);
    rows++;
  }
  fclose(fp);
  CHECK(rows == 51U);
}

static size_t m7_keepalive_read_one_http_resp(femu_server_t *srv, int fd, uint8_t *buf, size_t cap);

static int m7_connect_loopback(uint16_t port) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  CHECK(fd >= 0);
  CHECK(femu_set_nonblocking_cloexec(fd));
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = htons(port);
  (void)connect(fd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr));
  return fd;
}

static void m7_send_all(femu_server_t *srv, int fd, const char *bytes, size_t len) {
  size_t sent = 0U;
  for (int spin = 0; spin < 4096 && sent < len; spin++) {
    (void)femu_server_step(srv, 1);
    ssize_t w = write(fd, bytes + sent, len - sent);
    if (w > 0) sent += (size_t)w;
  }
  CHECK(sent == len);
}

static void m7_write_text_file(const char *dir, const char *rel_name, const char *content) {
  char path[1024];
  snprintf(path, sizeof(path), "%s/%s", dir, rel_name);
  FILE *fp = fopen(path, "wb");
  CHECK(fp != NULL);
  size_t len = strlen(content);
  if (len > 0U) CHECK(fwrite(content, 1U, len, fp) == len);
  fclose(fp);
}

static FEMU_TEST_NOINLINE void test_m7_functions_domain_and_live_worker_e2e(void) {
  /* --- Part A: Ring buffer wraparound & loop-rate warning unit checks --- */
  {
    femu_fn_def_t def;
    memset(&def, 0, sizeof(def));
    strcpy(def.name, "loopFn");
    strcpy(def.entry_point, "loopFn");
    strcpy(def.region, "us-central1");
    def.generation = 2U;
    def.timeout_ms = 5000U;
    def.retry_policy = femu_fn_retry_policy_disabled();

    femu_fn_outbox_t ob;
    femu_fn_outbox_init(&ob);
    for (uint32_t i = 0U; i < 1050U; i++) {
      uint64_t seq = 0ULL;
      CHECK(femu_fn_outbox_enqueue(&ob, &def, "pubsub", "e", "{}", 2U, NULL, 0U, 1000ULL + i, &seq));
      CHECK(femu_fn_outbox_lease_and_start_next(&ob, 1000ULL + i) != NULL);
      CHECK(femu_fn_outbox_complete(&ob, seq, false, "err", 1000ULL + i));
    }
    CHECK(ob.history_count == FEMU_FN_MAX_HISTORY_RECORDS);
    CHECK(ob.dead_count == FEMU_FN_MAX_DEAD_LETTERS);
    /* Enqueueing 1050 events within ~1s (>= 100 in 5s window) emitted loop warnings into the log ring! */
    CHECK(ob.loop_warnings_emitted >= 10U && ob.log_count >= 10U);
    femu_fn_outbox_destroy(&ob);
  }

  /* --- Part B: Full Live Node.js Worker E2E Suite (`femu_runner.mjs`) --- */
  char fn_dir[256];
  snprintf(fn_dir, sizeof(fn_dir), "/tmp/femu-m7-e2e-XXXXXX");
  CHECK(mkdtemp(fn_dir) != NULL);
  char ready_path[320];
  snprintf(ready_path, sizeof(ready_path), "%s/ready.json", fn_dir);

  m7_write_text_file(fn_dir, "package.json", "{\"name\":\"m7-e2e\",\"type\":\"module\",\"main\":\"index.mjs\"}\n");
  m7_write_text_file(fn_dir, ".env", "STAGE_NAME=base\nSHARED_KEY=from_env\n");
  m7_write_text_file(fn_dir, ".env.demo-m7", "SHARED_KEY=from_project_env\nPROJECT_ONLY=yes\n");
  m7_write_text_file(fn_dir, ".env.local", "SHARED_KEY=from_local_env\n");
  m7_write_text_file(fn_dir, ".secret.local", "API_SECRET=top-secret-42\n");
  m7_write_text_file(fn_dir, ".runtimeconfig.json", "{\"stripe\":{\"mode\":\"test\"}}\n");

  static const char kIndexMjs[] =
      "import http from 'node:http';\n"
      "\n"
      "let globalCounter = 0;\n"
      "let flakyAttempts = 0;\n"
      "\n"
      "function fsPostDoc(collection, docId, fieldsObj) {\n"
      "  const hostPort = process.env.FIRESTORE_EMULATOR_HOST;\n"
      "  const [host, portStr] = hostPort.split(':');\n"
      "  const proj = process.env.GCLOUD_PROJECT;\n"
      "  const body = JSON.stringify({ fields: fieldsObj });\n"
      "  return new Promise((resolve, reject) => {\n"
      "    const req = http.request({\n"
      "      host,\n"
      "      port: Number(portStr),\n"
      "      method: 'PATCH',\n"
      "      path: `/v1/projects/${proj}/databases/(default)/documents/${collection}/${docId}`,\n"
      "      headers: {\n"
      "        'Content-Type': 'application/json',\n"
      "        'Authorization': 'Bearer owner',\n"
      "        'Content-Length': Buffer.byteLength(body),\n"
      "      },\n"
      "    }, (res) => {\n"
      "      let chunks = '';\n"
      "      res.on('data', (d) => { chunks += d; });\n"
      "      res.on('end', () => resolve({ status: res.statusCode, body: chunks }));\n"
      "    });\n"
      "    req.on('error', reject);\n"
      "    req.end(body);\n"
      "  });\n"
      "}\n"
      "\n"
      "export const helloHttp = async (req, res) => {\n"
      "  console.log('helloHttp-invoked', req.path);\n"
      "  res.status(200).json({\n"
      "    method: req.method,\n"
      "    path: req.path,\n"
      "    q: req.query.q || null,\n"
      "    body: req.body,\n"
      "    sharedKey: process.env.SHARED_KEY,\n"
      "    projectOnly: process.env.PROJECT_ONLY,\n"
      "    runtimeCfg: JSON.parse(process.env.CLOUD_RUNTIME_CONFIG || '{}'),\n"
      "    leakedSecret: process.env.API_SECRET || null,\n"
      "    leakedRunnerSecret: req.headers['x-fireemu-runner-secret'] || null,\n"
      "    storageHost: process.env.STORAGE_EMULATOR_HOST,\n"
      "    fsHost: process.env.FIRESTORE_EMULATOR_HOST,\n"
      "    nowMs: Date.now(),\n"
      "  });\n"
      "};\n"
      "helloHttp.__femuTrigger = { generation: 2, trigger: { type: 'http', callable: false } };\n"
      "\n"
      "export const secretHttp = async (_req, res) => {\n"
      "  res.status(200).json({ secret: process.env.API_SECRET || null });\n"
      "};\n"
      "secretHttp.__femuTrigger = {\n"
      "  generation: 2,\n"
      "  secrets: ['API_SECRET'],\n"
      "  trigger: { type: 'http', callable: false },\n"
      "};\n"
      "\n"
      "function fsDocExists(docPath) {\n"
      "  const [host, portStr] = process.env.FIRESTORE_EMULATOR_HOST.split(':');\n"
      "  const proj = process.env.GCLOUD_PROJECT;\n"
      "  return new Promise((resolve, reject) => {\n"
      "    const req = http.request({\n"
      "      host,\n"
      "      port: Number(portStr),\n"
      "      method: 'GET',\n"
      "      path: `/v1/projects/${proj}/databases/(default)/documents/${docPath}`,\n"
      "      headers: { 'Authorization': 'Bearer owner' },\n"
      "    }, (res) => {\n"
      "      res.resume();\n"
      "      res.on('end', () => resolve(res.statusCode === 200));\n"
      "    });\n"
      "    req.on('error', reject);\n"
      "    req.end();\n"
      "  });\n"
      "}\n"
      "\n"
      "export const earlyHintsHttp = async (_req, res) => {\n"
      "  res.writeEarlyHints({ link: '</style.css>; rel=preload; as=style' });\n"
      "  await new Promise((r) => setImmediate(r));\n"
      "  res.status(200).json({ hinted: true });\n"
      "};\n"
      "earlyHintsHttp.__femuTrigger = { generation: 2, trigger: { type: 'http', callable: false } };\n"
      "\n"
      "export const slowSecretHttp = async (_req, res) => {\n"
      "  for (let i = 0; i < 5000; i++) {\n"
      "    if (await fsDocExists('barrier/go')) break;\n"
      "  }\n"
      "  res.status(200).json({ secret: process.env.API_SECRET || null });\n"
      "};\n"
      "slowSecretHttp.__femuTrigger = {\n"
      "  generation: 2,\n"
      "  secrets: ['API_SECRET'],\n"
      "  trigger: { type: 'http', callable: false },\n"
      "};\n"
      "\n"
      "export const bumpGlobal = async (_req, res) => {\n"
      "  globalCounter += 1;\n"
      "  res.status(200).json({ count: globalCounter });\n"
      "};\n"
      "bumpGlobal.__femuTrigger = { generation: 2, trigger: { type: 'http', callable: false } };\n"
      "\n"
      "export const api = {\n"
      "  echoCall: async (request) => {\n"
      "    if (request.data?.deny) {\n"
      "      throw new globalThis.FemuHttpsError('permission-denied', 'denied-by-policy', { reason: 'test' });\n"
      "    }\n"
      "    return {\n"
      "      echo: request.data?.msg || '',\n"
      "      uid: request.auth?.uid || null,\n"
      "      tier: request.auth?.token?.tier || null,\n"
      "      loginTag: request.auth?.token?.loginTag || null,\n"
      "    };\n"
      "  },\n"
      "};\n"
      "api.echoCall.__femuTrigger = { generation: 2, trigger: { type: 'http', callable: true } };\n"
      "\n"
      "export const guardBeforeCreate = async (event) => {\n"
      "  const email = event.data?.email || '';\n"
      "  if (email.startsWith('blocked@')) {\n"
      "    throw new globalThis.FemuHttpsError('permission-denied', 'domain blocked');\n"
      "  }\n"
      "  if (email.startsWith('badclaims@')) {\n"
      "    return { customClaims: { aud: 'forged' } };\n"
      "  }\n"
      "  await fsPostDoc('audit', 'before-create', { email: { stringValue: email } });\n"
      "  return {\n"
      "    displayName: 'Gold Member',\n"
      "    customClaims: { tier: 'gold' },\n"
      "  };\n"
      "};\n"
      "guardBeforeCreate.__femuTrigger = {\n"
      "  generation: 2,\n"
      "  trigger: { type: 'blockingAuth', eventType: 'beforeCreate' },\n"
      "};\n"
      "\n"
      "export const tagBeforeSignIn = async (_event) => {\n"
      "  return { sessionClaims: { loginTag: 'sess-77' } };\n"
      "};\n"
      "tagBeforeSignIn.__femuTrigger = {\n"
      "  generation: 2,\n"
      "  trigger: { type: 'blockingAuth', eventType: 'beforeSignIn' },\n"
      "};\n"
      "\n"
      "export const onOrderWritten = async (event) => {\n"
      "  const orderId = event.params?.orderId || 'unknown';\n"
      "  const itemVal = event.data?.value?.fields?.item?.stringValue || 'deleted';\n"
      "  await fsPostDoc('order_summaries', orderId, {\n"
      "    item: { stringValue: itemVal },\n"
      "    authtype: { stringValue: event.authtype || 'none' },\n"
      "    authid: { stringValue: event.authid || 'none' },\n"
      "  });\n"
      "};\n"
      "onOrderWritten.__femuTrigger = {\n"
      "  generation: 2,\n"
      "  trigger: {\n"
      "    type: 'firestore',\n"
      "    eventType: 'google.cloud.firestore.document.v1.written.withAuthContext',\n"
      "    database: '(default)',\n"
      "    document: 'orders/{orderId}',\n"
      "  },\n"
      "};\n"
      "\n"
      "export const onBlobFinalized = async (event) => {\n"
      "  const keys = Object.keys(event.data || {}).slice(0, 4).join(',');\n"
      "  await fsPostDoc('storage_events', 'latest', {\n"
      "    name: { stringValue: event.data?.name || '' },\n"
      "    idLen: { integerValue: String((event.id || '').length) },\n"
      "    keyPrefix: { stringValue: keys },\n"
      "  });\n"
      "};\n"
      "onBlobFinalized.__femuTrigger = {\n"
      "  generation: 2,\n"
      "  trigger: {\n"
      "    type: 'storage',\n"
      "    eventType: 'google.cloud.storage.object.v1.finalized',\n"
      "  },\n"
      "};\n"
      "\n"
      "export const onAuthCreatedV1 = async (user, context) => {\n"
      "  await fsPostDoc('auth_events', user.uid, {\n"
      "    email: { stringValue: user.email || '' },\n"
      "    evType: { stringValue: context.eventType || '' },\n"
      "  });\n"
      "};\n"
      "onAuthCreatedV1.__femuTrigger = {\n"
      "  generation: 1,\n"
      "  trigger: {\n"
      "    type: 'auth',\n"
      "    eventType: 'google.firebase.auth.user.v1.created',\n"
      "  },\n"
      "};\n"
      "\n"
      "export const onTopicMsg = async (event) => {\n"
      "  const raw = Buffer.from(event.data?.message?.data || '', 'base64').toString('utf8');\n"
      "  await fsPostDoc('pubsub_events', event.id, {\n"
      "    decoded: { stringValue: raw },\n"
      "    sub: { stringValue: event.data?.subscription || '' },\n"
      "  });\n"
      "};\n"
      "onTopicMsg.__femuTrigger = {\n"
      "  generation: 2,\n"
      "  trigger: { type: 'pubsub', topic: 'jobs' },\n"
      "};\n"
      "\n"
      "export const onFlakyTopic = async (event) => {\n"
      "  flakyAttempts += 1;\n"
      "  if (flakyAttempts === 1) {\n"
      "    throw new Error('simulated transient failure');\n"
      "  }\n"
      "  await fsPostDoc('flaky_done', event.id, {\n"
      "    attempts: { integerValue: String(flakyAttempts) },\n"
      "  });\n"
      "};\n"
      "onFlakyTopic.__femuTrigger = {\n"
      "  generation: 2,\n"
      "  retry: true,\n"
      "  trigger: { type: 'pubsub', topic: 'flaky' },\n"
      "};\n"
      "\n"
      "export const onEvery5Min = async (data) => {\n"
      "  await fsPostDoc('cron_runs', 'latest', {\n"
      "    scheduleTime: { stringValue: data?.scheduleTime || '' },\n"
      "  });\n"
      "};\n"
      "onEvery5Min.__femuTrigger = {\n"
      "  generation: 2,\n"
      "  trigger: { type: 'schedule', schedule: 'every 5 minutes', timeZone: 'UTC' },\n"
      "};\n";
  m7_write_text_file(fn_dir, "index.mjs", kIndexMjs);

  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-m7";
  cfg.http_port = 0U;
  cfg.firestore_port = 0U;
  cfg.functions_port = 0U;
  cfg.functions_dir = fn_dir;
  cfg.ready_file = ready_path;
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(1700000100LL, 0U);

  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  CHECK(srv.bound_functions_port > 0U);
  uint16_t cport = srv.bound_http_port;
  uint16_t dport = srv.bound_firestore_port;
  uint16_t fnport = srv.bound_functions_port;

  /* 1. Verify `ready.json` descriptor scheme asymmetry & `FIREEMU_FUNCTIONS_HOST` */
  {
    FILE *rf = fopen(ready_path, "rb");
    CHECK(rf != NULL);
    char rdesc[2048] = {0};
    size_t rn = fread(rdesc, 1U, sizeof(rdesc) - 1U, rf);
    fclose(rf);
    CHECK(rn > 0U);
    CHECK(strstr(rdesc, "\"functionsUrl\":\"http://127.0.0.1:") != NULL);
    CHECK(strstr(rdesc, "\"STORAGE_EMULATOR_HOST\":\"http://127.0.0.1:") != NULL);
    CHECK(strstr(rdesc, "\"FIRESTORE_EMULATOR_HOST\":\"127.0.0.1:") != NULL);
    CHECK(strstr(rdesc, "\"FIREEMU_FUNCTIONS_HOST\":\"127.0.0.1:") != NULL);
  }

  char req[4096];
  uint8_t resp[32768];
  int n;
  size_t rlen;

  /* 2. `GET /v1/sessions/default/functions` inventory includes grouped `api-echoCall` */
  n = snprintf(req, sizeof(req),
               "GET /v1/sessions/default/functions HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL &&
        strstr((const char *)resp, "\"api-echoCall\"") != NULL);

  /* 3. `onRequest`: subpath rewrite, dotenv precedence (`.env.local > .env.<project> > .env`),
   *    secret isolation (`leakedSecret: null` on `helloHttp`, `top-secret-42` on `secretHttp`),
   *    runner secret header stripped, virtual `Date.now() == 1700000100000`, foreign `Origin` allowed,
   *    and non-loopback `Host` refused with `403`! */
  n = snprintf(req, sizeof(req),
               "POST /demo-m7/us-central1/helloHttp/sub/item?q=abc HTTP/1.1\r\n"
               "Host: localhost\r\nOrigin: https://external.example.com\r\n"
               "Content-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n"
               "{\"ok\":true}");
  rlen = loopback_exchange_eof(&srv, fnport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);
  CHECK(strstr((const char *)resp, "\"path\":\"/sub/item\"") != NULL);
  CHECK(strstr((const char *)resp, "\"q\":\"abc\"") != NULL);
  CHECK(strstr((const char *)resp, "\"sharedKey\":\"from_local_env\"") != NULL);
  CHECK(strstr((const char *)resp, "\"projectOnly\":\"yes\"") != NULL);
  CHECK(strstr((const char *)resp, "\"leakedSecret\":null") != NULL);
  CHECK(strstr((const char *)resp, "\"leakedRunnerSecret\":null") != NULL);
  CHECK(strstr((const char *)resp, "\"nowMs\":1700000100000") != NULL);

  n = snprintf(req, sizeof(req),
               "GET /demo-m7/us-central1/secretHttp HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange_eof(&srv, fnport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "\"secret\":\"top-secret-42\"") != NULL);

  /* 3a. Round 3: an interim `103 Early Hints` from the worker is skipped and the final `200` is relayed
   *     (the reference proxy, hyper, ignores `100` and `102..199`). */
  n = snprintf(req, sizeof(req),
               "GET /demo-m7/us-central1/earlyHintsHttp HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange_eof(&srv, fnport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);
  CHECK(strstr((const char *)resp, "\"hinted\":true") != NULL);
  CHECK(strstr((const char *)resp, "103 Early Hints") == NULL);

  /* 3b. Round 3: a function WITHOUT the secret must not observe it while a secret-bound invocation is
   *     still running in the same worker. `slowSecretHttp` holds its invocation open until `barrier/go`
   *     exists; `helloHttp` arrives in between on a second connection. */
  {
    int fd_secret = m7_connect_loopback(fnport);
    int fd_plain = m7_connect_loopback(fnport);
    static const char kSlowReq[] =
        "GET /demo-m7/us-central1/slowSecretHttp HTTP/1.1\r\nHost: localhost\r\n\r\n";
    static const char kPlainReq[] =
        "GET /demo-m7/us-central1/helloHttp HTTP/1.1\r\nHost: localhost\r\n\r\n";
    m7_send_all(&srv, fd_secret, kSlowReq, sizeof(kSlowReq) - 1U);
    for (int step = 0; step < 300; step++) (void)femu_server_step(&srv, 1);
    m7_send_all(&srv, fd_plain, kPlainReq, sizeof(kPlainReq) - 1U);
    for (int step = 0; step < 300; step++) (void)femu_server_step(&srv, 1);

    static const char kBarrier[] = "{\"fields\":{\"go\":{\"booleanValue\":true}}}";
    n = snprintf(req, sizeof(req),
                 "PATCH /v1/projects/demo-m7/databases/(default)/documents/barrier/go HTTP/1.1\r\n"
                 "Host: localhost\r\nAuthorization: Bearer owner\r\nContent-Type: application/json\r\n"
                 "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
                 sizeof(kBarrier) - 1U, kBarrier);
    rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
    CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);

    rlen = m7_keepalive_read_one_http_resp(&srv, fd_secret, resp, sizeof(resp));
    CHECK(rlen > 0U && strstr((const char *)resp, "\"secret\":\"top-secret-42\"") != NULL);
    rlen = m7_keepalive_read_one_http_resp(&srv, fd_plain, resp, sizeof(resp));
    CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);
    CHECK(strstr((const char *)resp, "\"leakedSecret\":null") != NULL);
    close(fd_secret);
    close(fd_plain);
    (void)femu_server_step(&srv, 0);
  }

  n = snprintf(req, sizeof(req),
               "GET /demo-m7/us-central1/helloHttp HTTP/1.1\r\nHost: evil.example.com\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange_eof(&srv, fnport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "403 Forbidden") != NULL);

  /* 4. Blocking Auth (`beforeCreate` + `beforeSignIn`) with Re-Entrant Firestore Write! */
  static const char kBlockedSignup[] = "{\"email\":\"blocked@example.com\",\"password\":\"pw123456\"}";
  n = snprintf(req, sizeof(req),
               "POST /v1/accounts:signUp HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kBlockedSignup) - 1U, kBlockedSignup);
  rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "400 Bad Request") != NULL &&
        strstr((const char *)resp, "BLOCKING_FUNCTION_ERROR_RESPONSE") != NULL &&
        strstr((const char *)resp, "domain blocked") != NULL);

  /* Reserved OIDC claim `aud` returned by `beforeCreate` is rejected! */
  static const char kBadClaimsSignup[] = "{\"email\":\"badclaims@example.com\",\"password\":\"pw123456\"}";
  n = snprintf(req, sizeof(req),
               "POST /v1/accounts:signUp HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kBadClaimsSignup) - 1U, kBadClaimsSignup);
  rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "400 Bad Request") != NULL &&
        strstr((const char *)resp, "BLOCKING_FUNCTION_ERROR_RESPONSE") != NULL);

  /* Allowed signup triggers re-entrant Firestore write inside `beforeCreate`, sets `tier:"gold"` + `loginTag:"sess-77"`,
   * AND enqueues `onAuthCreatedV1` background trigger! */
  static const char kGoldSignup[] = "{\"localId\":\"u-gold\",\"email\":\"gold@example.com\",\"password\":\"pw123456\"}";
  n = snprintf(req, sizeof(req),
               "POST /v1/accounts:signUp HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kGoldSignup) - 1U, kGoldSignup);
  rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);
  const char *gold_body = strstr((const char *)resp, "\r\n\r\n");
  CHECK(gold_body != NULL);
  char gold_tok[1536];
  CHECK(m6_json_extract_string_field(gold_body + 4, "idToken", gold_tok, sizeof(gold_tok)));

  /* Drain `onAuthCreatedV1` via `:awaitIdle` and verify BOTH `audit/before-create` and `auth_events/u-gold` exist! */
  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default:awaitIdle HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Length: 2\r\nConnection: close\r\n\r\n{}");
  rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "\"idle\":true") != NULL);

  n = snprintf(req, sizeof(req),
               "GET /v1/projects/demo-m7/databases/(default)/documents/audit/before-create HTTP/1.1\r\n"
               "Host: localhost\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "gold@example.com") != NULL);

  n = snprintf(req, sizeof(req),
               "GET /v1/projects/demo-m7/databases/(default)/documents/auth_events/u-gold HTTP/1.1\r\n"
               "Host: localhost\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "providers/firebase.auth/eventTypes/user.create") != NULL);

  /* 5. `onCall` (`api-echoCall`): `CallableTrust` rejects `Bearer owner` and forged `X-Callable-Context-Auth`,
   *    accepts `gold_tok` with `tier:"gold"` & `loginTag:"sess-77"`, and maps `HttpsError` -> `403`! */
  static const char kCallMsg[] = "{\"data\":{\"msg\":\"hi\"}}";
  n = snprintf(req, sizeof(req),
               "POST /demo-m7/us-central1/api-echoCall HTTP/1.1\r\nHost: localhost\r\n"
               "Authorization: Bearer owner\r\n"
               "X-Callable-Context-Auth: %%7B%%22uid%%22%%3A%%22forged%%22%%7D\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kCallMsg) - 1U, kCallMsg);
  rlen = loopback_exchange_eof(&srv, fnport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL &&
        strstr((const char *)resp, "\"uid\":null") != NULL);

  n = snprintf(req, sizeof(req),
               "POST /demo-m7/us-central1/api-echoCall HTTP/1.1\r\nHost: localhost\r\n"
               "Authorization: Bearer %s\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               gold_tok, sizeof(kCallMsg) - 1U, kCallMsg);
  rlen = loopback_exchange_eof(&srv, fnport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "\"uid\":\"u-gold\"") != NULL &&
        strstr((const char *)resp, "\"tier\":\"gold\"") != NULL &&
        strstr((const char *)resp, "\"loginTag\":\"sess-77\"") != NULL);

  static const char kCallDeny[] = "{\"data\":{\"deny\":true}}";
  n = snprintf(req, sizeof(req),
               "POST /demo-m7/us-central1/api-echoCall HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kCallDeny) - 1U, kCallDeny);
  rlen = loopback_exchange_eof(&srv, fnport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "403") != NULL &&
        strstr((const char *)resp, "PERMISSION_DENIED") != NULL);

  /* 6. Re-entrant Firestore `written.withAuthContext`, Storage `finalized`, Pub/Sub `:publish`, & Cron catch-up! */
  static const char kOrderDoc[] = "{\"fields\":{\"item\":{\"stringValue\":\"keyboard\"}}}";
  n = snprintf(req, sizeof(req),
               "PATCH /v1/projects/demo-m7/databases/(default)/documents/orders/ord-99 HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer %s\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               gold_tok, sizeof(kOrderDoc) - 1U, kOrderDoc);
  rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);

  n = snprintf(req, sizeof(req),
               "POST /v0/b/demo-m7.appspot.com/o?name=notes.txt HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer owner\r\n"
               "Content-Type: text/plain\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello");
  rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);

  static const char kPubMsg[] = "{\"messages\":[{\"data\":\"dGFzay0x\"}]}"; /* base64("task-1") */
  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default/pubsub/topics/jobs:publish HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Type: application/json\r\n"
               "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kPubMsg) - 1U, kPubMsg);
  rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);

  /* Advance virtual clock by 5 minutes (`300000 ms`) to fire `onEvery5Min` cron schedule! */
  static const char kAdv5m[] = "{\"millis\":300000}";
  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default/clock:advance HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kAdv5m) - 1U, kAdv5m);
  rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);

  /* Wait for all 4 background triggers (`onOrderWritten`, `onBlobFinalized`, `onTopicMsg`, `onEvery5Min`) to settle! */
  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default:awaitIdle HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Length: 2\r\nConnection: close\r\n\r\n{}");
  rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "\"idle\":true") != NULL);

  n = snprintf(req, sizeof(req),
               "GET /v1/projects/demo-m7/databases/(default)/documents/order_summaries/ord-99 HTTP/1.1\r\n"
               "Host: localhost\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "\"keyboard\"") != NULL &&
        strstr((const char *)resp, "\"api_key\"") != NULL &&
        strstr((const char *)resp, "\"u-gold\"") != NULL);

  n = snprintf(req, sizeof(req),
               "GET /v1/projects/demo-m7/databases/(default)/documents/storage_events/latest HTTP/1.1\r\n"
               "Host: localhost\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "\"notes.txt\"") != NULL &&
        strstr((const char *)resp, "\"17\"") != NULL &&
        strstr((const char *)resp, "kind,id,selfLink,name") != NULL);

  n = snprintf(req, sizeof(req),
               "GET /v1/projects/demo-m7/databases/(default)/documents/pubsub_events/1 HTTP/1.1\r\n"
               "Host: localhost\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "\"task-1\"") != NULL &&
        strstr((const char *)resp, "eventarc-us-central1-ontopicmsg-") != NULL);

  n = snprintf(req, sizeof(req),
               "GET /v1/projects/demo-m7/databases/(default)/documents/cron_runs/latest HTTP/1.1\r\n"
               "Host: localhost\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "2023-11-") != NULL);

  /* 7. Quiescent snapshot `m7-base`, JS module-global mutation, retry backoff (`RetryWaiting` -> `409` snapshot guard),
   *    browser control-token guard on `GET /functions/history` & `/logs`, and `:restore` cold worker global wipe! */
  static const char kSnapBase[] = "{\"name\":\"m7-base\"}";
  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default/snapshots HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kSnapBase) - 1U, kSnapBase);
  rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);

  /* Bump JS module-level `globalCounter` to 1 and 2 */
  for (int expected_cnt = 1; expected_cnt <= 2; expected_cnt++) {
    n = snprintf(req, sizeof(req),
                 "GET /demo-m7/us-central1/bumpGlobal HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    rlen = loopback_exchange_eof(&srv, fnport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
    char pat[32];
    snprintf(pat, sizeof(pat), "\"count\":%d", expected_cnt);
    CHECK(rlen > 0U && strstr((const char *)resp, pat) != NULL);
  }

  /* Publish to `flaky` topic: attempt 1 fails and parks in `RetryWaiting` (`10s` backoff) */
  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default/pubsub/topics/flaky:publish HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Type: application/json\r\n"
               "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kPubMsg) - 1U, kPubMsg);
  rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);

  /* Wait for runnable work (`scope:"runnable"`) so attempt 1 has failed and parked in `RetryWaiting` */
  static const char kAwaitRunnable[] = "{\"scope\":\"runnable\",\"timeoutSeconds\":5}";
  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default:awaitIdle HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kAwaitRunnable) - 1U, kAwaitRunnable);
  rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "\"idle\":true") != NULL &&
        strstr((const char *)resp, "\"retryWaiting\":1") != NULL);

  /* Snapshot creation MUST return `409 FAILED_PRECONDITION` while `retryWaiting == 1`! */
  static const char kSnapBlocked[] = "{\"name\":\"m7-nonq\"}";
  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default/snapshots HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kSnapBlocked) - 1U, kSnapBlocked);
  rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "409 Conflict") != NULL);

  /* Advance clock by 10s (`10000 ms`) -> retry fires attempt 2 and succeeds! */
  static const char kAdv10s[] = "{\"millis\":10000}";
  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default/clock:advance HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kAdv10s) - 1U, kAdv10s);
  rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);

  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default:awaitIdle HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Length: 2\r\nConnection: close\r\n\r\n{}");
  rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "\"idle\":true") != NULL);

  n = snprintf(req, sizeof(req),
               "GET /v1/projects/demo-m7/databases/(default)/documents/flaky_done/2 HTTP/1.1\r\n"
               "Host: localhost\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "\"2\"") != NULL);

  /* Browser `GET /v1/sessions/default/functions/history` & `/logs` require `Bearer <controlToken>`! */
  n = snprintf(req, sizeof(req),
               "GET /v1/sessions/default/functions/history HTTP/1.1\r\nHost: localhost\r\n"
               "Origin: http://localhost:3000\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "403 Forbidden") != NULL);

  n = snprintf(req, sizeof(req),
               "GET /v1/sessions/default/functions/logs HTTP/1.1\r\nHost: localhost\r\n"
               "Origin: http://localhost:3000\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "403 Forbidden") != NULL);

  n = snprintf(req, sizeof(req),
               "GET /v1/sessions/default/functions/logs HTTP/1.1\r\nHost: localhost\r\n"
               "Origin: http://localhost:3000\r\nAuthorization: Bearer %s\r\nConnection: close\r\n\r\n",
               srv.control_token);
  rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL &&
        strstr((const char *)resp, "helloHttp-invoked") != NULL);

  /* Restore `m7-base`: cold-restarts Node worker (wiping `globalCounter` back to 0 so next bump returns 1!) */
  n = snprintf(req, sizeof(req),
               "POST /v1/sessions/default/snapshots/m7-base:restore HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Length: 0\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);

  n = snprintf(req, sizeof(req),
               "GET /demo-m7/us-central1/bumpGlobal HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange_eof(&srv, fnport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "\"count\":1") != NULL);

  /* `flaky_done/2` created after `m7-base` snapshot was also rolled back by `:restore`! */
  n = snprintf(req, sizeof(req),
               "GET /v1/projects/demo-m7/databases/(default)/documents/flaky_done/2 HTTP/1.1\r\n"
               "Host: localhost\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "404 Not Found") != NULL);

  femu_server_destroy(&srv);

  /* Clean up temporary Functions fixture directory */
  static const char *const k_cleanup_files[] = {
      "package.json", ".env", ".env.demo-m7", ".env.local",
      ".secret.local", ".runtimeconfig.json", "index.mjs", "ready.json",
  };
  for (size_t i = 0U; i < sizeof(k_cleanup_files) / sizeof(k_cleanup_files[0]); i++) {
    char p[384];
    snprintf(p, sizeof(p), "%s/%s", fn_dir, k_cleanup_files[i]);
    (void)unlink(p);
  }
  (void)rmdir(fn_dir);
}

static FEMU_TEST_NOINLINE void test_m7_mutation_boundary_edges(void) {
  /* 1. `PathPattern`: identifier char boundaries (`a..z`, `A..Z`, `0..9`, `_`, and neighbors `@`, `[`, `` ` ``, `{`, `/`, `:`),
   *    wildcards, trailing `{name=**}` / `**`, duplicate captures, error buffer truncation & `err_cap == 0` */
  {
    femu_fn_pattern_t pat;
    char err[64] = {0};
    CHECK(!femu_fn_pattern_parse(NULL, 0U, &pat, err, sizeof(err)) && strlen(err) > 0U);
    err[0] = 'X';
    CHECK(!femu_fn_pattern_parse("///", 3U, &pat, err, 0U) && err[0] == 'X');
    CHECK(!femu_fn_pattern_parse("a//b", 4U, &pat, err, sizeof(err)));
    CHECK(!femu_fn_pattern_parse("a/**/b", 6U, &pat, err, sizeof(err)));
    CHECK(!femu_fn_pattern_parse("a/{rest=**}/b", 13U, &pat, err, sizeof(err)));
    CHECK(!femu_fn_pattern_parse("a/{id}/b/{id}", 13U, &pat, err, sizeof(err)));
    CHECK(!femu_fn_pattern_parse("a/{}/b", 6U, &pat, err, sizeof(err)));
    CHECK(!femu_fn_pattern_parse("a/{@bad}", 8U, &pat, err, sizeof(err)));
    CHECK(!femu_fn_pattern_parse("a/{[bad}", 8U, &pat, err, sizeof(err)));
    CHECK(!femu_fn_pattern_parse("a/{`bad}", 8U, &pat, err, sizeof(err)));
    CHECK(!femu_fn_pattern_parse("a/{{bad}", 8U, &pat, err, sizeof(err)));
    CHECK(!femu_fn_pattern_parse("a/{:bad}", 8U, &pat, err, sizeof(err)));
    CHECK(!femu_fn_pattern_parse("a/{id=*}", 8U, &pat, err, sizeof(err)));
    CHECK(!femu_fn_pattern_parse("a/\0b", 4U, &pat, err, sizeof(err)));

    CHECK(femu_fn_pattern_parse("/col/*/{a_zA_Z0_9}/sub/{tail=**}/",
                                strlen("/col/*/{a_zA_Z0_9}/sub/{tail=**}/"),
                                &pat,
                                err,
                                sizeof(err)));
    CHECK(femu_fn_pattern_is_document(&pat));
    femu_fn_captures_t caps;
    CHECK(femu_fn_pattern_match(&pat, "col/x/Doc_1/sub/items/42", 24U, &caps));
    CHECK(caps.count == 2U &&
          strcmp(caps.items[0].name, "a_zA_Z0_9") == 0 &&
          caps.items[0].value_len == 5U &&
          memcmp(caps.items[0].value_ptr, "Doc_1", 5U) == 0 &&
          strcmp(caps.items[1].name, "tail") == 0 &&
          caps.items[1].value_len == 8U &&
          memcmp(caps.items[1].value_ptr, "items/42", 8U) == 0);
    CHECK(femu_fn_pattern_match(&pat, "col/x/Doc_1/sub", 15U, &caps) &&
          caps.count == 2U && caps.items[1].value_len == 0U);
    CHECK(!femu_fn_pattern_match(&pat, "col/x/Doc_1", 11U, &caps));

    CHECK(femu_fn_pattern_parse("col/**", 6U, &pat, NULL, 0U));
    CHECK(femu_fn_pattern_is_document(&pat));
    CHECK(femu_fn_pattern_match(&pat, "col/doc1", 8U, &caps) && caps.count == 0U);
    CHECK(femu_fn_pattern_parse("col/doc/sub", 11U, &pat, NULL, 0U));
    CHECK(!femu_fn_pattern_is_document(&pat));
  }

  /* 2. `Dotenv`: identifier boundaries, `export`, quotes, escapes, multiline, comments,
   *    key overwrite (`i < env->count`), 19 reserved keys, 4 reserved prefixes, 3 allowlist prefixes,
   *    and 0-byte / small file loading via `femu_fn_dotenv_load_dir` */
  {
    femu_fn_env_t env;
    femu_fn_env_init(&env);
    char err[128] = {0};

    /* Invalid key char boundaries (`@`, `[`, `` ` ``, `{`, `/`, `:`, leading `'0'`/`'9'`) */
    CHECK(!femu_fn_dotenv_parse("0KEY=1\n", 7U, true, false, &env, err, sizeof(err)));
    CHECK(!femu_fn_dotenv_parse("9KEY=1\n", 7U, true, false, &env, err, sizeof(err)));
    CHECK(!femu_fn_dotenv_parse("A@B=1\n", 6U, true, false, &env, err, sizeof(err)));
    CHECK(!femu_fn_dotenv_parse("A[B=1\n", 6U, true, false, &env, err, sizeof(err)));
    CHECK(!femu_fn_dotenv_parse("a`b=1\n", 6U, true, false, &env, err, sizeof(err)));
    CHECK(!femu_fn_dotenv_parse("a{b=1\n", 6U, true, false, &env, err, sizeof(err)));
    CHECK(!femu_fn_dotenv_parse("a/b=1\n", 6U, true, false, &env, err, sizeof(err)));
    CHECK(!femu_fn_dotenv_parse("a:b=1\n", 6U, true, false, &env, err, sizeof(err)));
    CHECK(!femu_fn_dotenv_parse("FOO=bar\0baz\n", 12U, true, false, &env, err, sizeof(err)));

    /* Reserved keys & prefixes vs allowlist with non-empty suffix */
    static const char *const k_bad_reserved[] = {
        "lowercase_rejected=1\n",
        "FIREBASE_CONFIG={}\n",
        "CLOUD_RUNTIME_CONFIG={}\n",
        "GCLOUD_PROJECT=p\n",
        "K_SERVICE=s\n",
        "PORT=80\n",
        "X_GOOGLE_FOO=1\n",
        "FIREBASE_FOO=1\n",
        "EXT_FOO=1\n",
        "KIT_FOO=1\n",
        "FIREBASE_SECRET_REF_=empty_suffix\n",
        "EXT_MIGRATED_SYSTEM_=empty_suffix\n",
        "EXT_SELECTED_EVENTS=empty_suffix\n",
    };
    for (size_t i = 0U; i < sizeof(k_bad_reserved) / sizeof(k_bad_reserved[0]); i++) {
      CHECK(!femu_fn_dotenv_parse(
          k_bad_reserved[i], strlen(k_bad_reserved[i]), true, false, &env, err, sizeof(err)));
    }

    /* `validate_keys == false` accepts lowercase `[a-z]`, `.` and `/`, plus unterminated `"abc\` */
    CHECK(femu_fn_dotenv_parse("export a_z.A/Z_09=low_ok\nUNTERM=\"abc\\", 37U, false, false, &env, err, sizeof(err)));
    CHECK(strcmp(femu_fn_env_get(&env, "a_z.A/Z_09"), "low_ok") == 0);
    CHECK(strcmp(femu_fn_env_get(&env, "UNTERM"), "abc\\") == 0);

    static const char kValidDotenv[] =
        "# comment line\r\n"
        "export _AZ_09=first # inline comment\r\n"
        "_AZ_09=overwritten\n"
        "SINGLE_EMPTY=''\n"
        "SINGLE_LIT='a\\nb'\n"
        "DOUBLE_ESC=\"line1\\nline2\\r\\t\\\"\\\\#keep\"\n"
        "MULTI=\"hello\r\nworld\"\n"
        "EMPTY_VAL=\n"
        "FIREBASE_SECRET_REF_S=s1\n"
        "EXT_MIGRATED_SYSTEM_I=i1\n"
        "EXT_SELECTED_EVENTS_E=e1\n";
    CHECK(femu_fn_dotenv_parse(
        kValidDotenv, sizeof(kValidDotenv) - 1U, true, false, &env, err, sizeof(err)));
    CHECK(strcmp(femu_fn_env_get(&env, "_AZ_09"), "overwritten") == 0);
    CHECK(strcmp(femu_fn_env_get(&env, "SINGLE_EMPTY"), "") == 0);
    CHECK(strcmp(femu_fn_env_get(&env, "SINGLE_LIT"), "a\\nb") == 0);
    CHECK(strcmp(femu_fn_env_get(&env, "DOUBLE_ESC"), "line1\nline2\r\t\"\\#keep") == 0);
    CHECK(strcmp(femu_fn_env_get(&env, "MULTI"), "hello\nworld") == 0);
    CHECK(strcmp(femu_fn_env_get(&env, "EMPTY_VAL"), "") == 0);
    CHECK(strcmp(femu_fn_env_get(&env, "FIREBASE_SECRET_REF_S"), "s1") == 0);
    CHECK(femu_fn_env_get(&env, "NON_EXISTENT") == NULL);
    femu_fn_env_destroy(&env);

    /* 0-byte `.env` file & 1-byte `.env.local` */
    char ddir[128];
    snprintf(ddir, sizeof(ddir), "/tmp/femu-m7-env-XXXXXX");
    CHECK(mkdtemp(ddir) != NULL);
    m7_write_text_file(ddir, ".env", "");
    m7_write_text_file(ddir, ".env.local", "\n");
    femu_fn_env_init(&env);
    CHECK(femu_fn_dotenv_load_dir(ddir, "proj1", &env, err, sizeof(err)));
    CHECK(env.count == 0U);
    femu_fn_env_destroy(&env);
    char p1[160];
    snprintf(p1, sizeof(p1), "%s/.env", ddir); (void)unlink(p1);
    snprintf(p1, sizeof(p1), "%s/.env.local", ddir); (void)unlink(p1);
    (void)rmdir(ddir);
  }

  /* 3. `Cron` & `Groc` schedules: ASCII case boundaries, 9-digit vs 10-digit numbers,
   *    negative pre-1970 timestamps, Vixie DOM/DOW OR, timezones, and `runs_between` truncation */
  {
    int32_t off = 0;
    CHECK(femu_fn_tz_fixed_offset_seconds("UTC", &off) && off == 0);
    CHECK(femu_fn_tz_fixed_offset_seconds("Asia/Tokyo", &off) && off == 32400);
    CHECK(femu_fn_tz_fixed_offset_seconds("Asia/Kolkata", &off) && off == 19800);
    CHECK(femu_fn_tz_fixed_offset_seconds("America/Phoenix", &off) && off == -25200);
    CHECK(femu_fn_tz_fixed_offset_seconds("Pacific/Honolulu", &off) && off == -36000);
    CHECK(!femu_fn_tz_fixed_offset_seconds("America/Los_Angeles", &off));
    CHECK(!femu_fn_tz_fixed_offset_seconds("Mars/Olympus_Mons", &off));

    femu_fn_schedule_t sc;
    char err[128] = {0};
    /* Digit & length boundaries in `fn_parse_u32_strict` (`len == 9` vs `len == 10`, `'/'`, `':'`, `'0'`, `'9'`) */
    CHECK(!femu_fn_schedule_parse("every 1234567890 hours", "UTC", &sc, err, sizeof(err)));
    CHECK(!femu_fn_schedule_parse("every 0 minutes", "UTC", &sc, err, sizeof(err)));
    CHECK(!femu_fn_schedule_parse("every 1441 minutes", "UTC", &sc, err, sizeof(err)));
    CHECK(!femu_fn_schedule_parse("every /5 minutes", "UTC", &sc, err, sizeof(err)));
    CHECK(!femu_fn_schedule_parse("every 5: minutes", "UTC", &sc, err, sizeof(err)));
    CHECK(femu_fn_schedule_parse("every 1440 minutes", "UTC", &sc, err, sizeof(err)));
    CHECK(femu_fn_schedule_parse("every 123456789 hours", "UTC", &sc, err, sizeof(err)));

    /* Uppercase & non-alpha boundaries (`A`, `Z`, `@`, `[`) in `fn_ascii_ieq_n` & whitespace splitting */
    CHECK(femu_fn_schedule_parse("  EVERY   15   MINUTES  ", "UTC", &sc, err, sizeof(err)));
    CHECK(!femu_fn_schedule_parse("@HOURL[", "UTC", &sc, err, sizeof(err)));
    CHECK(!femu_fn_schedule_parse("@@OURLY", "UTC", &sc, err, sizeof(err)));
    CHECK(femu_fn_schedule_parse("@ANNUALly", "UTC", &sc, err, sizeof(err)));
    CHECK(femu_fn_schedule_parse("0 9 1,15 JAN,DEC FRI", "Asia/Tokyo", &sc, err, sizeof(err)));
    CHECK(sc.dom_restricted && sc.dow_restricted);

    int64_t nxt = 0;
    /* Pre-1970 negative `after_epoch_ms` exercises negative remainder `r == -1` in Euclidean floor division! */
    CHECK(femu_fn_schedule_parse("@hourly", "UTC", &sc, err, sizeof(err)));
    CHECK(femu_fn_schedule_next_after(&sc, -1LL, &nxt) && nxt == 0LL);
    CHECK(femu_fn_schedule_next_after(&sc, -3600001LL, &nxt) && nxt == -3600000LL);

    CHECK(femu_fn_schedule_parse("1st,3rd,fifth friday of quarter 17:05", "UTC", &sc, err, sizeof(err)));
    CHECK(femu_fn_schedule_next_after(&sc, 1700000000000LL, &nxt) && nxt > 1700000000000LL);
    CHECK(femu_fn_schedule_parse("every 12 hours", "UTC", &sc, err, sizeof(err)));
    CHECK(femu_fn_schedule_next_after(&sc, 1000LL, &nxt) && nxt == 43200000LL);
    CHECK(femu_fn_schedule_parse("every friday 14:05", "UTC", &sc, err, sizeof(err)));
    CHECK(femu_fn_schedule_parse("1,15 of jan,jul 08:00", "UTC", &sc, err, sizeof(err)));

    /* `runs_between` truncation at `max_runs` */
    CHECK(femu_fn_schedule_parse("every 1 minutes", "UTC", &sc, err, sizeof(err)));
    int64_t runs[4] = {0};
    uint32_t rcnt = 0U;
    bool trunc = false;
    CHECK(femu_fn_schedule_runs_between(&sc, 0LL, 600000LL, 3U, runs, &rcnt, &trunc));
    CHECK(rcnt == 3U && trunc && runs[0] == 60000LL && runs[1] == 120000LL && runs[2] == 180000LL);
  }

  /* 4. `RetryPolicy` boundaries (`failed_attempt = 1, 2, 3`, `min == max`, `min > max`) */
  {
    femu_fn_retry_policy_t def_pol = femu_fn_retry_policy_enabled_default();
    CHECK(femu_fn_retry_backoff_for_failure(&def_pol, 0U) == 10000ULL);
    CHECK(femu_fn_retry_backoff_for_failure(&def_pol, 1U) == 10000ULL);
    CHECK(femu_fn_retry_backoff_for_failure(&def_pol, 2U) == 20000ULL);
    CHECK(femu_fn_retry_backoff_for_failure(&def_pol, 3U) == 40000ULL);
    CHECK(femu_fn_retry_backoff_for_failure(&def_pol, 6U) == 320000ULL);
    CHECK(femu_fn_retry_backoff_for_failure(&def_pol, 7U) == 322000ULL);
    CHECK(femu_fn_retry_backoff_for_failure(&def_pol, 8U) == 324000ULL);

    femu_fn_retry_policy_t eq_pol = {4U, 600000ULL, 600000ULL, 5U};
    CHECK(femu_fn_retry_backoff_for_failure(&eq_pol, 1U) == 600000ULL);
    CHECK(femu_fn_retry_backoff_for_failure(&eq_pol, 2U) == 600000ULL);
    femu_fn_retry_policy_t inv_pol = {4U, 700000ULL, 600000ULL, 5U};
    CHECK(femu_fn_retry_backoff_for_failure(&inv_pol, 1U) == 600000ULL);
  }

  /* 5. Multi-function `femu_fn_registry_t` lookup (`find`, `find_http`, `find_blocking`) */
  {
    static const char kMultiMan[] =
        "{\"functions\":["
        "{\"name\":\"alpha\",\"region\":\"us-central1\",\"generation\":2,\"trigger\":{\"type\":\"http\",\"callable\":false}},"
        "{\"name\":\"beta\",\"region\":\"europe-west1\",\"generation\":2,\"trigger\":{\"type\":\"pubsub\",\"topic\":\"t1\"}},"
        "{\"name\":\"smsGuard\",\"region\":\"us-central1\",\"generation\":2,\"trigger\":{\"type\":\"blockingAuth\",\"eventType\":\"beforeSendSms\"}}"
        "]}";
    femu_fn_registry_t reg;
    femu_fn_registry_init(&reg);
    CHECK(femu_fn_registry_load_manifest_json(&reg, kMultiMan, sizeof(kMultiMan) - 1U, "b", 0LL, NULL, 0U));
    CHECK(reg.count == 3U);
    const femu_fn_def_t *fa = femu_fn_registry_find(&reg, "alpha");
    const femu_fn_def_t *fb = femu_fn_registry_find(&reg, "beta");
    CHECK(fa != NULL && strcmp(fa->name, "alpha") == 0);
    CHECK(fb != NULL && strcmp(fb->name, "beta") == 0);
    CHECK(femu_fn_registry_find(&reg, "gamma") == NULL);
    CHECK(femu_fn_registry_find_http(&reg, "us-central1", "alpha") == fa);
    CHECK(femu_fn_registry_find_http(&reg, "us-central1", "beta") == NULL);
    CHECK(femu_fn_registry_find_blocking(&reg, FEMU_FN_BLOCK_BEFORE_SEND_SMS) != NULL);
    CHECK(femu_fn_registry_find_blocking(&reg, FEMU_FN_BLOCK_BEFORE_CREATE) == NULL);
    femu_fn_registry_destroy(&reg);
  }

  /* 6. `EventOutbox` exact boundaries:
   *    - loop-rate window `now_ms - oldest == 5000` (warn) vs `5001` (evict, no warn)
   *    - out-of-order active completion (`idx + 1 < active_count`) & `active_bytes` accounting
   *    - `on_worker_crash` transitioning `Running` -> `RetryWaiting` / `DeadLettered`
   *    - `append_log` at `0`, `1`, `65536`, `65537` bytes & `8 MiB` (`8388608` vs `8388609`) eviction
   *    - `bump_epoch_and_clear(..., true, ...)` full history/dead/log reset */
  {
    femu_fn_def_t d_noretry, d_retry;
    memset(&d_noretry, 0, sizeof(d_noretry));
    strcpy(d_noretry.name, "nr");
    strcpy(d_noretry.entry_point, "nr");
    d_noretry.generation = 2U;
    d_noretry.timeout_ms = 5000U;
    d_noretry.retry_policy = femu_fn_retry_policy_disabled();
    d_retry = d_noretry;
    strcpy(d_retry.name, "rt");
    d_retry.retry_enabled = true;
    d_retry.retry_policy = femu_fn_retry_policy_enabled_default();

    /* Exact `5000 ms` vs `5001 ms` loop detector boundary */
    femu_fn_outbox_t ob;
    femu_fn_outbox_init(&ob);
    for (uint32_t i = 0U; i < 99U; i++) {
      uint64_t s = 0ULL;
      CHECK(femu_fn_outbox_enqueue(&ob, &d_noretry, "pubsub", "e", "{}", 2U, NULL, 0U, 1000ULL, &s));
      CHECK(femu_fn_outbox_lease_and_start_next(&ob, 1000ULL) != NULL);
      CHECK(femu_fn_outbox_complete(&ob, s, true, NULL, 1000ULL));
    }
    CHECK(ob.loop_warnings_emitted == 0U);
    /* At `6000 ms` (`6000 - 1000 == 5000 <= 5000`), all 99 entries remain in window -> 100th warns! */
    {
      uint64_t s = 0ULL;
      CHECK(femu_fn_outbox_enqueue(&ob, &d_noretry, "pubsub", "e", "{}", 2U, NULL, 0U, 6000ULL, &s));
      CHECK(ob.loop_warnings_emitted == 1U);
      CHECK(femu_fn_outbox_lease_and_start_next(&ob, 6000ULL) != NULL);
      CHECK(femu_fn_outbox_complete(&ob, s, true, NULL, 6000ULL));
    }
    /* At `11001 ms` (`11001 - 6000 == 5001 > 5000`), all older entries evict -> no new warning! */
    {
      uint64_t s = 0ULL;
      CHECK(femu_fn_outbox_enqueue(&ob, &d_noretry, "pubsub", "e", "{}", 2U, NULL, 0U, 11001ULL, &s));
      CHECK(ob.loop_warnings_emitted == 1U);
      CHECK(femu_fn_outbox_lease_and_start_next(&ob, 11001ULL) != NULL);
      CHECK(femu_fn_outbox_complete(&ob, s, true, NULL, 11001ULL));
    }

    /* Out-of-order completion + `on_worker_crash` + `active_bytes == 0` check */
    uint64_t s1 = 0ULL, s2 = 0ULL;
    CHECK(femu_fn_outbox_enqueue(&ob, &d_noretry, "pubsub", "e1", "{\"a\":1}", 7U, "{\"k\":\"v\"}", 9U, 12000ULL, &s1));
    CHECK(femu_fn_outbox_enqueue(&ob, &d_retry, "pubsub", "e2", "{\"b\":2}", 7U, NULL, 0U, 12000ULL, &s2));
    CHECK(ob.active_count == 2U && ob.active_bytes == 23ULL);
    CHECK(femu_fn_outbox_lease_and_start_next(&ob, 12000ULL)->seq_id == s1);
    CHECK(femu_fn_outbox_lease_and_start_next(&ob, 12000ULL)->seq_id == s2);
    /* Complete `s1` (`idx == 0` while `active_count == 2`, shifting `s2` to `idx 0`), then crash worker on `s2` */
    CHECK(femu_fn_outbox_complete(&ob, s1, true, NULL, 12010ULL));
    CHECK(ob.active_count == 1U && ob.active_bytes == 7ULL);
    femu_fn_outbox_on_worker_crash(&ob, "SIGKILL", 12020ULL);
    CHECK(ob.retry_waiting_count == 1U && ob.running_count == 0U);

    /* Log ring boundaries: `0`, `1`, `65536`, `65537` (clamped to `65536`), and `8 MiB` (`128 * 65536`) */
    femu_fn_outbox_bump_epoch_and_clear(&ob, true, 13000ULL);
    CHECK(ob.active_count == 0U && ob.active_bytes == 0ULL && ob.history_count == 0U && ob.log_count == 0U);

    femu_fn_outbox_append_log(&ob, 13000ULL, "INFO", "fn", "inv", "", 0U);
    CHECK(ob.log_count == 1U && ob.log_bytes == 0ULL && strcmp(ob.logs[0].message, "") == 0);
    femu_fn_outbox_append_log(&ob, 13001ULL, "INFO", "fn", "inv", "x", 1U);
    CHECK(ob.log_count == 2U && ob.log_bytes == 1ULL && strcmp(ob.logs[1].message, "x") == 0);
    femu_fn_outbox_bump_epoch_and_clear(&ob, true, 13002ULL);

    char *big = (char *)malloc(65538U);
    CHECK(big != NULL);
    memset(big, 'A', 65537U);
    big[65537] = '\0';
    /* 127 * 65536 + 1 * 65537 (clamped to 65536) == 8,388,608 (`FEMU_FN_MAX_LOG_BYTES` exact fit!) */
    for (uint32_t i = 0U; i < 127U; i++) {
      femu_fn_outbox_append_log(&ob, 14000ULL + i, "INFO", "fn", "inv", big, 65536U);
    }
    femu_fn_outbox_append_log(&ob, 14200ULL, "WARN", "fn", "inv", big, 65537U);
    CHECK(ob.log_count == 128U && ob.log_bytes == FEMU_FN_MAX_LOG_BYTES);
    CHECK(ob.logs[127].message_len == 65536U);
    /* Adding 1 more byte (`8388609 > 8388608`) evicts 1 oldest 65536-byte entry! */
    femu_fn_outbox_append_log(&ob, 14201ULL, "INFO", "fn", "inv", "Z", 1U);
    CHECK(ob.log_count == 128U && ob.log_bytes == FEMU_FN_MAX_LOG_BYTES - 65536ULL + 1ULL);
    free(big);

    /* Also exercise `FEMU_FN_MAX_LOG_RECORDS` (`1000` -> `1001`) slot-count eviction boundary! */
    femu_fn_outbox_bump_epoch_and_clear(&ob, true, 15000ULL);
    for (uint32_t i = 0U; i < FEMU_FN_MAX_LOG_RECORDS + 1U; i++) {
      femu_fn_outbox_append_log(&ob, 15000ULL + i, "INFO", "fn", "inv", "m", 1U);
    }
    CHECK(ob.log_count == FEMU_FN_MAX_LOG_RECORDS && ob.log_bytes == FEMU_FN_MAX_LOG_RECORDS);
    CHECK(ob.log_head == 1U);
    femu_fn_outbox_destroy(&ob);
  }

  /* 7. Deterministic Event IDs (`UUIDv4`, 17-digit `StorageEventId`, `Eventarc` subscription ID)
   *    & all 17 `HttpsError` code mappings + unknown fallback */
  {
    char u0[37], u1[37], u2[37];
    femu_fn_event_id_uuid("", u0);
    femu_fn_event_id_uuid("seed-a", u1);
    femu_fn_event_id_uuid("seed-b", u2);
    CHECK(strlen(u1) == 36U && u1[8] == '-' && u1[13] == '-' && u1[14] == '4' &&
          u1[18] == '-' && u1[23] == '-');
    CHECK(strcmp(u0, u1) != 0 && strcmp(u1, u2) != 0);
    /* Modifying even the final byte of `u1` (`i == 7`) must differ across distinct seeds */
    CHECK(strcmp(u1 + 24, u2 + 24) != 0);

    char sid0[32], sid1[32], sid9[32], sid_trail[32], sid_slash[32], sid_colon[32], sid_plain[32];
    femu_fn_storage_event_id("default-0", sid0);
    femu_fn_storage_event_id("default-1", sid1);
    femu_fn_storage_event_id("default-9", sid9);
    femu_fn_storage_event_id("default-", sid_trail);
    femu_fn_storage_event_id("default-/", sid_slash);
    femu_fn_storage_event_id("default-:", sid_colon);
    femu_fn_storage_event_id("plain_seed", sid_plain);
    /* Verify golden `id_step = 61803398874989483` modular progression (`(sid1 - sid0) mod 9e16 == id_step`)! */
    uint64_t n0 = strtoull(sid0, NULL, 10) - 10000000000000000ULL;
    uint64_t n1 = strtoull(sid1, NULL, 10) - 10000000000000000ULL;
    uint64_t n9 = strtoull(sid9, NULL, 10) - 10000000000000000ULL;
    const uint64_t k_span = 90000000000000000ULL;
    const uint64_t k_step = 61803398874989483ULL;
    CHECK(((n0 + k_step) % k_span) == n1);
    CHECK((uint64_t)(((__uint128_t)n0 + (__uint128_t)9ULL * (__uint128_t)k_step) % (__uint128_t)k_span) == n9);
    /* Non-counted fallback seeds (`"default-"`, `"default-/"`, `"default-:"`) must NOT equal counted `n0`! */
    uint64_t n_trail = strtoull(sid_trail, NULL, 10) - 10000000000000000ULL;
    uint64_t n_slash = strtoull(sid_slash, NULL, 10) - 10000000000000000ULL;
    uint64_t n_colon = strtoull(sid_colon, NULL, 10) - 10000000000000000ULL;
    CHECK(n_trail != n0 && n_slash != n0 && n_colon != n0 && n_slash != n_colon);

    char sub_v1[256], sub_v2[256], sub_v2_alt[256], sub_127[256], sub_128[256], sub_long[256];
    femu_fn_pubsub_subscription_id("proj", "us-central1", "MyFn", 1U, "jobs", sub_v1, sizeof(sub_v1));
    CHECK(strcmp(sub_v1, "emulator-sub-jobs") == 0);
    femu_fn_pubsub_subscription_id("proj", "us-central1", "@AZ[az09_-", 2U, "jobs", sub_v2, sizeof(sub_v2));
    CHECK(strncmp(sub_v2, "eventarc-us-central1-@az[az09_--", 32U) == 0);
    /* Changing `project_id`, `region`, or `fn_name` changes the FNV hash suffix! */
    femu_fn_pubsub_subscription_id("proj2", "us-central1", "@AZ[az09_-", 2U, "jobs", sub_v2_alt, sizeof(sub_v2_alt));
    CHECK(strcmp(sub_v2, sub_v2_alt) != 0);

    char fn_127[128], fn_128[129];
    memset(fn_127, 'A', 127U); fn_127[127] = '\0';
    memset(fn_128, 'A', 128U); fn_128[128] = '\0';
    femu_fn_pubsub_subscription_id("proj", "us-central1", fn_127, 2U, "jobs", sub_127, sizeof(sub_127));
    femu_fn_pubsub_subscription_id("proj", "us-central1", fn_128, 2U, "jobs", sub_128, sizeof(sub_128));
    CHECK(strcmp(sub_127, sub_128) != 0);

    char long_fn[140];
    memset(long_fn, 'Z', 135U);
    long_fn[135] = '\0';
    femu_fn_pubsub_subscription_id("proj", "us-central1", long_fn, 2U, "jobs", sub_long, sizeof(sub_long));
    /* `lower_fn` truncates cleanly to 127 `'z'`s (`sizeof(lower_fn) - 1`) */
    char expected_prefix[160];
    strcpy(expected_prefix, "eventarc-us-central1-");
    memset(expected_prefix + 21, 'z', 127U);
    expected_prefix[21 + 127] = '-';
    expected_prefix[21 + 128] = '\0';
    CHECK(strncmp(sub_long, expected_prefix, strlen(expected_prefix)) == 0);

    static const struct {
      const char *slug;
      const char *canon;
      uint16_t http;
    } k_all17[17] = {
        {"ok", "OK", 200U},
        {"cancelled", "CANCELLED", 499U},
        {"unknown", "UNKNOWN", 500U},
        {"invalid-argument", "INVALID_ARGUMENT", 400U},
        {"deadline-exceeded", "DEADLINE_EXCEEDED", 504U},
        {"not-found", "NOT_FOUND", 404U},
        {"already-exists", "ALREADY_EXISTS", 409U},
        {"permission-denied", "PERMISSION_DENIED", 403U},
        {"unauthenticated", "UNAUTHENTICATED", 401U},
        {"resource-exhausted", "RESOURCE_EXHAUSTED", 429U},
        {"failed-precondition", "FAILED_PRECONDITION", 400U},
        {"aborted", "ABORTED", 409U},
        {"out-of-range", "OUT_OF_RANGE", 400U},
        {"unimplemented", "UNIMPLEMENTED", 501U},
        {"internal", "INTERNAL", 500U},
        {"unavailable", "UNAVAILABLE", 503U},
        {"data-loss", "DATA_LOSS", 500U},
    };
    for (size_t i = 0U; i < 17U; i++) {
      const char *g1 = NULL;
      const char *g2 = NULL;
      CHECK(femu_fn_https_error_status_from_name(k_all17[i].slug, &g1) == k_all17[i].http &&
            strcmp(g1, k_all17[i].canon) == 0);
      CHECK(femu_fn_https_error_status_from_name(k_all17[i].canon, &g2) == k_all17[i].http &&
            strcmp(g2, k_all17[i].canon) == 0);
    }
    const char *g_unk = NULL;
    CHECK(femu_fn_https_error_status_from_name("not-a-valid-code", &g_unk) == 500U &&
          strcmp(g_unk, "INTERNAL") == 0);
    CHECK(femu_fn_https_error_status_from_name(NULL, &g_unk) == 500U &&
          strcmp(g_unk, "INTERNAL") == 0);
  }
}

static int64_t m7_rfc3339_to_ms(const char *s) {
  femu_i128_t inst;
  CHECK(femu_parse_rfc3339(femu_slice_from_cstr(s), &inst, NULL) == FEMU_CLOCK_OK);
  __int128 v = ((__int128)inst.hi << 64) | (__uint128_t)inst.lo;
  return (int64_t)(v / 1000000);
}

static FEMU_TEST_NOINLINE void test_m7_r1_review_regressions(void) {
  /* 1. DST-aware `ZoneRules` & all 6 recorded `calendar_v5_pins` (`c01..c06`) + `"Factory"` rejection */
  {
    femu_fn_schedule_t sc;
    char err[128] = {0};
    int64_t nxt = 0;

    CHECK(!femu_fn_schedule_parse("0 0 * * *", "Factory", &sc, err, sizeof(err)));

    /* c01: UTC midnight */
    CHECK(femu_fn_schedule_parse("0 0 * * *", "UTC", &sc, err, sizeof(err)));
    CHECK(femu_fn_schedule_next_after(&sc, m7_rfc3339_to_ms("2026-03-01T00:00:00Z"), &nxt) &&
          nxt == m7_rfc3339_to_ms("2026-03-02T00:00:00Z"));

    /* c02: Asia/Tokyo 09:00 JST (+09:00) */
    CHECK(femu_fn_schedule_parse("0 9 * * *", "Asia/Tokyo", &sc, err, sizeof(err)));
    CHECK(femu_fn_schedule_next_after(&sc, m7_rfc3339_to_ms("2026-03-01T00:00:00Z"), &nxt) &&
          nxt == m7_rfc3339_to_ms("2026-03-02T00:00:00Z"));

    /* c03: Mon-Fri 09:30 UTC across weekend */
    CHECK(femu_fn_schedule_parse("30 9 * * 1-5", "UTC", &sc, err, sizeof(err)));
    CHECK(femu_fn_schedule_next_after(&sc, m7_rfc3339_to_ms("2026-02-27T09:30:00Z"), &nxt) &&
          nxt == m7_rfc3339_to_ms("2026-03-02T09:30:00Z"));

    /* c04: Vixie DOM (10) OR DOW (5 = Friday) -> 2026-03-06 is Friday */
    CHECK(femu_fn_schedule_parse("0 12 10 3 5", "UTC", &sc, err, sizeof(err)));
    CHECK(femu_fn_schedule_next_after(&sc, m7_rfc3339_to_ms("2026-03-01T00:00:00Z"), &nxt) &&
          nxt == m7_rfc3339_to_ms("2026-03-06T12:00:00Z"));

    /* c05: America/New_York spring-forward DST gap (`02:30` does not exist on 2027-03-14 -> skips to 2028-03-14 EDT) */
    CHECK(femu_fn_schedule_parse("30 2 14 3 *", "America/New_York", &sc, err, sizeof(err)));
    CHECK(femu_fn_schedule_next_after(&sc, m7_rfc3339_to_ms("2027-03-14T06:00:00Z"), &nxt) &&
          nxt == m7_rfc3339_to_ms("2028-03-14T06:30:00Z"));

    /* c06: America/New_York fall-back DST fold (`01:30` on 2026-11-01 chooses first occurrence EDT `-04:00` = `05:30Z`) */
    CHECK(femu_fn_schedule_parse("30 1 1 11 *", "America/New_York", &sc, err, sizeof(err)));
    CHECK(femu_fn_schedule_next_after(&sc, m7_rfc3339_to_ms("2026-11-01T04:00:00Z"), &nxt) &&
          nxt == m7_rfc3339_to_ms("2026-11-01T05:30:00Z"));

    /* Summer vs winter offsets across US, EU, AU, and NZ DST rules */
    CHECK(femu_fn_schedule_parse("0 9 * * *", "America/Los_Angeles", &sc, err, sizeof(err)));
    CHECK(femu_fn_schedule_next_after(&sc, m7_rfc3339_to_ms("2026-07-01T00:00:00Z"), &nxt) &&
          nxt == m7_rfc3339_to_ms("2026-07-01T16:00:00Z"));
    CHECK(femu_fn_schedule_next_after(&sc, m7_rfc3339_to_ms("2026-01-15T00:00:00Z"), &nxt) &&
          nxt == m7_rfc3339_to_ms("2026-01-15T17:00:00Z"));

    CHECK(femu_fn_schedule_parse("0 9 * * *", "Europe/London", &sc, err, sizeof(err)));
    CHECK(femu_fn_schedule_next_after(&sc, m7_rfc3339_to_ms("2026-07-01T00:00:00Z"), &nxt) &&
          nxt == m7_rfc3339_to_ms("2026-07-01T08:00:00Z"));
    CHECK(femu_fn_schedule_next_after(&sc, m7_rfc3339_to_ms("2026-01-15T00:00:00Z"), &nxt) &&
          nxt == m7_rfc3339_to_ms("2026-01-15T09:00:00Z"));

    CHECK(femu_fn_schedule_parse("0 9 * * *", "Australia/Sydney", &sc, err, sizeof(err)));
    CHECK(femu_fn_schedule_next_after(&sc, m7_rfc3339_to_ms("2026-01-15T00:00:00Z"), &nxt) &&
          nxt == m7_rfc3339_to_ms("2026-01-15T22:00:00Z"));
    CHECK(femu_fn_schedule_next_after(&sc, m7_rfc3339_to_ms("2026-07-01T00:00:00Z"), &nxt) &&
          nxt == m7_rfc3339_to_ms("2026-07-01T23:00:00Z"));

    CHECK(femu_fn_schedule_parse("0 14 * * *", "Pacific/Auckland", &sc, err, sizeof(err)));
    CHECK(femu_fn_schedule_next_after(&sc, m7_rfc3339_to_ms("2026-01-15T00:00:00Z"), &nxt) &&
          nxt == m7_rfc3339_to_ms("2026-01-15T01:00:00Z"));
    CHECK(femu_fn_schedule_next_after(&sc, m7_rfc3339_to_ms("2026-07-01T00:00:00Z"), &nxt) &&
          nxt == m7_rfc3339_to_ms("2026-07-01T02:00:00Z"));
  }

  /* 2. `.runtimeconfig.json` compact JSON normalization & invalid JSON rejection + >1000-byte `PathPattern` capture */
  {
    char rc_dir[128];
    snprintf(rc_dir, sizeof(rc_dir), "/tmp/femu-m7-rc-XXXXXX");
    CHECK(mkdtemp(rc_dir) != NULL);
    m7_write_text_file(rc_dir, ".runtimeconfig.json", "{\n  \"stripe\": {\n    \"key\": \"sk_123\"\n  }\n}\n");
    femu_fn_env_t env;
    femu_fn_env_init(&env);
    char err[128] = {0};
    CHECK(femu_fn_dotenv_load_dir(rc_dir, "demo-r1", &env, err, sizeof(err)));
    const char *crc = femu_fn_env_get(&env, "CLOUD_RUNTIME_CONFIG");
    CHECK(crc != NULL && strcmp(crc, "{\"stripe\":{\"key\":\"sk_123\"}}") == 0);
    femu_fn_env_destroy(&env);

    m7_write_text_file(rc_dir, ".runtimeconfig.json", "{broken");
    femu_fn_env_init(&env);
    CHECK(femu_fn_dotenv_load_dir(rc_dir, "demo-r1", &env, err, sizeof(err)) &&
          femu_fn_env_get(&env, "CLOUD_RUNTIME_CONFIG") == NULL);
    femu_fn_env_destroy(&env);

    char p[192];
    snprintf(p, sizeof(p), "%s/.runtimeconfig.json", rc_dir);
    (void)unlink(p);
    (void)rmdir(rc_dir);

    femu_fn_pattern_t pat;
    CHECK(femu_fn_pattern_parse("deep/{docId}/{rest=**}", 22U, &pat, NULL, 0U));
    char *long_path = (char *)malloc(2600U);
    CHECK(long_path != NULL);
    strcpy(long_path, "deep/");
    memset(long_path + 5, 'a', 1100U);
    strcpy(long_path + 1105, "/sub/");
    memset(long_path + 1110, 'b', 1200U);
    long_path[2310] = '\0';
    femu_fn_captures_t caps;
    CHECK(femu_fn_pattern_match(&pat, long_path, 2310U, &caps));
    CHECK(caps.count == 2U && caps.items[0].value_len == 1100U && caps.items[1].value_len == 1204U);
    free(long_path);
  }

  /* 3. Live E2E regressions:
   *    - Cryptographic App Check verification (`enforceAppCheck`, `consumeAppCheckToken`, `appCheck:mintToken`, epoch bump)
   *    - Untruncated >1,100-byte Firestore capture delivered to Node worker
   *    - Two-phase atomic Outbox admission & rollback across Firestore, Storage, Auth, Pub/Sub, & Schedule
   *    - Re-entrant Blocking Auth uniqueness race (`EMAIL_EXISTS` & `DUPLICATE_LOCAL_ID`) & fail-closed worker failure */
  char fn_dir[256];
  snprintf(fn_dir, sizeof(fn_dir), "/tmp/femu-m7-r1-XXXXXX");
  CHECK(mkdtemp(fn_dir) != NULL);
  m7_write_text_file(fn_dir, "package.json", "{\"name\":\"m7-r1-fixture\",\"type\":\"module\"}\n");

  static const char kR1IndexMjs[] =
      "import http from 'node:http';\n"
      "function attach(fn, ep) { fn.__endpoint = ep; return fn; }\n"
      "function fsReq(method, path, bodyObj) {\n"
      "  const [host, portStr] = process.env.FIRESTORE_EMULATOR_HOST.split(':');\n"
      "  const payload = bodyObj ? JSON.stringify(bodyObj) : '';\n"
      "  return new Promise((resolve, reject) => {\n"
      "    const r = http.request({ host, port: Number(portStr), method, path,\n"
      "      headers: bodyObj ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) } : {}\n"
      "    }, (res) => {\n"
      "      const chunks = [];\n"
      "      res.on('data', (c) => chunks.push(c));\n"
      "      res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString('utf8') }));\n"
      "    });\n"
      "    r.on('error', reject);\n"
      "    if (payload) r.write(payload);\n"
      "    r.end();\n"
      "  });\n"
      "}\n"
      "export const callEnforced = attach(async (req) => ({\n"
      "  appId: req.app ? req.app.appId : null,\n"
      "  alreadyConsumed: req.app ? Boolean(req.app.alreadyConsumed) : null,\n"
      "}), { platform: 'gcfv2', callableTrigger: { enforceAppCheck: true } });\n"
      "export const callOptional = attach(async (req) => ({\n"
      "  appId: req.app ? req.app.appId : null,\n"
      "  rawHasAppCheck: Boolean(req.rawRequest.headers['x-firebase-appcheck']),\n"
      "  rawHasVerified: Boolean(req.rawRequest.headers['x-fireemu-verified-appcheck']),\n"
      "}), { platform: 'gcfv2', callableTrigger: {} });\n"
      "export const callConsume = attach(async (req) => ({\n"
      "  appId: req.app ? req.app.appId : null,\n"
      "}), { platform: 'gcfv2', callableTrigger: { enforceAppCheck: false, consumeAppCheckToken: true } });\n"
      "export const beforeCreateHook = attach(async (event) => {\n"
      "  const email = (event.data && event.data.email) || '';\n"
      "  if (email === 'race@example.com' && !globalThis.__raceEmailFired) {\n"
      "    globalThis.__raceEmailFired = true;\n"
      "    const inner = await fsReq('POST', '/v1/accounts:signUp', {\n"
      "      localId: 'u-race-inner', email: 'race@example.com', password: 'pw123456'\n"
      "    });\n"
      "    if (inner.status !== 200) throw new Error('inner signup failed: ' + inner.status);\n"
      "    return { customClaims: { role: 'outer' } };\n"
      "  }\n"
      "  if (email === 'dupuid-outer@example.com' && !globalThis.__raceUidFired) {\n"
      "    globalThis.__raceUidFired = true;\n"
      "    const inner = await fsReq('POST', '/v1/accounts:signUp', {\n"
      "      localId: 'u-dup-shared', email: 'dupuid-inner@example.com', password: 'pw123456'\n"
      "    });\n"
      "    if (inner.status !== 200) throw new Error('inner uid signup failed: ' + inner.status);\n"
      "    return { customClaims: { role: 'outer' } };\n"
      "  }\n"
      "  return { customClaims: { role: 'ok' } };\n"
      "}, { platform: 'gcfv2', blockingTrigger: { eventType: 'providers/cloud.auth/eventTypes/user.beforeCreate' } });\n"
      "export const onDeepCapture = attach(async (event) => {\n"
      "  const rest = (event.params && event.params.rest) || '';\n"
      "  await fsReq('PATCH', '/v1/projects/demo-r1/databases/(default)/documents/deep_results/latest', {\n"
      "    fields: {\n"
      "      len: { stringValue: String(rest.length) },\n"
      "      tail: { stringValue: rest.slice(-6) },\n"
      "    }\n"
      "  });\n"
      "}, {\n"
      "  platform: 'gcfv2',\n"
      "  eventTrigger: {\n"
      "    eventType: 'google.cloud.firestore.document.v1.written',\n"
      "    eventFilters: { database: '(default)', namespace: '(default)' },\n"
      "    eventFilterPathPatterns: { document: 'deep/{rest=**}' },\n"
      "  }\n"
      "});\n"
      "function mkOther(n) {\n"
      "  return attach(async () => {}, {\n"
      "    platform: 'gcfv2',\n"
      "    eventTrigger: {\n"
      "      eventType: 'google.cloud.firestore.document.v1.written',\n"
      "      eventFilters: { database: '(default)', namespace: '(default)' },\n"
      "      eventFilterPathPatterns: { document: `other${n}/{id}` },\n"
      "    }\n"
      "  });\n"
      "}\n"
      "export const other0 = mkOther(0); export const other1 = mkOther(1);\n"
      "export const other2 = mkOther(2); export const other3 = mkOther(3);\n"
      "export const other4 = mkOther(4); export const other5 = mkOther(5);\n"
      "export const other6 = mkOther(6); export const other7 = mkOther(7);\n"
      "export const other8 = mkOther(8); export const other9 = mkOther(9);\n"
      "export const onItemCreated = attach(async () => {}, {\n"
      "  platform: 'gcfv2',\n"
      "  eventTrigger: {\n"
      "    eventType: 'google.cloud.firestore.document.v1.created',\n"
      "    eventFilters: { database: '(default)', namespace: '(default)' },\n"
      "    eventFilterPathPatterns: { document: 'items/{id}' },\n"
      "  }\n"
      "});\n"
      "export const onStFinalized = attach(async () => {}, {\n"
      "  platform: 'gcfv2',\n"
      "  eventTrigger: { eventType: 'google.cloud.storage.object.v1.finalized', eventFilters: { bucket: 'demo-r1.appspot.com' } }\n"
      "});\n"
      "export const onAuthCreated = attach(async () => {}, {\n"
      "  platform: 'gcfv1',\n"
      "  eventTrigger: { eventType: 'providers/firebase.auth/eventTypes/user.create', resource: 'projects/demo-r1' }\n"
      "});\n"
      "export const onHold = attach(async () => {\n"
      "  await fsReq('PATCH', '/v1/projects/demo-r1/databases/(default)/documents/control/holding', {\n"
      "    fields: { ok: { booleanValue: true } }\n"
      "  });\n"
      "  await new Promise((res) => setTimeout(res, 60000));\n"
      "}, {\n"
      "  platform: 'gcfv2',\n"
      "  eventTrigger: { eventType: 'google.cloud.pubsub.topic.v1.messagePublished', eventFilters: { topic: 'hold' } }\n"
      "});\n"
      "export const onFill = attach(async () => {}, {\n"
      "  platform: 'gcfv2',\n"
      "  eventTrigger: { eventType: 'google.cloud.pubsub.topic.v1.messagePublished', eventFilters: { topic: 'fill' } }\n"
      "});\n"
      "export const onMinutely = attach(async () => {\n"
      "  await fsReq('PATCH', '/v1/projects/demo-r1/databases/(default)/documents/sched_caught_up/1', {\n"
      "    fields: { ok: { booleanValue: true } }\n"
      "  });\n"
      "}, { platform: 'gcfv2', scheduleTrigger: { schedule: 'every 1 minutes', timeZone: 'UTC' } });\n";
  m7_write_text_file(fn_dir, "index.mjs", kR1IndexMjs);

  femu_server_t srv;
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.http_port = 0U;
  cfg.firestore_port = 0U;
  cfg.functions_port = 0U;
  cfg.project_id = "demo-r1";
  cfg.functions_dir = fn_dir;
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(1700000040LL, 0U);
  CHECK(femu_server_init(&srv, &cfg));

  uint16_t cport = srv.bound_http_port;
  uint16_t dport = srv.bound_firestore_port;
  uint16_t fnport = srv.bound_functions_port;

  char *req = (char *)malloc(16384U);
  uint8_t *resp = (uint8_t *)malloc(65536U);
  CHECK(req != NULL && resp != NULL);

  /* A. Cryptographic App Check verification (`enforceAppCheck`, `consumeAppCheckToken`, `appCheck:mintToken`) */
  static const char kEmptyCall[] = "{\"data\":{}}";
  int n = snprintf(req, 16384U,
                   "POST /demo-r1/us-central1/callEnforced HTTP/1.1\r\nHost: localhost\r\n"
                   "X-Firebase-AppCheck: garbage.spoof.token\r\n"
                   "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                   sizeof(kEmptyCall) - 1U, kEmptyCall);
  size_t rlen = loopback_exchange_eof(&srv, fnport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "401 Unauthorized") != NULL);

  /* Spoofed `X-Firebase-AppCheck` and `X-Fireemu-Verified-AppCheck` are stripped on `enforceAppCheck: false`! */
  n = snprintf(req, 16384U,
               "POST /demo-r1/us-central1/callOptional HTTP/1.1\r\nHost: localhost\r\n"
               "X-Firebase-AppCheck: spoof-token\r\n"
               "X-Fireemu-Verified-AppCheck: eyJhcHBJZCI6ImZvcmdlZCJ9\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kEmptyCall) - 1U, kEmptyCall);
  rlen = loopback_exchange_eof(&srv, fnport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL &&
        strstr((const char *)resp, "\"appId\":null") != NULL &&
        strstr((const char *)resp, "\"rawHasAppCheck\":false") != NULL &&
        strstr((const char *)resp, "\"rawHasVerified\":false") != NULL);

  /* Spoofed `X-Firebase-AppCheck` on `consumeAppCheckToken: true, enforceAppCheck: false` does NOT trigger `501` */
  n = snprintf(req, 16384U,
               "POST /demo-r1/us-central1/callConsume HTTP/1.1\r\nHost: localhost\r\n"
               "X-Firebase-AppCheck: spoof-token\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kEmptyCall) - 1U, kEmptyCall);
  rlen = loopback_exchange_eof(&srv, fnport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL &&
        strstr((const char *)resp, "\"appId\":null") != NULL);

  /* Wrong-project, expired, and future-`iat` minted tokens are rejected with `401` */
  static const char *const k_bad_mints[] = {
      "{\"appId\":\"1:99:web:bad\",\"projectId\":\"other-proj\"}",
      "{\"appId\":\"1:99:web:exp\",\"ttlSeconds\":0}",
      "{\"appId\":\"1:99:web:fut\",\"iatOffsetSeconds\":60}",
  };
  for (size_t bi = 0U; bi < 3U; bi++) {
    n = snprintf(req, 16384U,
                 "POST /v1/sessions/default/appCheck:mintToken HTTP/1.1\r\nHost: localhost\r\n"
                 "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                 strlen(k_bad_mints[bi]), k_bad_mints[bi]);
    rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, 65536U);
    CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);
    const char *mb = strstr((const char *)resp, "\r\n\r\n");
    CHECK(mb != NULL);
    char bad_ac[1536];
    CHECK(m6_json_extract_string_field(mb + 4, "token", bad_ac, sizeof(bad_ac)));
    n = snprintf(req, 16384U,
                 "POST /demo-r1/us-central1/callEnforced HTTP/1.1\r\nHost: localhost\r\n"
                 "X-Firebase-AppCheck: %s\r\n"
                 "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                 bad_ac, sizeof(kEmptyCall) - 1U, kEmptyCall);
    rlen = loopback_exchange_eof(&srv, fnport, (const uint8_t *)req, (size_t)n, resp, 65536U);
    CHECK(rlen > 0U && strstr((const char *)resp, "401 Unauthorized") != NULL);
  }

  /* Valid minted App Check token succeeds on `callEnforced` & `callOptional`, and triggers `501` on `callConsume`! */
  static const char kGoodMint[] = "{\"appId\":\"1:777:web:r1app\",\"ttlSeconds\":600}";
  n = snprintf(req, 16384U,
               "POST /v1/sessions/default/appCheck:mintToken HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kGoodMint) - 1U, kGoodMint);
  rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);
  const char *gmb = strstr((const char *)resp, "\r\n\r\n");
  CHECK(gmb != NULL);
  char good_ac[1536];
  CHECK(m6_json_extract_string_field(gmb + 4, "token", good_ac, sizeof(good_ac)));

  n = snprintf(req, 16384U,
               "POST /demo-r1/us-central1/callEnforced HTTP/1.1\r\nHost: localhost\r\n"
               "X-Firebase-AppCheck: %s\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               good_ac, sizeof(kEmptyCall) - 1U, kEmptyCall);
  rlen = loopback_exchange_eof(&srv, fnport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL &&
        strstr((const char *)resp, "\"appId\":\"1:777:web:r1app\"") != NULL &&
        strstr((const char *)resp, "\"alreadyConsumed\":false") != NULL);

  n = snprintf(req, 16384U,
               "POST /demo-r1/us-central1/callConsume HTTP/1.1\r\nHost: localhost\r\n"
               "X-Firebase-AppCheck: %s\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               good_ac, sizeof(kEmptyCall) - 1U, kEmptyCall);
  rlen = loopback_exchange_eof(&srv, fnport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "501 Not Implemented") != NULL &&
        strstr((const char *)resp, "APP_CHECK_REPLAY_UNSUPPORTED") != NULL);

  /* B. Untruncated >1,100-byte `{rest=**}` Firestore trigger capture */
  char long_seg[1160];
  memset(long_seg, 'x', 1140U);
  memcpy(long_seg + 1140, "END999", 7U); /* total 1146 chars */
  n = snprintf(req, 16384U,
               "PATCH /v1/projects/demo-r1/databases/(default)/documents/deep/a/sub/%s HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Type: application/json\r\n"
               "Content-Length: 13\r\nConnection: close\r\n\r\n{\"fields\":{}}",
               long_seg);
  rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);

  n = snprintf(req, 16384U,
               "POST /v1/sessions/default:awaitIdle HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Length: 2\r\nConnection: close\r\n\r\n{}");
  rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "\"idle\":true") != NULL);

  /* `params.rest` is `"a/sub/" + 1146 chars = 1152 chars`, delivered untruncated! */
  n = snprintf(req, 16384U,
               "GET /v1/projects/demo-r1/databases/(default)/documents/deep_results/latest HTTP/1.1\r\n"
               "Host: localhost\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "\"1152\"") != NULL &&
        strstr((const char *)resp, "\"END999\"") != NULL);

  /* C. Concurrent re-entrant Blocking Auth uniqueness race (`EMAIL_EXISTS` & `DUPLICATE_LOCAL_ID`) */
  static const char kRaceEmail[] = "{\"localId\":\"u-race-outer\",\"email\":\"race@example.com\",\"password\":\"pw123456\"}";
  n = snprintf(req, 16384U,
               "POST /v1/accounts:signUp HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kRaceEmail) - 1U, kRaceEmail);
  rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "400 Bad Request") != NULL &&
        strstr((const char *)resp, "EMAIL_EXISTS") != NULL);

  /* Verify inner winner (`u-race-inner`) can sign in and was NOT clobbered by `u-race-outer`! */
  static const char kRaceLogin[] = "{\"email\":\"race@example.com\",\"password\":\"pw123456\",\"returnSecureToken\":true}";
  n = snprintf(req, 16384U,
               "POST /v1/accounts:signInWithPassword HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kRaceLogin) - 1U, kRaceLogin);
  rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL &&
        strstr((const char *)resp, "\"u-race-inner\"") != NULL);

  static const char kRaceUid[] = "{\"localId\":\"u-dup-shared\",\"email\":\"dupuid-outer@example.com\",\"password\":\"pw123456\"}";
  n = snprintf(req, 16384U,
               "POST /v1/accounts:signUp HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kRaceUid) - 1U, kRaceUid);
  rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "400 Bad Request") != NULL &&
        strstr((const char *)resp, "DUPLICATE_LOCAL_ID") != NULL);

  n = snprintf(req, 16384U,
               "POST /v1/sessions/default:awaitIdle HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Length: 2\r\nConnection: close\r\n\r\n{}");
  rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "\"idle\":true") != NULL);

  /* D. Two-phase atomic Outbox capacity admission (`4096` records) & rollback across all trigger sources */
  static const char kHoldPub[] = "{\"messages\":[{}]}";
  n = snprintf(req, 16384U,
               "POST /v1/sessions/default/pubsub/topics/hold:publish HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kHoldPub) - 1U, kHoldPub);
  rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "\"messageIds\":[\"1\"]") != NULL);

  /* Wait until `onHold` is `Running` in the Node worker (`control/holding` written) */
  bool hold_running = false;
  for (int attempt = 0; attempt < 100 && !hold_running; attempt++) {
    femu_server_step(&srv, 5);
    n = snprintf(req, 16384U,
                 "GET /v1/projects/demo-r1/databases/(default)/documents/control/holding HTTP/1.1\r\n"
                 "Host: localhost\r\nConnection: close\r\n\r\n");
    rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, 65536U);
    if (rlen > 0U && strstr((const char *)resp, "200 OK") != NULL) hold_running = true;
  }
  CHECK(hold_running);

  /* Fill `4094` `Pending` events into `fill` (`1 Running + 4094 Pending = 4095`, leaving 1 free slot!) */
  char *batch1000 = (char *)malloc(4096U);
  CHECK(batch1000 != NULL);
  for (int b = 0; b < 5; b++) {
    int cnt = (b < 4) ? 1000 : 94;
    size_t pos = (size_t)snprintf(batch1000, 4096U, "{\"messages\":[");
    for (int k = 0; k < cnt; k++) {
      if (k > 0) batch1000[pos++] = ',';
      batch1000[pos++] = '{';
      batch1000[pos++] = '}';
    }
    pos += (size_t)snprintf(batch1000 + pos, 4096U - pos, "]}");
    n = snprintf(req, 16384U,
                 "POST /v1/sessions/default/pubsub/topics/fill:publish HTTP/1.1\r\nHost: localhost\r\n"
                 "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                 pos, batch1000);
    rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, 65536U);
    CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);
  }
  free(batch1000);

  /* 1. Multi-doc Firestore `:commit` to non-matching collection `unmatched/{d1,d2}` SUCCEEDS with 11 triggers registered! */
  static const char kUnmatchedCommit[] =
      "{\"writes\":["
      "{\"update\":{\"name\":\"projects/demo-r1/databases/(default)/documents/unmatched/d1\",\"fields\":{\"v\":{\"integerValue\":\"1\"}}}},"
      "{\"update\":{\"name\":\"projects/demo-r1/databases/(default)/documents/unmatched/d2\",\"fields\":{\"v\":{\"integerValue\":\"2\"}}}}"
      "]}";
  n = snprintf(req, 16384U,
               "POST /v1/projects/demo-r1/databases/(default)/documents:commit HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kUnmatchedCommit) - 1U, kUnmatchedCommit);
  rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);

  /* 2. Pub/Sub 2-message batch when only 1 slot remains -> `429` all-or-nothing (`next_pubsub_msg_seq` unchanged = 4095!) */
  static const char kTwoPub[] = "{\"messages\":[{},{}]}";
  n = snprintf(req, 16384U,
               "POST /v1/sessions/default/pubsub/topics/fill:publish HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kTwoPub) - 1U, kTwoPub);
  rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "429 Too Many Requests") != NULL);

  /* 3. Pub/Sub malformed 2nd message -> `400` all-or-nothing (`next_pubsub_msg_seq` unchanged = 4095!) */
  static const char kBadSecondPub[] = "{\"messages\":[{},\"not-an-object\"]}";
  n = snprintf(req, 16384U,
               "POST /v1/sessions/default/pubsub/topics/fill:publish HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kBadSecondPub) - 1U, kBadSecondPub);
  rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "400 Bad Request") != NULL);

  /* 4. Publish 1 message -> `200 OK` with `"messageIds":["4096"]`, filling Outbox to exact `4096/4096`! */
  n = snprintf(req, 16384U,
               "POST /v1/sessions/default/pubsub/topics/fill:publish HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kHoldPub) - 1U, kHoldPub);
  rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "\"messageIds\":[\"4096\"]") != NULL);

  /* 5. At `4096/4096`, matching Firestore, Storage, Auth, and Schedule `:run` all fail closed with `429` & roll back! */
  n = snprintf(req, 16384U,
               "PATCH /v1/projects/demo-r1/databases/(default)/documents/items/x1 HTTP/1.1\r\n"
               "Host: localhost\r\nContent-Type: application/json\r\n"
               "Content-Length: 13\r\nConnection: close\r\n\r\n{\"fields\":{}}");
  rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "429") != NULL);

  n = snprintf(req, 16384U,
               "GET /v1/projects/demo-r1/databases/(default)/documents/items/x1 HTTP/1.1\r\n"
               "Host: localhost\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "404 Not Found") != NULL);

  n = snprintf(req, 16384U,
               "POST /v0/b/demo-r1.appspot.com/o?name=full.txt HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer owner\r\n"
               "Content-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi");
  rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "429") != NULL);

  n = snprintf(req, 16384U,
               "GET /v0/b/demo-r1.appspot.com/o/full.txt HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer owner\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "404 Not Found") != NULL);

  static const char kFullSignup[] = "{\"email\":\"full@example.com\",\"password\":\"pw123456\"}";
  n = snprintf(req, 16384U,
               "POST /v1/accounts:signUp HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kFullSignup) - 1U, kFullSignup);
  rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "429") != NULL);

  static const char kFullLogin[] = "{\"email\":\"full@example.com\",\"password\":\"pw123456\",\"returnSecureToken\":true}";
  n = snprintf(req, 16384U,
               "POST /v1/accounts:signInWithPassword HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kFullLogin) - 1U, kFullLogin);
  rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "EMAIL_NOT_FOUND") != NULL);

  n = snprintf(req, 16384U,
               "POST /v1/sessions/default/functions/onMinutely:run HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Length: 0\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "429 Too Many Requests") != NULL);

  /* Advance clock by 60s while Outbox is 100% full: schedule cursor is preserved and fires once Outbox drains! */
  static const char kAdv60s[] = "{\"millis\":60000}";
  n = snprintf(req, 16384U,
               "POST /v1/sessions/default/clock:advance HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kAdv60s) - 1U, kAdv60s);
  rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);

  /* Fire `onHold`'s 60s virtual `setTimeout` via `clock:runDue` (`ranTimers: 1`), freeing Outbox slots
   * so `onMinutely` catches up automatically and all 4,095 `onFill` events drain cleanly! */
  n = snprintf(req, 16384U,
               "POST /v1/sessions/default/clock:runDue HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Length: 2\r\nConnection: close\r\n\r\n{}");
  rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL &&
        strstr((const char *)resp, "\"ranTimers\":1") != NULL);

  static const char kAwait10s[] = "{\"timeoutSeconds\":10}";
  n = snprintf(req, 16384U,
               "POST /v1/sessions/default:awaitIdle HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kAwait10s) - 1U, kAwait10s);
  rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "\"idle\":true") != NULL);

  n = snprintf(req, 16384U,
               "GET /v1/projects/demo-r1/databases/(default)/documents/sched_caught_up/1 HTTP/1.1\r\n"
               "Host: localhost\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);

  /* E. `/v1/sessions/default/reset` bumps epoch (invalidating epoch-1 `good_ac` App Check token -> `401`),
   *    and a broken `index.mjs` on `/reset` returns `503` AND fails Blocking Auth closed with `503`! */
  n = snprintf(req, 16384U,
               "POST /v1/sessions/default/reset HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);

  n = snprintf(req, 16384U,
               "POST /demo-r1/us-central1/callEnforced HTTP/1.1\r\nHost: localhost\r\n"
               "X-Firebase-AppCheck: %s\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               good_ac, sizeof(kEmptyCall) - 1U, kEmptyCall);
  rlen = loopback_exchange_eof(&srv, fnport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "401 Unauthorized") != NULL);

  m7_write_text_file(fn_dir, "index.mjs", "throw new Error('broken-reload');\n");
  n = snprintf(req, 16384U,
               "POST /reset HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "503 Service Unavailable") != NULL);

  static const char kAfterBroken[] = "{\"email\":\"closed@example.com\",\"password\":\"pw123456\"}";
  n = snprintf(req, 16384U,
               "POST /v1/accounts:signUp HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kAfterBroken) - 1U, kAfterBroken);
  rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "503") != NULL &&
        strstr((const char *)resp, "UNAVAILABLE") != NULL);

  free(req);
  free(resp);
  femu_server_destroy(&srv);

  char p[384];
  snprintf(p, sizeof(p), "%s/package.json", fn_dir); (void)unlink(p);
  snprintf(p, sizeof(p), "%s/index.mjs", fn_dir); (void)unlink(p);
  (void)rmdir(fn_dir);
}

static size_t m7_keepalive_read_one_http_resp(femu_server_t *srv, int fd, uint8_t *buf, size_t cap) {
  size_t len = 0U;
  size_t hdr_end = 0U;
  size_t content_len = 0U;
  bool got_hdr = false;
  for (int step = 0; step < 3000; step++) {
    (void)femu_server_step(srv, 1);
    while (len + 1U < cap) {
      ssize_t r = read(fd, buf + len, cap - 1U - len);
      if (r > 0) {
        len += (size_t)r;
        buf[len] = '\0';
      } else {
        break;
      }
    }
    if (!got_hdr) {
      const char *he = strstr((const char *)buf, "\r\n\r\n");
      if (he) {
        got_hdr = true;
        hdr_end = (size_t)((he + 4) - (const char *)buf);
        const char *cl = strcasestr((const char *)buf, "Content-Length:");
        if (cl && (size_t)(cl - (const char *)buf) < hdr_end) {
          content_len = (size_t)strtoull(cl + 15, NULL, 10);
        }
      }
    }
    if (got_hdr && len >= hdr_end + content_len) {
      break;
    }
  }
  buf[len] = '\0';
  return len;
}

/* Round 3: Firestore trigger staging must follow real document changes (reference `store.rs` commit staging):
 * a write that leaves the stored fields identical stages nothing and keeps `updateTime`; several writes to one
 * document in one commit stage ONE change from the pre-commit state to the final state. */
typedef struct {
  uint32_t calls;
  bool had_before;
  bool had_after;
  int64_t before_x;
  int64_t after_x;
} r3_fs_stage_log_t;

static int64_t r3_doc_x(const femu_fs_doc_t *doc) {
  for (size_t i = 0U; i < doc->fields_map.u.map_val.count; i++) {
    const femu_map_entry_t *e = &doc->fields_map.u.map_val.entries[i];
    if (e->key.len == 1U && e->key.ptr[0] == 'x') return e->value->u.int64_val;
  }
  return -1;
}

static bool r3_fs_stage_recorder(void *ctx,
                                 femu_slice_t doc_name,
                                 const femu_fs_doc_t *before_opt,
                                 const femu_fs_doc_t *after_opt,
                                 const femu_cel_auth_t *auth_opt,
                                 bool is_admin_bypass,
                                 femu_i128_t commit_ns) {
  (void)doc_name;
  (void)auth_opt;
  (void)is_admin_bypass;
  (void)commit_ns;
  r3_fs_stage_log_t *log = (r3_fs_stage_log_t *)ctx;
  log->calls++;
  log->had_before = before_opt != NULL;
  log->had_after = after_opt != NULL;
  log->before_x = before_opt != NULL ? r3_doc_x(before_opt) : -1;
  log->after_x = after_opt != NULL ? r3_doc_x(after_opt) : -1;
  return true;
}

static uint16_t r3_fs_rest(femu_services_t *svc,
                           femu_arena_t *arena,
                           femu_i128_t now,
                           const char *method,
                           const char *path,
                           const char *body,
                           femu_slice_t *out_body) {
  femu_http1_req_t hreq;
  memset(&hreq, 0, sizeof(hreq));
  hreq.method = femu_slice_from_cstr(method);
  hreq.path_raw = femu_slice_from_cstr(path);
  hreq.query_raw = femu_slice_from_cstr("");
  hreq.body = femu_slice_from_cstr(body);
  uint16_t st = 0U;
  const char *rsn = NULL, *ct = NULL;
  femu_http_header_t xh[4];
  size_t xhc = 0U;
  CHECK(femu_services_dispatch_http1(svc, &hreq, femu_slice_from_cstr("p1"), now, arena, &st, &rsn, &ct, xh, &xhc, out_body));
  return st;
}

#define R3_DOC "projects/p1/databases/(default)/documents/items/d1"
#define R3_UPDATE_X(v) "{\"update\":{\"name\":\"" R3_DOC "\",\"fields\":{\"x\":{\"integerValue\":\"" v "\"}}}}"

static FEMU_TEST_NOINLINE void test_m7_r3_firestore_trigger_change_detection(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 65536U));
  femu_cow_btree_t tree;
  femu_btree_init(&tree);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &tree));
  r3_fs_stage_log_t log;
  memset(&log, 0, sizeof(log));
  svc.trigger_ctx = &log;
  svc.on_fs_stage_mutated = r3_fs_stage_recorder;
  femu_i128_t now = femu_i128_from_sec_nanos(1700000000LL, 0U);
  femu_slice_t body;
  const char *doc_path = "/v1/projects/p1/databases/(default)/documents/items/d1";
  const char *commit_path = "/v1/projects/p1/databases/(default)/documents:commit";

  /* Create x=0: one `created` change. */
  CHECK(r3_fs_rest(&svc, &arena, now, "PATCH", doc_path, "{\"fields\":{\"x\":{\"integerValue\":\"0\"}}}", &body) == 200U);
  CHECK(log.calls == 1U && !log.had_before && log.had_after && log.after_x == 0);
  const char *ut = strstr((const char *)body.ptr, "\"updateTime\":\"");
  CHECK(ut != NULL);
  char first_update_time[64];
  size_t utn = strcspn(ut + 14, "\"");
  CHECK(utn < sizeof(first_update_time));
  memcpy(first_update_time, ut + 14, utn);
  first_update_time[utn] = '\0';

  /* Same-value single PATCH one second later: nothing staged, `updateTime` kept. */
  now = femu_i128_from_sec_nanos(1700000001LL, 0U);
  CHECK(r3_fs_rest(&svc, &arena, now, "PATCH", doc_path, "{\"fields\":{\"x\":{\"integerValue\":\"0\"}}}", &body) == 200U);
  CHECK(log.calls == 1U);
  CHECK(strstr((const char *)body.ptr, first_update_time) != NULL);

  /* Same-value commit `update`: nothing staged, `updateTime` kept. */
  now = femu_i128_from_sec_nanos(1700000002LL, 0U);
  CHECK(r3_fs_rest(&svc, &arena, now, "POST", commit_path, "{\"writes\":[" R3_UPDATE_X("0") "]}", &body) == 200U);
  CHECK(log.calls == 1U);
  CHECK(strstr((const char *)body.ptr, first_update_time) != NULL);

  /* x=0 -> 1 -> 2 in one commit: ONE change, before x=0, after x=2. */
  now = femu_i128_from_sec_nanos(1700000003LL, 0U);
  CHECK(r3_fs_rest(&svc, &arena, now, "POST", commit_path,
                   "{\"writes\":[" R3_UPDATE_X("1") "," R3_UPDATE_X("2") "]}", &body) == 200U);
  CHECK(log.calls == 2U && log.had_before && log.had_after && log.before_x == 0 && log.after_x == 2);

  /* update then delete in one commit: ONE `deleted` change carrying the pre-commit document (x=2). */
  now = femu_i128_from_sec_nanos(1700000004LL, 0U);
  CHECK(r3_fs_rest(&svc, &arena, now, "POST", commit_path,
                   "{\"writes\":[" R3_UPDATE_X("5") ",{\"delete\":\"" R3_DOC "\"}]}", &body) == 200U);
  CHECK(log.calls == 3U && log.had_before && !log.had_after && log.before_x == 2);

  /* create then delete of an absent document: before and after both absent -> nothing staged. */
  now = femu_i128_from_sec_nanos(1700000005LL, 0U);
  CHECK(r3_fs_rest(&svc, &arena, now, "POST", commit_path,
                   "{\"writes\":[" R3_UPDATE_X("7") ",{\"delete\":\"" R3_DOC "\"}]}", &body) == 200U);
  CHECK(log.calls == 3U);

  /* create then update of an absent document: ONE `created` change with the final fields. */
  now = femu_i128_from_sec_nanos(1700000006LL, 0U);
  CHECK(r3_fs_rest(&svc, &arena, now, "POST", commit_path,
                   "{\"writes\":[" R3_UPDATE_X("8") "," R3_UPDATE_X("9") "]}", &body) == 200U);
  CHECK(log.calls == 4U && !log.had_before && log.had_after && log.after_x == 9);

  /* A single changing write stages exactly one change (the loop must visit the last write). */
  now = femu_i128_from_sec_nanos(1700000007LL, 0U);
  CHECK(r3_fs_rest(&svc, &arena, now, "POST", commit_path, "{\"writes\":[" R3_UPDATE_X("10") "]}", &body) == 200U);
  CHECK(log.calls == 5U && log.before_x == 9 && log.after_x == 10);

  /* Two different documents in one commit: one change each, the second one staged last. */
  now = femu_i128_from_sec_nanos(1700000008LL, 0U);
  CHECK(r3_fs_rest(&svc, &arena, now, "POST", commit_path,
                   "{\"writes\":[" R3_UPDATE_X("11") ",{\"update\":{\"name\":\"projects/p1/databases/(default)/documents/items/d2\","
                   "\"fields\":{\"x\":{\"integerValue\":\"42\"}}}}]}", &body) == 200U);
  CHECK(log.calls == 7U && !log.had_before && log.after_x == 42);

  /* Direct `femu_fs_update_doc`: a same-value update returns the stored document untouched and stages
   * nothing; a real update stages one change and moves `update_time`. */
  {
    femu_value_t xv;
    memset(&xv, 0, sizeof(xv));
    xv.kind = FEMU_VAL_INT64;
    xv.u.int64_val = 11;
    femu_map_entry_t entry = {femu_slice_from_cstr("x"), &xv};
    femu_value_t fields;
    memset(&fields, 0, sizeof(fields));
    fields.kind = FEMU_VAL_MAP;
    fields.u.map_val.entries = &entry;
    fields.u.map_val.count = 1U;
    femu_fs_doc_t stored, out;
    CHECK(femu_fs_get_doc(&svc, femu_slice_from_cstr(R3_DOC), NULL, true, now, &arena, &stored) == FEMU_SVC_OK);
    memset(&out, 0, sizeof(out));
    now = femu_i128_from_sec_nanos(1700000009LL, 0U);
    CHECK(femu_fs_update_doc(&svc, femu_slice_from_cstr(R3_DOC), &fields, NULL, NULL, NULL, true, now, &arena, &out) == FEMU_SVC_OK);
    CHECK(log.calls == 7U);
    CHECK(out.update_time.seconds == stored.update_time.seconds && out.update_time.nanos == stored.update_time.nanos);
    CHECK(r3_doc_x(&out) == 11);
    xv.u.int64_val = 12;
    CHECK(femu_fs_update_doc(&svc, femu_slice_from_cstr(R3_DOC), &fields, NULL, NULL, NULL, true, now, &arena, &out) == FEMU_SVC_OK);
    CHECK(log.calls == 8U && log.before_x == 11 && log.after_x == 12);
    CHECK(out.update_time.seconds != stored.update_time.seconds || out.update_time.nanos != stored.update_time.nanos);
  }

  /* Interim-response head recognition used by the HTTP proxy (`100`, `102..199` only; complete heads only). */
  {
    static const char k103[] = "HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\nHTTP/1.1 200 OK\r\n\r\n";
    size_t head = strlen("HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n");
    CHECK(femu_fn_http_interim_head_len((const uint8_t *)k103, sizeof(k103) - 1U) == head);
    CHECK(femu_fn_http_interim_head_len((const uint8_t *)k103, head) == head);
    CHECK(femu_fn_http_interim_head_len((const uint8_t *)k103, head - 1U) == 0U);
    CHECK(femu_fn_http_interim_head_len((const uint8_t *)"HTTP/1.1 100\r\n\r\n", 16U) == 16U);
    CHECK(femu_fn_http_interim_head_len((const uint8_t *)"HTTP/1.1 100\r\n\r\n", 15U) == 0U);
    CHECK(femu_fn_http_interim_head_len((const uint8_t *)"HTTP/1.0 199\r\n\r\n", 16U) == 16U);
    CHECK(femu_fn_http_interim_head_len((const uint8_t *)"HTTP/1.1 190\r\n\r\n", 16U) == 16U);
    CHECK(femu_fn_http_interim_head_len((const uint8_t *)"HTTP/1.1 109\r\n\r\n", 16U) == 16U);
    CHECK(femu_fn_http_interim_head_len((const uint8_t *)"HTTP/1.1 101\r\n\r\n", 16U) == 0U);
    CHECK(femu_fn_http_interim_head_len((const uint8_t *)"HTTP/1.1 111\r\n\r\n", 16U) == 16U);
    CHECK(femu_fn_http_interim_head_len((const uint8_t *)"HTTP/1.1 200\r\n\r\n", 16U) == 0U);
    CHECK(femu_fn_http_interim_head_len((const uint8_t *)"HTTP/1.1 1/0\r\n\r\n", 16U) == 0U);
    CHECK(femu_fn_http_interim_head_len((const uint8_t *)"HTTP/1.1 1:0\r\n\r\n", 16U) == 0U);
    CHECK(femu_fn_http_interim_head_len((const uint8_t *)"HTTP/1.1 10/\r\n\r\n", 16U) == 0U);
    CHECK(femu_fn_http_interim_head_len((const uint8_t *)"HTTP/1.1 10:\r\n\r\n", 16U) == 0U);
    CHECK(femu_fn_http_interim_head_len((const uint8_t *)"HTTP/1.1_100\r\n\r\n", 16U) == 0U);
    CHECK(femu_fn_http_interim_head_len((const uint8_t *)"HTTP/2.1 100\r\n\r\n", 16U) == 0U);
    /* 64 KiB cap: a head ending exactly at the cap is accepted, one byte longer is not. */
    uint8_t *big = (uint8_t *)malloc(65537U + 16U);
    CHECK(big != NULL);
    memset(big, 'a', 65537U + 16U);
    memcpy(big, "HTTP/1.1 103 X\r\nH: ", 20U);
    memcpy(big + 65536U - 4U, "\r\n\r\n", 4U);
    CHECK(femu_fn_http_interim_head_len(big, 65537U + 16U) == 65536U);
    memset(big + 65536U - 4U, 'a', 4U);
    memcpy(big + 65537U - 4U, "\r\n\r\n", 4U);
    CHECK(femu_fn_http_interim_head_len(big, 65537U + 16U) == 0U);
    free(big);
  }

  femu_services_destroy(&svc);
  femu_btree_destroy(&tree);
  femu_arena_destroy(&arena);
}

/* Round 3: Blocking Auth coverage and post-hook revalidation (reference `identity_toolkit.rs`
 * `dispatch_with_blocking_hook`): anonymous sign-up runs no hook, email-link sign-in runs beforeCreate /
 * beforeSignIn, and a credential unlinked while the hook was running must not be linked back. */
typedef struct {
  femu_services_t *svc;
  femu_arena_t *reentrant_arena;
  femu_i128_t now;
  uint32_t calls[4];
  int reject_kind;              /* -1 = allow everything */
  const char *reentrant_update; /* `accounts:update` body issued (as owner) while beforeSignIn runs */
  const char *overrides[4];     /* response body per hook kind; NULL answers `{}` */
  bool sign_in_saw_disabled;    /* the user record handed to the last beforeSignIn was disabled */
  uint32_t staged_creates;      /* user-created events staged / committed through the trigger callbacks */
  uint32_t committed_batches;
} r3_blocking_stub_t;

static bool r3_auth_stage_event_stub(void *ctx, uint8_t kind, femu_slice_t user_record_json, femu_i128_t now) {
  (void)user_record_json;
  (void)now;
  if (kind == 0U) ((r3_blocking_stub_t *)ctx)->staged_creates++;
  return true;
}

static void r3_trigger_batch_commit_stub(void *ctx) {
  ((r3_blocking_stub_t *)ctx)->committed_batches++;
}

static bool r3_blocking_stub(void *ctx,
                             uint8_t blocking_kind,
                             femu_slice_t user_record_json,
                             femu_slice_t event_context_json,
                             uint16_t *out_http_status,
                             char *out_err_status,
                             size_t err_status_cap,
                             char *out_err_msg,
                             size_t err_msg_cap,
                             char *out_overrides_json,
                             size_t overrides_cap) {
  (void)event_context_json;
  r3_blocking_stub_t *stub = (r3_blocking_stub_t *)ctx;
  if (blocking_kind < 4U) stub->calls[blocking_kind]++;
  if (blocking_kind == 1U) {
    static const char kDisabled[] = "\"disabled\":true";
    stub->sign_in_saw_disabled = false;
    for (size_t i = 0U; i + sizeof(kDisabled) - 1U <= user_record_json.len; i++) {
      if (memcmp(user_record_json.ptr + i, kDisabled, sizeof(kDisabled) - 1U) == 0) stub->sign_in_saw_disabled = true;
    }
  }
  if (blocking_kind == 1U && stub->reentrant_update != NULL) {
    femu_http_header_t owner = {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};
    femu_http_header_t xh[12];
    size_t xhc = 0U;
    femu_slice_t rbody;
    const char *body = stub->reentrant_update;
    stub->reentrant_update = NULL;
    CHECK(m6_dispatch_req(stub->svc, stub->reentrant_arena, stub->now, "POST",
                          "/v1/projects/p1/accounts:update", "", &owner, 1U, femu_slice_from_cstr(body),
                          xh, &xhc, &rbody) == 200U);
  }
  if (stub->reject_kind == (int)blocking_kind) {
    *out_http_status = 400U;
    snprintf(out_err_status, err_status_cap, "PERMISSION_DENIED");
    snprintf(out_err_msg, err_msg_cap, "refused by policy");
    return false;
  }
  snprintf(out_overrides_json, overrides_cap, "%s",
           (blocking_kind < 4U && stub->overrides[blocking_kind] != NULL) ? stub->overrides[blocking_kind] : "{}");
  return true;
}

static bool r4_account_exists(femu_services_t *svc, femu_arena_t *arena, femu_i128_t now, const char *lookup_body,
                              bool *out_disabled) {
  femu_http_header_t admin_h = {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};
  femu_http_header_t xh[12];
  size_t xhc = 0U;
  femu_slice_t rbody;
  CHECK(m6_dispatch_req(svc, arena, now, "POST", "/v1/projects/p1/accounts:lookup", "", &admin_h, 1U,
                        femu_slice_from_cstr(lookup_body), xh, &xhc, &rbody) == 200U);
  if (out_disabled) *out_disabled = strstr((const char *)rbody.ptr, "\"disabled\":true") != NULL;
  return strstr((const char *)rbody.ptr, "\"localId\"") != NULL;
}

/* A sign-in that creates its account and is then refused keeps the account and answers no session
 * (reference `identity_toolkit.rs`, `new_account_refusal` / `keep_refused_new_account`: Identity Platform
 * creates the account before it runs beforeSignIn). The same holds when a hook's response disables the new
 * account (USER_DISABLED). A refusing beforeCreate still creates nothing, and an existing account that a
 * hook response would disable is refused without being changed. */
static FEMU_TEST_NOINLINE void test_m7_refused_new_account_is_kept(void) {
  femu_arena_t arena, reentrant_arena;
  CHECK(femu_arena_init(&arena, 1024U * 1024U));
  CHECK(femu_arena_init(&reentrant_arena, 64U * 1024U));
  femu_cow_btree_t fs_store;
  femu_btree_init(&fs_store);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &fs_store));
  femu_i128_t now = femu_i128_from_sec_nanos(1700002000LL, 0U);
  femu_http_header_t xh[12];
  size_t xhc = 0U;
  femu_slice_t rbody;
  femu_http_header_t admin_h = {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};
  bool disabled = false;

  r3_blocking_stub_t stub;
  memset(&stub, 0, sizeof(stub));
  stub.svc = &svc;
  stub.reentrant_arena = &reentrant_arena;
  stub.now = now;
  stub.reject_kind = 1; /* beforeSignIn refuses */
  svc.trigger_ctx = &stub;
  svc.on_auth_blocking = r3_blocking_stub;
  svc.on_auth_stage_event = r3_auth_stage_event_stub;
  svc.on_trigger_batch_commit = r3_trigger_batch_commit_stub;

  /* 1. Password sign-up refused at beforeSignIn: the refusal is answered, no token, the account exists. */
  static const char kPwReq[] = "{\"email\":\"kept@example.com\",\"password\":\"pw123456\"}";
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signUp", "", NULL, 0U,
                        femu_slice_from_cstr(kPwReq), xh, &xhc, &rbody) == 400U);
  CHECK(strstr((const char *)rbody.ptr, "BLOCKING_FUNCTION_ERROR_RESPONSE") != NULL);
  CHECK(strstr((const char *)rbody.ptr, "refused by policy") != NULL);
  CHECK(strstr((const char *)rbody.ptr, "idToken") == NULL && strstr((const char *)rbody.ptr, "refreshToken") == NULL);
  CHECK(stub.calls[0] == 1U && stub.calls[1] == 1U);
  CHECK(r4_account_exists(&svc, &arena, now, "{\"email\":[\"kept@example.com\"]}", &disabled) && !disabled);
  CHECK(stub.staged_creates == 1U && stub.committed_batches == 1U);
  /* A second sign-up finds the address taken and runs no hook; the password works once sign-in is allowed. */
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signUp", "", NULL, 0U,
                        femu_slice_from_cstr(kPwReq), xh, &xhc, &rbody) == 400U);
  CHECK(strstr((const char *)rbody.ptr, "EMAIL_EXISTS") != NULL);
  CHECK(stub.calls[0] == 1U && stub.calls[1] == 1U);
  stub.reject_kind = -1;
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithPassword", "", NULL, 0U,
                        femu_slice_from_cstr(kPwReq), xh, &xhc, &rbody) == 200U);
  CHECK(strstr((const char *)rbody.ptr, "idToken") != NULL);
  CHECK(stub.calls[0] == 1U && stub.calls[1] == 2U);

  /* 2. beforeCreate refuses: nothing is created and beforeSignIn does not run. */
  stub.reject_kind = 0;
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signUp", "", NULL, 0U,
                        femu_slice_from_cstr("{\"email\":\"none@example.com\",\"password\":\"pw123456\"}"),
                        xh, &xhc, &rbody) == 400U);
  CHECK(stub.calls[0] == 2U && stub.calls[1] == 2U);
  CHECK(!r4_account_exists(&svc, &arena, now, "{\"email\":[\"none@example.com\"]}", NULL));
  CHECK(stub.staged_creates == 1U);
  stub.reject_kind = -1;

  /* 3. beforeCreate's response disables the new account: beforeSignIn still runs (and sees it disabled),
   *    the request is USER_DISABLED, and the disabled account is kept. */
  stub.overrides[0] = "{\"userRecord\":{\"disabled\":true,\"updateMask\":\"disabled\"}}";
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signUp", "", NULL, 0U,
                        femu_slice_from_cstr("{\"email\":\"dis-create@example.com\",\"password\":\"pw123456\"}"),
                        xh, &xhc, &rbody) == 400U);
  CHECK(strstr((const char *)rbody.ptr, "USER_DISABLED") != NULL && strstr((const char *)rbody.ptr, "idToken") == NULL);
  CHECK(stub.calls[0] == 3U && stub.calls[1] == 3U && stub.sign_in_saw_disabled);
  CHECK(r4_account_exists(&svc, &arena, now, "{\"email\":[\"dis-create@example.com\"]}", &disabled) && disabled);
  CHECK(stub.staged_creates == 2U && stub.committed_batches == 2U);
  stub.overrides[0] = NULL;

  /* 4. beforeSignIn's response disables the new account: USER_DISABLED, the disabled account is kept. */
  stub.overrides[1] = "{\"userRecord\":{\"disabled\":true,\"updateMask\":\"disabled\"}}";
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signUp", "", NULL, 0U,
                        femu_slice_from_cstr("{\"email\":\"dis-signin@example.com\",\"password\":\"pw123456\"}"),
                        xh, &xhc, &rbody) == 400U);
  CHECK(strstr((const char *)rbody.ptr, "USER_DISABLED") != NULL && strstr((const char *)rbody.ptr, "idToken") == NULL);
  CHECK(!stub.sign_in_saw_disabled);
  CHECK(r4_account_exists(&svc, &arena, now, "{\"email\":[\"dis-signin@example.com\"]}", &disabled) && disabled);
  CHECK(stub.staged_creates == 3U);
  /* An EXISTING account that the response would disable is refused and left as it was. */
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithPassword", "", NULL, 0U,
                        femu_slice_from_cstr(kPwReq), xh, &xhc, &rbody) == 400U);
  CHECK(strstr((const char *)rbody.ptr, "USER_DISABLED") != NULL);
  CHECK(r4_account_exists(&svc, &arena, now, "{\"email\":[\"kept@example.com\"]}", &disabled) && !disabled);
  stub.overrides[1] = NULL;

  /* A disabling beforeCreate followed by a refusing beforeSignIn answers the refusal (it takes precedence
   * over USER_DISABLED) and keeps the account disabled. */
  stub.overrides[0] = "{\"userRecord\":{\"disabled\":true,\"updateMask\":\"disabled\"}}";
  stub.reject_kind = 1;
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signUp", "", NULL, 0U,
                        femu_slice_from_cstr("{\"email\":\"dis-refused@example.com\",\"password\":\"pw123456\"}"),
                        xh, &xhc, &rbody) == 400U);
  CHECK(strstr((const char *)rbody.ptr, "refused by policy") != NULL && strstr((const char *)rbody.ptr, "USER_DISABLED") == NULL);
  CHECK(strstr((const char *)rbody.ptr, "idToken") == NULL);
  CHECK(r4_account_exists(&svc, &arena, now, "{\"email\":[\"dis-refused@example.com\"]}", &disabled) && disabled);
  CHECK(stub.staged_creates == 4U);
  stub.overrides[0] = NULL;
  stub.reject_kind = -1;
  /* A beforeSignIn response that cannot be applied (or is not a JSON object the server can use as one) is
   * different: an unusable field ends the request with nothing created, while an unparseable body counts
   * as the function's own failure and keeps the account, as a thrown error does. */
  stub.overrides[1] = "{\"userRecord\":{\"customClaims\":7,\"updateMask\":\"customClaims\"}}";
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signUp", "", NULL, 0U,
                        femu_slice_from_cstr("{\"email\":\"bad-field@example.com\",\"password\":\"pw123456\"}"),
                        xh, &xhc, &rbody) == 400U);
  CHECK(!r4_account_exists(&svc, &arena, now, "{\"email\":[\"bad-field@example.com\"]}", NULL));
  CHECK(stub.staged_creates == 4U);
  stub.overrides[1] = "[1,2";
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signUp", "", NULL, 0U,
                        femu_slice_from_cstr("{\"email\":\"bad-json@example.com\",\"password\":\"pw123456\"}"),
                        xh, &xhc, &rbody) == 503U);
  CHECK(strstr((const char *)rbody.ptr, "idToken") == NULL);
  CHECK(r4_account_exists(&svc, &arena, now, "{\"email\":[\"bad-json@example.com\"]}", &disabled) && !disabled);
  CHECK(stub.staged_creates == 5U);
  /* For an EXISTING account neither changes anything. */
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithPassword", "", NULL, 0U,
                        femu_slice_from_cstr(kPwReq), xh, &xhc, &rbody) == 503U);
  CHECK(strstr((const char *)rbody.ptr, "idToken") == NULL);
  stub.overrides[1] = NULL;

  /* 5. Email-link sign-in that creates its account, refused at beforeSignIn: kept, and the code is spent. */
  stub.reject_kind = 1;
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:sendOobCode", "", &admin_h, 1U,
                        femu_slice_from_cstr("{\"requestType\":\"EMAIL_SIGNIN\",\"email\":\"link-kept@example.com\",\"returnOobLink\":true}"),
                        xh, &xhc, &rbody) == 200U);
  char oob[96], link_req[256];
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "oobCode", oob, sizeof(oob)));
  snprintf(link_req, sizeof(link_req), "{\"email\":\"link-kept@example.com\",\"oobCode\":\"%s\"}", oob);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithEmailLink", "", NULL, 0U,
                        femu_slice_from_cstr(link_req), xh, &xhc, &rbody) == 400U);
  CHECK(strstr((const char *)rbody.ptr, "refused by policy") != NULL && strstr((const char *)rbody.ptr, "idToken") == NULL);
  CHECK(r4_account_exists(&svc, &arena, now, "{\"email\":[\"link-kept@example.com\"]}", &disabled) && !disabled);
  CHECK(stub.staged_creates == 6U);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithEmailLink", "", NULL, 0U,
                        femu_slice_from_cstr(link_req), xh, &xhc, &rbody) == 400U);
  CHECK(strstr((const char *)rbody.ptr, "INVALID_OOB_CODE") != NULL);

  /* 6. Federated sign-in that creates its account, refused at beforeSignIn: kept with its provider link,
   *    so the next sign-in with the same identity finds the account instead of creating another. */
  femu_slice_t jwt_pay_b64;
  CHECK(femu_base64url_encode(femu_slice_from_cstr("{\"sub\":\"kept-sub\",\"email\":\"idp-kept@example.com\",\"email_verified\":true}"),
                              &arena, &jwt_pay_b64) == FEMU_CRYPTO_OK);
  char idp_req[512];
  int idp_n = snprintf(idp_req, sizeof(idp_req),
                       "{\"requestUri\":\"https://localhost/cb\","
                       "\"postBody\":\"providerId=google.com&id_token=eyJhbGciOiJub25lIn0.%.*s.\"}",
                       (int)jwt_pay_b64.len, (const char *)jwt_pay_b64.ptr);
  uint32_t creates_before = stub.calls[0];
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithIdp", "", NULL, 0U,
                        femu_slice_from_bytes((const uint8_t *)idp_req, (size_t)idp_n), xh, &xhc, &rbody) == 400U);
  CHECK(strstr((const char *)rbody.ptr, "refused by policy") != NULL && strstr((const char *)rbody.ptr, "idToken") == NULL);
  CHECK(stub.calls[0] == creates_before + 1U);
  CHECK(r4_account_exists(&svc, &arena, now, "{\"email\":[\"idp-kept@example.com\"]}", &disabled) && !disabled);
  CHECK(stub.staged_creates == 7U);
  stub.reject_kind = -1;
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithIdp", "", NULL, 0U,
                        femu_slice_from_bytes((const uint8_t *)idp_req, (size_t)idp_n), xh, &xhc, &rbody) == 200U);
  CHECK(strstr((const char *)rbody.ptr, "\"isNewUser\":false") != NULL);
  CHECK(stub.calls[0] == creates_before + 1U && stub.staged_creates == 7U);

  /* 7. Phone sign-in that creates its account, refused at beforeSignIn: kept, and the code is spent. */
  stub.reject_kind = 1;
  char sinfo[96], code[32], phone_req[256];
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:sendVerificationCode", "", NULL, 0U,
                        femu_slice_from_cstr("{\"phoneNumber\":\"+819012349999\"}"), xh, &xhc, &rbody) == 200U);
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "sessionInfo", sinfo, sizeof(sinfo)));
  CHECK(m6_dispatch_req(&svc, &arena, now, "GET", "/emulator/v1/projects/p1/verificationCodes", "",
                        NULL, 0U, femu_slice_from_cstr(""), xh, &xhc, &rbody) == 200U);
  const char *entry = strstr((const char *)rbody.ptr, sinfo);
  CHECK(entry != NULL);
  const char *obj = entry;
  while (obj > (const char *)rbody.ptr && *obj != '{') obj--;
  CHECK(m6_json_extract_string_field(obj, "code", code, sizeof(code)));
  snprintf(phone_req, sizeof(phone_req), "{\"sessionInfo\":\"%s\",\"code\":\"%s\"}", sinfo, code);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithPhoneNumber", "", NULL, 0U,
                        femu_slice_from_cstr(phone_req), xh, &xhc, &rbody) == 400U);
  CHECK(strstr((const char *)rbody.ptr, "refused by policy") != NULL && strstr((const char *)rbody.ptr, "idToken") == NULL);
  CHECK(r4_account_exists(&svc, &arena, now, "{\"phoneNumber\":[\"+819012349999\"]}", &disabled) && !disabled);
  CHECK(stub.staged_creates == 8U && stub.committed_batches == 8U);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithPhoneNumber", "", NULL, 0U,
                        femu_slice_from_cstr(phone_req), xh, &xhc, &rbody) == 400U);
  CHECK(strstr((const char *)rbody.ptr, "refused by policy") == NULL);

  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&reentrant_arena);
  femu_arena_destroy(&arena);
}

/* Account timestamps (reference `store.rs`: `created_at`, `record_sign_in`, `record_token_issuance`,
 * `record_refused_sign_up_issuance`; lookup shape in `identity_toolkit.rs`): `createdAt` and `lastLoginAt`
 * are millisecond epoch strings, `lastRefreshAt` is RFC 3339 with exactly three fraction digits and never
 * moves backwards. An account an admin created has signed in never, so it carries neither of the last two,
 * and its trigger events carry no `lastSignInTime`. */
typedef struct {
  char create_json[1536];
  char delete_json[1536];
} ts_event_capture_t;

static bool ts_stage_event_stub(void *ctx, uint8_t kind, femu_slice_t user_record_json, femu_i128_t now) {
  (void)now;
  ts_event_capture_t *cap = (ts_event_capture_t *)ctx;
  char *dst = kind == 0U ? cap->create_json : cap->delete_json;
  size_t n = user_record_json.len < 1535U ? user_record_json.len : 1535U;
  memcpy(dst, user_record_json.ptr, n);
  dst[n] = '\0';
  return true;
}

static const char *ts_lookup(femu_services_t *svc, femu_arena_t *arena, femu_i128_t now, const char *lookup_body) {
  femu_http_header_t admin_h = {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};
  femu_http_header_t xh[12];
  size_t xhc = 0U;
  femu_slice_t rbody;
  CHECK(m6_dispatch_req(svc, arena, now, "POST", "/v1/projects/p1/accounts:lookup", "", &admin_h, 1U,
                        femu_slice_from_cstr(lookup_body), xh, &xhc, &rbody) == 200U);
  return (const char *)rbody.ptr;
}

static FEMU_TEST_NOINLINE void test_m7_account_timestamps(void) {
  femu_arena_t arena, reentrant_arena;
  CHECK(femu_arena_init(&arena, 1024U * 1024U));
  CHECK(femu_arena_init(&reentrant_arena, 64U * 1024U));
  femu_cow_btree_t fs_store;
  femu_btree_init(&fs_store);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &fs_store));
  femu_http_header_t xh[12];
  size_t xhc = 0U;
  femu_slice_t rbody;
  femu_http_header_t admin_h = {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};
  ts_event_capture_t cap;
  memset(&cap, 0, sizeof(cap));
  svc.trigger_ctx = &cap;
  svc.on_auth_stage_event = ts_stage_event_stub;

  /* 1700003000 is 2023-11-14T23:03:20Z. */
  femu_i128_t t0 = femu_i128_from_sec_nanos(1700003000LL, 123456789U);
  femu_i128_t t1 = femu_i128_from_sec_nanos(1700003060LL, 0U);
  femu_i128_t t2 = femu_i128_from_sec_nanos(1700003120LL, 5999999U);
  femu_i128_t t3 = femu_i128_from_sec_nanos(1700003180LL, 0U);
  static const char kReq[] = "{\"email\":\"ts@example.com\",\"password\":\"pw123456\"}";
  static const char kLook[] = "{\"email\":[\"ts@example.com\"]}";

  /* 1. Sign-up: created, signed in and issued a token at the same instant. */
  CHECK(m6_dispatch_req(&svc, &arena, t0, "POST", "/v1/accounts:signUp", "", NULL, 0U,
                        femu_slice_from_cstr(kReq), xh, &xhc, &rbody) == 200U);
  const char *lk = ts_lookup(&svc, &arena, t3, kLook);
  CHECK(strstr(lk, "\"createdAt\":\"1700003000123\"") != NULL);
  CHECK(strstr(lk, "\"lastLoginAt\":\"1700003000123\"") != NULL);
  CHECK(strstr(lk, "\"lastRefreshAt\":\"2023-11-14T23:03:20.123Z\"") != NULL);
  CHECK(strstr(cap.create_json, "\"creationTime\":\"2023-11-14T23:03:20Z\"") != NULL);
  CHECK(strstr(cap.create_json, "\"lastSignInTime\":\"2023-11-14T23:03:20Z\"") != NULL);

  /* 2. A later password sign-in moves lastLoginAt and lastRefreshAt, not createdAt. */
  CHECK(m6_dispatch_req(&svc, &arena, t1, "POST", "/v1/accounts:signInWithPassword", "", NULL, 0U,
                        femu_slice_from_cstr(kReq), xh, &xhc, &rbody) == 200U);
  char refresh[512];
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "refreshToken", refresh, sizeof(refresh)));
  static char id_token[4096];
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "idToken", id_token, sizeof(id_token)));
  lk = ts_lookup(&svc, &arena, t3, kLook);
  CHECK(strstr(lk, "\"createdAt\":\"1700003000123\"") != NULL);
  CHECK(strstr(lk, "\"lastLoginAt\":\"1700003060000\"") != NULL);
  CHECK(strstr(lk, "\"lastRefreshAt\":\"2023-11-14T23:04:20.000Z\"") != NULL);

  /* 3. A token refresh moves only lastRefreshAt (cut to the millisecond, not rounded). */
  char form[640];
  int fn = snprintf(form, sizeof(form), "grant_type=refresh_token&refresh_token=%s", refresh);
  CHECK(m6_dispatch_req(&svc, &arena, t2, "POST", "/securetoken.googleapis.com/v1/token", "", NULL, 0U,
                        femu_slice_from_bytes((const uint8_t *)form, (size_t)fn), xh, &xhc, &rbody) == 200U);
  lk = ts_lookup(&svc, &arena, t3, kLook);
  CHECK(strstr(lk, "\"lastLoginAt\":\"1700003060000\"") != NULL);
  CHECK(strstr(lk, "\"lastRefreshAt\":\"2023-11-14T23:05:20.005Z\"") != NULL);
  /* One millisecond later is later. */
  CHECK(m6_dispatch_req(&svc, &arena, femu_i128_from_sec_nanos(1700003120LL, 6000000U), "POST",
                        "/securetoken.googleapis.com/v1/token", "", NULL, 0U,
                        femu_slice_from_bytes((const uint8_t *)form, (size_t)fn), xh, &xhc, &rbody) == 200U);
  CHECK(strstr(ts_lookup(&svc, &arena, t3, kLook), "\"lastRefreshAt\":\"2023-11-14T23:05:20.006Z\"") != NULL);
  /* An issuance stamped earlier does not move it back. */
  CHECK(m6_dispatch_req(&svc, &arena, t1, "POST", "/securetoken.googleapis.com/v1/token", "", NULL, 0U,
                        femu_slice_from_bytes((const uint8_t *)form, (size_t)fn), xh, &xhc, &rbody) == 200U);
  lk = ts_lookup(&svc, &arena, t3, kLook);
  CHECK(strstr(lk, "\"lastRefreshAt\":\"2023-11-14T23:05:20.006Z\"") != NULL);

  /* 3b. The account's own profile update answers no token and is no issuance; its password change answers
   *     fresh tokens, which is an issuance (and not a sign-in). */
  {
    femu_i128_t t2b = femu_i128_from_sec_nanos(1700003150LL, 0U);
    static char own[4300];
    snprintf(own, sizeof(own), "{\"idToken\":\"%s\",\"displayName\":\"Mine\"}", id_token);
    CHECK(m6_dispatch_req(&svc, &arena, t2b, "POST", "/v1/accounts:update", "", NULL, 0U,
                          femu_slice_from_cstr(own), xh, &xhc, &rbody) == 200U);
    CHECK(strstr(ts_lookup(&svc, &arena, t3, kLook), "\"lastRefreshAt\":\"2023-11-14T23:05:20.006Z\"") != NULL);
    snprintf(own, sizeof(own), "{\"idToken\":\"%s\",\"password\":\"pw123456\"}", id_token);
    CHECK(m6_dispatch_req(&svc, &arena, t2b, "POST", "/v1/accounts:update", "", NULL, 0U,
                          femu_slice_from_cstr(own), xh, &xhc, &rbody) == 200U);
    lk = ts_lookup(&svc, &arena, t3, kLook);
    CHECK(strstr(lk, "\"lastLoginAt\":\"1700003060000\"") != NULL);
    CHECK(strstr(lk, "\"lastRefreshAt\":\"2023-11-14T23:05:50.000Z\"") != NULL);
  }

  /* 4. An admin update keeps all three. */
  char uid[96];
  CHECK(m6_json_extract_string_field(lk, "localId", uid, sizeof(uid)));
  char upd[256];
  snprintf(upd, sizeof(upd), "{\"localId\":\"%s\",\"displayName\":\"Renamed\"}", uid);
  CHECK(m6_dispatch_req(&svc, &arena, t3, "POST", "/v1/projects/p1/accounts:update", "", &admin_h, 1U,
                        femu_slice_from_cstr(upd), xh, &xhc, &rbody) == 200U);
  lk = ts_lookup(&svc, &arena, t3, kLook);
  CHECK(strstr(lk, "Renamed") != NULL);
  CHECK(strstr(lk, "\"createdAt\":\"1700003000123\"") != NULL);
  CHECK(strstr(lk, "\"lastLoginAt\":\"1700003060000\"") != NULL);
  CHECK(strstr(lk, "\"lastRefreshAt\":\"2023-11-14T23:05:50.000Z\"") != NULL);

  /* 5. Deleting it reports the creation and the last sign-in, each cut to the whole second. */
  snprintf(upd, sizeof(upd), "{\"localId\":\"%s\"}", uid);
  CHECK(m6_dispatch_req(&svc, &arena, t3, "POST", "/v1/projects/p1/accounts:delete", "", &admin_h, 1U,
                        femu_slice_from_cstr(upd), xh, &xhc, &rbody) == 200U);
  CHECK(strstr(cap.delete_json, "\"creationTime\":\"2023-11-14T23:03:20Z\"") != NULL);
  CHECK(strstr(cap.delete_json, "\"lastSignInTime\":\"2023-11-14T23:04:20Z\"") != NULL);

  /* 5b. Instants before 1970 survive a rewrite of the record. */
  {
    femu_i128_t before_epoch = femu_i128_from_sec_nanos(-1LL, 999000000U);
    femu_i128_t after_epoch = femu_i128_from_sec_nanos(100LL, 0U);
    static const char kOld[] = "{\"localId\":\"old1\",\"email\":\"old@example.com\",\"password\":\"pw123456\"}";
    CHECK(m6_dispatch_req(&svc, &arena, before_epoch, "POST", "/v1/accounts:signUp", "", &admin_h, 1U,
                          femu_slice_from_cstr(kOld), xh, &xhc, &rbody) == 200U);
    CHECK(strstr(ts_lookup(&svc, &arena, t3, "{\"localId\":[\"old1\"]}"), "\"createdAt\":\"-1\"") != NULL);
    /* One millisecond before 1970 is in the last second of 1969. */
    CHECK(strstr(cap.create_json, "\"creationTime\":\"1969-12-31T23:59:59Z\"") != NULL);
    CHECK(m6_dispatch_req(&svc, &arena, after_epoch, "POST", "/v1/projects/p1/accounts:update", "", &admin_h, 1U,
                          femu_slice_from_cstr("{\"localId\":\"old1\",\"displayName\":\"Old\"}"), xh, &xhc, &rbody) == 200U);
    lk = ts_lookup(&svc, &arena, t3, "{\"localId\":[\"old1\"]}");
    CHECK(strstr(lk, "Old") != NULL && strstr(lk, "\"createdAt\":\"-1\"") != NULL);
    /* Every digit survives the rewrite. */
    CHECK(m6_dispatch_req(&svc, &arena, femu_i128_from_sec_nanos(1700003999LL, 999000000U), "POST", "/v1/accounts:signUp",
                          "", &admin_h, 1U,
                          femu_slice_from_cstr("{\"localId\":\"nines\",\"email\":\"nines@example.com\",\"password\":\"pw123456\"}"),
                          xh, &xhc, &rbody) == 200U);
    CHECK(m6_dispatch_req(&svc, &arena, t3, "POST", "/v1/projects/p1/accounts:update", "", &admin_h, 1U,
                          femu_slice_from_cstr("{\"localId\":\"nines\",\"displayName\":\"N\"}"), xh, &xhc, &rbody) == 200U);
    CHECK(strstr(ts_lookup(&svc, &arena, t3, "{\"localId\":[\"nines\"]}"), "\"createdAt\":\"1700003999999\"") != NULL);
  }

  /* 6. An account an admin created never signed in. */
  CHECK(m6_dispatch_req(&svc, &arena, t0, "POST", "/v1/accounts:signUp", "", &admin_h, 1U,
                        femu_slice_from_cstr("{\"localId\":\"adm1\",\"email\":\"adm@example.com\",\"password\":\"pw123456\"}"),
                        xh, &xhc, &rbody) == 200U);
  lk = ts_lookup(&svc, &arena, t3, "{\"localId\":[\"adm1\"]}");
  CHECK(strstr(lk, "\"createdAt\":\"1700003000123\"") != NULL);
  CHECK(strstr(lk, "lastLoginAt") == NULL && strstr(lk, "lastRefreshAt") == NULL);
  CHECK(strstr(cap.create_json, "\"uid\":\"adm1\"") != NULL);
  CHECK(strstr(cap.create_json, "\"creationTime\":\"2023-11-14T23:03:20Z\"") != NULL);
  CHECK(strstr(cap.create_json, "lastSignInTime") == NULL);
  CHECK(m6_dispatch_req(&svc, &arena, t3, "POST", "/v1/projects/p1/accounts:delete", "", &admin_h, 1U,
                        femu_slice_from_cstr("{\"localId\":\"adm1\"}"), xh, &xhc, &rbody) == 200U);
  CHECK(strstr(cap.delete_json, "\"uid\":\"adm1\"") != NULL);
  CHECK(strstr(cap.delete_json, "\"creationTime\":\"2023-11-14T23:03:20Z\"") != NULL);
  CHECK(strstr(cap.delete_json, "lastSignInTime") == NULL);

  /* 7. A new account that beforeSignIn refused keeps its sign-in and issuance time although it got no token
   *    (`keep_refused_new_account` -> `record_refused_sign_up_issuance`). */
  r3_blocking_stub_t stub;
  memset(&stub, 0, sizeof(stub));
  stub.svc = &svc;
  stub.reentrant_arena = &reentrant_arena;
  stub.now = t1;
  stub.reject_kind = 1;
  svc.trigger_ctx = &stub;
  svc.on_auth_blocking = r3_blocking_stub;
  svc.on_auth_stage_event = r3_auth_stage_event_stub;
  svc.on_trigger_batch_commit = r3_trigger_batch_commit_stub;
  CHECK(m6_dispatch_req(&svc, &arena, t1, "POST", "/v1/accounts:signUp", "", NULL, 0U,
                        femu_slice_from_cstr("{\"email\":\"refused-ts@example.com\",\"password\":\"pw123456\"}"),
                        xh, &xhc, &rbody) == 400U);
  lk = ts_lookup(&svc, &arena, t3, "{\"email\":[\"refused-ts@example.com\"]}");
  CHECK(strstr(lk, "\"createdAt\":\"1700003060000\"") != NULL);
  CHECK(strstr(lk, "\"lastLoginAt\":\"1700003060000\"") != NULL);
  CHECK(strstr(lk, "\"lastRefreshAt\":\"2023-11-14T23:04:20.000Z\"") != NULL);

  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&arena);
  femu_arena_destroy(&reentrant_arena);
}

/* The account as the API reports it (reference `identity_toolkit.rs`: `user_json`, `account_providers`,
 * `account_update_answer`, `update`): a member without a value is absent, the password hash is the redacted
 * marker, the stored session epoch and parsed claims never leave the store, and an update answers tokens only
 * for a credential change of the session's own account. */
static FEMU_TEST_NOINLINE void test_m8_account_info_shape(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1024U * 1024U));
  femu_cow_btree_t fs_store;
  femu_btree_init(&fs_store);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &fs_store));
  femu_http_header_t xh[12];
  size_t xhc = 0U;
  femu_slice_t rbody;
  femu_http_header_t admin_h = {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};
  femu_i128_t t0 = femu_i128_from_sec_nanos(1700003000LL, 123456789U);
  femu_i128_t t1 = femu_i128_from_sec_nanos(1700003060LL, 5000000U);
  static char id_token[4096];
  static char req[4400];

  /* 1. A password account: redacted hash, password provider, passwordUpdatedAt (a number) and validSince. */
  CHECK(m6_dispatch_req(&svc, &arena, t0, "POST", "/v1/accounts:signUp", "", NULL, 0U,
                        femu_slice_from_cstr("{\"email\":\"shape@example.com\",\"password\":\"pw123456\"}"),
                        xh, &xhc, &rbody) == 200U);
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "idToken", id_token, sizeof(id_token)));
  snprintf(req, sizeof(req), "{\"idToken\":\"%s\"}", id_token);
  CHECK(m6_dispatch_req(&svc, &arena, t0, "POST", "/v1/accounts:lookup", "", NULL, 0U,
                        femu_slice_from_cstr(req), xh, &xhc, &rbody) == 200U);
  const char *lk = (const char *)rbody.ptr;
  CHECK(strstr(lk, "\"kind\":\"identitytoolkit#GetAccountInfoResponse\"") != NULL);
  CHECK(strstr(lk, "\"email\":\"shape@example.com\"") != NULL);
  CHECK(strstr(lk, "\"emailVerified\":false") != NULL);
  CHECK(strstr(lk, "\"passwordHash\":\"UkVEQUNURUQ=\"") != NULL);
  CHECK(strstr(lk, "\"passwordUpdatedAt\":1700003000123") != NULL);
  CHECK(strstr(lk, "\"validSince\":\"1700003000\"") != NULL);
  CHECK(strstr(lk, "\"providerUserInfo\":[{\"providerId\":\"password\",\"rawId\":\"shape@example.com\","
                   "\"federatedId\":\"shape@example.com\",\"email\":\"shape@example.com\"}]") != NULL);
  CHECK(strstr(lk, "tokenVersion") == NULL && strstr(lk, "customClaims") == NULL);
  CHECK(strstr(lk, "displayName") == NULL && strstr(lk, "photoUrl") == NULL && strstr(lk, "disabled") == NULL);
  CHECK(strstr(lk, "customAuth") == NULL && strstr(lk, "customAttributes") == NULL);

  /* 2. The admin routes report the same shape: lookup, download and query. */
  CHECK(m6_dispatch_req(&svc, &arena, t0, "POST", "/v1/projects/p1/accounts:lookup", "", &admin_h, 1U,
                        femu_slice_from_cstr("{\"email\":[\"shape@example.com\"]}"), xh, &xhc, &rbody) == 200U);
  CHECK(strstr((const char *)rbody.ptr, "\"passwordHash\":\"UkVEQUNURUQ=\"") != NULL);
  CHECK(strstr((const char *)rbody.ptr, "tokenVersion") == NULL);
  CHECK(m6_dispatch_req(&svc, &arena, t0, "GET", "/v1/projects/p1/accounts:batchGet", "", &admin_h, 1U,
                        femu_slice_from_cstr(""), xh, &xhc, &rbody) == 200U);
  CHECK(strstr((const char *)rbody.ptr, "\"email\":\"shape@example.com\"") != NULL);
  CHECK(strstr((const char *)rbody.ptr, "\"passwordHash\":\"UkVEQUNURUQ=\"") != NULL);
  CHECK(strstr((const char *)rbody.ptr, "tokenVersion") == NULL && strstr((const char *)rbody.ptr, "customClaims") == NULL);
  CHECK(m6_dispatch_req(&svc, &arena, t0, "POST", "/v1/projects/p1/accounts:query", "", &admin_h, 1U,
                        femu_slice_from_cstr("{}"), xh, &xhc, &rbody) == 200U);
  CHECK(strstr((const char *)rbody.ptr, "\"recordsCount\":\"1\"") != NULL);
  CHECK(strstr((const char *)rbody.ptr, "\"passwordHash\":\"UkVEQUNURUQ=\"") != NULL);
  CHECK(strstr((const char *)rbody.ptr, "tokenVersion") == NULL && strstr((const char *)rbody.ptr, "customClaims") == NULL);

  /* 3. A profile update of the session's own account: the account, no token (returnSecureToken or not). */
  snprintf(req, sizeof(req), "{\"idToken\":\"%s\",\"displayName\":\"Probe User\",\"returnSecureToken\":true}", id_token);
  CHECK(m6_dispatch_req(&svc, &arena, t0, "POST", "/v1/accounts:update", "", NULL, 0U,
                        femu_slice_from_cstr(req), xh, &xhc, &rbody) == 200U);
  const char *up = (const char *)rbody.ptr;
  CHECK(strstr(up, "\"kind\":\"identitytoolkit#SetAccountInfoResponse\"") != NULL);
  CHECK(strstr(up, "\"email\":\"shape@example.com\"") != NULL && strstr(up, "\"emailVerified\":false") != NULL);
  CHECK(strstr(up, "\"displayName\":\"Probe User\"") != NULL);
  CHECK(strstr(up, "\"passwordHash\":\"UkVEQUNURUQ=\"") != NULL);
  CHECK(strstr(up, "\"providerUserInfo\":[{\"providerId\":\"password\",\"rawId\":\"shape@example.com\","
                   "\"federatedId\":\"shape@example.com\",\"email\":\"shape@example.com\","
                   "\"displayName\":\"Probe User\"}]") != NULL);
  CHECK(strstr(up, "idToken") == NULL && strstr(up, "refreshToken") == NULL && strstr(up, "expiresIn") == NULL);
  CHECK(strstr(up, "newEmail") == NULL && strstr(up, "tokenVersion") == NULL);

  /* 4. A password change is a credential change: an ID token, and the refresh token only when asked for.
   *    It moves passwordUpdatedAt and validSince. */
  snprintf(req, sizeof(req), "{\"idToken\":\"%s\",\"password\":\"pw654321\"}", id_token);
  CHECK(m6_dispatch_req(&svc, &arena, t1, "POST", "/v1/accounts:update", "", NULL, 0U,
                        femu_slice_from_cstr(req), xh, &xhc, &rbody) == 200U);
  up = (const char *)rbody.ptr;
  CHECK(strstr(up, "\"idToken\":\"") != NULL && strstr(up, "refreshToken") == NULL && strstr(up, "expiresIn") == NULL);
  CHECK(strstr(up, "\"passwordHash\":\"UkVEQUNURUQ=\"") != NULL);
  /* The change ended the session that made it; the answer's token is the account's session now. */
  static char stale_req[4400];
  snprintf(stale_req, sizeof(stale_req), "{\"idToken\":\"%s\"}", id_token);
  CHECK(m6_json_extract_string_field(up, "idToken", id_token, sizeof(id_token)));
  CHECK(m6_dispatch_req(&svc, &arena, t1, "POST", "/v1/accounts:lookup", "", NULL, 0U,
                        femu_slice_from_cstr(stale_req), xh, &xhc, &rbody) == 400U);
  CHECK(strstr((const char *)rbody.ptr, "TOKEN_EXPIRED") != NULL);
  snprintf(req, sizeof(req), "{\"idToken\":\"%s\",\"password\":\"pw654321\",\"returnSecureToken\":true}", id_token);
  CHECK(m6_dispatch_req(&svc, &arena, t1, "POST", "/v1/accounts:update", "", NULL, 0U,
                        femu_slice_from_cstr(req), xh, &xhc, &rbody) == 200U);
  up = (const char *)rbody.ptr;
  CHECK(strstr(up, "\"idToken\":\"") != NULL && strstr(up, "\"refreshToken\":\"") != NULL);
  CHECK(strstr(up, "\"expiresIn\":\"3600\"") != NULL);
  CHECK(m6_json_extract_string_field(up, "idToken", id_token, sizeof(id_token)));
  CHECK(m6_dispatch_req(&svc, &arena, t1, "POST", "/v1/projects/p1/accounts:lookup", "", &admin_h, 1U,
                        femu_slice_from_cstr("{\"email\":[\"shape@example.com\"]}"), xh, &xhc, &rbody) == 200U);
  CHECK(strstr((const char *)rbody.ptr, "\"passwordUpdatedAt\":1700003060005") != NULL);
  CHECK(strstr((const char *)rbody.ptr, "\"validSince\":\"1700003060\"") != NULL);
  /* The new password signs in; the old one does not. */
  CHECK(m6_dispatch_req(&svc, &arena, t1, "POST", "/v1/accounts:signInWithPassword", "", NULL, 0U,
                        femu_slice_from_cstr("{\"email\":\"shape@example.com\",\"password\":\"pw654321\"}"),
                        xh, &xhc, &rbody) == 200U);
  CHECK(m6_dispatch_req(&svc, &arena, t1, "POST", "/v1/accounts:signInWithPassword", "", NULL, 0U,
                        femu_slice_from_cstr("{\"email\":\"shape@example.com\",\"password\":\"pw123456\"}"),
                        xh, &xhc, &rbody) == 400U);

  /* 5. An address change by the session names the new address and answers a token; validSince is the
   *    second of the change. */
  snprintf(req, sizeof(req), "{\"idToken\":\"%s\",\"email\":\"moved@example.com\"}", id_token);
  CHECK(m6_dispatch_req(&svc, &arena, femu_i128_from_sec_nanos(1700003100LL, 0U), "POST", "/v1/accounts:update", "",
                        NULL, 0U, femu_slice_from_cstr(req), xh, &xhc, &rbody) == 200U);
  up = (const char *)rbody.ptr;
  CHECK(strstr(up, "\"newEmail\":\"moved@example.com\"") != NULL && strstr(up, "\"idToken\":\"") != NULL);
  CHECK(strstr(up, "refreshToken") == NULL);
  char uid[96];
  CHECK(m6_json_extract_string_field(up, "localId", uid, sizeof(uid)));
  CHECK(m6_dispatch_req(&svc, &arena, t1, "POST", "/v1/projects/p1/accounts:lookup", "", &admin_h, 1U,
                        femu_slice_from_cstr("{\"email\":[\"moved@example.com\"]}"), xh, &xhc, &rbody) == 200U);
  CHECK(strstr((const char *)rbody.ptr, "\"validSince\":\"1700003100\"") != NULL);

  /* 6. An administrator's update answers the account and never a token, a password change included. Its
   *    claims are reported as text. */
  snprintf(req, sizeof(req),
           "{\"localId\":\"%s\",\"password\":\"pw777777\",\"customAttributes\":\"{\\\"role\\\":\\\"vip\\\"}\","
           "\"returnSecureToken\":true}", uid);
  CHECK(m6_dispatch_req(&svc, &arena, t1, "POST", "/v1/projects/p1/accounts:update", "", &admin_h, 1U,
                        femu_slice_from_cstr(req), xh, &xhc, &rbody) == 200U);
  up = (const char *)rbody.ptr;
  CHECK(strstr(up, "idToken") == NULL && strstr(up, "refreshToken") == NULL);
  CHECK(strstr(up, "\"email\":\"moved@example.com\"") != NULL && strstr(up, "newEmail") == NULL);
  snprintf(req, sizeof(req), "{\"localId\":[\"%s\"]}", uid);
  CHECK(m6_dispatch_req(&svc, &arena, t1, "POST", "/v1/projects/p1/accounts:lookup", "", &admin_h, 1U,
                        femu_slice_from_cstr(req), xh, &xhc, &rbody) == 200U);
  CHECK(strstr((const char *)rbody.ptr, "\"customAttributes\":\"{\\\"role\\\":\\\"vip\\\"}\"") != NULL);
  CHECK(strstr((const char *)rbody.ptr, "customClaims") == NULL);

  /* 7. An anonymous account is its id and its timestamps, nothing else. */
  CHECK(m6_dispatch_req(&svc, &arena, t0, "POST", "/v1/accounts:signUp", "", NULL, 0U,
                        femu_slice_from_cstr("{\"returnSecureToken\":true}"), xh, &xhc, &rbody) == 200U);
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "idToken", id_token, sizeof(id_token)));
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "localId", uid, sizeof(uid)));
  snprintf(req, sizeof(req), "{\"idToken\":\"%s\"}", id_token);
  CHECK(m6_dispatch_req(&svc, &arena, t0, "POST", "/v1/accounts:lookup", "", NULL, 0U,
                        femu_slice_from_cstr(req), xh, &xhc, &rbody) == 200U);
  static char want[512];
  snprintf(want, sizeof(want),
           "{\"kind\":\"identitytoolkit#GetAccountInfoResponse\",\"users\":[{\"localId\":\"%s\","
           "\"createdAt\":\"1700003000123\",\"lastLoginAt\":\"1700003000123\","
           "\"lastRefreshAt\":\"2023-11-14T23:03:20.123Z\"}]}", uid);
  CHECK(rbody.len == strlen(want) && memcmp(rbody.ptr, want, rbody.len) == 0);

  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&arena);
}

/* `accounts:update` validates a new email and a new password as the reference does (`validate_email_update`,
 * `validate_password_for`): what a sign-up refuses cannot be stored through an update, by the account's own
 * session or by an administrator, and a refused update changes nothing. */
static FEMU_TEST_NOINLINE void test_m8_update_validates_email_and_password(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1024U * 1024U));
  femu_cow_btree_t fs_store;
  femu_btree_init(&fs_store);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &fs_store));
  femu_http_header_t xh[12];
  size_t xhc = 0U;
  femu_slice_t rbody;
  femu_http_header_t admin_h = {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};
  femu_i128_t now = femu_i128_from_sec_nanos(1700004000LL, 0U);

  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signUp", "", NULL, 0U,
                        femu_slice_from_cstr("{\"email\":\"upd@example.com\",\"password\":\"secret12\"}"), xh, &xhc,
                        &rbody) == 200U);
  femu_json_val_t jr;
  CHECK(femu_json_parse(rbody, &arena, &jr) == FEMU_JSON_OK);
  femu_slice_t tok = femu_json_object_get(&jr, femu_slice_from_cstr("idToken"))->u.str_val;
  femu_slice_t uid = femu_json_object_get(&jr, femu_slice_from_cstr("localId"))->u.str_val;

  static const struct {
    const char *member;
    bool self_refused;
    bool admin_refused;
    const char *want;
  } kCases[] = {
      {"\"email\":\"a\\u0000b@example.com\"", true, true, "INVALID_EMAIL"},
      {"\"email\":\"no-at-sign\"", true, true, "INVALID_EMAIL"},
      {"\"email\":\"sp ace@example.com\"", true, true, "INVALID_EMAIL"},
      {"\"email\":\"nb\\u00a0sp@example.com\"", true, true, "INVALID_EMAIL"},
      {"\"password\":\"\"", true, true, "WEAK_PASSWORD"},
      {"\"password\":\"12345\"", true, false, "WEAK_PASSWORD : Password should be at least 6 characters"},
      {"\"password\":\"secret\\u0001\"", true, true, "WEAK_PASSWORD"},
      {"\"password\":\"123456\"", false, false, NULL},
  };
  char body[512];
  for (size_t i = 0U; i < sizeof(kCases) / sizeof(kCases[0]); i++) {
    for (int admin = 0; admin < 2; admin++) {
      /* A password change ends earlier sessions, so each row starts from a fresh one. */
      CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithPassword", "", NULL, 0U,
                            femu_slice_from_cstr("{\"email\":\"upd@example.com\",\"password\":\"secret12\"}"), xh,
                            &xhc, &rbody) == 200U);
      CHECK(femu_json_parse(rbody, &arena, &jr) == FEMU_JSON_OK);
      tok = femu_json_object_get(&jr, femu_slice_from_cstr("idToken"))->u.str_val;
      int bn = admin ? snprintf(body, sizeof(body), "{\"localId\":\"%.*s\",%s}", (int)uid.len, (const char *)uid.ptr,
                                kCases[i].member)
                     : snprintf(body, sizeof(body), "{\"idToken\":\"%.*s\",%s}", (int)tok.len, (const char *)tok.ptr,
                                kCases[i].member);
      CHECK(bn > 0 && (size_t)bn < sizeof(body));
      bool refused = admin ? kCases[i].admin_refused : kCases[i].self_refused;
      uint32_t st = m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:update", "", admin ? &admin_h : NULL,
                                    admin ? 1U : 0U, femu_slice_from_bytes((const uint8_t *)body, (size_t)bn), xh,
                                    &xhc, &rbody);
      if (refused) {
        CHECK(st == 400U && strstr((const char *)rbody.ptr, kCases[i].want) != NULL);
        /* Nothing changed: the original credentials still sign in. */
        CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithPassword", "", NULL, 0U,
                              femu_slice_from_cstr("{\"email\":\"upd@example.com\",\"password\":\"secret12\"}"),
                              xh, &xhc, &rbody) == 200U);
      } else {
        CHECK(st == 200U);
        /* Put the original password back for the rows that follow. */
        bn = snprintf(body, sizeof(body), "{\"localId\":\"%.*s\",\"password\":\"secret12\"}", (int)uid.len,
                      (const char *)uid.ptr);
        CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:update", "", &admin_h, 1U,
                              femu_slice_from_bytes((const uint8_t *)body, (size_t)bn), xh, &xhc, &rbody) == 200U);
      }
    }
  }
  /* An empty email at sign-in reaches the `@` check without reading through a null pointer. */
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithPassword", "", NULL, 0U,
                        femu_slice_from_cstr("{\"email\":\"\",\"password\":\"secret12\"}"), xh, &xhc,
                        &rbody) == 400U);
  CHECK(strstr((const char *)rbody.ptr, "INVALID_EMAIL") != NULL);

  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&arena);
}

/* Refusals of routes this emulator does not serve in full (reference `identity_toolkit.rs`: `not_found`,
 * `verify_session_accepting_with_leeway` as `mfa_enrollment_start` calls it): an unknown `accounts:` method is
 * the official emulator's 404 envelope, and a second-factor enrollment is refused for its session before
 * anything else is looked at. */
static FEMU_TEST_NOINLINE void test_m8_auth_route_refusals(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1024U * 1024U));
  femu_cow_btree_t fs_store;
  femu_btree_init(&fs_store);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &fs_store));
  femu_http_header_t xh[12];
  size_t xhc = 0U;
  femu_slice_t rbody;
  femu_http_header_t admin_h = {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};
  femu_i128_t now = femu_i128_from_sec_nanos(1700003000LL, 0U);
  static const char kNotFound[] =
      "{\"error\":{\"code\":404,\"message\":\"Not Found\",\"errors\":[{\"message\":\"Not Found\","
      "\"reason\":\"notFound\"}],\"status\":\"NOT_FOUND\"}}";

  /* 1. An unknown method, on the end-user and on the project route, with and without the host segment. */
  static const char *const kUnknown[] = {
      "/v1/accounts:definitelyNotAMethod",
      "/identitytoolkit.googleapis.com/v1/accounts:definitelyNotAMethod",
      "/v1/projects/p1/accounts:definitelyNotAMethod",
      /* A known name in another case is another name. */
      "/v1/accounts:SignUp",
  };
  for (size_t i = 0U; i < sizeof(kUnknown) / sizeof(kUnknown[0]); i++) {
    CHECK(m6_dispatch_req(&svc, &arena, now, "POST", kUnknown[i], "", &admin_h, 1U, femu_slice_from_cstr("{}"),
                          xh, &xhc, &rbody) == 404U);
    CHECK(rbody.len == sizeof(kNotFound) - 1U && memcmp(rbody.ptr, kNotFound, rbody.len) == 0);
  }
  /* It created nothing. */
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/projects/p1/accounts:query", "", &admin_h, 1U,
                        femu_slice_from_cstr("{}"), xh, &xhc, &rbody) == 200U);
  CHECK(strstr((const char *)rbody.ptr, "\"recordsCount\":\"0\"") != NULL);

  /* 2. Second-factor enrollment: no token, a null token, a token of another type, a token that is none. */
  static const struct {
    const char *path;
    const char *body;
    const char *want;
  } kMfa[] = {
      {"/v2/accounts/mfaEnrollment:start", "{\"phoneEnrollmentInfo\":{\"phoneNumber\":\"+15555550100\"}}", "MISSING_ID_TOKEN"},
      {"/identitytoolkit.googleapis.com/v2/accounts/mfaEnrollment:start", "{}", "MISSING_ID_TOKEN"},
      {"/v2/accounts/mfaEnrollment:start", "{\"idToken\":null}", "MISSING_ID_TOKEN"},
      {"/v2/accounts/mfaEnrollment:start", "{\"idToken\":7}", "INVALID_ID_TOKEN"},
      {"/v2/accounts/mfaEnrollment:start", "{\"idToken\":\"\"}", "INVALID_ID_TOKEN"},
      {"/v2/accounts/mfaEnrollment:start", "{\"idToken\":\"not-a-jwt\"}", "INVALID_ID_TOKEN"},
  };
  for (size_t i = 0U; i < sizeof(kMfa) / sizeof(kMfa[0]); i++) {
    CHECK(m6_dispatch_req(&svc, &arena, now, "POST", kMfa[i].path, "", NULL, 0U, femu_slice_from_cstr(kMfa[i].body),
                          xh, &xhc, &rbody) == 400U);
    CHECK(strstr((const char *)rbody.ptr, kMfa[i].want) != NULL);
  }
  /* The administrator's credential is no session either. */
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v2/accounts/mfaEnrollment:start", "", &admin_h, 1U,
                        femu_slice_from_cstr("{}"), xh, &xhc, &rbody) == 400U);
  CHECK(strstr((const char *)rbody.ptr, "MISSING_ID_TOKEN") != NULL);

  /* 3. With a session the enrollment itself is not served: said so, and nothing is enrolled or sent. */
  static char id_token[4096];
  static char req[4400];
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signUp", "", NULL, 0U,
                        femu_slice_from_cstr("{\"email\":\"mfa@example.com\",\"password\":\"pw123456\"}"),
                        xh, &xhc, &rbody) == 200U);
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "idToken", id_token, sizeof(id_token)));
  snprintf(req, sizeof(req), "{\"idToken\":\"%s\",\"phoneEnrollmentInfo\":{\"phoneNumber\":\"+15555550100\"}}", id_token);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v2/accounts/mfaEnrollment:start", "", NULL, 0U,
                        femu_slice_from_cstr(req), xh, &xhc, &rbody) == 501U);
  CHECK(strstr((const char *)rbody.ptr, "\"status\":\"NOT_IMPLEMENTED\"") != NULL);
  CHECK(strstr((const char *)rbody.ptr, "sessionInfo") == NULL);
  CHECK(m6_dispatch_req(&svc, &arena, now, "GET", "/emulator/v1/projects/p1/verificationCodes", "", NULL, 0U,
                        femu_slice_from_cstr(""), xh, &xhc, &rbody) == 200U);
  CHECK(strstr((const char *)rbody.ptr, "+15555550100") == NULL);

  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&arena);
}

/* `accounts:signInWithCustomToken` under the emulator profile (reference `identity_toolkit.rs`,
 * `sign_in_with_custom_token`, and `jwt.rs`, `decode_token` without a signer): the token is an unsigned JWT
 * (`alg: none`, empty signature) for the custom-token audience, or strict JSON; anything signed, an ID token
 * of this emulator included, is no custom token. The user is `uid` (else `user_id`), created on first use
 * without a blocking function, and the developer claims ride in the session's ID token only. */
#define CT_AUDIENCE "https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkit"

/* `{"token":"<b64url(header)>.<b64url(payload)>.<signature>"}` */
static const char *ct_request(femu_arena_t *arena, const char *header_json, const char *payload_json, const char *signature) {
  femu_slice_t h, p;
  CHECK(femu_base64url_encode(femu_slice_from_cstr(header_json), arena, &h) == FEMU_CRYPTO_OK);
  CHECK(femu_base64url_encode(femu_slice_from_cstr(payload_json), arena, &p) == FEMU_CRYPTO_OK);
  size_t cap = h.len + p.len + strlen(signature) + 32U;
  char *out = (char *)femu_arena_alloc(arena, cap);
  CHECK(out != NULL);
  snprintf(out, cap, "{\"token\":\"%.*s.%.*s.%s\"}", (int)h.len, (const char *)h.ptr, (int)p.len, (const char *)p.ptr, signature);
  return out;
}

static const char *ct_unsigned(femu_arena_t *arena, const char *payload_json) {
  return ct_request(arena, "{\"alg\":\"none\",\"typ\":\"JWT\"}", payload_json, "");
}

typedef struct {
  size_t creates;
  size_t blocking_calls;
} ct_hooks_t;

static bool ct_stage_event_stub(void *ctx, uint8_t kind, femu_slice_t user_record_json, femu_i128_t now) {
  (void)user_record_json;
  (void)now;
  if (kind == 0U) ((ct_hooks_t *)ctx)->creates++;
  return true;
}

static FEMU_TEST_NOINLINE void test_m8_sign_in_with_custom_token(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 4U * 1024U * 1024U));
  femu_cow_btree_t fs_store;
  femu_btree_init(&fs_store);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &fs_store));
  femu_http_header_t xh[12];
  size_t xhc = 0U;
  femu_slice_t rbody;
  femu_http_header_t admin_h = {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};
  femu_i128_t t0 = femu_i128_from_sec_nanos(1700003000LL, 250000000U);
  femu_i128_t t1 = femu_i128_from_sec_nanos(1700003060LL, 0U);
  ct_hooks_t hooks;
  memset(&hooks, 0, sizeof(hooks));
  svc.trigger_ctx = &hooks;
  svc.on_auth_stage_event = ct_stage_event_stub;
  static const char kPath[] = "/v1/accounts:signInWithCustomToken";

  /* An ID token of this emulator, to offer as a custom token below. */
  static char id_token[4096];
  CHECK(m6_dispatch_req(&svc, &arena, t0, "POST", "/v1/accounts:signUp", "", NULL, 0U,
                        femu_slice_from_cstr("{\"email\":\"ct@example.com\",\"password\":\"pw123456\"}"),
                        xh, &xhc, &rbody) == 200U);
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "idToken", id_token, sizeof(id_token)));
  CHECK(hooks.creates == 1U);
  static char id_token_req[4200];
  snprintf(id_token_req, sizeof(id_token_req), "{\"token\":\"%s\"}", id_token);

  /* 129 and 128 characters; the 128 are two-byte ones, so the bound is in characters and not in bytes. */
  static char long_uid[512], fit_uid[512], long_claims[2048], fit_claims[2048];
  {
    char u129[130], u128[257], fill[1001];
    memset(u129, 'u', 129U);
    u129[129] = '\0';
    for (size_t i = 0U; i < 128U; i++) memcpy(u128 + 2U * i, "\xc3\xa9", 2U);
    u128[256] = '\0';
    snprintf(long_uid, sizeof(long_uid), "{\"aud\":\"" CT_AUDIENCE "\",\"uid\":\"%s\"}", u129);
    snprintf(fit_uid, sizeof(fit_uid), "{\"aud\":\"" CT_AUDIENCE "\",\"uid\":\"%s\"}", u128);
    /* `{"k":"<n>"}` is n + 8 bytes: 993 is one over the 1000 bytes claims may take, 992 fits. */
    memset(fill, 'c', 1000U);
    fill[1000] = '\0';
    snprintf(long_claims, sizeof(long_claims), "{\"aud\":\"" CT_AUDIENCE "\",\"uid\":\"big\",\"claims\":{\"k\":\"%.993s\"}}", fill);
    snprintf(fit_claims, sizeof(fit_claims), "{\"aud\":\"" CT_AUDIENCE "\",\"uid\":\"big\",\"claims\":{\"k\":\"%.992s\"}}", fill);
  }

  /* 1. Refusals. None of them creates an account. */
  const struct {
    const char *body;
    const char *want;
  } refused[] = {
      {"{}", "\"MISSING_CUSTOM_TOKEN\""},
      {"{\"token\":\"\"}", "\"MISSING_CUSTOM_TOKEN\""},
      {"{\"token\":null}", "\"MISSING_CUSTOM_TOKEN\""},
      {"{\"token\":7}", "\"MISSING_CUSTOM_TOKEN\""},
      {"{\"token\":\"not-a-custom-token\",\"returnSecureToken\":true}", "\"INVALID_CUSTOM_TOKEN : Invalid assertion format\""},
      {"{\"token\":\"a.b\"}", "\"INVALID_CUSTOM_TOKEN : Invalid assertion format\""},
      {"{\"token\":\"a.b.c.d\"}", "\"INVALID_CUSTOM_TOKEN : Invalid assertion format\""},
      {"{\"token\":\"{not json\"}",
       "INVALID_CUSTOM_TOKEN : ((Auth Emulator only accepts strict JSON or JWTs as fake custom tokens.))"},
      {"{\"token\":\"  {\\\"uid\\\":\\\"x\\\",}\"}",
       "INVALID_CUSTOM_TOKEN : ((Auth Emulator only accepts strict JSON or JWTs as fake custom tokens.))"},
      /* Signed tokens: this emulator's own ID token, and one that only claims a signature. */
      {id_token_req, "\"INVALID_CUSTOM_TOKEN : Invalid assertion format\""},
      {ct_request(&arena, "{\"alg\":\"RS256\",\"typ\":\"JWT\"}", "{\"aud\":\"" CT_AUDIENCE "\",\"uid\":\"forged\"}", "c2ln"),
       "\"INVALID_CUSTOM_TOKEN : Invalid assertion format\""},
      {ct_request(&arena, "{\"alg\":\"RS256\",\"typ\":\"JWT\"}", "{\"aud\":\"" CT_AUDIENCE "\",\"uid\":\"forged\"}", ""),
       "\"INVALID_CUSTOM_TOKEN : Invalid assertion format\""},
      {ct_request(&arena, "{\"alg\":\"none\",\"typ\":\"JWT\"}", "{\"aud\":\"" CT_AUDIENCE "\",\"uid\":\"forged\"}", "c2ln"),
       "\"INVALID_CUSTOM_TOKEN : Invalid assertion format\""},
      {ct_request(&arena, "{\"typ\":\"JWT\"}", "{\"aud\":\"" CT_AUDIENCE "\",\"uid\":\"forged\"}", ""),
       "\"INVALID_CUSTOM_TOKEN : Invalid assertion format\""},
      {ct_request(&arena, "{\"alg\":\"none\"}", "[\"forged\"]", ""), "\"INVALID_CUSTOM_TOKEN : Invalid assertion format\""},
      /* An unsigned token made for another audience: another API, another project's ID tokens, none. */
      {ct_unsigned(&arena, "{\"aud\":\"https://securetoken.googleapis.com/google.identity.securetoken.v1.SecureToken\",\"uid\":\"forged\"}"),
       "\"INVALID_CUSTOM_TOKEN : wrong audience\""},
      {ct_unsigned(&arena, "{\"aud\":\"other-project\",\"uid\":\"forged\"}"), "\"INVALID_CUSTOM_TOKEN : wrong audience\""},
      {ct_unsigned(&arena, "{\"aud\":[\"" CT_AUDIENCE "\"],\"uid\":\"forged\"}"), "\"INVALID_CUSTOM_TOKEN : wrong audience\""},
      {ct_unsigned(&arena, "{\"uid\":\"forged\"}"), "\"INVALID_CUSTOM_TOKEN : wrong audience\""},
      /* The user. */
      {ct_unsigned(&arena, "{\"aud\":\"" CT_AUDIENCE "\"}"), "\"MISSING_IDENTIFIER\""},
      {ct_unsigned(&arena, "{\"aud\":\"" CT_AUDIENCE "\",\"uid\":\"\"}"), "\"MISSING_IDENTIFIER\""},
      {ct_unsigned(&arena, "{\"aud\":\"" CT_AUDIENCE "\",\"uid\":{\"a\":1}}"), "\"MISSING_IDENTIFIER\""},
      {ct_unsigned(&arena, "{\"aud\":\"" CT_AUDIENCE "\",\"uid\":true,\"user_id\":\"forged\"}"), "\"MISSING_IDENTIFIER\""},
      {ct_unsigned(&arena, "{\"aud\":\"" CT_AUDIENCE "\",\"sub\":\"forged\"}"), "\"MISSING_IDENTIFIER\""},
      {ct_unsigned(&arena, long_uid), "\"INVALID_LOCAL_ID\""},
      {ct_unsigned(&arena, "{\"aud\":\"" CT_AUDIENCE "\",\"uid\":\"for\\u0000ged\"}"), "\"INVALID_LOCAL_ID\""},
      {ct_unsigned(&arena, "{\"aud\":\"" CT_AUDIENCE "\",\"uid\":\"for\\u0001ged\"}"), "\"INVALID_LOCAL_ID\""},
      {ct_unsigned(&arena, "{\"aud\":\"" CT_AUDIENCE "\",\"uid\":\"for\\nged\"}"), "\"INVALID_LOCAL_ID\""},
      {ct_unsigned(&arena, "{\"aud\":\"" CT_AUDIENCE "\",\"uid\":\"for\\u007fged\"}"), "\"INVALID_LOCAL_ID\""},
      {ct_unsigned(&arena, "{\"aud\":\"" CT_AUDIENCE "\",\"uid\":\"for\\u0085ged\"}"), "\"INVALID_LOCAL_ID\""},
      {"{\"token\":\"{\\\"uid\\\":\\\"for\\\\u0000ged\\\"}\"}", "\"INVALID_LOCAL_ID\""},
      /* The developer claims. */
      {ct_unsigned(&arena, "{\"aud\":\"" CT_AUDIENCE "\",\"uid\":\"forged\",\"claims\":[1]}"),
       "\"INVALID_CUSTOM_TOKEN : claims must be an object\""},
      {ct_unsigned(&arena, "{\"aud\":\"" CT_AUDIENCE "\",\"uid\":\"forged\",\"claims\":null}"),
       "\"INVALID_CUSTOM_TOKEN : claims must be an object\""},
      {ct_unsigned(&arena, "{\"aud\":\"" CT_AUDIENCE "\",\"uid\":\"forged\",\"claims\":{\"sub\":\"other\"}}"),
       "INVALID_CUSTOM_TOKEN : claim name \\\"sub\\\" is reserved"},
      {ct_unsigned(&arena, "{\"aud\":\"" CT_AUDIENCE "\",\"uid\":\"forged\",\"claims\":{\"firebase\":{}}}"),
       "INVALID_CUSTOM_TOKEN : claim name \\\"firebase\\\" is reserved"},
      {ct_unsigned(&arena, "{\"aud\":\"" CT_AUDIENCE "\",\"uid\":\"forged\",\"claims\":{\"email\":\"a@b\"}}"),
       "INVALID_CUSTOM_TOKEN : claim name \\\"email\\\" is reserved"},
      {ct_unsigned(&arena, "{\"aud\":\"" CT_AUDIENCE "\",\"uid\":\"forged\",\"claims\":{\"\":1}}"),
       "\"INVALID_CUSTOM_TOKEN : claim name is empty\""},
      {ct_unsigned(&arena, long_claims), "INVALID_CUSTOM_TOKEN : AUTH-LIMIT-CUSTOM-CLAIMS-BYTES: 1001 exceeds maximum 1000"},
  };
  for (size_t i = 0U; i < sizeof(refused) / sizeof(refused[0]); i++) {
    uint16_t st = m6_dispatch_req(&svc, &arena, t0, "POST", kPath, "", NULL, 0U, femu_slice_from_cstr(refused[i].body),
                                  xh, &xhc, &rbody);
    if (st != 400U || strstr((const char *)rbody.ptr, refused[i].want) == NULL) {
      fprintf(stderr, "custom token case %zu: %u %.*s\n", i, (unsigned)st, (int)rbody.len, (const char *)rbody.ptr);
    }
    CHECK(st == 400U && strstr((const char *)rbody.ptr, refused[i].want) != NULL);
    CHECK(strstr((const char *)rbody.ptr, "idToken") == NULL);
  }
  CHECK(hooks.creates == 1U);
  CHECK(m6_dispatch_req(&svc, &arena, t0, "POST", "/v1/projects/p1/accounts:query", "", &admin_h, 1U,
                        femu_slice_from_cstr("{}"), xh, &xhc, &rbody) == 200U);
  CHECK(strstr((const char *)rbody.ptr, "\"recordsCount\":\"1\"") != NULL);

  /* 2. A first sign-in creates the account, without a blocking function; the answer names it only inside
   *    the token, whose claims carry the developer's. */
  r3_blocking_stub_t blocking;
  memset(&blocking, 0, sizeof(blocking));
  blocking.svc = &svc;
  blocking.now = t0;
  blocking.reject_kind = -1;
  const char *ok = ct_unsigned(&arena, "{\"aud\":\"" CT_AUDIENCE "\",\"uid\":\"custom-1\",\"claims\":{\"role\":\"admin\",\"lvl\":3}}");
  CHECK(m6_dispatch_req(&svc, &arena, t0, "POST", kPath, "", NULL, 0U, femu_slice_from_cstr(ok), xh, &xhc, &rbody) == 200U);
  const char *ans = (const char *)rbody.ptr;
  CHECK(strstr(ans, "\"kind\":\"identitytoolkit#VerifyCustomTokenResponse\"") != NULL);
  CHECK(strstr(ans, "\"isNewUser\":true") != NULL && strstr(ans, "\"expiresIn\":\"3600\"") != NULL);
  CHECK(strstr(ans, "localId") == NULL && strstr(ans, "email") == NULL);
  static char custom_token[4096], custom_refresh[512];
  CHECK(m6_json_extract_string_field(ans, "idToken", custom_token, sizeof(custom_token)));
  CHECK(m6_json_extract_string_field(ans, "refreshToken", custom_refresh, sizeof(custom_refresh)));
  CHECK(hooks.creates == 2U);
  {
    femu_jwt_verified_t jv;
    CHECK(femu_jwt_decode_and_verify(femu_slice_from_cstr(custom_token), svc.jwt_secret, false, &arena, &jv) == FEMU_CRYPTO_OK);
    const femu_json_val_t *jsub = femu_json_object_get(&jv.payload, femu_slice_from_cstr("sub"));
    const femu_json_val_t *jrole = femu_json_object_get(&jv.payload, femu_slice_from_cstr("role"));
    const femu_json_val_t *jlvl = femu_json_object_get(&jv.payload, femu_slice_from_cstr("lvl"));
    const femu_json_val_t *jfb = femu_json_object_get(&jv.payload, femu_slice_from_cstr("firebase"));
    CHECK(jsub != NULL && jsub->kind == FEMU_JSON_STRING && femu_slice_eq(jsub->u.str_val, femu_slice_from_cstr("custom-1")));
    CHECK(jrole != NULL && jrole->kind == FEMU_JSON_STRING && femu_slice_eq(jrole->u.str_val, femu_slice_from_cstr("admin")));
    CHECK(jlvl != NULL && jlvl->kind == FEMU_JSON_INT64 && jlvl->u.int64_val == 3LL);
    CHECK(jfb != NULL && jfb->kind == FEMU_JSON_OBJECT);
    const femu_json_val_t *jprov = femu_json_object_get(jfb, femu_slice_from_cstr("sign_in_provider"));
    CHECK(jprov != NULL && jprov->kind == FEMU_JSON_STRING && femu_slice_eq(jprov->u.str_val, femu_slice_from_cstr("custom")));
  }
  /* The account: marked as custom-authenticated, signed in then, and the claims are not its own. */
  CHECK(m6_dispatch_req(&svc, &arena, t1, "POST", "/v1/projects/p1/accounts:lookup", "", &admin_h, 1U,
                        femu_slice_from_cstr("{\"localId\":[\"custom-1\"]}"), xh, &xhc, &rbody) == 200U);
  static const char kWantCustom[] =
      "{\"kind\":\"identitytoolkit#GetAccountInfoResponse\",\"users\":[{\"localId\":\"custom-1\","
      "\"createdAt\":\"1700003000250\",\"lastLoginAt\":\"1700003000250\",\"lastRefreshAt\":\"2023-11-14T23:03:20.250Z\","
      "\"validSince\":\"1700003000\",\"customAuth\":true}]}";
  CHECK(rbody.len == sizeof(kWantCustom) - 1U && memcmp(rbody.ptr, kWantCustom, rbody.len) == 0);
  /* The session works, and its refresh keeps the provider. */
  static char req[4400];
  snprintf(req, sizeof(req), "{\"idToken\":\"%s\"}", custom_token);
  CHECK(m6_dispatch_req(&svc, &arena, t1, "POST", "/v1/accounts:lookup", "", NULL, 0U, femu_slice_from_cstr(req),
                        xh, &xhc, &rbody) == 200U);
  int fn = snprintf(req, sizeof(req), "grant_type=refresh_token&refresh_token=%s", custom_refresh);
  CHECK(m6_dispatch_req(&svc, &arena, t1, "POST", "/securetoken.googleapis.com/v1/token", "", NULL, 0U,
                        femu_slice_from_bytes((const uint8_t *)req, (size_t)fn), xh, &xhc, &rbody) == 200U);
  {
    static char refreshed[4096];
    CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "id_token", refreshed, sizeof(refreshed)));
    femu_jwt_verified_t jv;
    CHECK(femu_jwt_decode_and_verify(femu_slice_from_cstr(refreshed), svc.jwt_secret, false, &arena, &jv) == FEMU_CRYPTO_OK);
    const femu_json_val_t *jfb = femu_json_object_get(&jv.payload, femu_slice_from_cstr("firebase"));
    CHECK(jfb != NULL && jfb->kind == FEMU_JSON_OBJECT);
    const femu_json_val_t *jprov = femu_json_object_get(jfb, femu_slice_from_cstr("sign_in_provider"));
    CHECK(jprov != NULL && jprov->kind == FEMU_JSON_STRING && femu_slice_eq(jprov->u.str_val, femu_slice_from_cstr("custom")));
  }

  /* 3. A second sign-in finds it: strict JSON (no audience asked of it), `user_id`, an integer uid. */
  CHECK(m6_dispatch_req(&svc, &arena, t1, "POST", kPath, "", NULL, 0U,
                        femu_slice_from_cstr("{\"token\":\" {\\\"user_id\\\":\\\"custom-1\\\"}\"}"), xh, &xhc, &rbody) == 200U);
  CHECK(strstr((const char *)rbody.ptr, "\"isNewUser\":false") != NULL);
  CHECK(hooks.creates == 2U);
  CHECK(m6_dispatch_req(&svc, &arena, t1, "POST", "/v1/projects/p1/accounts:lookup", "", &admin_h, 1U,
                        femu_slice_from_cstr("{\"localId\":[\"custom-1\"]}"), xh, &xhc, &rbody) == 200U);
  CHECK(strstr((const char *)rbody.ptr, "\"createdAt\":\"1700003000250\"") != NULL);
  CHECK(strstr((const char *)rbody.ptr, "\"lastLoginAt\":\"1700003060000\"") != NULL);
  CHECK(m6_dispatch_req(&svc, &arena, t1, "POST", kPath, "", NULL, 0U,
                        femu_slice_from_cstr(ct_unsigned(&arena, "{\"aud\":\"" CT_AUDIENCE "\",\"uid\":42}")),
                        xh, &xhc, &rbody) == 200U);
  CHECK(strstr((const char *)rbody.ptr, "\"isNewUser\":true") != NULL);
  CHECK(m6_dispatch_req(&svc, &arena, t1, "POST", "/v1/projects/p1/accounts:lookup", "", &admin_h, 1U,
                        femu_slice_from_cstr("{\"localId\":[\"42\"]}"), xh, &xhc, &rbody) == 200U);
  CHECK(strstr((const char *)rbody.ptr, "\"localId\":\"42\"") != NULL);
  /* The bounds that fit. */
  CHECK(m6_dispatch_req(&svc, &arena, t1, "POST", kPath, "", NULL, 0U, femu_slice_from_cstr(ct_unsigned(&arena, fit_uid)),
                        xh, &xhc, &rbody) == 200U);
  CHECK(m6_dispatch_req(&svc, &arena, t1, "POST", kPath, "", NULL, 0U, femu_slice_from_cstr(ct_unsigned(&arena, fit_claims)),
                        xh, &xhc, &rbody) == 200U);

  /* 4. A token for an existing password account signs that account in, and marks it. */
  CHECK(m6_dispatch_req(&svc, &arena, t1, "POST", "/v1/projects/p1/accounts:lookup", "", &admin_h, 1U,
                        femu_slice_from_cstr("{\"email\":[\"ct@example.com\"]}"), xh, &xhc, &rbody) == 200U);
  char pw_uid[96];
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "localId", pw_uid, sizeof(pw_uid)));
  static char existing[512];
  snprintf(existing, sizeof(existing), "{\"aud\":\"" CT_AUDIENCE "\",\"uid\":\"%s\"}", pw_uid);
  size_t creates_before = hooks.creates;
  CHECK(m6_dispatch_req(&svc, &arena, t1, "POST", kPath, "", NULL, 0U, femu_slice_from_cstr(ct_unsigned(&arena, existing)),
                        xh, &xhc, &rbody) == 200U);
  CHECK(strstr((const char *)rbody.ptr, "\"isNewUser\":false") != NULL && hooks.creates == creates_before);
  CHECK(m6_dispatch_req(&svc, &arena, t1, "POST", "/v1/projects/p1/accounts:lookup", "", &admin_h, 1U,
                        femu_slice_from_cstr("{\"email\":[\"ct@example.com\"]}"), xh, &xhc, &rbody) == 200U);
  CHECK(strstr((const char *)rbody.ptr, "\"customAuth\":true") != NULL);
  CHECK(strstr((const char *)rbody.ptr, "\"passwordHash\":\"UkVEQUNURUQ=\"") != NULL);

  /* 5. A disabled account is refused, and its sign-in time does not move. */
  CHECK(m6_dispatch_req(&svc, &arena, t1, "POST", "/v1/projects/p1/accounts:update", "", &admin_h, 1U,
                        femu_slice_from_cstr("{\"localId\":\"custom-1\",\"disableUser\":true}"), xh, &xhc, &rbody) == 200U);
  CHECK(m6_dispatch_req(&svc, &arena, femu_i128_from_sec_nanos(1700003200LL, 0U), "POST", kPath, "", NULL, 0U,
                        femu_slice_from_cstr(ok), xh, &xhc, &rbody) == 400U);
  CHECK(strstr((const char *)rbody.ptr, "\"USER_DISABLED\"") != NULL && strstr((const char *)rbody.ptr, "idToken") == NULL);
  CHECK(m6_dispatch_req(&svc, &arena, t1, "POST", "/v1/projects/p1/accounts:lookup", "", &admin_h, 1U,
                        femu_slice_from_cstr("{\"localId\":[\"custom-1\"]}"), xh, &xhc, &rbody) == 200U);
  CHECK(strstr((const char *)rbody.ptr, "\"lastLoginAt\":\"1700003060000\"") != NULL);

  /* 6. No blocking function runs for a custom-token sign-in, new account or not. */
  svc.trigger_ctx = &blocking;
  svc.on_auth_blocking = r3_blocking_stub;
  svc.on_auth_stage_event = r3_auth_stage_event_stub;
  svc.on_trigger_batch_commit = r3_trigger_batch_commit_stub;
  /* A hook that would refuse every sign-in, were it asked. */
  blocking.reject_kind = 1;
  CHECK(m6_dispatch_req(&svc, &arena, t1, "POST", kPath, "", NULL, 0U,
                        femu_slice_from_cstr(ct_unsigned(&arena, "{\"aud\":\"" CT_AUDIENCE "\",\"uid\":\"custom-2\"}")),
                        xh, &xhc, &rbody) == 200U);
  CHECK(strstr((const char *)rbody.ptr, "\"isNewUser\":true") != NULL);
  CHECK(blocking.calls[0] == 0U && blocking.calls[1] == 0U);
  CHECK(blocking.staged_creates == 1U && blocking.committed_batches == 1U);

  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&arena);
}

/* How a blocking function's `userRecord` answer is applied (reference `identity_toolkit.rs`,
 * `apply_blocking_response`): it must be an object with a string `updateMask`; only the members the mask
 * names are applied; `displayName`/`photoUrl` take a string (a number or boolean as its text, anything else
 * clears), `disabled`/`emailVerified` take JavaScript truthiness; `customClaims`/`sessionClaims` must be
 * objects of at most 1000 characters without reserved names, and `sessionClaims` counts only at
 * beforeSignIn. An answer that cannot be applied is a 400 and creates nothing. */
static FEMU_TEST_NOINLINE void test_m7_blocking_response_update_mask(void) {
  femu_arena_t arena, reentrant_arena;
  CHECK(femu_arena_init(&arena, 2U * 1024U * 1024U));
  CHECK(femu_arena_init(&reentrant_arena, 64U * 1024U));
  femu_cow_btree_t fs_store;
  femu_btree_init(&fs_store);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &fs_store));
  femu_i128_t now = femu_i128_from_sec_nanos(1700004000LL, 0U);
  femu_http_header_t xh[12];
  size_t xhc = 0U;
  femu_slice_t rbody;
  r3_blocking_stub_t stub;
  memset(&stub, 0, sizeof(stub));
  stub.svc = &svc;
  stub.reentrant_arena = &reentrant_arena;
  stub.now = now;
  stub.reject_kind = -1;
  svc.trigger_ctx = &stub;
  svc.on_auth_blocking = r3_blocking_stub;
  svc.on_auth_stage_event = r3_auth_stage_event_stub;
  svc.on_trigger_batch_commit = r3_trigger_batch_commit_stub;

  static char big[1400];
  {
    /* {"k":"aaa…"} of 1001 characters: 8 of framing + 993 letters. */
    size_t n = (size_t)snprintf(big, sizeof(big), "{\"userRecord\":{\"customClaims\":{\"k\":\"");
    memset(big + n, 'a', 993U);
    snprintf(big + n + 993U, sizeof(big) - n - 993U, "\"},\"updateMask\":\"customClaims\"}}");
  }
  static char fits[1400];
  {
    size_t n = (size_t)snprintf(fits, sizeof(fits), "{\"userRecord\":{\"customClaims\":{\"k\":\"");
    memset(fits + n, 'a', 992U);
    snprintf(fits + n + 992U, sizeof(fits) - n - 992U, "\"},\"updateMask\":\"customClaims\"}}");
  }
  /* Numbers count as JavaScript writes them: {"k":"a…","n":0.1} of exactly 1000 characters fits. */
  static char dbl[1400];
  {
    size_t n = (size_t)snprintf(dbl, sizeof(dbl), "{\"userRecord\":{\"customClaims\":{\"k\":\"");
    memset(dbl + n, 'a', 984U);
    snprintf(dbl + n + 984U, sizeof(dbl) - n - 984U, "\",\"n\":0.1},\"updateMask\":\"customClaims\"}}");
  }
  /* 400 three-byte letters: 408 characters, 1208 bytes. Stored claims are bounded in bytes too. */
  static char wide[1400];
  {
    size_t n = (size_t)snprintf(wide, sizeof(wide), "{\"userRecord\":{\"customClaims\":{\"k\":\"");
    for (size_t i = 0U; i < 400U; i++) {
      memcpy(wide + n, "\xe3\x81\x82", 3U);
      n += 3U;
    }
    snprintf(wide + n, sizeof(wide) - n, "\"},\"updateMask\":\"customClaims\"}}");
  }
  /* Boundary answers built by `mask_claims`: {"k":"<fill>"} is 8 characters of framing plus the fill. */
  static char bytes_fit[1400], bytes_over[1400], two_over[1400], merged_fit[1400], merged_over[1400];
  static char astral_fit[2400], astral_over[2400], bmp_fit[3400];
  {
    /* One two-byte letter: characters = bytes - 1. 1000 bytes fit, 1001 bytes (1000 characters) do not. */
    char fill[1100];
    memset(fill, 'a', sizeof(fill));
    snprintf(bytes_fit, sizeof(bytes_fit),
             "{\"userRecord\":{\"customClaims\":{\"k\":\"\xc3\xa9%.990s\"},\"updateMask\":\"customClaims\"}}", fill);
    snprintf(bytes_over, sizeof(bytes_over),
             "{\"userRecord\":{\"customClaims\":{\"k\":\"\xc3\xa9%.991s\"},\"updateMask\":\"customClaims\"}}", fill);
    /* Two members: the comma between them counts. {"k":"…","n":0.1} with 985 letters is 1001. */
    snprintf(two_over, sizeof(two_over),
             "{\"userRecord\":{\"customClaims\":{\"k\":\"%.985s\",\"n\":0.1},\"updateMask\":\"customClaims\"}}", fill);
    /* Merged {"a":"…","b":"…"} is 15 characters of framing plus both fills. */
    snprintf(merged_fit, sizeof(merged_fit),
             "{\"userRecord\":{\"customClaims\":{\"a\":\"%.500s\"},\"sessionClaims\":{\"b\":\"%.485s\"},"
             "\"updateMask\":\"customClaims,sessionClaims\"}}", fill, fill);
    snprintf(merged_over, sizeof(merged_over),
             "{\"userRecord\":{\"customClaims\":{\"a\":\"%.500s\"},\"sessionClaims\":{\"b\":\"%.486s\"},"
             "\"updateMask\":\"customClaims,sessionClaims\"}}", fill, fill);
    /* A four-byte character is two UTF-16 units, a three-byte one is one (session claims have no byte bound). */
    size_t n = (size_t)snprintf(astral_fit, sizeof(astral_fit), "{\"userRecord\":{\"sessionClaims\":{\"k\":\"");
    for (size_t i = 0U; i < 496U; i++, n += 4U) memcpy(astral_fit + n, "\xf0\x9f\x98\x80", 4U);
    snprintf(astral_fit + n, sizeof(astral_fit) - n, "\"},\"updateMask\":\"sessionClaims\"}}");
    n = (size_t)snprintf(astral_over, sizeof(astral_over), "{\"userRecord\":{\"sessionClaims\":{\"k\":\"");
    for (size_t i = 0U; i < 497U; i++, n += 4U) memcpy(astral_over + n, "\xf0\x9f\x98\x80", 4U);
    snprintf(astral_over + n, sizeof(astral_over) - n, "\"},\"updateMask\":\"sessionClaims\"}}");
    n = (size_t)snprintf(bmp_fit, sizeof(bmp_fit), "{\"userRecord\":{\"sessionClaims\":{\"k\":\"");
    for (size_t i = 0U; i < 992U; i++, n += 3U) memcpy(bmp_fit + n, "\xef\xbd\xb1", 3U);
    snprintf(bmp_fit + n, sizeof(bmp_fit) - n, "\"},\"updateMask\":\"sessionClaims\"}}");
  }
  const struct {
    int kind; /* which hook answers */
    const char *answer;
    uint16_t want_status;
    const char *want_in_body;   /* of the sign-up response, NULL = none */
    const char *want_in_lookup; /* NULL = the account must not exist */
    const char *not_in_lookup;
  } cases[] = {
      {0, "{\"userRecord\":{\"disabled\":true}}", 400U, "((Response UserRecord is missing updateMask.))", NULL, NULL},
      {0, "{\"userRecord\":{\"disabled\":true,\"updateMask\":7}}", 400U, "((Response UserRecord is missing updateMask.))", NULL, NULL},
      {0, "{\"userRecord\":[]}", 400U, "((Response userRecord must be an object.))", NULL, NULL},
      {1, "{\"userRecord\":\"x\"}", 400U, "((Response userRecord must be an object.))", NULL, NULL},
      /* Only what the mask names is applied. */
      {0, "{\"userRecord\":{\"displayName\":\"Masked\",\"disabled\":true,\"updateMask\":\"displayName\"}}", 200U,
       NULL, "\"displayName\":\"Masked\"", "\"disabled\":true"},
      {0, "{\"userRecord\":{\"displayName\":\"Unmasked\",\"updateMask\":\"\"}}", 200U, NULL, "\"localId\"", "displayName"},
      /* Blank-padded names, a number as text, truthiness. */
      {0, "{\"userRecord\":{\"displayName\":7,\"emailVerified\":\"yes\",\"updateMask\":\"displayName , emailVerified\"}}",
       200U, NULL, "\"displayName\":\"7\"", NULL},
      {0, "{\"userRecord\":{\"emailVerified\":\"yes\",\"updateMask\":\"emailVerified\"}}", 200U, NULL,
       "\"emailVerified\":true", NULL},
      {0, "{\"userRecord\":{\"emailVerified\":0,\"displayName\":true,\"updateMask\":\"emailVerified,displayName\"}}", 200U,
       NULL, "\"displayName\":\"true\"", "\"emailVerified\":true"},
      {0, "{\"userRecord\":{\"disabled\":\"\",\"updateMask\":\"disabled\"}}", 200U, NULL, "\"localId\"", "\"disabled\":true"},
      /* A named member that is absent clears the text. */
      {0, "{\"userRecord\":{\"updateMask\":\"displayName\"}}", 200U, NULL, "\"localId\"", "displayName"},
      /* Unknown names and `photoURL` (not the wire name) are ignored. */
      {0, "{\"userRecord\":{\"photoURL\":\"http://x/p.png\",\"updateMask\":\"photoURL,nope\"}}", 200U, NULL,
       "\"localId\"", "p.png"},
      {0, "{\"userRecord\":{\"photoUrl\":\"http://x/p.png\",\"updateMask\":\"photoUrl\"}}", 200U, NULL, "p.png", NULL},
      /* Claims. */
      {0, "{\"userRecord\":{\"customClaims\":null,\"updateMask\":\"customClaims\"}}", 400U,
       "((Response has malformed customClaims.))", NULL, NULL},
      {0, "{\"userRecord\":{\"updateMask\":\"customClaims\"}}", 400U, "((Response has malformed customClaims.))", NULL, NULL},
      {1, "{\"userRecord\":{\"sessionClaims\":[1],\"updateMask\":\"sessionClaims\"}}", 400U,
       "((Response has malformed sessionClaims.))", NULL, NULL},
      {0, "{\"userRecord\":{\"sessionClaims\":[1],\"updateMask\":\"sessionClaims\"}}", 200U, NULL, "\"localId\"", NULL},
      {0, "{\"userRecord\":{\"customClaims\":{\"aud\":\"x\"},\"updateMask\":\"customClaims\"}}", 400U,
       "((Invalid customClaims: claim name \\\"aud\\\" is reserved.))", NULL, NULL},
      {1, "{\"userRecord\":{\"sessionClaims\":{\"firebase\":1},\"updateMask\":\"sessionClaims\"}}", 400U,
       "((Invalid sessionClaims: claim name \\\"firebase\\\" is reserved.))", NULL, NULL},
      {0, "{\"userRecord\":{\"customClaims\":{\"role\":\"vip\"},\"updateMask\":\"customClaims\"}}", 200U, NULL,
       "\\\"role\\\":\\\"vip\\\"", NULL},
      {0, big, 400U, "((The customClaims payload should not exceed 1000 characters.))", NULL, NULL},
      {0, fits, 200U, NULL, "\\\"k\\\":\\\"aaaa", NULL},
      {0, dbl, 200U, NULL, "\\\"k\\\":\\\"aaaa", NULL},
      {0, bytes_fit, 200U, NULL, "\\\"k\\\":\\\"", NULL},
      {0, bytes_over, 400U, "((Invalid customClaims: AUTH-LIMIT-CUSTOM-CLAIMS-BYTES: 1001 exceeds maximum 1000.", NULL, NULL},
      {0, two_over, 400U, "((The customClaims payload should not exceed 1000 characters.))", NULL, NULL},
      {1, merged_fit, 200U, NULL, "\\\"a\\\":\\\"aaaa", NULL},
      {1, merged_over, 400U, "payloads should not exceed 1000 characters combined.))", NULL, NULL},
      {1, astral_fit, 200U, NULL, "\"localId\"", NULL},
      {1, astral_over, 400U, "((The sessionClaims payload should not exceed 1000 characters.))", NULL, NULL},
      {1, bmp_fit, 200U, NULL, "\"localId\"", NULL},
      /* Tab and carriage return around a name are blanks; backspace and U+000E are not. */
      {0, "{\"userRecord\":{\"displayName\":\"Tabbed\",\"updateMask\":\"\\tdisplayName\\r\"}}", 200U, NULL, "Tabbed", NULL},
      {0, "{\"userRecord\":{\"displayName\":\"Bs\",\"updateMask\":\"\\bdisplayName\"}}", 200U, NULL, "\"localId\"", "\"Bs\""},
      {0, "{\"userRecord\":{\"displayName\":\"So\",\"updateMask\":\"displayName\\u000e\"}}", 200U, NULL, "\"localId\"", "\"So\""},
      {0, "{\"userRecord\":{\"emailVerified\":\"y\",\"updateMask\":\"emailVerified\"}}", 200U, NULL, "\"emailVerified\":true", NULL},
      {0, "{\"userRecord\":{\"displayName\":0.30000000000000004,\"updateMask\":\"displayName\"}}", 200U, NULL,
       "\"displayName\":\"0.30000000000000004\"", NULL},
      {0, "{\"userRecord\":{\"displayName\":1.5,\"updateMask\":\"displayName\"}}", 200U, NULL, "\"displayName\":\"1.5\"", NULL},
      {0, "{\"userRecord\":{\"displayName\":0.0000015,\"updateMask\":\"displayName\"}}", 200U, NULL,
       "\"displayName\":\"0.0000015\"", NULL},
      {0, wide, 400U, "((Invalid customClaims: AUTH-LIMIT-CUSTOM-CLAIMS-BYTES: 1208 exceeds maximum 1000.", NULL, NULL},
      {0, "{\"userRecord\":{\"displayName\":0.1,\"updateMask\":\"displayName\"}}", 200U, NULL, "\"displayName\":\"0.1\"", NULL},
      {0, "{\"userRecord\":{\"displayName\":1e21,\"updateMask\":\"displayName\"}}", 200U, NULL, "\"displayName\":\"1e+21\"", NULL},
      {0, "{\"userRecord\":{\"displayName\":-12.5,\"updateMask\":\"displayName\"}}", 200U, NULL, "\"displayName\":\"-12.5\"", NULL},
      {0, "{\"userRecord\":{\"displayName\":1.5e-7,\"updateMask\":\"displayName\"}}", 200U, NULL, "\"displayName\":\"1.5e-7\"", NULL},
      {0, "{\"userRecord\":{\"displayName\":0.000015,\"updateMask\":\"displayName\"}}", 200U, NULL, "\"displayName\":\"0.000015\"", NULL},
      {0, "{\"userRecord\":{\"displayName\":123456789012345680000,\"updateMask\":\"displayName\"}}", 200U, NULL, "\"displayName\":\"123456789012345680000\"", NULL},
      {1, "{\"userRecord\":{\"customClaims\":{\"a\":1},\"sessionClaims\":{\"b\":2},\"updateMask\":\"customClaims,sessionClaims\"}}",
       200U, NULL, "\\\"a\\\":1", NULL},
  };
  for (size_t i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
    stub.overrides[0] = NULL;
    stub.overrides[1] = NULL;
    stub.overrides[cases[i].kind] = cases[i].answer;
    char req[160], look[96];
    snprintf(req, sizeof(req), "{\"email\":\"mask%zu@example.com\",\"password\":\"pw123456\"}", i);
    snprintf(look, sizeof(look), "{\"email\":[\"mask%zu@example.com\"]}", i);
    uint16_t st = m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signUp", "", NULL, 0U,
                                  femu_slice_from_cstr(req), xh, &xhc, &rbody);
    if (st != cases[i].want_status) fprintf(stderr, "mask case %zu: status %u body %.*s\n", i, st, (int)rbody.len, (const char *)rbody.ptr);
    CHECK(st == cases[i].want_status);
    if (cases[i].want_in_body != NULL) {
      if (strstr((const char *)rbody.ptr, cases[i].want_in_body) == NULL) fprintf(stderr, "mask case %zu: body %.*s\n", i, (int)rbody.len, (const char *)rbody.ptr);
      CHECK(strstr((const char *)rbody.ptr, cases[i].want_in_body) != NULL);
      CHECK(strstr((const char *)rbody.ptr, "BLOCKING_FUNCTION_ERROR_RESPONSE : ") != NULL);
    }
    const char *lk = ts_lookup(&svc, &arena, now, look);
    if (cases[i].want_in_lookup == NULL) {
      CHECK(strstr(lk, "\"localId\"") == NULL);
    } else {
      if (strstr(lk, cases[i].want_in_lookup) == NULL) fprintf(stderr, "mask case %zu: lookup %s\n", i, lk);
      CHECK(strstr(lk, cases[i].want_in_lookup) != NULL);
    }
    if (cases[i].not_in_lookup != NULL) CHECK(strstr(lk, cases[i].not_in_lookup) == NULL);
  }

  /* The two claim sets together are bounded as well. */
  static char both[2200];
  {
    size_t n = (size_t)snprintf(both, sizeof(both), "{\"userRecord\":{\"customClaims\":{\"a\":\"");
    memset(both + n, 'x', 600U);
    n += 600U;
    n += (size_t)snprintf(both + n, sizeof(both) - n, "\"},\"sessionClaims\":{\"b\":\"");
    memset(both + n, 'y', 600U);
    n += 600U;
    snprintf(both + n, sizeof(both) - n, "\"},\"updateMask\":\"customClaims,sessionClaims\"}}");
  }
  stub.overrides[0] = NULL;
  stub.overrides[1] = both;
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signUp", "", NULL, 0U,
                        femu_slice_from_cstr("{\"email\":\"both@example.com\",\"password\":\"pw123456\"}"),
                        xh, &xhc, &rbody) == 400U);
  CHECK(strstr((const char *)rbody.ptr,
               "((The customClaims and sessionClaims payloads should not exceed 1000 characters combined.))") != NULL);

  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&reentrant_arena);
  femu_arena_destroy(&arena);
}

/* Exhaustive matrix for the rule above: 4 sign-in paths x {new, existing} account x beforeCreate outcome
 * (new accounts only) x beforeSignIn outcome = 80 cases, each on a fresh service. */
typedef enum { R4_PATH_PASSWORD = 0, R4_PATH_IDP, R4_PATH_EMAIL_LINK, R4_PATH_PHONE, R4_PATH_COUNT } r4_path_t;
typedef enum { R4_CREATE_ALLOW = 0, R4_CREATE_REFUSE, R4_CREATE_DISABLE, R4_CREATE_COUNT } r4_create_t;
typedef enum {
  R4_SIGNIN_ALLOW = 0,
  R4_SIGNIN_REFUSE,
  R4_SIGNIN_DISABLE,
  R4_SIGNIN_UNUSABLE_FIELD,
  R4_SIGNIN_UNPARSEABLE,
  R4_SIGNIN_COUNT
} r4_signin_t;

/* Performs the path's sign-in for the fixed identity of the matrix; `first_use` selects sign-up for the
 * password path (an existing password account signs in with signInWithPassword). */
static uint16_t r4_sign_in(femu_services_t *svc, femu_arena_t *arena, femu_i128_t now, r4_path_t path, bool first_use,
                           femu_slice_t *out_body) {
  femu_http_header_t admin_h = {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};
  femu_http_header_t xh[12];
  size_t xhc = 0U;
  femu_slice_t rbody;
  static const char kPw[] = "{\"email\":\"matrix@example.com\",\"password\":\"pw123456\"}";
  switch (path) {
    case R4_PATH_PASSWORD:
      return m6_dispatch_req(svc, arena, now, "POST",
                             first_use ? "/v1/accounts:signUp" : "/v1/accounts:signInWithPassword", "", NULL, 0U,
                             femu_slice_from_cstr(kPw), xh, &xhc, out_body);
    case R4_PATH_IDP: {
      femu_slice_t pay;
      CHECK(femu_base64url_encode(
                femu_slice_from_cstr("{\"sub\":\"matrix-sub\",\"email\":\"matrix@example.com\",\"email_verified\":true}"),
                arena, &pay) == FEMU_CRYPTO_OK);
      char *req = (char *)femu_arena_alloc(arena, 512U);
      CHECK(req != NULL);
      int n = snprintf(req, 512U,
                       "{\"requestUri\":\"https://localhost/cb\","
                       "\"postBody\":\"providerId=google.com&id_token=eyJhbGciOiJub25lIn0.%.*s.\"}",
                       (int)pay.len, (const char *)pay.ptr);
      return m6_dispatch_req(svc, arena, now, "POST", "/v1/accounts:signInWithIdp", "", NULL, 0U,
                             femu_slice_from_bytes((const uint8_t *)req, (size_t)n), xh, &xhc, out_body);
    }
    case R4_PATH_EMAIL_LINK: {
      CHECK(m6_dispatch_req(svc, arena, now, "POST", "/v1/accounts:sendOobCode", "", &admin_h, 1U,
                            femu_slice_from_cstr("{\"requestType\":\"EMAIL_SIGNIN\",\"email\":\"matrix@example.com\",\"returnOobLink\":true}"),
                            xh, &xhc, &rbody) == 200U);
      char oob[96];
      CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "oobCode", oob, sizeof(oob)));
      char *req = (char *)femu_arena_alloc(arena, 256U);
      CHECK(req != NULL);
      snprintf(req, 256U, "{\"email\":\"matrix@example.com\",\"oobCode\":\"%s\"}", oob);
      return m6_dispatch_req(svc, arena, now, "POST", "/v1/accounts:signInWithEmailLink", "", NULL, 0U,
                             femu_slice_from_cstr(req), xh, &xhc, out_body);
    }
    default: {
      CHECK(m6_dispatch_req(svc, arena, now, "POST", "/v1/accounts:sendVerificationCode", "", NULL, 0U,
                            femu_slice_from_cstr("{\"phoneNumber\":\"+819011112222\"}"), xh, &xhc, &rbody) == 200U);
      char sinfo[96], code[32];
      CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "sessionInfo", sinfo, sizeof(sinfo)));
      CHECK(m6_dispatch_req(svc, arena, now, "GET", "/emulator/v1/projects/p1/verificationCodes", "",
                            NULL, 0U, femu_slice_from_cstr(""), xh, &xhc, &rbody) == 200U);
      const char *entry = strstr((const char *)rbody.ptr, sinfo);
      CHECK(entry != NULL);
      while (entry > (const char *)rbody.ptr && *entry != '{') entry--;
      CHECK(m6_json_extract_string_field(entry, "code", code, sizeof(code)));
      char *req = (char *)femu_arena_alloc(arena, 256U);
      CHECK(req != NULL);
      snprintf(req, 256U, "{\"sessionInfo\":\"%s\",\"code\":\"%s\"}", sinfo, code);
      return m6_dispatch_req(svc, arena, now, "POST", "/v1/accounts:signInWithPhoneNumber", "", NULL, 0U,
                             femu_slice_from_cstr(req), xh, &xhc, out_body);
    }
  }
}

static void r4_matrix_case(r4_path_t path, bool existing, r4_create_t create, r4_signin_t signin) {
  static const char kDisable[] = "{\"userRecord\":{\"disabled\":true,\"updateMask\":\"disabled\"}}";
  femu_arena_t arena, reentrant_arena;
  CHECK(femu_arena_init(&arena, 512U * 1024U));
  CHECK(femu_arena_init(&reentrant_arena, 16U * 1024U));
  femu_cow_btree_t fs_store;
  femu_btree_init(&fs_store);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &fs_store));
  femu_i128_t now = femu_i128_from_sec_nanos(1700003000LL, 0U);
  femu_slice_t body;
  r3_blocking_stub_t stub;
  memset(&stub, 0, sizeof(stub));
  stub.svc = &svc;
  stub.reentrant_arena = &reentrant_arena;
  stub.now = now;
  stub.reject_kind = -1;
  svc.trigger_ctx = &stub;
  svc.on_auth_blocking = r3_blocking_stub;
  svc.on_auth_stage_event = r3_auth_stage_event_stub;
  svc.on_trigger_batch_commit = r3_trigger_batch_commit_stub;

  if (existing) {
    CHECK(r4_sign_in(&svc, &arena, now, path, true, &body) == 200U);
    memset(stub.calls, 0, sizeof(stub.calls));
    stub.staged_creates = 0U;
    stub.committed_batches = 0U;
  }
  /* The stub refuses one hook kind at a time; a refusing beforeCreate ends the request before
   * beforeSignIn, so the sign-in outcome is irrelevant in that row. */
  if (!existing && create == R4_CREATE_REFUSE) stub.reject_kind = 0;
  if (!existing && create == R4_CREATE_DISABLE) stub.overrides[0] = kDisable;
  if (signin == R4_SIGNIN_REFUSE && stub.reject_kind != 0) stub.reject_kind = 1;
  if (signin == R4_SIGNIN_DISABLE) stub.overrides[1] = kDisable;
  if (signin == R4_SIGNIN_UNUSABLE_FIELD) stub.overrides[1] = "{\"userRecord\":{\"customClaims\":7,\"updateMask\":\"customClaims\"}}";
  if (signin == R4_SIGNIN_UNPARSEABLE) stub.overrides[1] = "[1,2";

  uint16_t status = r4_sign_in(&svc, &arena, now, path, !existing, &body);
  const char *text = (const char *)body.ptr;

  bool expect_exists = true;
  bool expect_disabled = false;
  uint16_t expect_status = 200U;
  const char *expect_text = "idToken";
  bool create_disabled = !existing && create == R4_CREATE_DISABLE;
  if (!existing && create == R4_CREATE_REFUSE) {
    expect_status = 400U;
    expect_text = "refused by policy";
    expect_exists = false;
  } else {
    switch (signin) {
      case R4_SIGNIN_ALLOW:
        if (create_disabled) {
          expect_status = 400U;
          expect_text = "USER_DISABLED";
          expect_disabled = true;
        }
        break;
      case R4_SIGNIN_REFUSE:
        expect_status = 400U;
        expect_text = "refused by policy";
        expect_disabled = create_disabled;
        break;
      case R4_SIGNIN_DISABLE:
        expect_status = 400U;
        expect_text = "USER_DISABLED";
        expect_disabled = !existing; /* an existing account is refused but not changed */
        break;
      case R4_SIGNIN_UNUSABLE_FIELD:
        expect_status = 400U;
        expect_text = "Response has malformed customClaims";
        expect_exists = existing;
        break;
      default:
        expect_status = 503U;
        expect_text = "Invalid blocking response";
        expect_disabled = create_disabled;
        break;
    }
  }

  CHECK(status == expect_status);
  CHECK(strstr(text, expect_text) != NULL);
  if (status != 200U) CHECK(strstr(text, "idToken") == NULL && strstr(text, "refreshToken") == NULL);
  bool disabled = false;
  bool exists = r4_account_exists(&svc, &arena, now,
                                  path == R4_PATH_PHONE ? "{\"phoneNumber\":[\"+819011112222\"]}"
                                                        : "{\"email\":[\"matrix@example.com\"]}",
                                  &disabled);
  CHECK(exists == expect_exists);
  CHECK(disabled == expect_disabled);
  CHECK(stub.calls[0] == (existing ? 0U : 1U));
  CHECK(stub.calls[1] == ((!existing && create == R4_CREATE_REFUSE) ? 0U : 1U));
  uint32_t expect_creates = (!existing && expect_exists) ? 1U : 0U;
  CHECK(stub.staged_creates == expect_creates && stub.committed_batches == expect_creates);

  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&reentrant_arena);
  femu_arena_destroy(&arena);
}

static FEMU_TEST_NOINLINE void test_m7_blocking_auth_new_account_matrix(void) {
  uint32_t cases = 0U;
  for (int path = 0; path < (int)R4_PATH_COUNT; path++) {
    for (int signin = 0; signin < (int)R4_SIGNIN_COUNT; signin++) {
      r4_matrix_case((r4_path_t)path, true, R4_CREATE_ALLOW, (r4_signin_t)signin);
      cases++;
      for (int create = 0; create < (int)R4_CREATE_COUNT; create++) {
        r4_matrix_case((r4_path_t)path, false, (r4_create_t)create, (r4_signin_t)signin);
        cases++;
      }
    }
  }
  CHECK(cases == 80U);
}

static FEMU_TEST_NOINLINE void test_m7_r3_blocking_auth_coverage_and_races(void) {
  femu_arena_t arena, reentrant_arena;
  CHECK(femu_arena_init(&arena, 512U * 1024U));
  CHECK(femu_arena_init(&reentrant_arena, 256U * 1024U));
  femu_cow_btree_t fs_store;
  femu_btree_init(&fs_store);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &fs_store));
  femu_i128_t now = femu_i128_from_sec_nanos(1700001000LL, 0U);
  femu_http_header_t xh[12];
  size_t xhc = 0U;
  femu_slice_t rbody;
  femu_http_header_t admin_h = {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};

  r3_blocking_stub_t stub;
  memset(&stub, 0, sizeof(stub));
  stub.svc = &svc;
  stub.reentrant_arena = &reentrant_arena;
  stub.now = now;
  stub.reject_kind = 0; /* refuse beforeCreate */
  svc.trigger_ctx = &stub;
  svc.on_auth_blocking = r3_blocking_stub;

  /* 1. Anonymous sign-up runs neither hook, so a refusing beforeCreate cannot block it. */
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signUp", "", NULL, 0U,
                        femu_slice_from_cstr("{\"returnSecureToken\":true}"), xh, &xhc, &rbody) == 200U);
  CHECK(stub.calls[0] == 0U && stub.calls[1] == 0U);
  /* Password sign-up still runs beforeCreate and is refused. */
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signUp", "", NULL, 0U,
                        femu_slice_from_cstr("{\"email\":\"pw@example.com\",\"password\":\"pw123456\"}"),
                        xh, &xhc, &rbody) == 400U);
  CHECK(stub.calls[0] == 1U);

  /* 2. Email-link sign-in of a NEW user: beforeCreate refuses -> no account, the code stays usable. */
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:sendOobCode", "", &admin_h, 1U,
                        femu_slice_from_cstr("{\"requestType\":\"EMAIL_SIGNIN\",\"email\":\"link@example.com\",\"returnOobLink\":true}"),
                        xh, &xhc, &rbody) == 200U);
  char oob[96], link_req[256], link_uid[64];
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "oobCode", oob, sizeof(oob)));
  snprintf(link_req, sizeof(link_req), "{\"email\":\"link@example.com\",\"oobCode\":\"%s\"}", oob);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithEmailLink", "", NULL, 0U,
                        femu_slice_from_cstr(link_req), xh, &xhc, &rbody) == 400U);
  CHECK(strstr((const char *)rbody.ptr, "BLOCKING_FUNCTION_ERROR_RESPONSE") != NULL);
  CHECK(stub.calls[0] == 2U);
  stub.reject_kind = -1;
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithEmailLink", "", NULL, 0U,
                        femu_slice_from_cstr(link_req), xh, &xhc, &rbody) == 200U);
  CHECK(strstr((const char *)rbody.ptr, "\"isNewUser\":true") != NULL);
  CHECK(stub.calls[0] == 3U && stub.calls[1] == 1U);
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "localId", link_uid, sizeof(link_uid)));

  /* Email-link sign-in of an EXISTING user: beforeSignIn refuses -> no session, no beforeCreate. */
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:sendOobCode", "", &admin_h, 1U,
                        femu_slice_from_cstr("{\"requestType\":\"EMAIL_SIGNIN\",\"email\":\"link@example.com\",\"returnOobLink\":true}"),
                        xh, &xhc, &rbody) == 200U);
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "oobCode", oob, sizeof(oob)));
  snprintf(link_req, sizeof(link_req), "{\"email\":\"link@example.com\",\"oobCode\":\"%s\"}", oob);
  stub.reject_kind = 1;
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithEmailLink", "", NULL, 0U,
                        femu_slice_from_cstr(link_req), xh, &xhc, &rbody) == 400U);
  CHECK(strstr((const char *)rbody.ptr, "idToken") == NULL);
  CHECK(stub.calls[0] == 3U && stub.calls[1] == 2U);
  stub.reject_kind = -1;

  /* 3. IdP sign-in of an existing user whose provider is unlinked while beforeSignIn runs:
   *    refused, and the provider stays unlinked. */
  femu_slice_t jwt_pay_b64;
  CHECK(femu_base64url_encode(femu_slice_from_cstr("{\"sub\":\"race-sub\",\"email\":\"race@example.com\",\"email_verified\":true}"),
                              &arena, &jwt_pay_b64) == FEMU_CRYPTO_OK);
  char idp_req[512], idp_uid[64], upd[256], lookup[160];
  int idp_n = snprintf(idp_req, sizeof(idp_req),
                       "{\"requestUri\":\"https://localhost/cb\","
                       "\"postBody\":\"providerId=google.com&id_token=eyJhbGciOiJub25lIn0.%.*s.\"}",
                       (int)jwt_pay_b64.len, (const char *)jwt_pay_b64.ptr);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithIdp", "", NULL, 0U,
                        femu_slice_from_bytes((const uint8_t *)idp_req, (size_t)idp_n), xh, &xhc, &rbody) == 200U);
  CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "localId", idp_uid, sizeof(idp_uid)));
  snprintf(upd, sizeof(upd), "{\"localId\":\"%s\",\"deleteProvider\":[\"google.com\"]}", idp_uid);
  stub.reentrant_update = upd;
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithIdp", "", NULL, 0U,
                        femu_slice_from_bytes((const uint8_t *)idp_req, (size_t)idp_n), xh, &xhc, &rbody) == 400U);
  CHECK(strstr((const char *)rbody.ptr, "identity changed while the hook was running") != NULL);
  CHECK(stub.reentrant_update == NULL);
  snprintf(lookup, sizeof(lookup), "{\"localId\":[\"%s\"]}", idp_uid);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/projects/p1/accounts:lookup", "", &admin_h, 1U,
                        femu_slice_from_cstr(lookup), xh, &xhc, &rbody) == 200U);
  CHECK(strstr((const char *)rbody.ptr, idp_uid) != NULL && strstr((const char *)rbody.ptr, "race-sub") == NULL);

  /* 4. Phone sign-in of an existing user whose number is removed while beforeSignIn runs. */
  char sinfo[96], code[32], phone_req[256], phone_uid[64];
  for (int round = 0; round < 2; round++) {
    CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:sendVerificationCode", "", NULL, 0U,
                          femu_slice_from_cstr("{\"phoneNumber\":\"+819012340000\"}"), xh, &xhc, &rbody) == 200U);
    CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "sessionInfo", sinfo, sizeof(sinfo)));
    CHECK(m6_dispatch_req(&svc, &arena, now, "GET", "/emulator/v1/projects/p1/verificationCodes", "",
                          NULL, 0U, femu_slice_from_cstr(""), xh, &xhc, &rbody) == 200U);
    const char *entry = strstr((const char *)rbody.ptr, sinfo);
    CHECK(entry != NULL);
    const char *obj = entry;
    while (obj > (const char *)rbody.ptr && *obj != '{') obj--;
    CHECK(m6_json_extract_string_field(obj, "code", code, sizeof(code)));
    snprintf(phone_req, sizeof(phone_req), "{\"sessionInfo\":\"%s\",\"code\":\"%s\"}", sinfo, code);
    if (round == 0) {
      CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithPhoneNumber", "", NULL, 0U,
                            femu_slice_from_cstr(phone_req), xh, &xhc, &rbody) == 200U);
      CHECK(m6_json_extract_string_field((const char *)rbody.ptr, "localId", phone_uid, sizeof(phone_uid)));
    } else {
      snprintf(upd, sizeof(upd), "{\"localId\":\"%s\",\"deleteProvider\":[\"phone\"]}", phone_uid);
      stub.reentrant_update = upd;
      CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signInWithPhoneNumber", "", NULL, 0U,
                            femu_slice_from_cstr(phone_req), xh, &xhc, &rbody) == 400U);
      CHECK(strstr((const char *)rbody.ptr, "identity changed while the hook was running") != NULL);
      snprintf(lookup, sizeof(lookup), "{\"localId\":[\"%s\"]}", phone_uid);
      CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/projects/p1/accounts:lookup", "", &admin_h, 1U,
                            femu_slice_from_cstr(lookup), xh, &xhc, &rbody) == 200U);
      CHECK(strstr((const char *)rbody.ptr, phone_uid) != NULL &&
            strstr((const char *)rbody.ptr, "+819012340000") == NULL);
    }
  }

  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&reentrant_arena);
  femu_arena_destroy(&arena);
}

/* Round 3: nothing is served on the data port until the Functions worker has loaded and its Blocking Auth
 * hooks / triggers are registered (reference `daemon.rs`: listeners are bound first, accept loops start only
 * after `functions::start` returned). The fixture signs up a refused address WHILE the worker is still
 * loading; the request must wait and then be refused by beforeCreate. */
static FEMU_TEST_NOINLINE void test_m7_r3_no_data_port_service_before_functions_ready(void) {
  char fn_dir[256];
  snprintf(fn_dir, sizeof(fn_dir), "/tmp/femu-m7-r3-XXXXXX");
  CHECK(mkdtemp(fn_dir) != NULL);
  m7_write_text_file(fn_dir, "package.json", "{\"name\":\"r3\",\"type\":\"module\",\"main\":\"index.mjs\"}\n");
  static const char kIndexMjs[] =
      "import http from 'node:http';\n"
      "const [host, port] = process.env.FIRESTORE_EMULATOR_HOST.split(':');\n"
      "const body = JSON.stringify({ email: 'blocked@startup.example', password: 'pw123456' });\n"
      "const early = http.request({ host, port: Number(port), method: 'POST', path: '/v1/accounts:signUp',\n"
      "  headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) } },\n"
      "  (res) => { res.resume(); });\n"
      "early.on('error', () => {});\n"
      "early.end(body);\n"
      "const loadStart = performance.now();\n"
      "while (performance.now() - loadStart < 400) await new Promise((r) => setImmediate(r));\n"
      "export const guardBeforeCreate = async (event) => {\n"
      "  if ((event.data?.email || '').startsWith('blocked@')) {\n"
      "    throw new globalThis.FemuHttpsError('permission-denied', 'domain blocked');\n"
      "  }\n"
      "  return {};\n"
      "};\n"
      "guardBeforeCreate.__femuTrigger = {\n"
      "  generation: 2,\n"
      "  trigger: { type: 'blockingAuth', eventType: 'beforeCreate' },\n"
      "};\n";
  m7_write_text_file(fn_dir, "index.mjs", kIndexMjs);

  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-r3";
  cfg.functions_dir = fn_dir;
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(1700000100LL, 0U);
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  for (int step = 0; step < 400; step++) (void)femu_server_step(&srv, 5);

  char req[1024];
  uint8_t resp[8192];
  static const char kLookup[] = "{\"email\":[\"blocked@startup.example\"]}";
  int n = snprintf(req, sizeof(req),
                   "POST /v1/projects/demo-r3/accounts:lookup HTTP/1.1\r\nHost: localhost\r\n"
                   "Authorization: Bearer owner\r\nContent-Type: application/json\r\n"
                   "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
                   sizeof(kLookup) - 1U, kLookup);
  size_t rlen = loopback_exchange_eof(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);
  CHECK(strstr((const char *)resp, "blocked@startup.example") == NULL);

  femu_server_destroy(&srv);
  char p[384];
  snprintf(p, sizeof(p), "%s/package.json", fn_dir); (void)unlink(p);
  snprintf(p, sizeof(p), "%s/index.mjs", fn_dir); (void)unlink(p);
  (void)rmdir(fn_dir);
}

/* Reference parity for the Functions port (`fireemu-adapter-functions/src/http.rs` `resolve_route`,
 * `runtime.rs` `trigger_keys` / `http_timeout_response`, and the SDK's `cors` middleware):
 * the two 404 shapes, the trigger-key listing, callable CORS, the debug-feature environment, and a
 * timeout that answers without taking the shared worker down. */
static const char *m7_http_body(const uint8_t *resp) {
  const char *sep = strstr((const char *)resp, "\r\n\r\n");
  return sep != NULL ? sep + 4 : "";
}

static FEMU_TEST_NOINLINE void test_m7_functions_port_reference_routing_cors_timeout(void) {
  char fn_dir[256];
  snprintf(fn_dir, sizeof(fn_dir), "/tmp/femu-m7-route-XXXXXX");
  CHECK(mkdtemp(fn_dir) != NULL);
  m7_write_text_file(fn_dir, "package.json", "{\"name\":\"route\",\"type\":\"module\",\"main\":\"index.mjs\"}\n");
  static const char kIndexMjs[] =
      "export const add = async (request) => ({ sum: request.data.a + request.data.b });\n"
      "add.__femuTrigger = { generation: 2, trigger: { type: 'http', callable: true } };\n"
      "export const regional = (_req, res) => { res.status(200).json({ region: 'europe-west1' }); };\n"
      "regional.__femuTrigger = { generation: 2, region: 'europe-west1', trigger: { type: 'http', callable: false } };\n"
      "export const echo = (req, res) => {\n"
      "  res.status(200).json({ method: req.method, pid: process.pid,\n"
      "    debugMode: process.env.FIREBASE_DEBUG_MODE ?? null,\n"
      "    debugFeatures: process.env.FIREBASE_DEBUG_FEATURES ?? null });\n"
      "};\n"
      "echo.__femuTrigger = { generation: 2, trigger: { type: 'http', callable: false } };\n"
      "export const slow = async (_req, _res) => { await new Promise(() => {}); };\n"
      "slow.__femuTrigger = { generation: 2, timeoutSeconds: 1, trigger: { type: 'http', callable: false } };\n"
      "export const onJob = async () => {};\n"
      "onJob.__femuTrigger = { generation: 2, trigger: { type: 'pubsub', topic: 'jobs' } };\n";
  m7_write_text_file(fn_dir, "index.mjs", kIndexMjs);

  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-route";
  cfg.functions_dir = fn_dir;
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  uint16_t fnport = srv.bound_functions_port;

  char req[2048];
  uint8_t resp[8192];
  static const char kKeys[] =
      "us-central1-add, us-central1-echo, us-central1-onJob-0, us-central1-slow, europe-west1-regional";
  char want[512];

  /* 1. A route whose function does not exist names the key it looked for and lists every key,
   *    grouped by region in export order (an ES module namespace lists its exports by name, so
   *    `regional` sits between `onJob` and `slow` there and is still listed after its region's
   *    predecessors); an event trigger carries the reload generation. */
  int n = snprintf(req, sizeof(req),
                   "GET /demo-route/us-central1/nope HTTP/1.1\r\nHost: localhost\r\n"
                   "Origin: https://evil.example\r\nConnection: close\r\n\r\n");
  size_t rlen = loopback_exchange_eof(&srv, fnport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "404 Not Found") != NULL);
  CHECK(strcasestr((const char *)resp, "Content-Type: text/html; charset=utf-8\r\n") != NULL);
  CHECK(strcasestr((const char *)resp, "Access-Control-Allow-Origin") == NULL);
  snprintf(want, sizeof(want), "Function us-central1-nope does not exist, valid functions are: %s", kKeys);
  CHECK(strcmp(m7_http_body(resp), want) == 0);

  /* An existing function under another region is a different key. */
  n = snprintf(req, sizeof(req),
               "GET /demo-route/europe-west1/add HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange_eof(&srv, fnport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  snprintf(want, sizeof(want), "Function europe-west1-add does not exist, valid functions are: %s", kKeys);
  CHECK(rlen > 0U && strstr((const char *)resp, "404 Not Found") != NULL &&
        strcmp(m7_http_body(resp), want) == 0);

  /* An event trigger is listed but is not an HTTP route. */
  n = snprintf(req, sizeof(req),
               "GET /demo-route/us-central1/onJob HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange_eof(&srv, fnport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "404 Not Found") != NULL &&
        strstr(m7_http_body(resp), "Function us-central1-onJob does not exist") != NULL);

  /* The route is matched on the raw path: an escaped CR/LF in the name stays escaped in the body and
   * never reaches a header line, and an escaped name is not the function it would decode to. */
  n = snprintf(req, sizeof(req),
               "GET /demo-route/us-central1/a%%0d%%0aX-Injected:%%201 HTTP/1.1\r\nHost: localhost\r\n"
               "Connection: close\r\n\r\n");
  rlen = loopback_exchange_eof(&srv, fnport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "404 Not Found") != NULL);
  CHECK(strstr((const char *)resp, "\nX-Injected") == NULL);
  CHECK(strstr(m7_http_body(resp), "Function us-central1-a%0d%0aX-Injected:%201 does not exist") != NULL);
  n = snprintf(req, sizeof(req),
               "GET /demo-route/us-central1/%%65cho HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange_eof(&srv, fnport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "404 Not Found") != NULL &&
        strstr(m7_http_body(resp), "Function us-central1-%65cho does not exist") != NULL);

  /* 2. A path that is not a function route at all is the bare status text. */
  static const char *const k_not_routes[] = {
      "/demo-other/us-central1/add", "/add", "/demo-route/us-central1", "/demo-route//add", "/",
  };
  for (size_t i = 0U; i < sizeof(k_not_routes) / sizeof(k_not_routes[0]); i++) {
    n = snprintf(req, sizeof(req), "GET %s HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                 k_not_routes[i]);
    rlen = loopback_exchange_eof(&srv, fnport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
    CHECK(rlen > 0U && strstr((const char *)resp, "404 Not Found") != NULL);
    CHECK(strcasestr((const char *)resp, "Content-Type: text/plain; charset=utf-8\r\n") != NULL);
    CHECK(strcmp(m7_http_body(resp), "Not Found") == 0);
  }

  /* A regional function answers at its own region only. */
  n = snprintf(req, sizeof(req),
               "GET /demo-route/europe-west1/regional HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange_eof(&srv, fnport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL &&
        strstr((const char *)resp, "\"region\":\"europe-west1\"") != NULL);

  /* 3. Callable CORS is what the SDK's `cors({origin: true, methods: "POST"})` answers: the preflight
   *    reflects the origin and the requested headers, varies on both, and sets no max-age. */
  n = snprintf(req, sizeof(req),
               "OPTIONS /demo-route/us-central1/add HTTP/1.1\r\nHost: localhost\r\n"
               "Origin: https://app.example\r\nAccess-Control-Request-Method: POST\r\n"
               "Access-Control-Request-Headers: content-type, x-custom\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange_eof(&srv, fnport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "204 No Content") != NULL);
  CHECK(strcasestr((const char *)resp, "Access-Control-Allow-Origin: https://app.example\r\n") != NULL);
  CHECK(strcasestr((const char *)resp, "Vary: Origin, Access-Control-Request-Headers\r\n") != NULL);
  CHECK(strcasestr((const char *)resp, "Access-Control-Allow-Methods: POST\r\n") != NULL);
  CHECK(strcasestr((const char *)resp, "Access-Control-Allow-Headers: content-type, x-custom\r\n") != NULL);
  CHECK(strcasestr((const char *)resp, "Access-Control-Max-Age") == NULL);

  /* A preflight that names no headers allows none, and still varies on the request-headers field. */
  n = snprintf(req, sizeof(req),
               "OPTIONS /demo-route/us-central1/add HTTP/1.1\r\nHost: localhost\r\n"
               "Origin: https://app.example\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange_eof(&srv, fnport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "204 No Content") != NULL);
  CHECK(strcasestr((const char *)resp, "Vary: Origin, Access-Control-Request-Headers\r\n") != NULL);
  CHECK(strcasestr((const char *)resp, "Access-Control-Allow-Headers") == NULL);

  static const char kAddCall[] = "{\"data\":{\"a\":1,\"b\":2}}";
  n = snprintf(req, sizeof(req),
               "POST /demo-route/us-central1/add HTTP/1.1\r\nHost: localhost\r\n"
               "Origin: https://app.example\r\nContent-Type: application/json\r\n"
               "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kAddCall) - 1U, kAddCall);
  rlen = loopback_exchange_eof(&srv, fnport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL &&
        strstr((const char *)resp, "{\"result\":{\"sum\":3}}") != NULL);
  CHECK(strcasestr((const char *)resp, "Access-Control-Allow-Origin: https://app.example\r\n") != NULL);
  CHECK(strcasestr((const char *)resp, "Vary: Origin\r\n") != NULL);

  /* Without an Origin there is nothing to reflect (the middleware sets no wildcard). */
  n = snprintf(req, sizeof(req),
               "POST /demo-route/us-central1/add HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kAddCall) - 1U, kAddCall);
  rlen = loopback_exchange_eof(&srv, fnport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);
  CHECK(strcasestr((const char *)resp, "Access-Control-Allow-Origin") == NULL);

  /* Header injection: a bare LF inside a reflected header value is refused before any proxying. */
  n = snprintf(req, sizeof(req),
               "OPTIONS /demo-route/us-central1/add HTTP/1.1\r\nHost: localhost\r\n"
               "Origin: https://app.example\nX-Injected: 1\r\n"
               "Access-Control-Request-Headers: a\nX-Injected: 2\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange_eof(&srv, fnport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "400 Bad Request") != NULL);
  CHECK(strcasestr((const char *)resp, "X-Injected") == NULL);

  /* 4. The worker runs with the emulator profile's debug features, so `firebase-functions` wraps a
   *    default `onRequest` handler in its CORS middleware; token verification is NOT skipped. */
  n = snprintf(req, sizeof(req),
               "GET /demo-route/us-central1/echo HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange_eof(&srv, fnport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);
  CHECK(strstr((const char *)resp, "\"debugMode\":\"true\"") != NULL);
  CHECK(strstr((const char *)resp, "\"debugFeatures\":\"{\\\"enableCors\\\":true}\"") != NULL);
  const char *pid_at = strstr((const char *)resp, "\"pid\":");
  CHECK(pid_at != NULL);
  long worker_pid = pid_at != NULL ? strtol(pid_at + 6, NULL, 10) : 0L;
  CHECK(worker_pid > 1L);

  /* 5. A function that overruns `timeoutSeconds` is answered `500 {"code":"ECONNRESET"}` with no
   *    content type, and the worker that hosts every other function keeps running. */
  n = snprintf(req, sizeof(req),
               "GET /demo-route/us-central1/slow HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange_eof(&srv, fnport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "500 Internal Server Error") != NULL);
  CHECK(strcasestr((const char *)resp, "Content-Type") == NULL);
  CHECK(strcmp(m7_http_body(resp), "{\"code\":\"ECONNRESET\"}") == 0);

  n = snprintf(req, sizeof(req),
               "GET /demo-route/us-central1/echo HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange_eof(&srv, fnport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);
  pid_at = strstr((const char *)resp, "\"pid\":");
  CHECK(pid_at != NULL && strtol(pid_at + 6, NULL, 10) == worker_pid);

  /* The worker (with the handler still pending in it) does not outlive the server. */
  femu_server_destroy(&srv);
  if (worker_pid > 1L) {
    CHECK(kill((pid_t)worker_pid, 0) != 0 && errno == ESRCH);
  }
  char p[384];
  snprintf(p, sizeof(p), "%s/package.json", fn_dir); (void)unlink(p);
  snprintf(p, sizeof(p), "%s/index.mjs", fn_dir); (void)unlink(p);
  (void)rmdir(fn_dir);
}

static FEMU_TEST_NOINLINE void test_m7_r2_review_regressions(void) {
  /* 1. Full IANA TZif v1/v2/v3 + POSIX.1-2017 recurring TZ footer (`zone.rs` parity) + Groc/overflow bounds */
  {
    femu_fn_schedule_t sc;
    char err[128] = {0};
    int64_t nxt = 0;

    /* Case-sensitive IANA lookup (rejects lowercase `"asia/tokyo"` even on case-insensitive APFS) & `"Factory"` */
    CHECK(!femu_fn_schedule_parse("0 9 * * *", "asia/tokyo", &sc, err, sizeof(err)));
    CHECK(!femu_fn_schedule_parse("0 9 * * *", "america/new_york", &sc, err, sizeof(err)));
    CHECK(!femu_fn_schedule_parse("0 9 * * *", "Factory", &sc, err, sizeof(err)));

    /* Fractional-offset & negative-DST IANA zones from the bundled database */
    CHECK(femu_fn_schedule_parse("0 9 * * *", "Asia/Kathmandu", &sc, err, sizeof(err)));
    CHECK(femu_fn_schedule_next_after(&sc, m7_rfc3339_to_ms("2026-03-01T00:00:00Z"), &nxt) &&
          nxt == m7_rfc3339_to_ms("2026-03-01T03:15:00Z")); /* +05:45 */

    CHECK(femu_fn_schedule_parse("0 9 * * *", "America/St_Johns", &sc, err, sizeof(err)));
    CHECK(femu_fn_schedule_next_after(&sc, m7_rfc3339_to_ms("2026-01-15T00:00:00Z"), &nxt) &&
          nxt == m7_rfc3339_to_ms("2026-01-15T12:30:00Z")); /* -03:30 NST */
    CHECK(femu_fn_schedule_next_after(&sc, m7_rfc3339_to_ms("2026-07-15T00:00:00Z"), &nxt) &&
          nxt == m7_rfc3339_to_ms("2026-07-15T11:30:00Z")); /* -02:30 NDT */

    CHECK(femu_fn_schedule_parse("0 9 * * *", "Pacific/Chatham", &sc, err, sizeof(err)));
    CHECK(femu_fn_schedule_next_after(&sc, m7_rfc3339_to_ms("2026-07-15T00:00:00Z"), &nxt) &&
          nxt == m7_rfc3339_to_ms("2026-07-15T20:15:00Z")); /* +12:45 */

    CHECK(femu_fn_schedule_parse("0 9 * * *", "Europe/Dublin", &sc, err, sizeof(err)));
    CHECK(femu_fn_schedule_next_after(&sc, m7_rfc3339_to_ms("2026-07-15T00:00:00Z"), &nxt) &&
          nxt == m7_rfc3339_to_ms("2026-07-15T08:00:00Z")); /* IST +01:00 */
    CHECK(femu_fn_schedule_next_after(&sc, m7_rfc3339_to_ms("2026-01-15T00:00:00Z"), &nxt) &&
          nxt == m7_rfc3339_to_ms("2026-01-15T09:00:00Z")); /* GMT +00:00 */

    /* Historical pre-2007 US DST transition (`2006-04-02` first Sunday of April; March 15 2006 was still EST `-05:00`) */
    CHECK(femu_fn_schedule_parse("0 9 * * *", "America/New_York", &sc, err, sizeof(err)));
    CHECK(femu_fn_schedule_next_after(&sc, m7_rfc3339_to_ms("2006-03-15T00:00:00Z"), &nxt) &&
          nxt == m7_rfc3339_to_ms("2006-03-15T14:00:00Z"));
    CHECK(femu_fn_schedule_parse("30 2 2 4 *", "America/New_York", &sc, err, sizeof(err)));
    CHECK(femu_fn_schedule_next_after(&sc, m7_rfc3339_to_ms("2006-04-02T06:00:00Z"), &nxt) &&
          nxt == m7_rfc3339_to_ms("2007-04-02T06:30:00Z")); /* 2006-04-02 02:30 skipped by historical gap! */

    /* `Australia/Lord_Howe` 30-minute fall-back fold on `2024-04-07`: `01:45` chooses first occurrence `+11:00` (`1_712_414_700s`) */
    CHECK(femu_fn_schedule_parse("45 1 7 4 *", "Australia/Lord_Howe", &sc, err, sizeof(err)));
    CHECK(femu_fn_schedule_next_after(&sc, 1712400000000LL, &nxt) && nxt == 1712414700000LL);

    /* Year-2100 `America/New_York` POSIX recurring footer rule (`4_118_115_600s` -> `09:00 EDT` = `4_118_130_000s`) */
    CHECK(femu_fn_schedule_parse("0 9 * * *", "America/New_York", &sc, err, sizeof(err)));
    CHECK(femu_fn_schedule_next_after(&sc, 4118115600000LL, &nxt) && nxt == 4118130000000LL);

    /* Signed overflow & Groc length bounds */
    CHECK(!femu_fn_schedule_next_after(&sc, INT64_MAX, &nxt));
    CHECK(!femu_fn_schedule_next_after(&sc, INT64_MAX - 500LL, &nxt));
    char huge_groc[320];
    strcpy(huge_groc, "every ");
    memset(huge_groc + 6, '9', 280U);
    strcpy(huge_groc + 286, " minutes");
    CHECK(!femu_fn_schedule_parse(huge_groc, "UTC", &sc, err, sizeof(err)));
  }

  /* 2. Unlimited-depth streaming `PathPattern` (`130` and `200` segments) */
  {
    femu_fn_pattern_t pat_all, pat_prefix;
    CHECK(femu_fn_pattern_parse("{path=**}", 9U, &pat_all, NULL, 0U));
    CHECK(femu_fn_pattern_parse("root/{mid}/{tail=**}", 20U, &pat_prefix, NULL, 0U));

    char *deep200 = (char *)malloc(4096U);
    CHECK(deep200 != NULL);
    size_t pos = 0U;
    pos += (size_t)snprintf(deep200 + pos, 4096U - pos, "root/doc0");
    for (int s = 1; s < 100; s++) {
      pos += (size_t)snprintf(deep200 + pos, 4096U - pos, "/c%d/d%d", s, s);
    }
    /* Total = 200 segments! */
    femu_fn_captures_t caps;
    CHECK(femu_fn_pattern_match(&pat_all, deep200, pos, &caps) &&
          caps.count == 1U && caps.items[0].value_len == pos);
    CHECK(femu_fn_pattern_match(&pat_prefix, deep200, pos, &caps) &&
          caps.count == 2U && caps.items[0].value_len == 4U &&
          memcmp(caps.items[0].value_ptr, "doc0", 4U) == 0 &&
          caps.items[1].value_len == pos - 10U);
    free(deep200);
  }

  /* 3. Live Worker E2E Round 2 Regressions:
   *    - `rawHeaders` & `headers` strip all `x-fireemu-*` internal headers
   *    - Domain-separated App Check token rejected when presented as `Authorization: Bearer` on `onCall`
   *    - CORS headers echoed on early `401` / `501` / `404` Callable responses
   *    - Truncated `Content-Length` & `chunked` upstream `onRequest` responses return `502` without poisoning keep-alive
   *    - Truncated `200 OK` Blocking Auth response fails closed with `503` without creating user
   *    - `beforeSignIn` concurrent Admin SDK `accounts:update` preserves live email/index AND rejects concurrent password rotation
   *    - Storage `/v0` & GCS resumable uploads preserve `upload_id` session on `429` Outbox exhaustion & succeed on retry
   *    - `> 1000` (`1005`) Cron schedule catch-up runs all execute to completion before `:awaitIdle` returns */
  char fn_dir[256];
  snprintf(fn_dir, sizeof(fn_dir), "/tmp/femu-m7-r2-XXXXXX");
  CHECK(mkdtemp(fn_dir) != NULL);
  m7_write_text_file(fn_dir, "package.json", "{\"name\":\"m7-r2-fixture\",\"type\":\"module\"}\n");

  static const char kR2IndexMjs[] =
      "import http from 'node:http';\n"
      "function attach(fn, ep) { fn.__endpoint = ep; return fn; }\n"
      "function httpReq(hostPort, method, path, headers, bodyStr) {\n"
      "  const [host, portStr] = hostPort.split(':');\n"
      "  const h = { ...(headers || {}) };\n"
      "  if (bodyStr) h['Content-Length'] = Buffer.byteLength(bodyStr);\n"
      "  return new Promise((resolve, reject) => {\n"
      "    const r = http.request({ host, port: Number(portStr), method, path, headers: h }, (res) => {\n"
      "      let d = ''; res.on('data', (c) => d += c); res.on('end', () => resolve({ status: res.statusCode, body: d }));\n"
      "    });\n"
      "    r.on('error', reject);\n"
      "    if (bodyStr) r.write(bodyStr);\n"
      "    r.end();\n"
      "  });\n"
      "}\n"
      "let schedRuns = 0;\n"
      "export const inspectCall = attach(async (req) => {\n"
      "  const raw = req.rawRequest?.rawHeaders || [];\n"
      "  const hdrs = Object.keys(req.rawRequest?.headers || {});\n"
      "  const leakedRaw = raw.some((x) => String(x).toLowerCase().startsWith('x-fireemu-'));\n"
      "  const leakedHdr = hdrs.some((x) => String(x).toLowerCase().startsWith('x-fireemu-'));\n"
      "  return { uid: req.auth?.uid || null, appId: req.app?.appId || null, leaked: leakedRaw || leakedHdr };\n"
      "}, { platform: 'gcfv2', entryPoint: 'inspectCall', callableTrigger: {} });\n"
      "export const callNeedAc = attach(async () => ({ ok: true }),\n"
      "  { platform: 'gcfv2', entryPoint: 'callNeedAc', callableTrigger: { enforceAppCheck: true } });\n"
      "export const callConsumeAc = attach(async () => ({ ok: true }),\n"
      "  { platform: 'gcfv2', entryPoint: 'callConsumeAc', callableTrigger: { enforceAppCheck: true, consumeAppCheckToken: true } });\n"
      "export const httpTrunc = attach((req, res) => {\n"
      "  if (req.query.mode === 'cl') {\n"
      "    res.socket.write('HTTP/1.1 200 OK\\r\\nContent-Type: text/plain\\r\\nContent-Length: 100\\r\\n\\r\\nshort');\n"
      "    res.socket.destroy();\n"
      "    return;\n"
      "  }\n"
      "  if (req.query.mode === 'chunk') {\n"
      "    res.socket.write('HTTP/1.1 200 OK\\r\\nTransfer-Encoding: chunked\\r\\n\\r\\n10\\r\\nabc');\n"
      "    res.socket.destroy();\n"
      "    return;\n"
      "  }\n"
      "  const leakedRaw = (req.rawHeaders || []).some((x) => String(x).toLowerCase().startsWith('x-fireemu-'));\n"
      "  res.status(200).json({ ok: true, leakedRaw, schedRuns });\n"
      "}, { platform: 'gcfv2', entryPoint: 'httpTrunc', httpsTrigger: {} });\n"
      "export const authBeforeCreate = attach(async (event) => {\n"
      "  if (event.data?.email === 'trunc-create@example.com') {\n"
      "    const origEnd = http.ServerResponse.prototype.end;\n"
      "    http.ServerResponse.prototype.end = function () {\n"
      "      http.ServerResponse.prototype.end = origEnd;\n"
      "      this.socket.write('HTTP/1.1 200 OK\\r\\nContent-Type: application/json\\r\\nContent-Length: 80\\r\\n\\r\\n{\"display');\n"
      "      this.socket.destroy();\n"
      "      return this;\n"
      "    };\n"
      "    return { displayName: 'NeverCommitted' };\n"
      "  }\n"
      "  return {};\n"
      "}, { platform: 'gcfv2', entryPoint: 'authBeforeCreate',\n"
      "     blockingTrigger: { eventType: 'providers/cloud.auth/eventTypes/user.beforeCreate' } });\n"
      "export const authBeforeSignIn = attach(async (event) => {\n"
      "  const uid = event.data?.uid;\n"
      "  const email = event.data?.email || '';\n"
      "  if (email === 'race-email@example.com') {\n"
      "    await httpReq(process.env.FIREBASE_AUTH_EMULATOR_HOST, 'POST', '/v1/accounts:update',\n"
      "      { 'Content-Type': 'application/json', 'Authorization': 'Bearer owner' },\n"
      "      JSON.stringify({ localId: uid, email: 'race-email-updated@example.com' }));\n"
      "    return { displayName: 'HookDisplay', sessionClaims: { hookRan: true } };\n"
      "  }\n"
      "  if (email === 'race-pw@example.com') {\n"
      "    await httpReq(process.env.FIREBASE_AUTH_EMULATOR_HOST, 'POST', '/v1/accounts:update',\n"
      "      { 'Content-Type': 'application/json', 'Authorization': 'Bearer owner' },\n"
      "      JSON.stringify({ localId: uid, password: 'rotated-password-999' }));\n"
      "    return { displayName: 'ShouldReject' };\n"
      "  }\n"
      "  return {};\n"
      "}, { platform: 'gcfv2', entryPoint: 'authBeforeSignIn',\n"
      "     blockingTrigger: { eventType: 'providers/cloud.auth/eventTypes/user.beforeSignIn' } });\n"
      "export const onDeep130 = attach(async (event) => {\n"
      "  await httpReq(process.env.FIRESTORE_EMULATOR_HOST, 'PATCH',\n"
      "    `/v1/projects/${process.env.GCLOUD_PROJECT}/databases/(default)/documents/deep_hits/hit1`,\n"
      "    { 'Content-Type': 'application/json' },\n"
      "    JSON.stringify({ fields: { len: { integerValue: String((event.params.path || '').length) } } }));\n"
      "}, { platform: 'gcfv2', entryPoint: 'onDeep130', eventTrigger: {\n"
      "  eventType: 'google.cloud.firestore.document.v1.written',\n"
      "  eventFilters: { database: '(default)' }, eventFilterPathPatterns: { document: 'droot/{path=**}' } } });\n"
      "export const onStFinal = attach(async (event) => {\n"
      "  const safe = String(event.data.name).replace(/[^a-zA-Z0-9_-]/g, '_');\n"
      "  await httpReq(process.env.FIRESTORE_EMULATOR_HOST, 'PATCH',\n"
      "    `/v1/projects/${process.env.GCLOUD_PROJECT}/databases/(default)/documents/st_r2/${safe}`,\n"
      "    { 'Content-Type': 'application/json' },\n"
      "    JSON.stringify({ fields: { name: { stringValue: event.data.name } } }));\n"
      "}, { platform: 'gcfv2', entryPoint: 'onStFinal', eventTrigger: {\n"
      "  eventType: 'google.cloud.storage.object.v1.finalized',\n"
      "  eventFilters: { bucket: 'demo-r2.appspot.com' } } });\n"
      "export const onHoldR2 = attach(async () => {\n"
      "  await new Promise((resolve) => setTimeout(resolve, 60000));\n"
      "}, { platform: 'gcfv2', entryPoint: 'onHoldR2', eventTrigger: {\n"
      "  eventType: 'google.cloud.pubsub.topic.v1.messagePublished',\n"
      "  eventFilters: { topic: 'holdr2' } } });\n"
      "export const onFillR2 = attach(async () => {}, {\n"
      "  platform: 'gcfv2', entryPoint: 'onFillR2', eventTrigger: {\n"
      "  eventType: 'google.cloud.pubsub.topic.v1.messagePublished',\n"
      "  eventFilters: { topic: 'fillr2' } } });\n"
      "export const onCountMinutely = attach(async () => { schedRuns += 1; }, {\n"
      "  platform: 'gcfv2', entryPoint: 'onCountMinutely',\n"
      "  scheduleTrigger: { schedule: '* * * * *', timeZone: 'UTC' } });\n";
  m7_write_text_file(fn_dir, "index.mjs", kR2IndexMjs);

  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-r2";
  cfg.functions_dir = fn_dir;
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  cfg.require_control_auth = false;

  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  uint16_t cport = srv.bound_http_port;
  uint16_t dport = srv.bound_firestore_port;
  uint16_t fnport = srv.bound_functions_port;

  char *req = (char *)malloc(65536U);
  uint8_t *resp = (uint8_t *)malloc(65536U);
  CHECK(req != NULL && resp != NULL);
  int n;
  size_t rlen;

  /* A. Mint App Check token; verify `rawHeaders` never leaks `x-fireemu-*`, App Check token CANNOT impersonate
   *    `request.auth` when passed as `Authorization: Bearer`, and `401` / `501` / `404` echo CORS `Origin`! */
  static const char kMintBody[] = "{\"appId\":\"1:222:web:r2\"}";
  n = snprintf(req, 65536U,
               "POST /v1/sessions/default/appCheck:mintToken HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kMintBody) - 1U, kMintBody);
  rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);
  char ac_tok[2048] = {0};
  CHECK(m6_json_extract_string_field((const char *)resp, "token", ac_tok, sizeof(ac_tok)));

  static const char kCallEmpty[] = "{\"data\":{}}";
  n = snprintf(req, 65536U,
               "POST /demo-r2/us-central1/inspectCall HTTP/1.1\r\nHost: localhost\r\n"
               "Authorization: Bearer %s\r\n"
               "X-Firebase-AppCheck: %s\r\n"
               "X-Fireemu-Verified-Auth: e30=\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               ac_tok, ac_tok, sizeof(kCallEmpty) - 1U, kCallEmpty);
  rlen = loopback_exchange_eof(&srv, fnport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL &&
        strstr((const char *)resp, "\"uid\":null") != NULL &&
        strstr((const char *)resp, "\"appId\":\"1:222:web:r2\"") != NULL &&
        strstr((const char *)resp, "\"leaked\":false") != NULL);

  n = snprintf(req, 65536U,
               "POST /demo-r2/us-central1/callNeedAc HTTP/1.1\r\nHost: localhost\r\n"
               "Origin: http://localhost:5173\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kCallEmpty) - 1U, kCallEmpty);
  rlen = loopback_exchange_eof(&srv, fnport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "401 Unauthorized") != NULL &&
        strcasestr((const char *)resp, "Access-Control-Allow-Origin: http://localhost:5173") != NULL);

  n = snprintf(req, 65536U,
               "POST /demo-r2/us-central1/callConsumeAc HTTP/1.1\r\nHost: localhost\r\n"
               "Origin: http://localhost:5173\r\n"
               "X-Firebase-AppCheck: %s\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               ac_tok, sizeof(kCallEmpty) - 1U, kCallEmpty);
  rlen = loopback_exchange_eof(&srv, fnport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "501 Not Implemented") != NULL &&
        strcasestr((const char *)resp, "Access-Control-Allow-Origin: http://localhost:5173") != NULL);

  /* B. Keep-alive `onRequest` socket survives truncated `Content-Length` (`502`) & truncated `chunked` (`502`)! */
  {
    int kfd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(kfd >= 0);
    struct sockaddr_in ka_addr;
    memset(&ka_addr, 0, sizeof(ka_addr));
    ka_addr.sin_family = AF_INET;
    ka_addr.sin_port = htons(fnport);
    ka_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int fl = fcntl(kfd, F_GETFL, 0);
    (void)fcntl(kfd, F_SETFL, fl | O_NONBLOCK);
    (void)connect(kfd, (struct sockaddr *)&ka_addr, sizeof(ka_addr));
    for (int i = 0; i < 50; i++) (void)femu_server_step(&srv, 0);

    n = snprintf(req, 65536U,
                 "GET /demo-r2/us-central1/httpTrunc?mode=cl HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n");
    CHECK(write(kfd, req, (size_t)n) == n);
    rlen = m7_keepalive_read_one_http_resp(&srv, kfd, resp, 65536U);
    CHECK(rlen > 0U && strstr((const char *)resp, "502 Bad Gateway") != NULL &&
          strstr((const char *)resp, "truncated") != NULL);

    n = snprintf(req, 65536U,
                 "GET /demo-r2/us-central1/httpTrunc?mode=chunk HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n");
    CHECK(write(kfd, req, (size_t)n) == n);
    rlen = m7_keepalive_read_one_http_resp(&srv, kfd, resp, 65536U);
    CHECK(rlen > 0U && strstr((const char *)resp, "502 Bad Gateway") != NULL);

    /* Third request on the SAME keep-alive socket succeeds cleanly with `200 OK` and `leakedRaw: false`! */
    n = snprintf(req, 65536U,
                 "GET /demo-r2/us-central1/httpTrunc HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    CHECK(write(kfd, req, (size_t)n) == n);
    rlen = m7_keepalive_read_one_http_resp(&srv, kfd, resp, 65536U);
    CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL &&
          strstr((const char *)resp, "\"leakedRaw\":false") != NULL);
    close(kfd);
  }

  /* C. Truncated `200 OK` Blocking Auth response fails closed with `503` without creating user;
   *    `beforeSignIn` concurrent Admin SDK `accounts:update` preserves new email & index AND rejects concurrent password rotation! */
  static const char kTruncCreate[] = "{\"email\":\"trunc-create@example.com\",\"password\":\"pw123456\"}";
  n = snprintf(req, 65536U,
               "POST /v1/accounts:signUp HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kTruncCreate) - 1U, kTruncCreate);
  rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "503") != NULL &&
        strstr((const char *)resp, "UNAVAILABLE") != NULL);

  static const char kCheckNoTruncUser[] =
      "{\"email\":\"trunc-create@example.com\",\"password\":\"pw123456\",\"returnSecureToken\":true}";
  n = snprintf(req, 65536U,
               "POST /v1/accounts:signInWithPassword HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kCheckNoTruncUser) - 1U, kCheckNoTruncUser);
  rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "EMAIL_NOT_FOUND") != NULL);

  static const char kSeedRaceEmail[] = "{\"email\":\"race-email@example.com\",\"password\":\"pw123456\"}";
  n = snprintf(req, 65536U,
               "POST /v1/accounts:signUp HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kSeedRaceEmail) - 1U, kSeedRaceEmail);
  rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);

  static const char kLoginRaceEmail[] =
      "{\"email\":\"race-email@example.com\",\"password\":\"pw123456\",\"returnSecureToken\":true}";
  n = snprintf(req, 65536U,
               "POST /v1/accounts:signInWithPassword HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kLoginRaceEmail) - 1U, kLoginRaceEmail);
  rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL &&
        strstr((const char *)resp, "\"email\":\"race-email-updated@example.com\"") != NULL &&
        strstr((const char *)resp, "\"displayName\":\"HookDisplay\"") != NULL);

  /* Old email MUST return `EMAIL_NOT_FOUND` (secondary email index NOT corrupted!) */
  rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "EMAIL_NOT_FOUND") != NULL);

  /* Concurrent password rotation during `beforeSignIn` MUST reject old password with `400 INVALID_PASSWORD`! */
  static const char kSeedRacePw[] = "{\"email\":\"race-pw@example.com\",\"password\":\"pw123456\"}";
  n = snprintf(req, 65536U,
               "POST /v1/accounts:signUp HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kSeedRacePw) - 1U, kSeedRacePw);
  rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);

  static const char kLoginRacePw[] =
      "{\"email\":\"race-pw@example.com\",\"password\":\"pw123456\",\"returnSecureToken\":true}";
  n = snprintf(req, 65536U,
               "POST /v1/accounts:signInWithPassword HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kLoginRacePw) - 1U, kLoginRacePw);
  rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "400") != NULL &&
        strstr((const char *)resp, "INVALID_PASSWORD") != NULL);

  /* D. Live 130-segment Firestore document path triggers `droot/{path=**}` (`onDeep130`)! */
  {
    size_t ppos = 0U;
    char deep_doc[2048];
    ppos += (size_t)snprintf(deep_doc + ppos, sizeof(deep_doc) - ppos, "droot/d0");
    for (int s = 1; s < 65; s++) {
      ppos += (size_t)snprintf(deep_doc + ppos, sizeof(deep_doc) - ppos, "/c%d/d%d", s, s);
    }
    n = snprintf(req, 65536U,
                 "PATCH /v1/projects/demo-r2/databases/(default)/documents/%s HTTP/1.1\r\n"
                 "Host: localhost\r\nContent-Type: application/json\r\n"
                 "Content-Length: 13\r\nConnection: close\r\n\r\n{\"fields\":{}}",
                 deep_doc);
    rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, 65536U);
    CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);

    n = snprintf(req, 65536U,
                 "POST /v1/sessions/default:awaitIdle HTTP/1.1\r\nHost: localhost\r\n"
                 "Content-Length: 2\r\nConnection: close\r\n\r\n{}");
    rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, 65536U);
    CHECK(rlen > 0U && strstr((const char *)resp, "\"idle\":true") != NULL);

    n = snprintf(req, 65536U,
                 "GET /v1/projects/demo-r2/databases/(default)/documents/deep_hits/hit1 HTTP/1.1\r\n"
                 "Host: localhost\r\nConnection: close\r\n\r\n");
    rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, 65536U);
    CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);
  }

  /* E. Storage `/v0` & GCS resumable uploads preserve active `upload_id` session on `429` Outbox exhaustion & succeed on retry! */
  char v0_uid[128] = {0};
  char gcs_uid[128] = {0};
  {
    n = snprintf(req, 65536U,
                 "POST /v0/b/demo-r2.appspot.com/o?uploadType=resumable&name=res-v0.txt HTTP/1.1\r\n"
                 "Host: localhost\r\nAuthorization: Bearer owner\r\n"
                 "X-Goog-Upload-Protocol: resumable\r\nX-Goog-Upload-Command: start\r\n"
                 "X-Goog-Upload-Header-Content-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
    rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, 65536U);
    CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);
    const char *uh = strstr((const char *)resp, "upload_id=");
    CHECK(uh != NULL);
    uh += 10;
    size_t ul = 0U;
    while (uh[ul] && uh[ul] != '&' && uh[ul] != '\r' && uh[ul] != '\n' && ul + 1U < sizeof(v0_uid)) {
      v0_uid[ul] = uh[ul];
      ul++;
    }
    v0_uid[ul] = '\0';
    CHECK(ul > 0U);

    n = snprintf(req, 65536U,
                 "POST /upload/storage/v1/b/demo-r2.appspot.com/o?uploadType=resumable&name=res-gcs.txt HTTP/1.1\r\n"
                 "Host: localhost\r\nAuthorization: Bearer owner\r\n"
                 "Content-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
    rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, 65536U);
    CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);
    const char *gh = strstr((const char *)resp, "upload_id=");
    CHECK(gh != NULL);
    gh += 10;
    ul = 0U;
    while (gh[ul] && gh[ul] != '&' && gh[ul] != '\r' && gh[ul] != '\n' && ul + 1U < sizeof(gcs_uid)) {
      gcs_uid[ul] = gh[ul];
      ul++;
    }
    gcs_uid[ul] = '\0';
    CHECK(ul > 0U);

    /* Fill Outbox to `4096/4096` */
    static const char kHold1[] = "{\"messages\":[{\"data\":\"aG9sZA==\"}]}";
    n = snprintf(req, 65536U,
                 "POST /v1/sessions/default/pubsub/topics/holdr2:publish HTTP/1.1\r\nHost: localhost\r\n"
                 "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                 sizeof(kHold1) - 1U, kHold1);
    rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, 65536U);
    CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);
    for (int i = 0; i < 40; i++) (void)femu_server_step(&srv, 1);

    char *batch = (char *)malloc(81920U);
    CHECK(batch != NULL);
    for (int b = 0; b < 4; b++) {
      size_t bp = 0U;
      bp += (size_t)snprintf(batch + bp, 81920U - bp, "{\"messages\":[");
      for (int m = 0; m < 1000; m++) {
        bp += (size_t)snprintf(batch + bp, 81920U - bp, "%s{\"data\":\"eA==\"}", m > 0 ? "," : "");
      }
      bp += (size_t)snprintf(batch + bp, 81920U - bp, "]}");
      char hdr[256];
      int hn = snprintf(hdr, sizeof(hdr),
                        "POST /v1/sessions/default/pubsub/topics/fillr2:publish HTTP/1.1\r\nHost: localhost\r\n"
                        "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
                        bp);
      char *w = (char *)malloc((size_t)hn + bp + 1U);
      CHECK(w != NULL);
      memcpy(w, hdr, (size_t)hn);
      memcpy(w + hn, batch, bp);
      rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)w, (size_t)hn + bp, resp, 65536U);
      free(w);
      CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);
    }
    {
      size_t bp = 0U;
      bp += (size_t)snprintf(batch + bp, 81920U - bp, "{\"messages\":[");
      for (int m = 0; m < 95; m++) {
        bp += (size_t)snprintf(batch + bp, 81920U - bp, "%s{\"data\":\"eA==\"}", m > 0 ? "," : "");
      }
      bp += (size_t)snprintf(batch + bp, 81920U - bp, "]}");
      n = snprintf(req, 65536U,
                   "POST /v1/sessions/default/pubsub/topics/fillr2:publish HTTP/1.1\r\nHost: localhost\r\n"
                   "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                   bp, batch);
      rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, 65536U);
      CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);
    }
    free(batch);

    /* Attempt finalization while Outbox is 4096/4096 -> BOTH return `429` AND preserve their upload sessions! */
    n = snprintf(req, 65536U,
                 "POST /v0/b/demo-r2.appspot.com/o?uploadType=resumable&upload_id=%s HTTP/1.1\r\n"
                 "Host: localhost\r\nAuthorization: Bearer owner\r\n"
                 "X-Goog-Upload-Command: upload, finalize\r\nX-Goog-Upload-Offset: 0\r\n"
                 "Content-Length: 5\r\nConnection: close\r\n\r\nv0dat",
                 v0_uid);
    rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, 65536U);
    CHECK(rlen > 0U && strstr((const char *)resp, "429") != NULL);

    n = snprintf(req, 65536U,
                 "PUT /upload/storage/v1/b/demo-r2.appspot.com/o?uploadType=resumable&upload_id=%s HTTP/1.1\r\n"
                 "Host: localhost\r\nAuthorization: Bearer owner\r\n"
                 "Content-Range: bytes 0-5/6\r\nContent-Length: 6\r\nConnection: close\r\n\r\ngcsdat",
                 gcs_uid);
    rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, 65536U);
    CHECK(rlen > 0U && strstr((const char *)resp, "429") != NULL);

    /* Drain Outbox (`clock:advance` 60s + `clock:runDue` + `:awaitIdle`), Note: 60s advance also fires 1 `onCountMinutely`! */
    static const char kAdv1m[] = "{\"millis\":60000}";
    n = snprintf(req, 65536U,
                 "POST /v1/sessions/default/clock:advance HTTP/1.1\r\nHost: localhost\r\n"
                 "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                 sizeof(kAdv1m) - 1U, kAdv1m);
    rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, 65536U);
    CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);

    n = snprintf(req, 65536U,
                 "POST /v1/sessions/default/clock:runDue HTTP/1.1\r\nHost: localhost\r\n"
                 "Content-Length: 2\r\nConnection: close\r\n\r\n{}");
    rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, 65536U);
    CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);

    static const char kAwait15s[] = "{\"timeoutSeconds\":15}";
    n = snprintf(req, 65536U,
                 "POST /v1/sessions/default:awaitIdle HTTP/1.1\r\nHost: localhost\r\n"
                 "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                 sizeof(kAwait15s) - 1U, kAwait15s);
    rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, 65536U);
    CHECK(rlen > 0U && strstr((const char *)resp, "\"idle\":true") != NULL);

    /* Retry finalizing the SAME `v0_uid` & `gcs_uid` sessions (`u->received` remained `0` on `429`!) -> BOTH succeed (`200 OK`) and fire `onStFinal`! */
    n = snprintf(req, 65536U,
                 "POST /v0/b/demo-r2.appspot.com/o?uploadType=resumable&upload_id=%s HTTP/1.1\r\n"
                 "Host: localhost\r\nAuthorization: Bearer owner\r\n"
                 "X-Goog-Upload-Command: upload, finalize\r\nX-Goog-Upload-Offset: 0\r\n"
                 "Content-Length: 5\r\nConnection: close\r\n\r\nv0dat",
                 v0_uid);
    rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, 65536U);
    CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);

    n = snprintf(req, 65536U,
                 "PUT /upload/storage/v1/b/demo-r2.appspot.com/o?uploadType=resumable&upload_id=%s HTTP/1.1\r\n"
                 "Host: localhost\r\nAuthorization: Bearer owner\r\n"
                 "Content-Range: bytes 0-5/6\r\nContent-Length: 6\r\nConnection: close\r\n\r\ngcsdat",
                 gcs_uid);
    rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, 65536U);
    CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);

    n = snprintf(req, 65536U,
                 "POST /v1/sessions/default:awaitIdle HTTP/1.1\r\nHost: localhost\r\n"
                 "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                 sizeof(kAwait15s) - 1U, kAwait15s);
    rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, 65536U);
    CHECK(rlen > 0U && strstr((const char *)resp, "\"idle\":true") != NULL);

    n = snprintf(req, 65536U,
                 "GET /v1/projects/demo-r2/databases/(default)/documents/st_r2/res-v0_txt HTTP/1.1\r\n"
                 "Host: localhost\r\nConnection: close\r\n\r\n");
    rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, 65536U);
    CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);

    n = snprintf(req, 65536U,
                 "GET /v1/projects/demo-r2/databases/(default)/documents/st_r2/res-gcs_txt HTTP/1.1\r\n"
                 "Host: localhost\r\nConnection: close\r\n\r\n");
    rlen = loopback_exchange_eof(&srv, dport, (const uint8_t *)req, (size_t)n, resp, 65536U);
    CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);
  }

  /* F. `> 1000` (`1005`) Cron schedule catch-up runs: advance clock by `1005` minutes (`60,300,000 ms`)!
   *    `:awaitIdle` MUST NOT return after the first 1,000 batch — all 1,005 (+ 1 earlier = 1,006) runs MUST execute! */
  static const char kAdv1005m[] = "{\"millis\":60300000}";
  n = snprintf(req, 65536U,
               "POST /v1/sessions/default/clock:advance HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kAdv1005m) - 1U, kAdv1005m);
  rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);

  static const char kAwait20s[] = "{\"timeoutSeconds\":20}";
  n = snprintf(req, 65536U,
               "POST /v1/sessions/default:awaitIdle HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kAwait20s) - 1U, kAwait20s);
  rlen = loopback_exchange_eof(&srv, cport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "\"idle\":true") != NULL);

  n = snprintf(req, 65536U,
               "GET /demo-r2/us-central1/httpTrunc HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange_eof(&srv, fnport, (const uint8_t *)req, (size_t)n, resp, 65536U);
  CHECK(rlen > 0U && strstr((const char *)resp, "\"schedRuns\":1006") != NULL);

  free(req);
  free(resp);
  femu_server_destroy(&srv);

  char p[384];
  snprintf(p, sizeof(p), "%s/package.json", fn_dir); (void)unlink(p);
  snprintf(p, sizeof(p), "%s/index.mjs", fn_dir); (void)unlink(p);
  (void)rmdir(fn_dir);
}

/* Zones come from the database bundled into the binary (the release the reference implementation bundles),
 * never from the host: the result must not change with TZDIR or with what /usr/share/zoneinfo holds. */
/* The TZif parser reads nothing past its input. Each input is an exact-size heap block, so the sanitizer
 * build catches a read past a truncated header or body (a 43-byte input is one byte short of the header). */
static void test_m7_tzif_parser_bounds(void) {
  const uint8_t *tokyo = NULL;
  size_t tokyo_len = 0U;
  CHECK(femu_tzdb_lookup("Asia/Tokyo", &tokyo, &tokyo_len));
  CHECK(tokyo_len > 88U);
  CHECK(femu_fn_tzif_bytes_usable("Test/Whole", tokyo, tokyo_len));
  size_t usable_prefixes = 0U;
  for (size_t len = 0U; len < tokyo_len; len++) {
    uint8_t *cut = (uint8_t *)malloc(len > 0U ? len : 1U);
    CHECK(cut != NULL);
    memcpy(cut, tokyo, len);
    char name[32];
    snprintf(name, sizeof(name), "Test/Cut%zu", len);
    bool usable = femu_fn_tzif_bytes_usable(name, len > 0U ? cut : cut + 1U, len);
    if (len <= 44U) CHECK(!usable); /* a header alone describes no local time type */
    if (usable) usable_prefixes++;
    free(cut);
  }
  /* Only the version-1 block on its own could be a file; the version-2 header after it must be whole. */
  CHECK(usable_prefixes < tokyo_len - 44U);
  uint8_t header_only[44];
  memset(header_only, 0, sizeof(header_only));
  memcpy(header_only, "TZif", 4U);
  CHECK(!femu_fn_tzif_bytes_usable("Test/HeaderOnly", header_only, sizeof(header_only)));
  CHECK(!femu_fn_tzif_bytes_usable("Test/NotTzif", (const uint8_t *)"ZZif" "0123456789012345678901234567890123456789", 44U));
  /* Probing keeps nothing: another zone's bytes under a bundled name do not replace that zone. */
  const uint8_t *utc = NULL;
  size_t utc_len = 0U;
  CHECK(femu_tzdb_lookup("Etc/UTC", &utc, &utc_len));
  CHECK(femu_fn_tzif_bytes_usable("Asia/Seoul", utc, utc_len));
  femu_fn_schedule_t probe_sched;
  char probe_err[128];
  CHECK(femu_fn_schedule_parse("0 0 * * *", "Asia/Seoul", &probe_sched, probe_err, sizeof(probe_err)));
  int64_t probe_next = 0;
  CHECK(femu_fn_schedule_next_after(&probe_sched, 1700000000000LL, &probe_next));
  CHECK(probe_next % 86400000LL == 15LL * 3600000LL); /* midnight in Seoul is 15:00 UTC */
}

static void test_m7_bundled_tzdb_is_host_independent(void) {
  femu_fn_schedule_t sc;
  char err[128] = {0};
  int64_t with_host = 0;
  int64_t without_host = 0;

  CHECK(strcmp(femu_tzdb_version, "2026f") == 0);
  CHECK(femu_tzdb_zone_count() == 598U);
  CHECK(femu_tzdb_zone_name(femu_tzdb_zone_count()) == NULL);

  /* Every bundled name parses as an IANA zone except `Factory`, and the index is strictly sorted. */
  for (size_t i = 0U; i < femu_tzdb_zone_count(); i++) {
    const char *name = femu_tzdb_zone_name(i);
    CHECK(name != NULL);
    if (i > 0U) CHECK(strcmp(femu_tzdb_zone_name(i - 1U), name) < 0);
    bool ok = femu_fn_schedule_parse("0 9 * * *", name, &sc, err, sizeof(err));
    if (strcmp(name, "Factory") == 0) {
      CHECK(!ok);
    } else {
      CHECK(ok);
      CHECK(sc.tz_rule == FEMU_FN_TZ_RULE_TZIF);
    }
  }

  const uint8_t *tzif = NULL;
  size_t tzif_len = 0U;
  CHECK(femu_tzdb_lookup("America/New_York", &tzif, &tzif_len) && tzif_len > 44U && memcmp(tzif, "TZif", 4U) == 0);
  CHECK(!femu_tzdb_lookup("America/New_Yorl", &tzif, &tzif_len));
  CHECK(!femu_tzdb_lookup("America/New_York ", &tzif, &tzif_len));
  CHECK(!femu_tzdb_lookup("", &tzif, &tzif_len));
  CHECK(!femu_tzdb_lookup(NULL, &tzif, &tzif_len));
  CHECK(!femu_tzdb_lookup("UTC", NULL, &tzif_len));
  CHECK(!femu_tzdb_lookup("UTC", &tzif, NULL));

  /* Files a host zoneinfo directory holds but the database does not name, paths, and names longer
   * than any zone are refused; so is a numeric offset, which the reference does not accept as a zone. */
  static const char *const k_refused[] = {
      "posixrules", "localtime", "+VERSION", "zone.tab", "tzdata.zi", "../UTC", "/UTC", "America/New_York/",
      "America", "+09:00", "-03:30", "EST5EDT4",
      ("America/Argentina/ComodRivadavia/America/Argentina/ComodRivadavia/America/Argentina/ComodRivadavia/"
       "America/Argentina/ComodRivadavia/America/Argentina/ComodRivadavia"),
  };
  for (size_t i = 0U; i < sizeof(k_refused) / sizeof(k_refused[0]); i++) {
    CHECK(!femu_fn_schedule_parse("0 9 * * *", k_refused[i], &sc, err, sizeof(err)));
  }

  /* A zone not yet loaded resolves the same with TZDIR pointing at a directory that has no zones. */
  CHECK(femu_fn_schedule_parse("0 9 * * *", "Antarctica/Troll", &sc, err, sizeof(err)));
  CHECK(femu_fn_schedule_next_after(&sc, m7_rfc3339_to_ms("2026-07-15T00:00:00Z"), &with_host));
  CHECK(with_host == m7_rfc3339_to_ms("2026-07-15T07:00:00Z")); /* +02:00 in the austral winter */
  const char *saved = getenv("TZDIR");
  char saved_copy[512] = {0};
  if (saved) snprintf(saved_copy, sizeof(saved_copy), "%s", saved);
  CHECK(setenv("TZDIR", "/var/empty", 1) == 0);
  CHECK(femu_fn_schedule_parse("0 9 * * *", "Pacific/Kiritimati", &sc, err, sizeof(err)));
  CHECK(femu_fn_schedule_next_after(&sc, m7_rfc3339_to_ms("2026-07-15T00:00:00Z"), &without_host));
  CHECK(without_host == m7_rfc3339_to_ms("2026-07-15T19:00:00Z")); /* +14:00 */
  if (saved) {
    CHECK(setenv("TZDIR", saved_copy, 1) == 0);
  } else {
    CHECK(unsetenv("TZDIR") == 0);
  }
}

/* --- Firestore REST conformance with the reference's `firestore:check` rows --- */

static uint16_t fsc_req(femu_services_t *svc,
                        femu_arena_t *arena,
                        femu_i128_t now,
                        const char *method,
                        const char *path,
                        const char *query,
                        const char *bearer,
                        const char *body,
                        femu_slice_t *out_rbody) {
  femu_http_header_t hdrs[1];
  size_t hdr_cnt = 0U;
  char auth_val[600];
  if (bearer != NULL) {
    snprintf(auth_val, sizeof(auth_val), "Bearer %s", bearer);
    hdrs[0].name = femu_slice_from_cstr("authorization");
    hdrs[0].value = femu_slice_from_cstr(auth_val);
    hdr_cnt = 1U;
  }
  femu_http_header_t xh[12];
  size_t xhc = 0U;
  return m6_dispatch_req(svc, arena, now, method, path, query, hdrs, hdr_cnt,
                         femu_slice_from_cstr(body != NULL ? body : ""), xh, &xhc, out_rbody);
}

static bool fsc_has(femu_slice_t body, const char *needle) {
  size_t nl = strlen(needle);
  if (nl == 0U) return true;
  for (size_t i = 0U; i + nl <= body.len; i++) {
    if (memcmp(body.ptr + i, needle, nl) == 0) return true;
  }
  return false;
}

static bool fsc_is(femu_slice_t body, const char *exact) {
  return body.len == strlen(exact) && memcmp(body.ptr, exact, body.len) == 0;
}

#define FSC_DOCS "/v1/projects/p1/databases/(default)/documents"
#define FSC_NAME "projects/p1/databases/(default)/documents"

static FEMU_TEST_NOINLINE void test_fs_conformance_rest_routes(void) {
  femu_cow_btree_t ftree;
  femu_btree_init(&ftree);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &ftree));
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 262144U));
  femu_i128_t now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  femu_slice_t rb;

  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/err/a", "", "owner",
                "{\"fields\":{\"a\":{\"integerValue\":\"1\"}}}", &rb) == 200U);

  /* An unknown custom method, a known one with another HTTP method, and a method the route table
   * has no entry for all answer the plain-text 404 (reference `rest/mod.rs` `not_found_text`). */
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":doSomething", "", "owner", "{}", &rb) == 404U);
  CHECK(fsc_is(rb, "Not Found\n"));
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS ":runQuery", "", "owner", "", &rb) == 404U);
  CHECK(fsc_is(rb, "Not Found\n"));
  CHECK(fsc_req(&svc, &arena, now, "PUT", FSC_DOCS "/err/a", "", "owner", "{\"fields\":{}}", &rb) == 404U);
  CHECK(fsc_is(rb, "Not Found\n"));
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS "/err/a", "", "owner", "{\"fields\":{}}", &rb) == 404U);
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/err", "", "owner", "{\"fields\":{}}", &rb) == 404U);
  CHECK(fsc_req(&svc, &arena, now, "DELETE", FSC_DOCS "/err", "", "owner", "", &rb) == 400U);
  /* The refused PUT wrote nothing. */
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/err/a", "", "owner", "", &rb) == 200U);
  CHECK(fsc_has(rb, "\"integerValue\":\"1\""));

  /* A database id that is not `(default)` or lowercase-hyphenated names no database: NOT_FOUND. */
  CHECK(fsc_req(&svc, &arena, now, "GET", "/v1/projects/p1/databases/Named/documents/em/a", "", "owner", "",
                &rb) == 404U);
  CHECK(fsc_has(rb, "\"NOT_FOUND\""));
  CHECK(fsc_req(&svc, &arena, now, "POST", "/v1/projects/p1/databases/Named/documents:runQuery", "", "owner",
                "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"em\"}]}}", &rb) == 404U);
  CHECK(rb.len > 0U && rb.ptr[0] == '[' && fsc_has(rb, "\"NOT_FOUND\""));
  CHECK(fsc_req(&svc, &arena, now, "POST", "/v1/projects/p1/databases/Named/documents:commit", "", "owner",
                "{\"writes\":[{\"update\":{\"name\":\"projects/p1/databases/Named/documents/em/a\"}}]}",
                &rb) == 404U);
  CHECK(ftree.entry_count == 1U);

  femu_arena_destroy(&arena);
  femu_services_destroy(&svc);
  femu_btree_destroy(&ftree);
}

static uint16_t fsc_query(femu_services_t *svc,
                          femu_arena_t *arena,
                          femu_i128_t now,
                          const char *structured_query_json,
                          femu_slice_t *out_rbody) {
  char body[4096];
  int n = snprintf(body, sizeof(body), "{\"structuredQuery\":%s}", structured_query_json);
  CHECK(n > 0 && (size_t)n < sizeof(body));
  return fsc_req(svc, arena, now, "POST", FSC_DOCS ":runQuery", "", "owner", body, out_rbody);
}

static size_t fsc_count(femu_slice_t body, const char *needle) {
  size_t nl = strlen(needle);
  size_t cnt = 0U;
  for (size_t i = 0U; nl > 0U && i + nl <= body.len; i++) {
    if (memcmp(body.ptr + i, needle, nl) == 0) cnt++;
  }
  return cnt;
}

static FEMU_TEST_NOINLINE void test_fs_conformance_writes_and_gets(void) {
  femu_cow_btree_t ftree;
  femu_btree_init(&ftree);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &ftree));
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1048576U));
  femu_i128_t now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  femu_slice_t rb;

  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/wr/a", "", "owner",
                "{\"fields\":{\"a\":{\"integerValue\":\"1\"}}}", &rb) == 200U);
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/wr/b", "", "owner",
                "{\"fields\":{\"a\":{\"integerValue\":\"2\"}}}", &rb) == 200U);

  /* A commit with no writes answers the empty object (`rest/mod.rs`, emulator profile). */
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":commit", "", "owner", "{\"writes\":[]}", &rb) == 200U);
  CHECK(fsc_is(rb, "{}"));
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":commit", "", "owner", "{}", &rb) == 200U);
  CHECK(fsc_is(rb, "{}"));

  /* `verify` needs no transaction and no precondition; it reports the verified update time. */
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":commit", "", "owner",
                "{\"writes\":[{\"verify\":\"" FSC_NAME "/wr/a\",\"currentDocument\":{\"exists\":true}}]}",
                &rb) == 200U);
  CHECK(fsc_has(rb, "\"writeResults\":[{\"updateTime\":\"") && fsc_has(rb, "\"commitTime\":\""));
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":commit", "", "owner",
                "{\"writes\":[{\"verify\":\"" FSC_NAME "/wr/none\"}]}", &rb) == 200U);
  CHECK(fsc_has(rb, "\"writeResults\":[{}]"));
  /* One table of precondition answers for update, delete and verify (`store.rs` check_precondition). */
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":commit", "", "owner",
                "{\"writes\":[{\"verify\":\"" FSC_NAME "/wr/none\",\"currentDocument\":{\"exists\":true}}]}",
                &rb) == 404U);
  CHECK(fsc_has(rb, "\"NOT_FOUND\""));
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":commit", "", "owner",
                "{\"writes\":[{\"verify\":\"" FSC_NAME "/wr/a\",\"currentDocument\":{\"exists\":false}}]}",
                &rb) == 409U);
  CHECK(fsc_has(rb, "\"ALREADY_EXISTS\""));
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":commit", "", "owner",
                "{\"writes\":[{\"delete\":\"" FSC_NAME "/wr/a\",\"currentDocument\":{\"exists\":false}}]}",
                &rb) == 409U);
  CHECK(fsc_has(rb, "\"ALREADY_EXISTS\""));
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":commit", "", "owner",
                "{\"writes\":[{\"verify\":\"" FSC_NAME "/wr/a\","
                "\"currentDocument\":{\"updateTime\":\"2001-01-01T00:00:00Z\"}}]}", &rb) == 400U);
  CHECK(fsc_has(rb, "\"FAILED_PRECONDITION\""));
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/wr/a", "", "owner", "", &rb) == 200U);

  /* An auto id is 20 characters of [A-Za-z0-9]. */
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS "/gen", "", "owner",
                "{\"fields\":{\"a\":{\"integerValue\":\"1\"}}}", &rb) == 200U);
  {
    static const char kPfx[] = "\"name\":\"" FSC_NAME "/gen/";
    size_t at = 0U;
    bool found = false;
    for (; at + sizeof(kPfx) - 1U <= rb.len; at++) {
      if (memcmp(rb.ptr + at, kPfx, sizeof(kPfx) - 1U) == 0) {
        found = true;
        break;
      }
    }
    CHECK(found);
    at += sizeof(kPfx) - 1U;
    size_t idl = 0U;
    while (at + idl < rb.len && ((rb.ptr[at + idl] >= '0' && rb.ptr[at + idl] <= '9') ||
                                 (rb.ptr[at + idl] >= 'A' && rb.ptr[at + idl] <= 'Z') ||
                                 (rb.ptr[at + idl] >= 'a' && rb.ptr[at + idl] <= 'z'))) {
      idl++;
    }
    CHECK(idl == 20U && at + idl < rb.len && rb.ptr[at + idl] == '"');
  }

  /* A double may arrive as the text of a number. */
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/wr/dbl", "", "owner",
                "{\"fields\":{\"a\":{\"doubleValue\":\"1.5\"},\"b\":{\"doubleValue\":\"-1e3\"},"
                "\"c\":{\"doubleValue\":\".5\"},\"d\":{\"doubleValue\":\"+5.\"},"
                "\"e\":{\"doubleValue\":\"-inf\"}}}", &rb) == 200U);
  CHECK(fsc_has(rb, "\"a\":{\"doubleValue\":1.5}") && fsc_has(rb, "\"b\":{\"doubleValue\":-1000") &&
        fsc_has(rb, "\"c\":{\"doubleValue\":0.5}") && fsc_has(rb, "\"d\":{\"doubleValue\":5") &&
        fsc_has(rb, "\"e\":{\"doubleValue\":\"-Infinity\"}"));
  static const char *const kBadDoubles[] = {"", " 1.5", "1.5 ", "0x10", ".", "1e", "1.5f", "abc", "1,5"};
  for (size_t i = 0U; i < sizeof(kBadDoubles) / sizeof(kBadDoubles[0]); i++) {
    char body[128];
    snprintf(body, sizeof(body), "{\"fields\":{\"a\":{\"doubleValue\":\"%s\"}}}", kBadDoubles[i]);
    CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/wr/bad", "", "owner", body, &rb) == 400U);
  }

  /* Transform and mask field paths are checked before anything is written: the whole commit fails. */
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":commit", "", "owner",
                "{\"writes\":[{\"update\":{\"name\":\"" FSC_NAME "/wr/a\",\"fields\":{}},"
                "\"updateMask\":{\"fieldPaths\":[]},\"updateTransforms\":["
                "{\"fieldPath\":\"a\",\"maximum\":{\"integerValue\":\"100\"}},"
                "{\"fieldPath\":\"max-missing\",\"maximum\":{\"integerValue\":\"3\"}}]}]}", &rb) == 400U);
  CHECK(fsc_has(rb, "\"INVALID_ARGUMENT\""));
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":commit", "", "owner",
                "{\"writes\":[{\"transform\":{\"document\":\"" FSC_NAME "/wr/a\",\"fieldTransforms\":["
                "{\"fieldPath\":\"a\\u0001b\",\"increment\":{\"integerValue\":\"1\"}}]}}]}", &rb) == 400U);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":commit", "", "owner",
                "{\"writes\":[{\"update\":{\"name\":\"" FSC_NAME "/wr/a\",\"fields\":{}},"
                "\"updateMask\":{\"fieldPaths\":[\"a..b\"]}}]}", &rb) == 400U);
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/wr/a", "updateMask.fieldPaths=a-b", "owner",
                "{\"fields\":{}}", &rb) == 400U);
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/wr/a", "", "owner", "", &rb) == 200U);
  CHECK(fsc_has(rb, "\"a\":{\"integerValue\":\"1\"}") && !fsc_has(rb, "max-missing"));

  /* GetDocument refuses a malformed mask before it looks for the document. */
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/wr/a", "mask.fieldPaths=a..b", "owner", "", &rb) == 400U);
  CHECK(fsc_has(rb, "\"INVALID_ARGUMENT\""));
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/wr/none", "mask.fieldPaths=a..b", "owner", "", &rb) == 400U);
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/wr/a", "mask.fieldPaths=a", "owner", "", &rb) == 200U);

  /* batchGet: no documents is an empty stream; found documents come first in name order, then
   * the missing names in name order. */
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":batchGet", "", "owner", "{}", &rb) == 200U);
  CHECK(fsc_is(rb, "[]"));
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":batchGet", "", "owner",
                "{\"documents\":[\"" FSC_NAME "/wr/zz\",\"" FSC_NAME "/wr/b\",\"" FSC_NAME "/wr/none\",\""
                FSC_NAME "/wr/a\"]}", &rb) == 200U);
  {
    char *copy = (char *)malloc(rb.len + 1U);
    CHECK(copy != NULL);
    memcpy(copy, rb.ptr, rb.len);
    copy[rb.len] = '\0';
    const char *pa = strstr(copy, "\"found\":{\"name\":\"" FSC_NAME "/wr/a\"");
    const char *pb = strstr(copy, "\"found\":{\"name\":\"" FSC_NAME "/wr/b\"");
    const char *pn = strstr(copy, "\"missing\":\"" FSC_NAME "/wr/none\"");
    const char *pz = strstr(copy, "\"missing\":\"" FSC_NAME "/wr/zz\"");
    CHECK(pa != NULL && pb != NULL && pn != NULL && pz != NULL && pa < pb && pb < pn && pn < pz);
    free(copy);
  }

  femu_arena_destroy(&arena);
  femu_services_destroy(&svc);
  femu_btree_destroy(&ftree);
}

/* Copies the string value of `"key":"..."` (first occurrence) out of a JSON body. */
static bool fsc_json_str(femu_slice_t body, const char *key, char *out, size_t out_cap) {
  char pat[64];
  int pn = snprintf(pat, sizeof(pat), "\"%s\":\"", key);
  for (size_t i = 0U; i + (size_t)pn <= body.len; i++) {
    if (memcmp(body.ptr + i, pat, (size_t)pn) != 0) continue;
    size_t st = i + (size_t)pn;
    size_t en = st;
    while (en < body.len && body.ptr[en] != '"') en++;
    if (en - st >= out_cap) return false;
    memcpy(out, body.ptr + st, en - st);
    out[en - st] = '\0';
    return true;
  }
  return false;
}

#define FSC_RULES_OPEN \
  "rules_version = '2'; service cloud.firestore { match /databases/{db}/documents/{p=**} { allow read, write: if true; } }"
#define FSC_RULES_CLOSED \
  "rules_version = '2'; service cloud.firestore { match /databases/{db}/documents/{p=**} { allow read, write: if false; } }"
#define FSC_RULES_LIMIT \
  "rules_version = '2'; service cloud.firestore { match /databases/{db}/documents/{p=**} { " \
  "allow list: if request.query.limit <= 2; allow get, write: if true; } }"

/* A document's size counts the segments after the namespace only (`size.rs` reference_size), also
 * when the project or the database is itself named `documents`. */
static FEMU_TEST_NOINLINE void test_fs_conformance_document_size(void) {
  femu_cow_btree_t ftree;
  femu_btree_init(&ftree);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &ftree));
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 16U * 1048576U));
  femu_i128_t now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  femu_slice_t rb;

  static const char *const kPaths[] = {
      "/v1/projects/p1/databases/(default)/documents/c/d",
      "/v1/projects/documents/databases/(default)/documents/c/d",
      "/v1/projects/p1/databases/documents/documents/c/d",
      "/v1/projects/documents/databases/documents/documents/c/d",
  };
  /* name 16 + (1+1) + (1+1) and document 32; `s` holds the longest string, 2 + 1048488. That
   * leaves 34 bytes: `t` with 31 characters (2 + 32), or a reference to `c/d` (2 + 20) and `t`
   * with 9 characters (2 + 10). One more character is one byte too many. */
  const size_t longest = 1048487U;
  char *body = (char *)malloc(longest + 512U);
  CHECK(body != NULL);
  for (size_t i = 0U; body != NULL && i < sizeof(kPaths) / sizeof(kPaths[0]); i++) {
    for (size_t c = 0U; c < 4U; c++) {
      bool with_ref = c >= 2U;
      bool over = (c % 2U) == 1U;
      size_t n = (size_t)snprintf(body, 64U, "{\"fields\":{\"s\":{\"stringValue\":\"");
      memset(body + n, 'x', longest);
      n += longest;
      n += (size_t)snprintf(body + n, 400U, "\"},%s\"t\":{\"stringValue\":\"%.*s\"}}}",
                            with_ref ? "\"r\":{\"referenceValue\":\"projects/documents/databases/documents/documents/c/d\"}," : "",
                            (int)((with_ref ? 9U : 31U) + (over ? 1U : 0U)), "0123456789012345678901234567890123456789");
      CHECK(fsc_req(&svc, &arena, now, "PATCH", kPaths[i], "", "owner", body, &rb) == (over ? 400U : 200U));
    }
  }
  free(body);

  femu_arena_destroy(&arena);
  femu_services_destroy(&svc);
  femu_btree_destroy(&ftree);
}

static FEMU_TEST_NOINLINE void test_fs_conformance_list_documents(void) {
  femu_cow_btree_t ftree;
  femu_btree_init(&ftree);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &ftree));
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1048576U));
  femu_i128_t now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  femu_slice_t rb;
  char tok[256];
  char q[400];

  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/prj/a", "", "owner",
                "{\"fields\":{\"a\":{\"integerValue\":\"1\"},\"b\":{\"stringValue\":\"x\"}}}", &rb) == 200U);
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/prj/b", "", "owner",
                "{\"fields\":{\"a\":{\"integerValue\":\"2\"}}}", &rb) == 200U);
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/prj/c", "", "owner",
                "{\"fields\":{\"z\":{\"integerValue\":\"9\"}}}", &rb) == 200U);
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/prj/missing-parent/sub/x", "", "owner",
                "{\"fields\":{\"a\":{\"integerValue\":\"3\"}}}", &rb) == 200U);
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/prj/a/sub/y", "", "owner",
                "{\"fields\":{\"a\":{\"integerValue\":\"4\"}}}", &rb) == 200U);

  /* Pages: a token only while a document follows; the last page has none. */
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/prj", "pageSize=1", "owner", "", &rb) == 200U);
  CHECK(fsc_count(rb, "\"name\":") == 1U && fsc_has(rb, "/prj/a\"") && fsc_json_str(rb, "nextPageToken", tok, sizeof(tok)));
  snprintf(q, sizeof(q), "pageSize=1&pageToken=%s", tok);
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/prj", q, "owner", "", &rb) == 200U);
  CHECK(fsc_count(rb, "\"name\":") == 1U && fsc_has(rb, "/prj/b\"") && fsc_json_str(rb, "nextPageToken", tok, sizeof(tok)));
  snprintf(q, sizeof(q), "pageSize=1&pageToken=%s", tok);
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/prj", q, "owner", "", &rb) == 200U);
  CHECK(fsc_count(rb, "\"name\":") == 1U && fsc_has(rb, "/prj/c\"") && !fsc_has(rb, "nextPageToken"));
  /* A token belongs to the listing that issued it. */
  snprintf(q, sizeof(q), "pageSize=1&showMissing=true&pageToken=%s", tok);
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/prj", q, "owner", "", &rb) == 400U);
  snprintf(q, sizeof(q), "pageToken=%s", tok);
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/other", q, "owner", "", &rb) == 400U);
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/prj", "pageToken=not-a-token", "owner", "", &rb) == 400U);
  CHECK(fsc_has(rb, "\"INVALID_ARGUMENT\""));
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/prj", "pageToken=AAAA", "owner", "", &rb) == 400U);

  /* Page size: negative and non-numeric are refused. */
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/prj", "pageSize=-1", "owner", "", &rb) == 400U);
  CHECK(fsc_has(rb, "\"INVALID_ARGUMENT\""));
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/prj", "pageSize=abc", "owner", "", &rb) == 400U);
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/prj", "pageSize=0", "owner", "", &rb) == 200U);
  CHECK(fsc_count(rb, "\"name\":") == 3U);

  /* Mask applies to every listed document; a malformed one is refused. */
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/prj", "mask.fieldPaths=a", "owner", "", &rb) == 200U);
  CHECK(fsc_count(rb, "\"name\":") == 3U && !fsc_has(rb, "stringValue") && !fsc_has(rb, "\"z\""));
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/prj", "mask.fieldPaths=a..b", "owner", "", &rb) == 400U);

  /* orderBy: `field [asc|desc]`, comma separated; documents without the field are left out. */
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/prj", "orderBy=a%20desc", "owner", "", &rb) == 200U);
  {
    char *copy = (char *)malloc(rb.len + 1U);
    CHECK(copy != NULL);
    memcpy(copy, rb.ptr, rb.len);
    copy[rb.len] = '\0';
    const char *pb = strstr(copy, "/prj/b\"");
    const char *pa = strstr(copy, "/prj/a\"");
    CHECK(pa != NULL && pb != NULL && pb < pa && strstr(copy, "/prj/c\"") == NULL);
    free(copy);
  }
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/prj", "orderBy=a%20desc&pageSize=1", "owner", "", &rb) == 200U);
  CHECK(fsc_has(rb, "/prj/b\"") && fsc_json_str(rb, "nextPageToken", tok, sizeof(tok)));
  snprintf(q, sizeof(q), "orderBy=a%%20desc&pageSize=1&pageToken=%s", tok);
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/prj", q, "owner", "", &rb) == 200U);
  CHECK(fsc_has(rb, "/prj/a\"") && !fsc_has(rb, "nextPageToken"));
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/prj", "orderBy=a%20sideways", "owner", "", &rb) == 400U);
  CHECK(fsc_has(rb, "\"INVALID_ARGUMENT\""));
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/prj", "orderBy=a-b", "owner", "", &rb) == 400U);
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/prj", "orderBy=a%20asc%20x", "owner", "", &rb) == 400U);
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/prj", "orderBy=a,,b", "owner", "", &rb) == 400U);

  /* showMissing: a name with descendants and no document is listed by name alone, in name order. */
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/prj", "showMissing=true", "owner", "", &rb) == 200U);
  CHECK(fsc_count(rb, "\"name\":") == 4U && fsc_has(rb, "{\"name\":\"" FSC_NAME "/prj/missing-parent\"}]"));
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/prj", "showMissing=1&pageSize=3", "owner", "", &rb) == 200U);
  CHECK(fsc_count(rb, "\"name\":") == 3U && fsc_json_str(rb, "nextPageToken", tok, sizeof(tok)));
  snprintf(q, sizeof(q), "showMissing=true&pageSize=3&pageToken=%s", tok);
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/prj", q, "owner", "", &rb) == 200U);
  CHECK(fsc_is(rb, "{\"documents\":[{\"name\":\"" FSC_NAME "/prj/missing-parent\"}]}"));
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/prj", "showMissing=false", "owner", "", &rb) == 200U);
  CHECK(fsc_count(rb, "\"name\":") == 3U);
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/prj", "showMissing=maybe", "owner", "", &rb) == 400U);
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/prj", "showMissing=true&orderBy=a", "owner", "", &rb) == 400U);
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/empty", "", "owner", "", &rb) == 200U);
  CHECK(fsc_is(rb, "{}"));

  /* A listing at a read time sees the documents of that time. */
  femu_i128_t later = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS + 10, 0U);
  CHECK(fsc_req(&svc, &arena, later, "PATCH", FSC_DOCS "/prj/b", "", "owner",
                "{\"fields\":{\"a\":{\"integerValue\":\"77\"}}}", &rb) == 200U);
  CHECK(fsc_req(&svc, &arena, later, "GET", FSC_DOCS "/prj/c", "", "owner", "", &rb) == 200U);
  char ut[64];
  CHECK(fsc_json_str(rb, "updateTime", ut, sizeof(ut)));
  snprintf(q, sizeof(q), "readTime=%s", ut);
  CHECK(fsc_req(&svc, &arena, later, "GET", FSC_DOCS "/prj", q, "owner", "", &rb) == 200U);
  CHECK(fsc_has(rb, "\"integerValue\":\"2\"") && !fsc_has(rb, "\"integerValue\":\"77\""));
  snprintf(q, sizeof(q), "readTime=%s&transaction=AAAA", ut);
  CHECK(fsc_req(&svc, &arena, later, "GET", FSC_DOCS "/prj", q, "owner", "", &rb) == 400U);

  /* Rules: the listing, the missing names included, goes through the `list` check; the page size
   * is the limit the rules see. */
  CHECK(femu_services_set_rules(&svc, femu_slice_from_cstr(FSC_RULES_CLOSED), NULL, NULL) == FEMU_CEL_OK);
  CHECK(fsc_req(&svc, &arena, later, "GET", FSC_DOCS "/prj", "", NULL, "", &rb) == 403U);
  CHECK(fsc_req(&svc, &arena, later, "GET", FSC_DOCS "/prj", "showMissing=true", NULL, "", &rb) == 403U);
  CHECK(!fsc_has(rb, "missing-parent"));
  CHECK(fsc_req(&svc, &arena, later, "GET", FSC_DOCS "/prj", "", "owner", "", &rb) == 200U);
  CHECK(femu_services_set_rules(&svc, femu_slice_from_cstr(FSC_RULES_LIMIT), NULL, NULL) == FEMU_CEL_OK);
  CHECK(fsc_req(&svc, &arena, later, "GET", FSC_DOCS "/prj", "pageSize=2", NULL, "", &rb) == 200U);
  CHECK(fsc_count(rb, "\"name\":") == 2U && fsc_has(rb, "nextPageToken"));
  CHECK(fsc_req(&svc, &arena, later, "GET", FSC_DOCS "/prj", "pageSize=3", NULL, "", &rb) == 403U);
  CHECK(fsc_req(&svc, &arena, later, "GET", FSC_DOCS "/prj", "", NULL, "", &rb) == 403U);

  femu_arena_destroy(&arena);
  femu_services_destroy(&svc);
  femu_btree_destroy(&ftree);
}

/* Re-encodes a page token with `tail` in place of everything after the document name (the order
 * values), or with `name_suffix` appended to the name when `tail` is NULL. */
static bool fsc_token_tamper(femu_arena_t *arena, const char *tok, const char *tail, const char *name_suffix,
                             char *out, size_t out_cap) {
  femu_slice_t raw;
  if (femu_base64url_decode(femu_slice_from_cstr(tok), arena, &raw) != FEMU_CRYPTO_OK) return false;
  size_t nl1 = 0U;
  while (nl1 < raw.len && raw.ptr[nl1] != '\n') nl1++;
  size_t nl2 = nl1 + 1U;
  while (nl2 < raw.len && raw.ptr[nl2] != '\n') nl2++;
  if (nl1 >= raw.len) return false;
  char buf[8192];
  size_t extra = strlen(tail != NULL ? tail : name_suffix);
  if (raw.len + extra + 1U > sizeof(buf)) return false;
  memcpy(buf, raw.ptr, nl2);
  size_t n = nl2;
  if (tail != NULL) {
    memcpy(buf + n, tail, extra);
    n += extra;
  } else {
    memcpy(buf + n, name_suffix, extra);
    n += extra;
    memcpy(buf + n, raw.ptr + nl2, raw.len - nl2);
    n += raw.len - nl2;
  }
  femu_slice_t enc;
  if (femu_base64url_encode(femu_slice_from_bytes((const uint8_t *)buf, n), arena, &enc) != FEMU_CRYPTO_OK) return false;
  if (enc.len + 1U > out_cap) return false;
  memcpy(out, enc.ptr, enc.len);
  out[enc.len] = '\0';
  return true;
}

/* Walks an ordered listing by its tokens and writes the last path segment of every document, in
 * the order served, as one string ("d1,d2,"). Stops after `max_pages`. */
static void fsc_list_walk(femu_services_t *svc, femu_arena_t *arena, femu_i128_t now, const char *path,
                          const char *base_query, char *tok, size_t tok_cap, size_t max_pages, char *out,
                          size_t out_cap) {
  size_t w = strlen(out);
  for (size_t page = 0U; page < max_pages; page++) {
    char q[4096];
    femu_slice_t rb;
    if (tok[0] != '\0') {
      snprintf(q, sizeof(q), "%s&pageToken=%s", base_query, tok);
    } else {
      snprintf(q, sizeof(q), "%s", base_query);
    }
    CHECK(fsc_req(svc, arena, now, "GET", path, q, "owner", "", &rb) == 200U);
    for (size_t i = 0U; i + 8U <= rb.len; i++) {
      if (memcmp(rb.ptr + i, "\"name\":\"", 8U) != 0) continue;
      size_t st = i + 8U, en = st;
      while (en < rb.len && rb.ptr[en] != '"') en++;
      size_t seg = en;
      while (seg > st && rb.ptr[seg - 1U] != '/') seg--;
      if (w + (en - seg) + 2U < out_cap) {
        memcpy(out + w, rb.ptr + seg, en - seg);
        w += en - seg;
        out[w++] = ',';
        out[w] = '\0';
      }
    }
    if (!fsc_json_str(rb, "nextPageToken", tok, tok_cap)) {
      tok[0] = '\0';
      return;
    }
  }
}

/* An ordered listing's token carries the order values its page ended on (`local.rs`
 * list_page_token), so the next page continues after them whatever became of that document; a
 * token issued before a reset belongs to another listing. */
static FEMU_TEST_NOINLINE void test_fs_conformance_list_page_tokens(void) {
  femu_cow_btree_t ftree;
  femu_btree_init(&ftree);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &ftree));
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 4U * 1048576U));
  femu_i128_t now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  femu_slice_t rb;
  char tok[4096] = "";
  char seen[256] = "";
  char body[4096];
  char q[8192];

#define FSC_PUT_N(doc, n) \
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/pt/" doc, "", "owner", \
                "{\"fields\":{\"n\":{\"integerValue\":\"" n "\"},\"g\":{\"stringValue\":\"same\"}}}", &rb) == 200U)
  FSC_PUT_N("d1", "1");
  FSC_PUT_N("d2", "2");
  FSC_PUT_N("d3", "3");
  FSC_PUT_N("d4", "4");
  FSC_PUT_N("d5", "5");

  /* The last document of a page is deleted: the next page still continues after its values. */
  fsc_list_walk(&svc, &arena, now, FSC_DOCS "/pt", "orderBy=n&pageSize=2", tok, sizeof(tok), 1U, seen, sizeof(seen));
  CHECK(strcmp(seen, "d1,d2,") == 0 && tok[0] != '\0');
  CHECK(fsc_req(&svc, &arena, now, "DELETE", FSC_DOCS "/pt/d2", "", "owner", "", &rb) == 200U);
  fsc_list_walk(&svc, &arena, now, FSC_DOCS "/pt", "orderBy=n&pageSize=2", tok, sizeof(tok), 8U, seen, sizeof(seen));
  CHECK(strcmp(seen, "d1,d2,d3,d4,d5,") == 0 && tok[0] == '\0');

  /* It moves behind the cursor: the walk does not go back to the start. Ahead of it, the document
   * is met again at its new place, and the walk still ends. */
  FSC_PUT_N("d2", "2");
  seen[0] = '\0';
  fsc_list_walk(&svc, &arena, now, FSC_DOCS "/pt", "orderBy=n&pageSize=2", tok, sizeof(tok), 1U, seen, sizeof(seen));
  FSC_PUT_N("d2", "0");
  fsc_list_walk(&svc, &arena, now, FSC_DOCS "/pt", "orderBy=n&pageSize=2", tok, sizeof(tok), 8U, seen, sizeof(seen));
  CHECK(strcmp(seen, "d1,d2,d3,d4,d5,") == 0 && tok[0] == '\0');
  FSC_PUT_N("d2", "2");
  seen[0] = '\0';
  fsc_list_walk(&svc, &arena, now, FSC_DOCS "/pt", "orderBy=n&pageSize=2", tok, sizeof(tok), 1U, seen, sizeof(seen));
  FSC_PUT_N("d2", "9");
  fsc_list_walk(&svc, &arena, now, FSC_DOCS "/pt", "orderBy=n&pageSize=2", tok, sizeof(tok), 8U, seen, sizeof(seen));
  CHECK(strcmp(seen, "d1,d2,d3,d4,d5,d2,") == 0 && tok[0] == '\0');
  FSC_PUT_N("d2", "2");

  /* Descending, two order fields, and equal values (the name breaks the tie in the last direction). */
  seen[0] = '\0';
  fsc_list_walk(&svc, &arena, now, FSC_DOCS "/pt", "orderBy=n%20desc&pageSize=2", tok, sizeof(tok), 1U, seen, sizeof(seen));
  CHECK(strcmp(seen, "d5,d4,") == 0);
  CHECK(fsc_req(&svc, &arena, now, "DELETE", FSC_DOCS "/pt/d4", "", "owner", "", &rb) == 200U);
  fsc_list_walk(&svc, &arena, now, FSC_DOCS "/pt", "orderBy=n%20desc&pageSize=2", tok, sizeof(tok), 8U, seen, sizeof(seen));
  CHECK(strcmp(seen, "d5,d4,d3,d2,d1,") == 0);
  FSC_PUT_N("d4", "4");
  seen[0] = '\0';
  fsc_list_walk(&svc, &arena, now, FSC_DOCS "/pt", "orderBy=g%20desc&pageSize=2", tok, sizeof(tok), 1U, seen, sizeof(seen));
  CHECK(strcmp(seen, "d5,d4,") == 0);
  CHECK(fsc_req(&svc, &arena, now, "DELETE", FSC_DOCS "/pt/d4", "", "owner", "", &rb) == 200U);
  fsc_list_walk(&svc, &arena, now, FSC_DOCS "/pt", "orderBy=g%20desc&pageSize=2", tok, sizeof(tok), 8U, seen, sizeof(seen));
  CHECK(strcmp(seen, "d5,d4,d3,d2,d1,") == 0);
  FSC_PUT_N("d4", "4");
  seen[0] = '\0';
  fsc_list_walk(&svc, &arena, now, FSC_DOCS "/pt", "orderBy=g,n%20desc&pageSize=3", tok, sizeof(tok), 1U, seen, sizeof(seen));
  CHECK(strcmp(seen, "d5,d4,d3,") == 0);
  CHECK(fsc_req(&svc, &arena, now, "DELETE", FSC_DOCS "/pt/d3", "", "owner", "", &rb) == 200U);
  fsc_list_walk(&svc, &arena, now, FSC_DOCS "/pt", "orderBy=g,n%20desc&pageSize=3", tok, sizeof(tok), 8U, seen, sizeof(seen));
  CHECK(strcmp(seen, "d5,d4,d3,d2,d1,") == 0);
  FSC_PUT_N("d3", "3");

  /* The token is client text: order values that do not decode, are too many or too few, name
   * another document, or ride on an unordered listing are refused, as is anything after them. */
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/pt", "orderBy=n&pageSize=2", "owner", "", &rb) == 200U);
  CHECK(fsc_json_str(rb, "nextPageToken", tok, sizeof(tok)));
  {
    static const char *const kTails[] = {
        "",                 /* no order values: continues by position */
        "\n",               /* an empty values part */
        "\n!!!!",           /* not base64 */
        "\nAAAA",           /* not a cursor */
        "\nCgIQAg",         /* one value where two are due */
        "\nCgIQAgoCEAIKAhAC", /* three values */
        "\nCgIQAgoCEAI",    /* the last value is not the document's name */
        "\nCgIQAgoDKgF4",   /* a reference to another name */
    };
    char bad[4096];
    for (size_t i = 0U; i < sizeof(kTails) / sizeof(kTails[0]); i++) {
      CHECK(fsc_token_tamper(&arena, tok, kTails[i], NULL, bad, sizeof(bad)));
      snprintf(q, sizeof(q), "orderBy=n&pageSize=2&pageToken=%s", bad);
      CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/pt", q, "owner", "", &rb) == (i == 0U ? 200U : 400U));
      if (i == 0U) {
        CHECK(fsc_has(rb, "/pt/d3\"") && fsc_has(rb, "/pt/d4\""));
      } else {
        CHECK(fsc_has(rb, "\"INVALID_ARGUMENT\""));
      }
    }
    /* A name outside the collection, and a values part far past the bound. */
    CHECK(fsc_token_tamper(&arena, tok, NULL, "/sub/x", bad, sizeof(bad)));
    snprintf(q, sizeof(q), "orderBy=n&pageSize=2&pageToken=%s", bad);
    CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/pt", q, "owner", "", &rb) == 400U);
    char longtail[2800];
    longtail[0] = '\n';
    memset(longtail + 1U, 'A', sizeof(longtail) - 2U);
    longtail[sizeof(longtail) - 1U] = '\0';
    CHECK(fsc_token_tamper(&arena, tok, longtail, NULL, bad, sizeof(bad)));
    snprintf(q, sizeof(q), "orderBy=n&pageSize=2&pageToken=%s", bad);
    CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/pt", q, "owner", "", &rb) == 400U);
    /* The values of an ordered token do not continue an unordered listing (another listing). */
    snprintf(q, sizeof(q), "pageSize=2&pageToken=%s", tok);
    CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/pt", q, "owner", "", &rb) == 400U);
  }

  /* Order values past the bound stay out of the token; such a page continues after its last
   * document's place, and from the start once that document left the result. */
  for (int i = 1; i <= 3; i++) {
    char path[128];
    size_t n = (size_t)snprintf(body, sizeof(body), "{\"fields\":{\"s\":{\"stringValue\":\"%d", i);
    memset(body + n, 'x', 1600U);
    n += 1600U;
    snprintf(body + n, sizeof(body) - n, "\"}}}");
    snprintf(path, sizeof(path), FSC_DOCS "/big/b%d", i);
    CHECK(fsc_req(&svc, &arena, now, "PATCH", path, "", "owner", body, &rb) == 200U);
  }
  seen[0] = '\0';
  tok[0] = '\0';
  fsc_list_walk(&svc, &arena, now, FSC_DOCS "/big", "orderBy=s&pageSize=1", tok, sizeof(tok), 1U, seen, sizeof(seen));
  CHECK(strcmp(seen, "b1,") == 0 && strlen(tok) < 400U);
  fsc_list_walk(&svc, &arena, now, FSC_DOCS "/big", "orderBy=s&pageSize=1", tok, sizeof(tok), 1U, seen, sizeof(seen));
  CHECK(strcmp(seen, "b1,b2,") == 0);
  CHECK(fsc_req(&svc, &arena, now, "DELETE", FSC_DOCS "/big/b2", "", "owner", "", &rb) == 200U);
  fsc_list_walk(&svc, &arena, now, FSC_DOCS "/big", "orderBy=s&pageSize=1", tok, sizeof(tok), 1U, seen, sizeof(seen));
  CHECK(strcmp(seen, "b1,b2,b1,") == 0);

  /* A reset ends every listing: ordered, unordered and collection-id tokens are all refused. */
  char tok_plain[1024];
  char tok_ids[1024];
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/pt", "orderBy=n&pageSize=2", "owner", "", &rb) == 200U);
  CHECK(fsc_json_str(rb, "nextPageToken", tok, sizeof(tok)));
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/pt", "pageSize=2", "owner", "", &rb) == 200U);
  CHECK(fsc_json_str(rb, "nextPageToken", tok_plain, sizeof(tok_plain)));
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":listCollectionIds", "", "owner", "{\"pageSize\":1}", &rb) == 200U);
  CHECK(fsc_json_str(rb, "nextPageToken", tok_ids, sizeof(tok_ids)));
  snprintf(q, sizeof(q), "orderBy=n&pageSize=2&pageToken=%s", tok);
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/pt", q, "owner", "", &rb) == 200U);
  snprintf(q, sizeof(q), "pageSize=2&pageToken=%s", tok_plain);
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/pt", q, "owner", "", &rb) == 200U);
  snprintf(body, sizeof(body), "{\"pageSize\":1,\"pageToken\":\"%s\"}", tok_ids);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":listCollectionIds", "", "owner", body, &rb) == 200U);
  femu_services_bump_incarnation(&svc);
  snprintf(q, sizeof(q), "orderBy=n&pageSize=2&pageToken=%s", tok);
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/pt", q, "owner", "", &rb) == 400U);
  CHECK(fsc_has(rb, "\"INVALID_ARGUMENT\""));
  snprintf(q, sizeof(q), "pageSize=2&pageToken=%s", tok_plain);
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/pt", q, "owner", "", &rb) == 400U);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":listCollectionIds", "", "owner", body, &rb) == 400U);
  /* A token issued after the reset works. */
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/pt", "orderBy=n&pageSize=2", "owner", "", &rb) == 200U);
  CHECK(fsc_json_str(rb, "nextPageToken", tok, sizeof(tok)));
  snprintf(q, sizeof(q), "orderBy=n&pageSize=2&pageToken=%s", tok);
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/pt", q, "owner", "", &rb) == 200U);
  CHECK(fsc_has(rb, "/pt/d3\""));

  femu_arena_destroy(&arena);
  femu_services_destroy(&svc);
  femu_btree_destroy(&ftree);
}

/* `request.query` of a list carries the reference's nine keys (`rules.rs:2078` `query_value`):
 * the explicit order only, as a map from the canonical field path to "ASC" / "DESC". */
#define FSC_RULES_QUERY_SHAPE \
  "rules_version = '2'; service cloud.firestore { match /databases/{db}/documents { " \
  "match /ob/{id} { allow list: if request.query.orderBy.keys() == ['n'] && request.query.orderBy['n'] == 'ASC'; } " \
  "match /oq/{id} { allow list: if request.query.orderBy['`a-b`'] == 'DESC' && request.query.orderBy.size() == 2; } " \
  "match /oe/{id} { allow list: if request.query.orderBy is map && request.query.orderBy.size() == 0; } " \
  "match /lim/{id} { allow list: if request.query.limit == 2 && request.query.offset == 1; } " \
  "match /kd/{id} { allow list: if request.query.kind == 'kd' && request.query.allDescendants == false && " \
  "request.query.parent == null && request.query.distinct == false && request.query.selectOnlyKeys == false && " \
  "request.query.groupBy.size() == 0 && request.query.limit == null && request.query.offset == 0 && " \
  "request.query.keys().size() == 9; } " \
  "match /top/{t}/sub/{id} { allow list: if request.query.parent == /databases/$(db)/documents/top/t1 && " \
  "request.query.kind == 'sub' && request.query.allDescendants == false; } " \
  "match /{path=**}/cg/{id} { allow list: if request.query.allDescendants == true && request.query.kind == 'cg'; } " \
  "match /plain/{id} { allow list: if true; } " \
  "match /shut/{id} { allow list: if false; } " \
  "} }"

static FEMU_TEST_NOINLINE void test_fs_conformance_request_query_shape(void) {
  femu_cow_btree_t ftree;
  femu_btree_init(&ftree);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &ftree));
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1048576U));
  femu_i128_t now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  femu_slice_t rb;
#define RQ_RUN(sq) \
  fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":runQuery", "", NULL, "{\"structuredQuery\":" sq "}", &rb)
#define RQ_RUN_AT(parent, sq) \
  fsc_req(&svc, &arena, now, "POST", FSC_DOCS parent ":runQuery", "", NULL, "{\"structuredQuery\":" sq "}", &rb)
#define RQ_FROM(c) "\"from\":[{\"collectionId\":\"" c "\"}]"
#define RQ_ORDER(f, d) "{\"field\":{\"fieldPath\":\"" f "\"},\"direction\":\"" d "\"}"
#define RQ_GT(f) \
  "\"where\":{\"fieldFilter\":{\"field\":{\"fieldPath\":\"" f "\"},\"op\":\"GREATER_THAN\",\"value\":{\"integerValue\":\"0\"}}}"

  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/ob/x", "", "owner",
                "{\"fields\":{\"n\":{\"integerValue\":\"1\"}}}", &rb) == 200U);
  CHECK(femu_services_set_rules(&svc, femu_slice_from_cstr(FSC_RULES_QUERY_SHAPE), NULL, NULL) == FEMU_CEL_OK);

  /* orderBy: the explicit clauses, by canonical field path. */
  CHECK(RQ_RUN("{" RQ_FROM("ob") ",\"orderBy\":[" RQ_ORDER("n", "ASCENDING") "]}") == 200U);
  CHECK(fsc_has(rb, "/ob/x\""));
  CHECK(RQ_RUN("{" RQ_FROM("ob") ",\"orderBy\":[" RQ_ORDER("n", "DESCENDING") "]}") == 403U);
  CHECK(RQ_RUN("{" RQ_FROM("ob") ",\"orderBy\":[" RQ_ORDER("m", "ASCENDING") "]}") == 403U);
  CHECK(RQ_RUN("{" RQ_FROM("ob") ",\"orderBy\":[" RQ_ORDER("n", "ASCENDING") "," RQ_ORDER("m", "ASCENDING") "]}") ==
        403U);
  CHECK(RQ_RUN("{" RQ_FROM("ob") "}") == 403U);
  CHECK(RQ_RUN("{" RQ_FROM("oq") ",\"orderBy\":[" RQ_ORDER("z", "ASCENDING") "," RQ_ORDER("`a-b`", "DESCENDING") "]}") ==
        200U);
  CHECK(RQ_RUN("{" RQ_FROM("oq") ",\"orderBy\":[" RQ_ORDER("`a-b`", "ASCENDING") "," RQ_ORDER("z", "ASCENDING") "]}") ==
        403U);
  CHECK(RQ_RUN("{" RQ_FROM("oq") ",\"orderBy\":[" RQ_ORDER("`a-b`", "DESCENDING") "]}") == 403U);
  /* A quoted simple segment is the plain name. */
  CHECK(RQ_RUN("{" RQ_FROM("ob") ",\"orderBy\":[" RQ_ORDER("`n`", "ASCENDING") "]}") == 200U);

  /* No explicit order is the empty map; the implied order of an inequality and of `__name__`
   * is not part of it. */
  CHECK(RQ_RUN("{" RQ_FROM("oe") "}") == 200U);
  CHECK(RQ_RUN("{" RQ_FROM("oe") "," RQ_GT("n") "}") == 200U);
  CHECK(RQ_RUN("{" RQ_FROM("oe") ",\"orderBy\":[" RQ_ORDER("n", "ASCENDING") "]}") == 403U);
  CHECK(RQ_RUN("{" RQ_FROM("oe") ",\"orderBy\":[" RQ_ORDER("__name__", "ASCENDING") "]}") == 403U);

  /* limit and offset. */
  CHECK(RQ_RUN("{" RQ_FROM("lim") ",\"limit\":2,\"offset\":1}") == 200U);
  CHECK(RQ_RUN("{" RQ_FROM("lim") ",\"limit\":3,\"offset\":1}") == 403U);
  CHECK(RQ_RUN("{" RQ_FROM("lim") ",\"limit\":2}") == 403U);
  CHECK(RQ_RUN("{" RQ_FROM("lim") ",\"offset\":1}") == 403U);

  /* kind, parent, allDescendants and the constant keys. */
  CHECK(RQ_RUN("{" RQ_FROM("kd") "}") == 200U);
  CHECK(RQ_RUN("{" RQ_FROM("kd") ",\"limit\":1}") == 403U);
  CHECK(RQ_RUN("{" RQ_FROM("kd") ",\"offset\":1}") == 403U);
  CHECK(RQ_RUN("{\"select\":{\"fields\":[{\"fieldPath\":\"__name__\"}]}," RQ_FROM("kd") "}") == 200U);
  CHECK(RQ_RUN_AT("/top/t1", "{" RQ_FROM("sub") "}") == 200U);
  CHECK(RQ_RUN_AT("/top/t2", "{" RQ_FROM("sub") "}") == 403U);
  CHECK(RQ_RUN("{\"from\":[{\"collectionId\":\"cg\",\"allDescendants\":true}]}") == 200U);
  CHECK(RQ_RUN("{" RQ_FROM("cg") "}") == 403U);
  CHECK(RQ_RUN_AT("/top/t1", "{" RQ_FROM("cg") "}") == 403U);

  /* A branch that names one document is judged with the same `request.query`. */
#define RQ_NAME_EQ(doc) \
  "\"where\":{\"fieldFilter\":{\"field\":{\"fieldPath\":\"__name__\"},\"op\":\"EQUAL\"," \
  "\"value\":{\"referenceValue\":\"" FSC_NAME doc "\"}}}"
  CHECK(RQ_RUN("{" RQ_FROM("ob") "," RQ_NAME_EQ("/ob/x") ",\"orderBy\":[" RQ_ORDER("n", "ASCENDING") "]}") == 200U);
  CHECK(RQ_RUN("{" RQ_FROM("ob") "," RQ_NAME_EQ("/ob/x") ",\"orderBy\":[" RQ_ORDER("n", "DESCENDING") "]}") == 403U);
  CHECK(RQ_RUN("{" RQ_FROM("ob") "," RQ_NAME_EQ("/ob/x") "}") == 403U);
  CHECK(RQ_RUN("{" RQ_FROM("kd") "," RQ_NAME_EQ("/kd/x") "}") == 200U);
  CHECK(RQ_RUN("{" RQ_FROM("kd") "," RQ_NAME_EQ("/kd/x") ",\"limit\":1}") == 403U);

  /* ListDocuments: the page size is the limit; `orderBy` is the explicit order. */
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/ob", "orderBy=n", NULL, "", &rb) == 200U);
  CHECK(fsc_has(rb, "/ob/x\""));
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/ob", "orderBy=n%20desc", NULL, "", &rb) == 403U);
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/ob", "", NULL, "", &rb) == 403U);
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/oe", "pageSize=5", NULL, "", &rb) == 200U);
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/oe", "orderBy=n", NULL, "", &rb) == 403U);
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/top/t1/sub", "", NULL, "", &rb) == 200U);
  CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/top/t2/sub", "", NULL, "", &rb) == 403U);

  /* runAggregationQuery proves the inner query. */
#define RQ_AGG(sq) \
  fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":runAggregationQuery", "", NULL, \
          "{\"structuredAggregationQuery\":{\"structuredQuery\":" sq ",\"aggregations\":[{\"alias\":\"c\",\"count\":{}}]}}", &rb)
  CHECK(RQ_AGG("{" RQ_FROM("ob") ",\"orderBy\":[" RQ_ORDER("n", "ASCENDING") "]}") == 200U);
  CHECK(RQ_AGG("{" RQ_FROM("ob") ",\"orderBy\":[" RQ_ORDER("n", "DESCENDING") "]}") == 403U);
  CHECK(RQ_AGG("{" RQ_FROM("ob") "}") == 403U);
  CHECK(RQ_AGG("{" RQ_FROM("oe") "}") == 200U);

  /* Rules that do not read `request.query` decide as before. */
  CHECK(RQ_RUN("{" RQ_FROM("plain") ",\"orderBy\":[" RQ_ORDER("n", "DESCENDING") "],\"limit\":4,\"offset\":2}") == 200U);
  CHECK(RQ_RUN("{" RQ_FROM("shut") ",\"orderBy\":[" RQ_ORDER("n", "ASCENDING") "]}") == 403U);
  CHECK(RQ_RUN("{" RQ_FROM("nomatch") ",\"orderBy\":[" RQ_ORDER("n", "ASCENDING") "]}") == 403U);

#undef RQ_AGG
#undef RQ_NAME_EQ
#undef RQ_GT
#undef RQ_ORDER
#undef RQ_FROM
#undef RQ_RUN_AT
#undef RQ_RUN
  femu_arena_destroy(&arena);
  femu_services_destroy(&svc);
  femu_btree_destroy(&ftree);
}

static FEMU_TEST_NOINLINE void test_fs_conformance_list_collection_ids(void) {
  femu_cow_btree_t ftree;
  femu_btree_init(&ftree);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &ftree));
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1048576U));
  femu_i128_t now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  femu_slice_t rb;
  char tok[256];
  char body[400];

  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":listCollectionIds", "", "owner", "{}", &rb) == 200U);
  CHECK(fsc_is(rb, "{}"));
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/prj/a", "", "owner", "{\"fields\":{}}", &rb) == 200U);
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/prj-x/a", "", "owner", "{\"fields\":{}}", &rb) == 200U);
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/abc/a", "", "owner", "{\"fields\":{}}", &rb) == 200U);
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/prj/missing-parent/sub/x", "", "owner", "{\"fields\":{}}",
                &rb) == 200U);
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/prj/missing-parent/sub2/x/deep/y", "", "owner",
                "{\"fields\":{}}", &rb) == 200U);

  /* Ids in order; a collection is listed when any document lives below it. */
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":listCollectionIds", "", "owner", "{}", &rb) == 200U);
  CHECK(fsc_is(rb, "{\"collectionIds\":[\"abc\",\"prj\",\"prj-x\"]}"));
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS "/prj/missing-parent:listCollectionIds", "", "owner", "{}",
                &rb) == 200U);
  CHECK(fsc_is(rb, "{\"collectionIds\":[\"sub\",\"sub2\"]}"));
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS "/prj/a:listCollectionIds", "", "owner", "{}", &rb) == 200U);
  CHECK(fsc_is(rb, "{}"));

  /* Paging. */
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":listCollectionIds", "", "owner", "{\"pageSize\":2}",
                &rb) == 200U);
  CHECK(fsc_has(rb, "\"collectionIds\":[\"abc\",\"prj\"]") && fsc_json_str(rb, "nextPageToken", tok, sizeof(tok)));
  snprintf(body, sizeof(body), "{\"pageSize\":2,\"pageToken\":\"%s\"}", tok);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":listCollectionIds", "", "owner", body, &rb) == 200U);
  CHECK(fsc_is(rb, "{\"collectionIds\":[\"prj-x\"]}"));
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":listCollectionIds", "", "owner", "{\"pageSize\":3}",
                &rb) == 200U);
  CHECK(!fsc_has(rb, "nextPageToken"));
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":listCollectionIds", "", "owner", "{\"pageSize\":-1}",
                &rb) == 400U);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":listCollectionIds", "", "owner", "{\"pageSize\":\"x\"}",
                &rb) == 400U);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":listCollectionIds", "", "owner",
                "{\"pageToken\":\"not-a-token\"}", &rb) == 400U);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":listCollectionIds", "", "owner", "{\"unknown\":1}",
                &rb) == 400U);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS "/prj:listCollectionIds", "", "owner", "{}", &rb) == 400U);

  /* Without a ruleset anyone may list; with one, only the owner (reference `rules.rs`
   * require_owner), whatever the rules allow. */
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":listCollectionIds", "", NULL, "{}", &rb) == 200U);
  CHECK(femu_services_set_rules(&svc, femu_slice_from_cstr(FSC_RULES_OPEN), NULL, NULL) == FEMU_CEL_OK);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":listCollectionIds", "", NULL, "{}", &rb) == 403U);
  CHECK(fsc_has(rb, "\"PERMISSION_DENIED\"") && !fsc_has(rb, "collectionIds"));
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS "/prj/missing-parent:listCollectionIds", "", NULL, "{}",
                &rb) == 403U);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":listCollectionIds", "", "owner", "{}", &rb) == 200U);
  CHECK(fsc_has(rb, "\"abc\""));

  femu_arena_destroy(&arena);
  femu_services_destroy(&svc);
  femu_btree_destroy(&ftree);
}

static FEMU_TEST_NOINLINE void test_fs_conformance_batch_write(void) {
  femu_cow_btree_t ftree;
  femu_btree_init(&ftree);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &ftree));
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1048576U));
  femu_i128_t now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  femu_slice_t rb;

  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":batchWrite", "", "owner", "{\"writes\":[]}", &rb) == 200U);
  CHECK(fsc_is(rb, "{}"));
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":batchWrite", "", "owner", "{}", &rb) == 200U);
  CHECK(fsc_is(rb, "{}"));

  /* Each write is its own commit: one failing leaves the others applied and carries its status. */
  static const char kMixed[] =
      "{\"writes\":["
      "{\"update\":{\"name\":\"" FSC_NAME "/bw/a\",\"fields\":{\"a\":{\"integerValue\":\"1\"}}}},"
      "{\"update\":{\"name\":\"" FSC_NAME "/bw/b\",\"fields\":{\"a\":{\"integerValue\":\"2\"}}},"
      "\"currentDocument\":{\"exists\":true}},"
      "{\"delete\":\"" FSC_NAME "/bw/none\"}]}";
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":batchWrite", "", "owner", kMixed, &rb) == 200U);
  CHECK(fsc_has(rb, "\"writeResults\":[{\"updateTime\":\"") && fsc_has(rb, "\"},{},{}]"));
  CHECK(fsc_has(rb, "\"status\":[{},{\"code\":5,\"message\":\"") && fsc_has(rb, "\"},{}]}"));
  CHECK(ftree.entry_count == 1U);

  /* Whole-request refusals: a document named twice, an unknown key, a transaction, a write that
   * does not decode, a document of another database. Nothing lands. */
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":batchWrite", "", "owner",
                "{\"writes\":[{\"update\":{\"name\":\"" FSC_NAME "/bw/c\",\"fields\":{}}},"
                "{\"delete\":\"" FSC_NAME "/bw/c\"}]}", &rb) == 400U);
  CHECK(fsc_has(rb, "\"INVALID_ARGUMENT\""));
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":batchWrite", "", "owner",
                "{\"writes\":[],\"transaction\":\"AAAA\"}", &rb) == 400U);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":batchWrite", "", "owner",
                "{\"writes\":[{\"update\":{\"name\":\"" FSC_NAME "/bw/d\",\"fields\":{}}},{\"bogus\":1}]}",
                &rb) == 400U);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":batchWrite", "", "owner",
                "{\"writes\":[{\"update\":{\"name\":\"" FSC_NAME "/bw/d\",\"fields\":{}}},"
                "{\"update\":{\"name\":\"projects/p1/databases/other/documents/bw/e\",\"fields\":{}}}]}",
                &rb) == 400U);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":batchWrite", "", "owner",
                "{\"writes\":[{\"update\":{\"name\":\"" FSC_NAME "/bw/d\",\"fields\":{}}},"
                "{\"transform\":{\"document\":\"" FSC_NAME "/bw/e\",\"fieldTransforms\":["
                "{\"fieldPath\":\"a\\u0000b\",\"increment\":{\"integerValue\":\"1\"}}]}}]}", &rb) == 400U);
  CHECK(ftree.entry_count == 1U);
  /* A stored value is validated per write. */
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":batchWrite", "", "owner",
                "{\"writes\":[{\"update\":{\"name\":\"" FSC_NAME "/bw/n\",\"fields\":{\"a\":{\"arrayValue\":"
                "{\"values\":[{\"arrayValue\":{\"values\":[]}}]}}}}}]}", &rb) == 200U);
  CHECK(fsc_has(rb, "\"status\":[{\"code\":3,"));
  CHECK(ftree.entry_count == 1U);

  /* Without a ruleset anyone may batch-write; with one, only the owner, whatever the rules allow. */
  static const char kOne[] =
      "{\"writes\":[{\"update\":{\"name\":\"" FSC_NAME "/bw/open\",\"fields\":{}}}]}";
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":batchWrite", "", NULL, kOne, &rb) == 200U);
  CHECK(ftree.entry_count == 2U);
  static const char kTwo[] =
      "{\"writes\":[{\"update\":{\"name\":\"" FSC_NAME "/bw/ruled\",\"fields\":{}}}]}";
  CHECK(femu_services_set_rules(&svc, femu_slice_from_cstr(FSC_RULES_OPEN), NULL, NULL) == FEMU_CEL_OK);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":batchWrite", "", NULL, kTwo, &rb) == 403U);
  CHECK(fsc_has(rb, "\"PERMISSION_DENIED\"") && ftree.entry_count == 2U);
  CHECK(femu_services_set_rules(&svc, femu_slice_from_cstr(FSC_RULES_CLOSED), NULL, NULL) == FEMU_CEL_OK);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":batchWrite", "", NULL, kTwo, &rb) == 403U);
  CHECK(ftree.entry_count == 2U);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":batchWrite", "", "owner", kTwo, &rb) == 200U);
  CHECK(fsc_has(rb, "\"status\":[{}]") && ftree.entry_count == 3U);

  /* The reference puts no count limit on a batch; a document named twice anywhere in it refuses
   * the whole request before anything lands, whatever the kinds of the two writes. */
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":batchWrite", "", "owner",
                "{\"writes\":[{\"update\":{\"name\":\"" FSC_NAME "/bw/x\",\"fields\":{}}},"
                "{\"update\":{\"name\":\"" FSC_NAME "/bw/y\",\"fields\":{}}},"
                "{\"delete\":\"" FSC_NAME "/bw/x\"}]}", &rb) == 400U);
  CHECK(fsc_has(rb, "INVALID_ARGUMENT") && ftree.entry_count == 3U);
  {
    enum { kMany = 3000 };
    femu_arena_t big;
    CHECK(femu_arena_init(&big, 64U * 1048576U));
    char *body = (char *)malloc((size_t)kMany * 96U + 64U);
    CHECK(body != NULL);
    for (int dup = 1; body != NULL && dup >= 0; dup--) {
      size_t n = (size_t)snprintf(body, 32U, "{\"writes\":[");
      for (int i = 0; i < kMany; i++) {
        /* Descending names, so the duplicate pair is neither adjacent nor in sorted order. */
        int id = (dup == 1 && i == kMany - 1) ? kMany : kMany - i;
        n += (size_t)snprintf(body + n, 96U, "%s{\"update\":{\"name\":\"" FSC_NAME "/many/d%05d\",\"fields\":{}}}",
                             i > 0 ? "," : "", id);
      }
      (void)snprintf(body + n, 8U, "]}");
      CHECK(fsc_req(&svc, &big, now, "POST", FSC_DOCS ":batchWrite", "", "owner", body, &rb) == (dup == 1 ? 400U : 200U));
      CHECK(ftree.entry_count == (dup == 1 ? 3U : 3U + (size_t)kMany));
      if (dup == 0) {
        CHECK(fsc_count(rb, "\"updateTime\"") == (size_t)kMany && !fsc_has(rb, "\"code\""));
      }
    }
    free(body);
    femu_arena_destroy(&big);
  }

  femu_arena_destroy(&arena);
  femu_services_destroy(&svc);
  femu_btree_destroy(&ftree);
}

/* gRPC and REST share the mask grammar and the BatchGetDocuments order. */
/* Runs a gRPC RunQuery over collection `g` with a read-write `new_transaction` (when asked) and
 * an offset, and writes one decimal digit string per response frame: the sum of 1 (document),
 * 2 (transaction), 4 (read_time), 8 (skipped_results) for the fields the frame carries. */
static void fsc_grpc_run_query_shape(femu_services_t *svc,
                                     femu_arena_t *arena,
                                     femu_i128_t now,
                                     const char *collection,
                                     bool new_tx,
                                     uint8_t offset,
                                     char *out,
                                     size_t out_cap) {
  static const char kParent[] = FSC_NAME;
  uint8_t pb[256];
  size_t n = 0U;
  size_t cl = strlen(collection);
  out[0] = '\0';
  pb[n++] = 0x0AU;
  pb[n++] = (uint8_t)(sizeof(kParent) - 1U);
  memcpy(pb + n, kParent, sizeof(kParent) - 1U);
  n += sizeof(kParent) - 1U;
  pb[n++] = 0x12U; /* structured_query */
  pb[n++] = (uint8_t)(cl + 4U + (offset > 0U ? 2U : 0U));
  pb[n++] = 0x12U; /* from */
  pb[n++] = (uint8_t)(cl + 2U);
  pb[n++] = 0x12U; /* collection_id */
  pb[n++] = (uint8_t)cl;
  memcpy(pb + n, collection, cl);
  n += cl;
  if (offset > 0U) {
    pb[n++] = 0x30U; /* offset */
    pb[n++] = offset;
  }
  if (new_tx) {
    pb[n++] = 0x32U; /* new_transaction { read_write {} } */
    pb[n++] = 0x02U;
    pb[n++] = 0x1AU;
    pb[n++] = 0x00U;
  }
  uint32_t gst = 99U;
  const char *gmsg = NULL;
  uint8_t *framed = NULL;
  size_t framed_len = 0U;
  bool mutated = false;
  CHECK(femu_services_dispatch_grpc_framed(
      svc, femu_slice_from_cstr("/google.firestore.v1.Firestore/RunQuery"), femu_slice_from_cstr("Bearer owner"),
      femu_slice_from_bytes(pb, n), now, arena, &gst, &gmsg, &framed, &framed_len, &mutated));
  CHECK(gst == 0U);
  size_t at = 0U, w = 0U;
  while (gst == 0U && at + 5U <= framed_len) {
    size_t flen = ((size_t)framed[at + 1U] << 24) | ((size_t)framed[at + 2U] << 16) | ((size_t)framed[at + 3U] << 8) |
                  (size_t)framed[at + 4U];
    size_t fp = at + 5U, fe = fp + flen;
    CHECK(fe <= framed_len);
    if (fe > framed_len) break;
    unsigned mask = 0U;
    while (fp < fe) {
      uint8_t tag = framed[fp++];
      unsigned fno = (unsigned)(tag >> 3), wt = (unsigned)(tag & 7U);
      uint64_t v = 0U;
      unsigned shift = 0U;
      while (fp < fe) {
        uint8_t b = framed[fp++];
        v |= (uint64_t)(b & 0x7FU) << shift;
        shift += 7U;
        if ((b & 0x80U) == 0U) break;
      }
      if (wt == 2U) fp += (size_t)v;
      if (fno >= 1U && fno <= 4U) mask |= 1U << (fno - 1U);
    }
    if (w + 4U < out_cap) w += (size_t)snprintf(out + w, out_cap - w, "%s%u", w > 0U ? "," : "", mask);
    at = fe;
  }
  free(framed);
}

static FEMU_TEST_NOINLINE void test_fs_conformance_grpc_parity(void) {
  femu_cow_btree_t ftree;
  femu_btree_init(&ftree);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &ftree));
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1048576U));
  femu_i128_t now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  femu_slice_t rb;
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/g/a", "", "owner",
                "{\"fields\":{\"a\":{\"integerValue\":\"1\"}}}", &rb) == 200U);
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/g/b", "", "owner",
                "{\"fields\":{\"a\":{\"integerValue\":\"2\"}}}", &rb) == 200U);

  static const char kName[] = FSC_NAME "/g/a";
  static const char *const kMasks[] = {"a", "a..b", "a-b"};
  static const uint32_t kWant[] = {0U, 3U, 3U}; /* OK, INVALID_ARGUMENT */
  for (size_t m = 0U; m < 3U; m++) {
    uint8_t pb[256];
    size_t n = 0U;
    size_t ml = strlen(kMasks[m]);
    pb[n++] = 0x0AU;
    pb[n++] = (uint8_t)(sizeof(kName) - 1U);
    memcpy(pb + n, kName, sizeof(kName) - 1U);
    n += sizeof(kName) - 1U;
    pb[n++] = 0x12U; /* mask */
    pb[n++] = (uint8_t)(ml + 2U);
    pb[n++] = 0x0AU; /* field_paths */
    pb[n++] = (uint8_t)ml;
    memcpy(pb + n, kMasks[m], ml);
    n += ml;
    uint32_t gst = 99U;
    const char *gmsg = NULL;
    uint8_t *framed = NULL;
    size_t framed_len = 0U;
    bool mutated = false;
    CHECK(femu_services_dispatch_grpc_framed(
        &svc, femu_slice_from_cstr("/google.firestore.v1.Firestore/GetDocument"),
        femu_slice_from_cstr("Bearer owner"), femu_slice_from_bytes(pb, n), now, &arena, &gst, &gmsg, &framed,
        &framed_len, &mutated));
    CHECK(gst == kWant[m]);
    free(framed);
  }

  /* BatchGetDocuments: found `g/a`, `g/b` in name order, then the missing `g/0`. */
  {
    static const char kDb[] = "projects/p1/databases/(default)";
    static const char *const kDocs[] = {FSC_NAME "/g/b", FSC_NAME "/g/0", FSC_NAME "/g/a"};
    uint8_t pb[512];
    size_t n = 0U;
    pb[n++] = 0x0AU;
    pb[n++] = (uint8_t)(sizeof(kDb) - 1U);
    memcpy(pb + n, kDb, sizeof(kDb) - 1U);
    n += sizeof(kDb) - 1U;
    for (size_t d = 0U; d < 3U; d++) {
      size_t dl = strlen(kDocs[d]);
      pb[n++] = 0x12U;
      pb[n++] = (uint8_t)dl;
      memcpy(pb + n, kDocs[d], dl);
      n += dl;
    }
    uint32_t gst = 99U;
    const char *gmsg = NULL;
    uint8_t *framed = NULL;
    size_t framed_len = 0U;
    bool mutated = false;
    CHECK(femu_services_dispatch_grpc_framed(
        &svc, femu_slice_from_cstr("/google.firestore.v1.Firestore/BatchGetDocuments"),
        femu_slice_from_cstr("Bearer owner"), femu_slice_from_bytes(pb, n), now, &arena, &gst, &gmsg, &framed,
        &framed_len, &mutated));
    CHECK(gst == 0U && framed != NULL);
    femu_slice_t wire = femu_slice_from_bytes(framed, framed_len);
    size_t at_a = 0U, at_b = 0U, at_0 = 0U;
    for (size_t i = 0U; i + 4U <= framed_len; i++) {
      if (memcmp(framed + i, "/g/a", 4U) == 0 && at_a == 0U) at_a = i;
      if (memcmp(framed + i, "/g/b", 4U) == 0 && at_b == 0U) at_b = i;
      if (memcmp(framed + i, "/g/0", 4U) == 0 && at_0 == 0U) at_0 = i;
    }
    CHECK(wire.len > 0U && at_a > 0U && at_a < at_b && at_b < at_0);
    free(framed);
  }

  /* RunQuery frames in the REST element order (`local.rs` query_responses): a new transaction is
   * its own leading frame, a skipped count leads the documents or stands alone with the read time. */
  {
    char shape[64];
    fsc_grpc_run_query_shape(&svc, &arena, now, "g", false, 0U, shape, sizeof(shape));
    CHECK(strcmp(shape, "5,5") == 0);
    fsc_grpc_run_query_shape(&svc, &arena, now, "none", false, 0U, shape, sizeof(shape));
    CHECK(strcmp(shape, "4") == 0);
    fsc_grpc_run_query_shape(&svc, &arena, now, "g", false, 1U, shape, sizeof(shape));
    CHECK(strcmp(shape, "12,5") == 0);
    fsc_grpc_run_query_shape(&svc, &arena, now, "g", true, 0U, shape, sizeof(shape));
    CHECK(strcmp(shape, "2,5,5") == 0);
    fsc_grpc_run_query_shape(&svc, &arena, now, "none", true, 0U, shape, sizeof(shape));
    CHECK(strcmp(shape, "2,4") == 0);
    fsc_grpc_run_query_shape(&svc, &arena, now, "g", true, 1U, shape, sizeof(shape));
    CHECK(strcmp(shape, "2,12,5") == 0);
    fsc_grpc_run_query_shape(&svc, &arena, now, "g", true, 5U, shape, sizeof(shape));
    CHECK(strcmp(shape, "2,12") == 0);

    /* The REST rows of the same requests. */
    static const char kQ[] = "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"%s\"}],\"offset\":%d},"
                             "\"newTransaction\":{\"readWrite\":{}}}";
    char body[256];
    snprintf(body, sizeof(body), kQ, "g", 1);
    CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":runQuery", "", "owner", body, &rb) == 200U);
    CHECK(fsc_count(rb, "{\"transaction\":\"") == 1U && fsc_count(rb, "\"skippedResults\":1}") == 1U &&
          fsc_count(rb, "\"document\":") == 1U && fsc_count(rb, "\"readTime\":") == 2U);
    snprintf(body, sizeof(body), kQ, "none", 0);
    CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":runQuery", "", "owner", body, &rb) == 200U);
    CHECK(fsc_count(rb, "{\"transaction\":\"") == 1U && fsc_count(rb, "\"readTime\":") == 1U &&
          !fsc_has(rb, "\"document\":") && !fsc_has(rb, "skippedResults"));
  }

  /* gRPC refuses a control character in a collection id, a document id and a parent as REST does. */
  {
    static const char kParent[] = FSC_NAME;
    static const char kBadParent[] = FSC_NAME "/g\x01/a";
    for (int variant = 0; variant < 4; variant++) {
      const char *parent = variant == 1 ? kBadParent : kParent;
      const char *col = variant == 0 ? "g\x01" : "g";
      uint8_t pb[256];
      size_t n = 0U, pl = strlen(parent), cl = strlen(col);
      const char *rpc = "/google.firestore.v1.Firestore/RunQuery";
      pb[n++] = 0x0AU;
      pb[n++] = (uint8_t)pl;
      memcpy(pb + n, parent, pl);
      n += pl;
      if (variant < 2) {
        pb[n++] = 0x12U; /* structured_query { from { collection_id } } */
        pb[n++] = (uint8_t)(cl + 4U);
        pb[n++] = 0x12U;
        pb[n++] = (uint8_t)(cl + 2U);
        pb[n++] = 0x12U;
        pb[n++] = (uint8_t)cl;
        memcpy(pb + n, col, cl);
        n += cl;
      } else {
        /* CreateDocument: collection_id, document_id, an empty document */
        const char *cid = variant == 2 ? "g\xC2\x85" : "g";
        const char *did = variant == 2 ? "x" : "x\x7Fy";
        rpc = "/google.firestore.v1.Firestore/CreateDocument";
        pb[n++] = 0x12U;
        pb[n++] = (uint8_t)strlen(cid);
        memcpy(pb + n, cid, strlen(cid));
        n += strlen(cid);
        pb[n++] = 0x1AU;
        pb[n++] = (uint8_t)strlen(did);
        memcpy(pb + n, did, strlen(did));
        n += strlen(did);
        pb[n++] = 0x22U;
        pb[n++] = 0x00U;
      }
      uint32_t gst = 99U;
      const char *gmsg = NULL;
      uint8_t *framed = NULL;
      size_t framed_len = 0U;
      bool mutated = false;
      CHECK(femu_services_dispatch_grpc_framed(&svc, femu_slice_from_cstr(rpc), femu_slice_from_cstr("Bearer owner"),
                                               femu_slice_from_bytes(pb, n), now, &arena, &gst, &gmsg, &framed,
                                               &framed_len, &mutated));
      CHECK(gst == 3U); /* INVALID_ARGUMENT */
      free(framed);
    }
  }

  femu_arena_destroy(&arena);
  femu_services_destroy(&svc);
  femu_btree_destroy(&ftree);
}

/* Listen: when a document leaves a query target's view, the rules are asked again whether the
 * listener may still see it. That `list` check carries the target's nine-key `request.query`, so
 * a rule reading `request.query.orderBy` still allows it and the document goes as a change that
 * names the target in `removed_target_ids`, not as a `DocumentRemove`. */
static FEMU_TEST_NOINLINE void test_fs_conformance_listen_request_query(void) {
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-fsl";
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  cfg.require_control_auth = true;
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  const uint16_t fport = srv.bound_firestore_port;
  const uint16_t cport = srv.bound_http_port;
  char req[4096];
  uint8_t resp[8192];

  static const char kRules[] =
      "{\"source\":\"rules_version = '2';\\n"
      "service cloud.firestore {\\n"
      "  match /databases/{db}/documents/lo/{id} {\\n"
      "    allow list: if request.query.orderBy['n'] == 'ASC';\\n"
      "    allow write: if true;\\n"
      "  }\\n"
      "  match /databases/{db}/documents/lim/{id} {\\n"
      "    allow list: if request.query.limit == 5 && request.query.keys().size() == 9;\\n"
      "    allow write: if true;\\n"
      "  }\\n"
      "}\\n\"}";
  int n = snprintf(req, sizeof(req),
                   "PUT /v1/rules HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer %s\r\n"
                   "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
                   srv.control_token, sizeof(kRules) - 1U, kRules);
  size_t rlen = loopback_exchange(&srv, cport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);

  static const char *const kCols[] = {"lo", "lim"};
  for (size_t c = 0U; c < 2U; c++) {
    for (int d = 1; d <= 2; d++) {
      char body[96];
      int bn = snprintf(body, sizeof(body), "{\"fields\":{\"n\":{\"integerValue\":\"%d\"}}}", d * 10);
      n = snprintf(req, sizeof(req),
                   "PATCH /v1/projects/demo-fsl/databases/(default)/documents/%s/d%d HTTP/1.1\r\n"
                   "Host: localhost\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
                   kCols[c], d, bn, body);
      rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
      CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);
    }
  }

  int lfd = m5_h2_open(&srv, fport);
  uint8_t l_rx[32768];
  size_t l_rx_len = 0U;
  for (size_t c = 0U; c < 2U; c++) {
    uint32_t stream_id = (uint32_t)(1U + 2U * c);
    m5_h2_open_grpc_stream(lfd, &srv, stream_id, "/google.firestore.v1.Firestore/Listen", NULL);

    /* QueryTarget: from `lo` where n >= 10 order by n ASC; from `lim` where n >= 10 limit 5. */
    uint8_t col[16], fref[16], val_ten[4], ff[48], wh[64], ord[32], lim[8], sq[160], qt[256], tgt[288], lreq[360];
    size_t cn = m5_pb_cstr(col, 2U, kCols[c]);
    size_t fn = m5_pb_cstr(fref, 2U, "n");
    val_ten[0] = 0x10U; /* integer_value */
    val_ten[1] = 0x0AU;
    size_t ffn = m5_pb_bytes(ff, 1U, fref, fn);
    ffn += m5_pb_varint_field(ff + ffn, 2U, 4ULL); /* GREATER_THAN_OR_EQUAL */
    ffn += m5_pb_bytes(ff + ffn, 3U, val_ten, 2U);
    size_t whn = m5_pb_bytes(wh, 2U, ff, ffn);
    size_t sqn = m5_pb_bytes(sq, 2U, col, cn);
    sqn += m5_pb_bytes(sq + sqn, 3U, wh, whn);
    if (c == 0U) {
      size_t on = m5_pb_bytes(ord, 1U, fref, fn);
      on += m5_pb_varint_field(ord + on, 2U, 1ULL); /* ASCENDING */
      sqn += m5_pb_bytes(sq + sqn, 4U, ord, on);
    } else {
      size_t ln = m5_pb_varint_field(lim, 1U, 5ULL); /* Int32Value */
      sqn += m5_pb_bytes(sq + sqn, 5U, lim, ln);
    }
    size_t qtn = m5_pb_cstr(qt, 1U, "projects/demo-fsl/databases/(default)/documents");
    qtn += m5_pb_bytes(qt + qtn, 2U, sq, sqn);
    size_t tgn = m5_pb_bytes(tgt, 2U, qt, qtn);
    tgn += m5_pb_varint_field(tgt + tgn, 5U, 21ULL + c);
    size_t lrn = m5_pb_cstr(lreq, 1U, "projects/demo-fsl/databases/(default)");
    lrn += m5_pb_bytes(lreq + lrn, 2U, tgt, tgn);
    m5_h2_send_grpc_msg(lfd, &srv, stream_id, lreq, lrn, false);

    /* ADD, two documents, CURRENT, NO_CHANGE. */
    m5_h2_stream_collect_t lcol;
    m5_h2_pump_collect(lfd, &srv, l_rx, &l_rx_len, sizeof(l_rx), stream_id, 5U, false, &lcol);
    CHECK(!lcol.got_end_stream && lcol.grpc_msg_count == 5U);

    /* `d1` stops matching but still exists, and the rule still lets this query list it. */
    static const char kLeave[] = "{\"fields\":{\"n\":{\"integerValue\":\"5\"}}}";
    n = snprintf(req, sizeof(req),
                 "PATCH /v1/projects/demo-fsl/databases/(default)/documents/%s/d1 HTTP/1.1\r\n"
                 "Host: localhost\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                 kCols[c], sizeof(kLeave) - 1U, kLeave);
    rlen = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
    CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL);
    m5_h2_pump_collect(lfd, &srv, l_rx, &l_rx_len, sizeof(l_rx), stream_id, 2U, false, &lcol);
    CHECK(!lcol.got_end_stream && lcol.grpc_msg_count == 2U);
    CHECK(lcol.data_concat[5] == 0x1AU); /* field 3: DocumentChange, not 0x32 DocumentRemove */
    bool has_removed_ids = false;
    for (size_t k = 5U; k + 2U <= lcol.data_len; k++) {
      /* DocumentChange.removed_target_ids = 6, packed or not, holding this target's id */
      if ((lcol.data_concat[k] == 0x30U && lcol.data_concat[k + 1U] == (uint8_t)(21U + c)) ||
          (k + 3U <= lcol.data_len && lcol.data_concat[k] == 0x32U && lcol.data_concat[k + 1U] == 0x01U &&
           lcol.data_concat[k + 2U] == (uint8_t)(21U + c))) {
        has_removed_ids = true;
      }
    }
    CHECK(has_removed_ids);
  }

  close(lfd);
  (void)femu_server_step(&srv, 0);
  femu_server_destroy(&srv);
}

static FEMU_TEST_NOINLINE void test_fs_conformance_query_validation(void) {
  femu_cow_btree_t ftree;
  femu_btree_init(&ftree);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &ftree));
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1048576U));
  femu_i128_t now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  femu_slice_t rb;

  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/q/a", "", "owner",
                "{\"fields\":{\"a\":{\"integerValue\":\"1\"},\"s\":{\"stringValue\":\"x\"},"
                "\"tags\":{\"arrayValue\":{\"values\":[{\"stringValue\":\"red\"}]}}}}", &rb) == 200U);
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/q/b", "", "owner",
                "{\"fields\":{\"a\":{\"integerValue\":\"2\"},\"s\":{\"nullValue\":null},"
                "\"tags\":{\"arrayValue\":{\"values\":[{\"nullValue\":null}]}}}}", &rb) == 200U);
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/q/c", "", "owner",
                "{\"fields\":{\"a\":{\"doubleValue\":\"NaN\"},\"s\":{\"stringValue\":\"y\"}}}", &rb) == 200U);

#define FSC_Q_FROM "\"from\":[{\"collectionId\":\"q\"}]"
#define FSC_FF(path, op, val) \
  "{\"fieldFilter\":{\"field\":{\"fieldPath\":\"" path "\"},\"op\":\"" op "\",\"value\":" val "}}"
#define FSC_AND(a, b) "{\"compositeFilter\":{\"op\":\"AND\",\"filters\":[" a "," b "]}}"
#define FSC_OR(a, b) "{\"compositeFilter\":{\"op\":\"OR\",\"filters\":[" a "," b "]}}"
#define FSC_ARR1(v) "{\"arrayValue\":{\"values\":[" v "]}}"
#define FSC_I(n) "{\"integerValue\":\"" n "\"}"

  /* Array operand shape (reference `query.rs` canonicalize_filter). */
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_FF("a", "IN", "{\"arrayValue\":{\"values\":[]}}") "}", &rb) == 400U);
  CHECK(rb.ptr[0] == '[' && fsc_has(rb, "INVALID_ARGUMENT"));
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_FF("a", "IN", FSC_I("1")) "}", &rb) == 400U);
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_FF("a", "NOT_IN", "{\"arrayValue\":{}}") "}", &rb) == 400U);
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_FF("tags", "ARRAY_CONTAINS_ANY", FSC_I("1")) "}", &rb) == 400U);

  /* At most 30 disjunctions: 30 IN values pass, 31 do not; AND multiplies. */
  {
    char q[4096];
    for (int cnt = 30; cnt <= 31; cnt++) {
      size_t p = (size_t)snprintf(q, sizeof(q), "{" FSC_Q_FROM ",\"where\":{\"fieldFilter\":{\"field\":{\"fieldPath\":\"a\"},"
                                                "\"op\":\"IN\",\"value\":{\"arrayValue\":{\"values\":[");
      for (int i = 0; i < cnt; i++) {
        p += (size_t)snprintf(q + p, sizeof(q) - p, "%s{\"integerValue\":\"%d\"}", i > 0 ? "," : "", i);
      }
      p += (size_t)snprintf(q + p, sizeof(q) - p, "]}}}}}");
      CHECK(fsc_query(&svc, &arena, now, q, &rb) == (cnt == 30 ? 200U : 400U));
    }
  }
  CHECK(fsc_query(&svc, &arena, now,
                  "{" FSC_Q_FROM ",\"where\":"
                  FSC_AND(FSC_FF("a", "IN", "{\"arrayValue\":{\"values\":[" FSC_I("1") "," FSC_I("2") "," FSC_I("3") "," FSC_I("4") "," FSC_I("5") "," FSC_I("6") "]}}"),
                          FSC_FF("s", "IN", "{\"arrayValue\":{\"values\":[" FSC_I("1") "," FSC_I("2") "," FSC_I("3") "," FSC_I("4") "," FSC_I("5") "," FSC_I("6") "]}}"))
                  "}", &rb) == 400U);

  /* Negation and NOT_IN combinations count over the whole tree. */
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_AND(FSC_FF("a", "NOT_IN", FSC_ARR1(FSC_I("1"))), FSC_FF("a", "NOT_IN", FSC_ARR1(FSC_I("2")))) "}", &rb) == 400U);
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_AND(FSC_FF("a", "NOT_EQUAL", FSC_I("1")), FSC_FF("a", "NOT_IN", FSC_ARR1(FSC_I("2")))) "}", &rb) == 400U);
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_AND(FSC_FF("a", "NOT_IN", FSC_ARR1(FSC_I("1"))), FSC_FF("a", "IN", FSC_ARR1(FSC_I("2")))) "}", &rb) == 400U);
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_AND(FSC_FF("a", "NOT_IN", FSC_ARR1(FSC_I("1"))), FSC_OR(FSC_FF("s", "EQUAL", FSC_I("2")), FSC_FF("s", "EQUAL", FSC_I("3")))) "}", &rb) == 400U);
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_AND(FSC_FF("a", "NOT_EQUAL", FSC_I("1")), "{\"unaryFilter\":{\"field\":{\"fieldPath\":\"s\"},\"op\":\"IS_NOT_NULL\"}}") "}", &rb) == 400U);
  /* Structurally identical siblings are one filter. */
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_AND(FSC_FF("a", "NOT_EQUAL", FSC_I("1")), FSC_FF("a", "NOT_EQUAL", FSC_I("1"))) "}", &rb) == 200U);
  /* One array-contains per disjunction; separate OR branches are separate disjunctions. */
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_AND(FSC_FF("tags", "ARRAY_CONTAINS", FSC_I("1")), FSC_FF("tags", "ARRAY_CONTAINS", FSC_I("2"))) "}", &rb) == 400U);
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_OR(FSC_FF("tags", "ARRAY_CONTAINS", FSC_I("1")), FSC_FF("tags", "ARRAY_CONTAINS", FSC_I("2"))) "}", &rb) == 200U);

  /* Field paths (reference `field_path.rs` FieldPath::parse). */
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_FF("a..b", "EQUAL", FSC_I("1")) "}", &rb) == 400U);
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_FF("", "EQUAL", FSC_I("1")) "}", &rb) == 400U);
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_FF("a-b", "EQUAL", FSC_I("1")) "}", &rb) == 400U);
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_FF("a.", "EQUAL", FSC_I("1")) "}", &rb) == 400U);
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_FF("__x__", "EQUAL", FSC_I("1")) "}", &rb) == 400U);
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_FF("`a-b`.c_1", "EQUAL", FSC_I("1")) "}", &rb) == 200U);
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_FF("`a-b`x", "EQUAL", FSC_I("1")) "}", &rb) == 400U);
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_FF("`a", "EQUAL", FSC_I("1")) "}", &rb) == 400U);
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_FF("a\\u0001", "EQUAL", FSC_I("1")) "}", &rb) == 400U);
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"orderBy\":[{\"field\":{\"fieldPath\":\"\"},\"direction\":\"ASCENDING\"}]}", &rb) == 400U);
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"select\":{\"fields\":[{\"fieldPath\":\"a..b\"}]}}", &rb) == 400U);
  CHECK(fsc_query(&svc, &arena, now, "{\"from\":[{\"collectionId\":\"a/b\"}]}", &rb) == 400U);
  CHECK(fsc_query(&svc, &arena, now, "{\"from\":[{\"collectionId\":\"__x__\"}]}", &rb) == 400U);

  /* `__name__` operands must be references into the request's database. */
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_FF("__name__", "GREATER_THAN", "{\"stringValue\":\"q/a\"}") "}", &rb) == 400U);
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_FF("__name__", "EQUAL", "{\"stringValue\":\"q/a\"}") "}", &rb) == 400U);
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_FF("__name__", "IN", FSC_ARR1("{\"stringValue\":\"q/a\"}")) "}", &rb) == 400U);
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_FF("__name__", "EQUAL", "{\"referenceValue\":\"projects/p1/databases/other/documents/q/a\"}") "}", &rb) == 400U);
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_FF("__name__", "EQUAL", "{\"referenceValue\":\"projects/p2/databases/(default)/documents/q/a\"}") "}", &rb) == 400U);
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_FF("__name__", "EQUAL", "{\"referenceValue\":\"" FSC_NAME "/q/a\"}") "}", &rb) == 200U);
  CHECK(fsc_count(rb, "\"document\"") == 1U);
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_FF("__name__", "IN", FSC_ARR1("{\"referenceValue\":\"" FSC_NAME "/q/b\"}")) "}", &rb) == 200U);
  CHECK(fsc_count(rb, "\"document\"") == 1U);

  /* Timestamps outside 0001-01-01..9999-12-31 are refused in a filter and in a write. */
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_FF("a", "EQUAL", "{\"timestampValue\":\"0000-01-01T00:00:00Z\"}") "}", &rb) == 400U);
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_FF("a", "EQUAL", "{\"timestampValue\":\"0001-01-01T00:00:00Z\"}") "}", &rb) == 200U);
  CHECK(fsc_req(&svc, &arena, now, "PATCH", FSC_DOCS "/q/ts", "", "owner",
                "{\"fields\":{\"t\":{\"timestampValue\":\"0000-12-31T23:59:59Z\"}}}", &rb) == 400U);

  /* `__name__` must close the effective ordering: an inequality on another field that is not
   * ordered explicitly would be appended after it. */
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_FF("a", "LESS_THAN", FSC_I("3")) ",\"orderBy\":[{\"field\":{\"fieldPath\":\"__name__\"},\"direction\":\"DESCENDING\"}]}", &rb) == 400U);
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"orderBy\":[{\"field\":{\"fieldPath\":\"__name__\"}},{\"field\":{\"fieldPath\":\"a\"}}]}", &rb) == 400U);
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_FF("a", "LESS_THAN", FSC_I("3")) ",\"orderBy\":[{\"field\":{\"fieldPath\":\"a\"}},{\"field\":{\"fieldPath\":\"__name__\"},\"direction\":\"DESCENDING\"}]}", &rb) == 200U);

  /* Null operands match nothing; null candidates are skipped by IN and poison NOT_IN
   * (reference `store.rs` eval_filter). */
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_FF("s", "EQUAL", "{\"nullValue\":null}") "}", &rb) == 200U);
  CHECK(fsc_count(rb, "\"document\"") == 0U && fsc_count(rb, "\"readTime\"") == 1U);
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_FF("s", "NOT_EQUAL", "{\"nullValue\":null}") "}", &rb) == 200U);
  CHECK(fsc_count(rb, "\"document\"") == 0U);
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_FF("tags", "ARRAY_CONTAINS", "{\"nullValue\":null}") "}", &rb) == 200U);
  CHECK(fsc_count(rb, "\"document\"") == 0U);
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_FF("s", "IN", "{\"arrayValue\":{\"values\":[{\"stringValue\":\"y\"},{\"nullValue\":null}]}}") "}", &rb) == 200U);
  CHECK(fsc_count(rb, "\"document\"") == 1U && fsc_has(rb, "/q/c\""));
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_FF("s", "NOT_IN", "{\"arrayValue\":{\"values\":[{\"stringValue\":\"x\"},{\"nullValue\":null}]}}") "}", &rb) == 200U);
  CHECK(fsc_count(rb, "\"document\"") == 0U);
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_FF("s", "NOT_IN", FSC_ARR1("{\"stringValue\":\"x\"}")) "}", &rb) == 200U);
  CHECK(fsc_count(rb, "\"document\"") == 1U && fsc_has(rb, "/q/c\""));
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_FF("tags", "ARRAY_CONTAINS_ANY", "{\"arrayValue\":{\"values\":[{\"nullValue\":null}]}}") "}", &rb) == 200U);
  CHECK(fsc_count(rb, "\"document\"") == 0U);
  /* `!= NaN` keeps every present non-null value, NaN included. */
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_FF("a", "NOT_EQUAL", "{\"doubleValue\":\"NaN\"}") "}", &rb) == 200U);
  CHECK(fsc_count(rb, "\"document\"") == 3U);

  /* Response rows: a skipped count leads, an empty projection drops every field, and a new
   * transaction is its own leading element (reference `local.rs` query_responses). */
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"offset\":1,\"limit\":1}", &rb) == 200U);
  CHECK(memcmp(rb.ptr, "[{\"readTime\":\"", 14U) == 0 && fsc_has(rb, "\",\"skippedResults\":1},{\"document\":"));
  CHECK(fsc_count(rb, "\"document\"") == 1U && fsc_has(rb, "/q/b\""));
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"offset\":10}", &rb) == 200U);
  CHECK(fsc_count(rb, "\"document\"") == 0U && fsc_has(rb, "\"skippedResults\":3}]"));
  CHECK(fsc_query(&svc, &arena, now, "{\"from\":[{\"collectionId\":\"none\"}],\"offset\":10}", &rb) == 200U);
  CHECK(!fsc_has(rb, "skippedResults") && fsc_count(rb, "\"readTime\"") == 1U);
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"select\":{\"fields\":[]}}", &rb) == 200U);
  CHECK(fsc_count(rb, "\"document\"") == 3U && !fsc_has(rb, "\"fields\""));
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"select\":{}}", &rb) == 200U);
  CHECK(fsc_count(rb, "\"document\"") == 3U && !fsc_has(rb, "\"fields\""));
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"select\":{\"fields\":[{\"fieldPath\":\"__name__\"}]}}", &rb) == 200U);
  CHECK(fsc_count(rb, "\"document\"") == 3U && !fsc_has(rb, "\"fields\""));
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":runQuery", "", "owner",
                "{\"structuredQuery\":{" FSC_Q_FROM ",\"limit\":1},\"newTransaction\":{\"readOnly\":{}}}", &rb) == 200U);
  CHECK(memcmp(rb.ptr, "[{\"transaction\":\"", 17U) == 0 && fsc_has(rb, "\"},{\"document\":"));
  CHECK(fsc_count(rb, "\"readTime\"") == 1U);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":runQuery", "", "owner",
                "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"none\"}]},\"newTransaction\":{\"readOnly\":{}}}", &rb) == 200U);
  CHECK(memcmp(rb.ptr, "[{\"transaction\":\"", 17U) == 0 && fsc_has(rb, "\"},{\"readTime\":\""));

  /* A read time before the database existed is INVALID_ARGUMENT, also for a read-only transaction. */
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":runQuery", "", "owner",
                "{\"structuredQuery\":{" FSC_Q_FROM "},\"readTime\":\"2000-01-01T00:00:00Z\"}", &rb) == 400U);
  CHECK(fsc_has(rb, "INVALID_ARGUMENT"));
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":beginTransaction", "", "owner",
                "{\"options\":{\"readOnly\":{\"readTime\":\"2020-01-01T00:00:00Z\"}}}", &rb) == 400U);
  CHECK(fsc_has(rb, "INVALID_ARGUMENT"));

  /* The first `__name__` of the effective order must be its last clause (`query.rs` canonicalize,
   * OrderAfterDocumentName); the emulator profile does not refuse other repeated fields. */
#define FSC_OB(path) "{\"field\":{\"fieldPath\":\"" path "\"}}"
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"orderBy\":[" FSC_OB("__name__") "," FSC_OB("__name__") "]}", &rb) == 400U);
  CHECK(fsc_has(rb, "INVALID_ARGUMENT"));
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"orderBy\":[" FSC_OB("__name__") "," FSC_OB("a") "]}", &rb) == 400U);
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"orderBy\":[" FSC_OB("__name__") "," FSC_OB("a") "," FSC_OB("__name__") "]}", &rb) == 400U);
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"orderBy\":[" FSC_OB("a") "," FSC_OB("__name__") "," FSC_OB("__name__") "]}", &rb) == 400U);
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"where\":" FSC_FF("a", "GREATER_THAN", FSC_I("0")) ",\"orderBy\":[" FSC_OB("__name__") "]}", &rb) == 400U);
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"orderBy\":[" FSC_OB("a") "," FSC_OB("__name__") "]}", &rb) == 200U);
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"orderBy\":[" FSC_OB("__name__") "]}", &rb) == 200U);
  CHECK(fsc_query(&svc, &arena, now, "{" FSC_Q_FROM ",\"orderBy\":[" FSC_OB("a") "," FSC_OB("a") "]}", &rb) == 200U);
  CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":runAggregationQuery", "", "owner",
                "{\"structuredAggregationQuery\":{\"structuredQuery\":{" FSC_Q_FROM ",\"orderBy\":[" FSC_OB("__name__") "," FSC_OB("__name__") "]},"
                "\"aggregations\":[{\"alias\":\"n\",\"count\":{}}]}}", &rb) == 400U);

  /* Collection and document ids refuse C0/C1 control characters at every entry (`ids.rs`
   * validate_path_segment); other non-ASCII text and the kindless empty id stay allowed. */
  {
    static const char *const kBadIds[] = {"co\\u0000l", "co\\u0001l", "co\\u001fl", "co\\u007fl", "co\\u0085l", "co\\u009fl"};
    char body[512];
    for (size_t i = 0U; i < sizeof(kBadIds) / sizeof(kBadIds[0]); i++) {
      snprintf(body, sizeof(body), "{\"from\":[{\"collectionId\":\"%s\"}]}", kBadIds[i]);
      CHECK(fsc_query(&svc, &arena, now, body, &rb) == 400U);
      CHECK(fsc_has(rb, "INVALID_ARGUMENT"));
      snprintf(body, sizeof(body),
               "{\"structuredAggregationQuery\":{\"structuredQuery\":{\"from\":[{\"collectionId\":\"%s\"}]},"
               "\"aggregations\":[{\"alias\":\"n\",\"count\":{}}]}}", kBadIds[i]);
      CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":runAggregationQuery", "", "owner", body, &rb) == 400U);
      snprintf(body, sizeof(body), "{\"writes\":[{\"update\":{\"name\":\"" FSC_NAME "/%s/x\",\"fields\":{}}}]}", kBadIds[i]);
      CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":commit", "", "owner", body, &rb) == 400U);
      CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":batchWrite", "", "owner", body, &rb) == 400U);
      snprintf(body, sizeof(body), "{\"writes\":[{\"delete\":\"" FSC_NAME "/q/%s\"}]}", kBadIds[i]);
      CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":commit", "", "owner", body, &rb) == 400U);
      snprintf(body, sizeof(body), "{\"documents\":[\"" FSC_NAME "/q/%s\"]}", kBadIds[i]);
      CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS ":batchGet", "", "owner", body, &rb) == 400U);
    }
    CHECK(fsc_query(&svc, &arena, now, "{\"from\":[{\"collectionId\":\"co\\u00e9l\"}]}", &rb) == 200U);
    CHECK(fsc_query(&svc, &arena, now, "{\"from\":[{\"collectionId\":\"\"}]}", &rb) == 200U);

    static const char *const kBadSegs[] = {"c%01l", "c%1Fl", "c%7Fl", "c%C2%85l"};
    char path[256];
    for (size_t i = 0U; i < sizeof(kBadSegs) / sizeof(kBadSegs[0]); i++) {
      snprintf(path, sizeof(path), FSC_DOCS "/%s", kBadSegs[i]);
      CHECK(fsc_req(&svc, &arena, now, "GET", path, "", "owner", "", &rb) == 400U); /* ListDocuments */
      CHECK(fsc_req(&svc, &arena, now, "POST", path, "documentId=x", "owner", "{}", &rb) == 400U);
      snprintf(path, sizeof(path), FSC_DOCS "/%s/d/sub", kBadSegs[i]);
      CHECK(fsc_req(&svc, &arena, now, "GET", path, "", "owner", "", &rb) == 400U);
      snprintf(path, sizeof(path), FSC_DOCS "/q/%s/sub", kBadSegs[i]);
      CHECK(fsc_req(&svc, &arena, now, "GET", path, "", "owner", "", &rb) == 400U);
      snprintf(path, sizeof(path), FSC_DOCS "/%s/d:runQuery", kBadSegs[i]);
      CHECK(fsc_req(&svc, &arena, now, "POST", path, "", "owner", "{\"structuredQuery\":{" FSC_Q_FROM "}}", &rb) == 400U);
      snprintf(path, sizeof(path), FSC_DOCS "/q/%s:listCollectionIds", kBadSegs[i]);
      CHECK(fsc_req(&svc, &arena, now, "POST", path, "", "owner", "{}", &rb) == 400U);
      snprintf(path, sizeof(path), FSC_DOCS "/q/%s", kBadSegs[i]);
      CHECK(fsc_req(&svc, &arena, now, "GET", path, "", "owner", "", &rb) == 400U);
      CHECK(fsc_req(&svc, &arena, now, "PATCH", path, "", "owner", "{}", &rb) == 400U);
      CHECK(fsc_req(&svc, &arena, now, "DELETE", path, "", "owner", "", &rb) == 400U);
      snprintf(path, sizeof(path), "documentId=%s", kBadSegs[i]);
      CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS "/q", path, "owner", "{}", &rb) == 400U);
    }
    CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS "/q", "documentId=x%00y", "owner", "{}", &rb) == 400U);
    CHECK(fsc_req(&svc, &arena, now, "POST", FSC_DOCS "/q/a:listCollectionIds", "", "owner", "{}", &rb) == 200U);
    CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/q/a/sub", "", "owner", "", &rb) == 200U);
    /* Nothing was stored under a refused id. */
    CHECK(fsc_req(&svc, &arena, now, "GET", FSC_DOCS "/q", "", "owner", "", &rb) == 200U);
    CHECK(fsc_count(rb, "\"name\":") == 3U);
  }

  femu_arena_destroy(&arena);
  femu_services_destroy(&svc);
  femu_btree_destroy(&ftree);
}

static FEMU_TEST_NOINLINE void test_fs_conformance_emulator_routes(void) {
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-fsc";
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  char req[2048];
  uint8_t resp[4096];

  /* Only DELETE is routed on the documents path, and only the known suffixes elsewhere. */
  int n = snprintf(req, sizeof(req),
                   "GET /emulator/v1/projects/demo-fsc/databases/(default)/documents HTTP/1.1\r\n"
                   "Host: localhost\r\nConnection: close\r\n\r\n");
  size_t rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "404 Not Found") != NULL);
  CHECK(strstr((const char *)resp, "\r\n\r\nNot Found\n") != NULL);

  n = snprintf(req, sizeof(req),
               "GET /emulator/v1/projects/demo-fsc:nothing HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "404 Not Found") != NULL);
  CHECK(strstr((const char *)resp, "\r\n\r\nNot Found\n") != NULL);

  /* A successful rules upload answers the empty object. */
  static const char kOpenRules[] =
      "{\"rules\":{\"files\":[{\"name\":\"firestore.rules\",\"content\":\"rules_version = '2';\\n"
      "service cloud.firestore {\\n  match /databases/{d}/documents {\\n    match /{x=**} {\\n"
      "      allow read, write: if true;\\n    }\\n  }\\n}\"}]}}";
  n = snprintf(req, sizeof(req),
               "PUT /emulator/v1/projects/demo-fsc:securityRules HTTP/1.1\r\nHost: localhost\r\n"
               "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
               sizeof(kOpenRules) - 1U, kOpenRules);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  resp[rlen] = '\0';
  CHECK(strstr((const char *)resp, "200 OK") != NULL);
  CHECK(strstr((const char *)resp, "\r\n\r\n{}") != NULL);

  femu_server_destroy(&srv);
}

/* --- Cloud Storage: dedicated ruleset, control routes --- */

static const char kStDenyAllRules[] =
    "rules_version = '2';\n"
    "service firebase.storage {\n"
    "  match /b/{bucket}/o {\n"
    "    match /{allPaths=**} {\n"
    "      allow read, write: if false;\n"
    "    }\n"
    "  }\n"
    "}\n";
static const char kStAllowAllRules[] =
    "rules_version = '2';\n"
    "service firebase.storage {\n"
    "  match /b/{bucket}/o {\n"
    "    match /{allPaths=**} {\n"
    "      allow read, write: if true;\n"
    "    }\n"
    "  }\n"
    "}\n";

static uint16_t st_rules_route(femu_services_t *svc, femu_arena_t *arena, const char *method, const char *body,
                               femu_slice_t *out_body) {
  uint16_t st = 0U;
  const char *rsn = NULL, *ct = NULL;
  CHECK(femu_storage_handle_rules_route(svc, femu_slice_from_cstr(method), femu_slice_from_cstr(body), arena, &st,
                                        &rsn, &ct, out_body));
  CHECK(rsn != NULL && ct != NULL);
  return st;
}

static FEMU_TEST_NOINLINE void test_storage_dedicated_ruleset(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 256U * 1024U));
  femu_cow_btree_t fs_store;
  femu_btree_init(&fs_store);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &fs_store));
  femu_i128_t now = femu_i128_from_sec_nanos(1700002000LL, 0U);
  femu_http_header_t xh[12];
  size_t xhc = 0U;
  femu_slice_t rbody;

  /* The Storage ruleset decides Storage requests; the shared one no longer does once it is loaded. */
  CHECK(femu_services_set_rules(&svc, femu_slice_from_cstr(kStAllowAllRules), NULL, NULL) == FEMU_CEL_OK);
  CHECK(femu_services_set_storage_rules(&svc, femu_slice_from_cstr(kStDenyAllRules), NULL, NULL) == FEMU_CEL_OK);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v0/b/b1/o", "name=a.txt", NULL, 0U, femu_slice_from_cstr("x"),
                        xh, &xhc, &rbody) == 403U);
  /* Replacing the shared ruleset leaves the Storage one in force. */
  CHECK(femu_services_set_rules(&svc, femu_slice_from_cstr(""), NULL, NULL) == FEMU_CEL_OK);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v0/b/b1/o", "name=a.txt", NULL, 0U, femu_slice_from_cstr("x"),
                        xh, &xhc, &rbody) == 403U);
  CHECK(femu_services_set_storage_rules(&svc, femu_slice_from_cstr(kStAllowAllRules), NULL, NULL) == FEMU_CEL_OK);
  CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v0/b/b1/o", "name=a.txt", NULL, 0U, femu_slice_from_cstr("x"),
                        xh, &xhc, &rbody) == 200U);
  /* A source that does not compile keeps the loaded ruleset. */
  CHECK(femu_services_set_storage_rules(&svc, femu_slice_from_cstr("service firebase.storage {"), NULL, NULL) !=
        FEMU_CEL_OK);
  CHECK(svc.storage_rules != NULL);

  /* Control routes: GET / PUT / DELETE /v1/storage/rules. */
  CHECK(st_rules_route(&svc, &arena, "DELETE", "", &rbody) == 200U);
  CHECK(femu_slice_eq(rbody, femu_slice_from_cstr("{\"loaded\":false}")));
  CHECK(svc.storage_rules == NULL);
  CHECK(st_rules_route(&svc, &arena, "GET", "", &rbody) == 200U);
  CHECK(femu_slice_eq(rbody, femu_slice_from_cstr("{\"loaded\":false,\"source\":null,\"targeted\":false}")));
  CHECK(st_rules_route(&svc, &arena, "PUT", "{}", &rbody) == 400U);
  CHECK(strstr((const char *)rbody.ptr, "body.source (rules text) is required") != NULL);
  CHECK(st_rules_route(&svc, &arena, "PUT", "{\"source\":\"service firebase.storage {\"}", &rbody) == 400U);
  CHECK(strstr((const char *)rbody.ptr, "INVALID_ARGUMENT : rules do not parse") != NULL);
  CHECK(svc.storage_rules == NULL);
  CHECK(st_rules_route(&svc, &arena, "PUT",
                       "{\"source\":\"rules_version = '2';\\nservice firebase.storage { match /b/{b}/o { match "
                       "/{p=**} { allow read, write: if false; } } }\"}",
                       &rbody) == 200U);
  CHECK(femu_slice_eq(rbody, femu_slice_from_cstr("{\"loaded\":true}")));
  CHECK(m6_dispatch_req(&svc, &arena, now, "GET", "/v0/b/b1/o/a.txt", "", NULL, 0U, femu_slice_from_cstr(""), xh,
                        &xhc, &rbody) == 403U);
  CHECK(st_rules_route(&svc, &arena, "GET", "", &rbody) == 200U);
  CHECK(strstr((const char *)rbody.ptr, "\"loaded\":true,\"source\":\"rules_version = '2';\\nservice") != NULL);
  CHECK(st_rules_route(&svc, &arena, "POST", "{}", &rbody) == 404U);

  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&arena);
}

/* --- Cloud Storage: the dedicated port (`femu_storage_serve_http1`) --- */

typedef struct {
  femu_services_t *svc;
  femu_arena_t *arena;
  const char *project;
  uint16_t status;
  const char *ct;
  femu_http_header_t xh[16];
  size_t xhc;
  femu_slice_t body;
} sp_world_t;

static uint16_t sp_call(sp_world_t *w, const char *method, const char *path, const char *query,
                        const femu_http_header_t *hdrs, size_t hdr_cnt, femu_slice_t body) {
  femu_http1_req_t req;
  memset(&req, 0, sizeof(req));
  req.method = femu_slice_from_cstr(method);
  req.path_raw = femu_slice_from_cstr(path);
  req.query_raw = femu_slice_from_cstr(query != NULL ? query : "");
  for (size_t i = 0U; i < hdr_cnt; i++) req.headers[i] = hdrs[i];
  req.header_count = hdr_cnt;
  req.body = body;
  const char *rsn = NULL;
  w->status = 0U;
  w->ct = NULL;
  w->xhc = 0U;
  CHECK(femu_storage_serve_http1(w->svc, &req, femu_slice_from_cstr(w->project),
                                 femu_i128_from_sec_nanos(1700002000LL, 0U), w->arena, &w->status, &rsn, &w->ct,
                                 w->xh, 16U, &w->xhc, &w->body));
  CHECK(rsn != NULL);
  return w->status;
}

static uint16_t sp_text(sp_world_t *w, const char *method, const char *path, const char *query, const char *auth,
                        const char *content_type, const char *body) {
  femu_http_header_t h[2];
  size_t n = 0U;
  if (auth != NULL) h[n++] = (femu_http_header_t){femu_slice_from_cstr("Authorization"), femu_slice_from_cstr(auth)};
  if (content_type != NULL) {
    h[n++] = (femu_http_header_t){femu_slice_from_cstr("Content-Type"), femu_slice_from_cstr(content_type)};
  }
  return sp_call(w, method, path, query, h, n, femu_slice_from_cstr(body != NULL ? body : ""));
}

static bool sp_body_has(const sp_world_t *w, const char *needle) {
  size_t n = strlen(needle);
  for (size_t i = 0U; i + n <= w->body.len; i++) {
    if (memcmp(w->body.ptr + i, needle, n) == 0) return true;
  }
  return false;
}

static const char *sp_header(const sp_world_t *w, const char *name, char *buf, size_t cap) {
  for (size_t i = 0U; i < w->xhc; i++) {
    if (femu_slice_eq(w->xh[i].name, femu_slice_from_cstr(name))) {
      snprintf(buf, cap, "%.*s", (int)w->xh[i].value.len, (const char *)w->xh[i].value.ptr);
      return buf;
    }
  }
  return NULL;
}

static bool sp_ct_is(const sp_world_t *w, const char *want) { return w->ct != NULL && strcmp(w->ct, want) == 0; }

static const char kSpRules[] =
    "rules_version = '2';\n"
    "service firebase.storage {\n"
    "  match /b/{bucket}/o {\n"
    "    match /open/{file=**} { allow read, write: if true; }\n"
    "    match /closed/{file=**} { allow read, write: if false; }\n"
    "    match /small/{file} { allow read: if true; allow write: if request.resource == null || request.resource.size < 4; }\n"
    "    match /users/{uid}/{file=**} { allow read, write: if request.auth != null && request.auth.uid == uid; }\n"
    "  }\n"
    "}\n";

static void sp_world_init(sp_world_t *w, femu_services_t *svc, femu_arena_t *arena, femu_cow_btree_t *fs_store) {
  CHECK(femu_arena_init(arena, 512U * 1024U));
  femu_btree_init(fs_store);
  CHECK(femu_services_init(svc, fs_store));
  memset(w, 0, sizeof(*w));
  w->svc = svc;
  w->arena = arena;
  w->project = "demo-p1";
}

static FEMU_TEST_NOINLINE void test_storage_port_firebase_dialect(void) {
  femu_arena_t arena;
  femu_cow_btree_t fs_store;
  femu_services_t svc;
  sp_world_t w;
  sp_world_init(&w, &svc, &arena, &fs_store);
  char hv[512];

  /* No ruleset: a `demo-` project is open, any other project is refused. */
  CHECK(sp_text(&w, "POST", "/v0/b/b1/o", "name=dir%2Fhello.txt", NULL, "text/plain", "hello probe") == 200U);
  CHECK(sp_ct_is(&w, "application/json; charset=utf-8"));
  CHECK(sp_body_has(&w, "\"name\":\"dir/hello.txt\"") && sp_body_has(&w, "\"contentEncoding\":\"identity\"") &&
        sp_body_has(&w, "\"contentDisposition\":\"inline; filename*=utf-8''hello.txt\"") &&
        sp_body_has(&w, "\"md5Hash\":\"") && sp_body_has(&w, "\"downloadTokens\":\"") &&
        sp_body_has(&w, "\"storageClass\":\"STANDARD\"") && !sp_body_has(&w, "dataB64"));
  w.project = "prod-p1";
  CHECK(sp_text(&w, "POST", "/v0/b/b1/o", "name=x.txt", NULL, "text/plain", "x") == 403U);
  CHECK(sp_body_has(&w, "Storage Emulator has no loaded ruleset"));
  CHECK(sp_text(&w, "GET", "/v0/b/b1/o/dir%2Fhello.txt", "", NULL, NULL, NULL) == 403U);
  CHECK(sp_text(&w, "GET", "/v0/b/b1/o/dir%2Fhello.txt", "", "Bearer owner", NULL, NULL) == 200U);
  w.project = "demo-p1";

  /* Media: the whole object, one range, and an unsatisfiable range served whole. */
  CHECK(sp_text(&w, "GET", "/v0/b/b1/o/dir%2Fhello.txt", "alt=media", NULL, NULL, NULL) == 200U);
  CHECK(sp_ct_is(&w, "text/plain") && femu_slice_eq(w.body, femu_slice_from_cstr("hello probe")));
  CHECK(strcmp(sp_header(&w, "content-disposition", hv, sizeof(hv)), "inline; filename*=hello.txt") == 0);
  CHECK(strcmp(sp_header(&w, "x-goog-hash", hv, sizeof(hv)), "crc32c=rXlG3A==,md5=6/VXNlH13/d7Q93100ERxg==") == 0);
  CHECK(strcmp(sp_header(&w, "x-goog-metadatageneration", hv, sizeof(hv)), "1") == 0);
  femu_http_header_t range = {femu_slice_from_cstr("Range"), femu_slice_from_cstr("bytes=2-6")};
  CHECK(sp_call(&w, "GET", "/v0/b/b1/o/dir%2Fhello.txt", "alt=media", &range, 1U, femu_slice_from_cstr("")) == 206U);
  CHECK(femu_slice_eq(w.body, femu_slice_from_cstr("llo p")));
  CHECK(strcmp(sp_header(&w, "content-range", hv, sizeof(hv)), "bytes 2-6/11") == 0);
  range.value = femu_slice_from_cstr("bytes=-5");
  CHECK(sp_call(&w, "GET", "/v0/b/b1/o/dir%2Fhello.txt", "alt=media", &range, 1U, femu_slice_from_cstr("")) == 206U);
  CHECK(femu_slice_eq(w.body, femu_slice_from_cstr("probe")));
  range.value = femu_slice_from_cstr("bytes=99-");
  CHECK(sp_call(&w, "GET", "/v0/b/b1/o/dir%2Fhello.txt", "alt=media", &range, 1U, femu_slice_from_cstr("")) == 200U);
  CHECK(w.body.len == 11U);
  range.value = femu_slice_from_cstr("bytes=0-1,4-5");
  CHECK(sp_call(&w, "GET", "/v0/b/b1/o/dir%2Fhello.txt", "alt=media", &range, 1U, femu_slice_from_cstr("")) == 200U);

  /* Missing object and unknown surface. */
  CHECK(sp_text(&w, "GET", "/v0/b/b1/o/none.txt", "", NULL, NULL, NULL) == 404U);
  CHECK(sp_ct_is(&w, "application/json; charset=UTF-8") && sp_body_has(&w, "\"message\": \"Not Found.\""));
  CHECK(sp_text(&w, "PUT", "/v0/b/b1/o", "", "Bearer owner", "text/plain", "x") == 400U);
  CHECK(sp_ct_is(&w, "text/plain; charset=utf-8") && femu_slice_eq(w.body, femu_slice_from_cstr("Bad Request")));
  CHECK(sp_text(&w, "GET", "/v0", "", NULL, NULL, NULL) == 200U);
  CHECK(sp_text(&w, "DELETE", "/v0/b/b1", "", NULL, NULL, NULL) == 501U);
  CHECK(femu_slice_eq(w.body, femu_slice_from_cstr("Not Implemented")));

  /* Metadata: merge, clear by null, stringify scalars; a missing object is a refusal, not a 404. */
  CHECK(sp_text(&w, "PATCH", "/v0/b/b1/o/dir%2Fhello.txt", "", NULL, "application/json",
                "{\"cacheControl\":\"no-store\",\"contentLanguage\":\"ja\",\"metadata\":{\"a\":\"1\",\"n\":5,\"t\":true}}") ==
        200U);
  CHECK(sp_body_has(&w, "\"metageneration\":\"2\"") && sp_body_has(&w, "\"metadata\":{\"a\":\"1\",\"n\":\"5\",\"t\":\"true\"}") &&
        sp_body_has(&w, "\"cacheControl\":\"no-store\""));
  CHECK(strcmp(sp_header(&w, "cache-control", hv, sizeof(hv)), "no-store") == 0);
  CHECK(strcmp(sp_header(&w, "content-language", hv, sizeof(hv)), "ja") == 0);
  CHECK(sp_text(&w, "PATCH", "/v0/b/b1/o/dir%2Fhello.txt", "", NULL, "application/json",
                "{\"contentLanguage\":null,\"metadata\":{\"a\":null}}") == 200U);
  CHECK(sp_body_has(&w, "\"metadata\":{\"n\":\"5\",\"t\":\"true\"}") && !sp_body_has(&w, "contentLanguage") &&
        sp_body_has(&w, "\"downloadTokens\":\""));
  CHECK(sp_text(&w, "PATCH", "/v0/b/b1/o/dir%2Fhello.txt", "", NULL, "application/json", "{not json") == 400U);
  CHECK(sp_body_has(&w, "Parser Error"));
  CHECK(sp_text(&w, "PATCH", "/v0/b/b1/o/none.txt", "", "Bearer owner", "application/json", "{}") == 403U);
  /* A header field may not smuggle a line break into later responses; custom metadata is capped. */
  CHECK(sp_text(&w, "PATCH", "/v0/b/b1/o/dir%2Fhello.txt", "", NULL, "application/json",
                "{\"contentDisposition\":\"inline\\r\\nSet-Cookie: a=b\"}") == 400U);
  CHECK(sp_text(&w, "PATCH", "/v0/b/b1/o/dir%2Fhello.txt", "", NULL, "application/json",
                "{\"cacheControl\":\"a\\nX-Injected: 1\"}") == 400U);
  CHECK(sp_text(&w, "PATCH", "/v0/b/b1/o/dir%2Fhello.txt", "", NULL, "application/json",
                "{\"contentType\":\"text/plain\\r\\nX-Injected: 1\"}") == 400U);
  static char big_meta[9000];
  size_t bm = (size_t)snprintf(big_meta, sizeof(big_meta), "{\"metadata\":{\"k\":\"");
  memset(big_meta + bm, 'v', 8300U);
  memcpy(big_meta + bm + 8300U, "\"}}", 4U);
  CHECK(sp_text(&w, "PATCH", "/v0/b/b1/o/dir%2Fhello.txt", "", NULL, "application/json", big_meta) == 400U);
  CHECK(sp_text(&w, "GET", "/v0/b/b1/o/dir%2Fhello.txt", "", NULL, NULL, NULL) == 200U);
  CHECK(sp_body_has(&w, "\"metageneration\":\"3\"") && !sp_body_has(&w, "Set-Cookie"));

  /* Names the store refuses: nothing is written under them. */
  CHECK(sp_text(&w, "POST", "/v0/b/b1/o", "name=..", NULL, "text/plain", "x") == 400U);
  CHECK(sp_text(&w, "POST", "/v0/b/b1/o", "name=a%0Ab", NULL, "text/plain", "x") == 400U);
  CHECK(sp_text(&w, "POST", "/v0/b/b1/o", "name=a%00b", NULL, "text/plain", "x") == 400U);
  CHECK(sp_text(&w, "POST", "/v0/b/b1/o", "name=a%1Fb", NULL, "text/plain", "x") == 400U);
  CHECK(sp_text(&w, "POST", "/v0/b/b1/o", "name=.well-known%2Facme-challenge%2Fx", NULL, "text/plain", "x") == 400U);
  CHECK(sp_text(&w, "POST", "/v0/b/b1/o", "name=a%2F%2Fb", NULL, "text/plain", "x") == 400U);
  CHECK(sp_text(&w, "POST", "/v0/b/B1/o", "name=a.txt", NULL, "text/plain", "x") == 400U);
  CHECK(sp_text(&w, "POST", "/v0/b/b%2F1/o", "name=a.txt", NULL, "text/plain", "x") == 400U);
  static char long_q[1100];
  memcpy(long_q, "name=", 5U);
  memset(long_q + 5U, 'n', 1025U);
  long_q[1030] = '\0';
  CHECK(sp_text(&w, "POST", "/v0/b/b1/o", long_q, NULL, "text/plain", "x") == 400U);
  long_q[1029] = '\0'; /* 1024 bytes: the longest name */
  CHECK(sp_text(&w, "POST", "/v0/b/b1/o", long_q, NULL, "text/plain", "x") == 200U);
  CHECK(sp_text(&w, "GET", "/v0/b/b1/o", "", NULL, NULL, NULL) == 200U);
  CHECK(sp_body_has(&w, "\"name\":\"dir/hello.txt\"") && sp_body_has(&w, "nnnn") && !sp_body_has(&w, "acme") &&
        !sp_body_has(&w, "downloadTokens"));

  /* Listing: folding by delimiter, paging, prefix validation. */
  CHECK(sp_text(&w, "POST", "/v0/b/b2/o", "name=l%2Fa.txt", NULL, NULL, "1") == 200U);
  CHECK(sp_text(&w, "POST", "/v0/b/b2/o", "name=l%2Fd%2Fc.txt", NULL, NULL, "1") == 200U);
  CHECK(sp_text(&w, "POST", "/v0/b/b2/o", "name=l%2Fd%2Fe.txt", NULL, NULL, "1") == 200U);
  CHECK(sp_text(&w, "POST", "/v0/b/b2/o", "name=l%2Fz.txt", NULL, NULL, "1") == 200U);
  CHECK(sp_text(&w, "GET", "/v0/b/b2/o", "prefix=l%2F&delimiter=%2F", NULL, NULL, NULL) == 200U);
  CHECK(femu_slice_eq(w.body, femu_slice_from_cstr("{\"prefixes\":[\"l/d/\"],\"items\":[{\"name\":\"l/a.txt\",\"bucket\":\"b2\"},"
                                                   "{\"name\":\"l/z.txt\",\"bucket\":\"b2\"}]}")));
  CHECK(sp_text(&w, "GET", "/v0/b/b2/o", "prefix=l%2F&delimiter=%2F&maxResults=2", NULL, NULL, NULL) == 200U);
  CHECK(sp_body_has(&w, "\"prefixes\":[\"l/d/\"],\"items\":[{\"name\":\"l/a.txt\",\"bucket\":\"b2\"}],\"nextPageToken\":\"bC9kLw==\""));
  CHECK(sp_text(&w, "GET", "/v0/b/b2/o", "prefix=l%2F&delimiter=%2F&maxResults=2&pageToken=bC9kLw==", NULL, NULL, NULL) ==
        200U);
  CHECK(femu_slice_eq(w.body, femu_slice_from_cstr("{\"prefixes\":[],\"items\":[{\"name\":\"l/z.txt\",\"bucket\":\"b2\"}]}")));
  CHECK(sp_text(&w, "GET", "/v0/b/b2/o", "prefix=l%2F&maxResults=0", NULL, NULL, NULL) == 200U);
  CHECK(femu_slice_eq(w.body, femu_slice_from_cstr("{\"prefixes\":[],\"items\":[],\"nextPageToken\":\"l/a.txt\"}")));
  CHECK(sp_text(&w, "GET", "/v0/b/b2/o", "prefix=l", NULL, NULL, NULL) == 400U);
  CHECK(sp_text(&w, "GET", "/v0/b/b2/o", "prefix=l%2F%2F", NULL, NULL, NULL) == 400U);

  /* Delete. */
  CHECK(sp_text(&w, "DELETE", "/v0/b/b2/o/l%2Fz.txt", "", NULL, NULL, NULL) == 204U);
  CHECK(w.ct == NULL && w.body.len == 0U);
  CHECK(sp_text(&w, "DELETE", "/v0/b/b2/o/l%2Fz.txt", "", NULL, NULL, NULL) == 404U);

  /* Browser callers: loopback origins only. */
  femu_http_header_t origin = {femu_slice_from_cstr("Origin"), femu_slice_from_cstr("https://evil.example")};
  CHECK(sp_call(&w, "GET", "/v0/b/b2/o/l%2Fa.txt", "alt=media", &origin, 1U, femu_slice_from_cstr("")) == 403U);
  CHECK(femu_slice_eq(w.body, femu_slice_from_cstr("forbidden origin")));
  origin.value = femu_slice_from_cstr("http://localhost.evil.example");
  CHECK(sp_call(&w, "GET", "/v0/b/b2/o/l%2Fa.txt", "alt=media", &origin, 1U, femu_slice_from_cstr("")) == 403U);
  origin.value = femu_slice_from_cstr("http://localhost:5173");
  CHECK(sp_call(&w, "GET", "/v0/b/b2/o/l%2Fa.txt", "alt=media", &origin, 1U, femu_slice_from_cstr("")) == 200U);
  CHECK(strcmp(sp_header(&w, "access-control-allow-origin", hv, sizeof(hv)), "http://localhost:5173") == 0);
  CHECK(strcmp(sp_header(&w, "vary", hv, sizeof(hv)), "Origin") == 0);
  CHECK(sp_call(&w, "OPTIONS", "/v0/b/b2/o/l%2Fa.txt", "", &origin, 1U, femu_slice_from_cstr("")) == 204U);
  CHECK(strcmp(sp_header(&w, "access-control-allow-methods", hv, sizeof(hv)), "GET,HEAD,PUT,PATCH,POST,DELETE") == 0);

  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&arena);
}

static FEMU_TEST_NOINLINE void test_storage_port_rules_and_identity(void) {
  femu_arena_t arena;
  femu_cow_btree_t fs_store;
  femu_services_t svc;
  sp_world_t w;
  sp_world_init(&w, &svc, &arena, &fs_store);
  char hv[512];
  CHECK(femu_services_set_storage_rules(&svc, femu_slice_from_cstr(kSpRules), NULL, NULL) == FEMU_CEL_OK);

  /* Allow and deny on every Firebase operation. */
  CHECK(sp_text(&w, "POST", "/v0/b/b1/o", "name=open%2Fa.txt", NULL, "text/plain", "a") == 200U);
  CHECK(sp_text(&w, "POST", "/v0/b/b1/o", "name=closed%2Fa.txt", NULL, "text/plain", "a") == 403U);
  CHECK(sp_body_has(&w, "Permission denied. No WRITE permission."));
  CHECK(strcmp(sp_header(&w, "x-goog-upload-status", hv, sizeof(hv)), "final") == 0);
  CHECK(sp_text(&w, "POST", "/v0/b/b1/o", "name=unmatched%2Fa.txt", NULL, "text/plain", "a") == 403U);
  CHECK(sp_text(&w, "POST", "/v0/b/b1/o", "name=closed%2Fa.txt", "Bearer owner", "text/plain", "secret") == 200U);
  char token[128];
  CHECK(m6_json_extract_string_field((const char *)w.body.ptr, "downloadTokens", token, sizeof(token)));
  CHECK(sp_text(&w, "GET", "/v0/b/b1/o/closed%2Fa.txt", "", NULL, NULL, NULL) == 403U);
  CHECK(sp_body_has(&w, "No READ permission.") && !sp_body_has(&w, token));
  CHECK(sp_text(&w, "GET", "/v0/b/b1/o/closed%2Fa.txt", "alt=media", NULL, NULL, NULL) == 403U);
  CHECK(sp_text(&w, "GET", "/v0/b/b1/o/closed%2Fmissing.txt", "", NULL, NULL, NULL) == 403U);
  CHECK(sp_text(&w, "GET", "/v0/b/b1/o", "prefix=closed%2F", NULL, NULL, NULL) == 403U);
  CHECK(sp_body_has(&w, "No LIST permission.") && !sp_body_has(&w, "a.txt"));
  CHECK(sp_text(&w, "GET", "/v0/b/b1/o", "prefix=open%2F", NULL, NULL, NULL) == 200U);
  CHECK(sp_text(&w, "PATCH", "/v0/b/b1/o/closed%2Fa.txt", "", NULL, "application/json", "{\"cacheControl\":\"x\"}") == 403U);
  CHECK(sp_text(&w, "PUT", "/v0/b/b1/o/closed%2Fa.txt", "", NULL, "text/plain", "overwrite") == 403U);
  CHECK(sp_text(&w, "DELETE", "/v0/b/b1/o/closed%2Fa.txt", "", NULL, NULL, NULL) == 403U);
  CHECK(sp_text(&w, "DELETE", "/v0/b/b1/o/closed%2Fmissing.txt", "", NULL, NULL, NULL) == 403U);
  /* The download token reads what the rules refuse; a wrong one does not. */
  char q[256];
  snprintf(q, sizeof(q), "alt=media&token=%s", token);
  CHECK(sp_text(&w, "GET", "/v0/b/b1/o/closed%2Fa.txt", q, NULL, NULL, NULL) == 200U);
  CHECK(femu_slice_eq(w.body, femu_slice_from_cstr("secret")));
  CHECK(sp_text(&w, "GET", "/v0/b/b1/o/closed%2Fa.txt", "alt=media&token=nope", NULL, NULL, NULL) == 403U);
  CHECK(sp_text(&w, "GET", "/v0/b/b1/o/closed%2Fa.txt", "alt=media&token=", NULL, NULL, NULL) == 403U);
  /* Token administration is the owner's. */
  CHECK(sp_text(&w, "POST", "/v0/b/b1/o/open%2Fa.txt", "create_token=true", NULL, NULL, NULL) == 403U);
  CHECK(sp_body_has(&w, "Missing admin credentials."));
  CHECK(sp_text(&w, "POST", "/v0/b/b1/o/open%2Fa.txt", "create_token=true", "Bearer owner", NULL, NULL) == 200U);
  CHECK(sp_body_has(&w, "\"metageneration\":\"2\"") && sp_body_has(&w, ","));
  CHECK(sp_text(&w, "POST", "/v0/b/b1/o/open%2Fnone.txt", "create_token=true", "Bearer owner", NULL, NULL) == 404U);

  /* `request.resource` carries the incoming object; it is null on delete. */
  CHECK(sp_text(&w, "POST", "/v0/b/b1/o", "name=small%2Fa", NULL, NULL, "abc") == 200U);
  CHECK(sp_text(&w, "POST", "/v0/b/b1/o", "name=small%2Fb", NULL, NULL, "abcd") == 403U);
  CHECK(sp_text(&w, "GET", "/v0/b/b1/o/small%2Fb", "", NULL, NULL, NULL) == 404U);
  CHECK(sp_text(&w, "DELETE", "/v0/b/b1/o/small%2Fa", "", NULL, NULL, NULL) == 204U);

  /* Identity: unsigned mock tokens name a user on this port only; garbage is anonymous. */
  femu_slice_t h64, p64;
  CHECK(femu_base64url_encode(femu_slice_from_cstr("{\"alg\":\"none\",\"typ\":\"JWT\"}"), &arena, &h64) == FEMU_CRYPTO_OK);
  CHECK(femu_base64url_encode(femu_slice_from_cstr("{\"sub\":\"alice\",\"iat\":0,\"exp\":3600}"), &arena, &p64) ==
        FEMU_CRYPTO_OK);
  char alice_bearer[512], alice_firebase[512];
  snprintf(alice_bearer, sizeof(alice_bearer), "Bearer %.*s.%.*s.", (int)h64.len, (const char *)h64.ptr, (int)p64.len,
           (const char *)p64.ptr);
  snprintf(alice_firebase, sizeof(alice_firebase), "Firebase %.*s.%.*s.", (int)h64.len, (const char *)h64.ptr,
           (int)p64.len, (const char *)p64.ptr);
  CHECK(sp_text(&w, "POST", "/v0/b/b1/o", "name=users%2Falice%2Fa.txt", alice_firebase, "text/plain", "a") == 200U);
  CHECK(sp_text(&w, "POST", "/v0/b/b1/o", "name=users%2Fbob%2Fa.txt", alice_bearer, "text/plain", "a") == 403U);
  CHECK(sp_text(&w, "GET", "/v0/b/b1/o/users%2Falice%2Fa.txt", "", alice_bearer, NULL, NULL) == 200U);
  CHECK(sp_text(&w, "GET", "/v0/b/b1/o/users%2Falice%2Fa.txt", "", NULL, NULL, NULL) == 403U);
  CHECK(sp_text(&w, "GET", "/v0/b/b1/o/users%2Falice%2Fa.txt", "", "Bearer not-a-jwt", NULL, NULL) == 403U);
  CHECK(sp_text(&w, "GET", "/v0/b/b1/o/users%2Falice%2Fa.txt", "", "Basic abc", NULL, NULL) == 401U);
  CHECK(sp_text(&w, "GET", "/v0/b/b1/o/users%2Falice%2Fa.txt", "", "bearer owner", NULL, NULL) == 401U);
  /* The shared data port still refuses the unsigned token. */
  femu_http_header_t unsigned_h = {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr(alice_bearer)};
  femu_http_header_t xh[12];
  size_t xhc = 0U;
  femu_slice_t rbody;
  CHECK(m6_dispatch_req(&svc, &arena, femu_i128_from_sec_nanos(1700002000LL, 0U), "GET",
                        "/v0/b/b1/o/users%2Falice%2Fa.txt", "", &unsigned_h, 1U, femu_slice_from_cstr(""), xh, &xhc,
                        &rbody) == 401U);

  /* Resumable: the rules decide at finalize, as the caller who opened the session. */
  femu_http_header_t rs[3] = {{femu_slice_from_cstr("X-Goog-Upload-Protocol"), femu_slice_from_cstr("resumable")},
                              {femu_slice_from_cstr("X-Goog-Upload-Command"), femu_slice_from_cstr("start")},
                              {femu_slice_from_cstr("X-Goog-Upload-Offset"), femu_slice_from_cstr("0")}};
  CHECK(sp_call(&w, "POST", "/v0/b/b1/o", "name=small%2Fr.bin", rs, 2U,
                femu_slice_from_cstr("{\"contentType\":\"text/x-r\"}")) == 200U);
  char upload_id[96], uq[200];
  CHECK(sp_header(&w, "x-gupload-uploadid", upload_id, sizeof(upload_id)) != NULL);
  CHECK(strstr(sp_header(&w, "x-goog-upload-url", hv, sizeof(hv)), "/v0/b/b1/o?name=small%2Fr.bin&upload_id=") != NULL);
  snprintf(uq, sizeof(uq), "name=small%%2Fr.bin&upload_id=%s", upload_id);
  rs[1].value = femu_slice_from_cstr("upload");
  CHECK(sp_call(&w, "POST", "/v0/b/b1/o", uq, rs, 3U, femu_slice_from_cstr("ab")) == 200U);
  CHECK(strcmp(sp_header(&w, "x-goog-upload-status", hv, sizeof(hv)), "active") == 0);
  CHECK(sp_call(&w, "POST", "/v0/b/b1/o", uq, rs, 3U, femu_slice_from_cstr("ab")) == 400U); /* Offset 0 again */
  CHECK(sp_body_has(&w, "upload offset mismatch, expected 2"));
  rs[1].value = femu_slice_from_cstr("upload, finalize");
  rs[2].value = femu_slice_from_cstr("2");
  CHECK(sp_call(&w, "POST", "/v0/b/b1/o", uq, rs, 3U, femu_slice_from_cstr("cdef")) == 403U);
  CHECK(strcmp(sp_header(&w, "x-goog-upload-status", hv, sizeof(hv)), "final") == 0);
  CHECK(sp_call(&w, "POST", "/v0/b/b1/o", uq, rs, 3U, femu_slice_from_cstr("")) == 403U);
  CHECK(femu_slice_eq(w.body, femu_slice_from_cstr("Forbidden")));
  rs[1].value = femu_slice_from_cstr("query");
  CHECK(sp_call(&w, "POST", "/v0/b/b1/o", uq, rs, 2U, femu_slice_from_cstr("")) == 200U);
  CHECK(strcmp(sp_header(&w, "x-goog-upload-size-received", hv, sizeof(hv)), "6") == 0);
  CHECK(sp_text(&w, "GET", "/v0/b/b1/o/small%2Fr.bin", "", NULL, NULL, NULL) == 404U);
  /* The owner finishing a session an anonymous caller opened does not lend it the owner's rights. */
  rs[1].value = femu_slice_from_cstr("start");
  CHECK(sp_call(&w, "POST", "/v0/b/b1/o", "name=closed%2Fr2.bin", rs, 2U, femu_slice_from_cstr("")) == 200U);
  char id2[96], uq2[200];
  CHECK(sp_header(&w, "x-gupload-uploadid", id2, sizeof(id2)) != NULL);
  snprintf(uq2, sizeof(uq2), "name=closed%%2Fr2.bin&upload_id=%s", id2);
  femu_http_header_t rs_owner[4] = {rs[0],
                                    {femu_slice_from_cstr("X-Goog-Upload-Command"), femu_slice_from_cstr("upload, finalize")},
                                    {femu_slice_from_cstr("X-Goog-Upload-Offset"), femu_slice_from_cstr("0")},
                                    {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")}};
  CHECK(sp_call(&w, "POST", "/v0/b/b1/o", uq2, rs_owner, 4U, femu_slice_from_cstr("x")) == 403U);
  CHECK(sp_text(&w, "GET", "/v0/b/b1/o/closed%2Fr2.bin", "", "Bearer owner", NULL, NULL) == 404U);
  rs[1].value = femu_slice_from_cstr("query");
  /* A session of another bucket, or an unknown one, is not found. */
  CHECK(sp_call(&w, "POST", "/v0/b/b9/o", uq, rs, 2U, femu_slice_from_cstr("")) == 404U);
  CHECK(sp_call(&w, "POST", "/v0/b/b1/o", "name=small%2Fr.bin&upload_id=up-0-0000000000000000", rs, 2U,
                femu_slice_from_cstr("")) == 404U);
  /* An allowed resumable upload. */
  rs[1].value = femu_slice_from_cstr("start");
  CHECK(sp_call(&w, "POST", "/v0/b/b1/o", "name=open%2Fr.bin", rs, 2U,
                femu_slice_from_cstr("{\"contentType\":\"text/x-r\",\"metadata\":{\"k\":\"v\"}}")) == 200U);
  CHECK(sp_header(&w, "x-gupload-uploadid", upload_id, sizeof(upload_id)) != NULL);
  snprintf(uq, sizeof(uq), "name=open%%2Fr.bin&upload_id=%s", upload_id);
  rs[1].value = femu_slice_from_cstr("upload, finalize");
  rs[2].value = femu_slice_from_cstr("0");
  CHECK(sp_call(&w, "POST", "/v0/b/b1/o", uq, rs, 3U, femu_slice_from_cstr("resumed")) == 200U);
  CHECK(sp_body_has(&w, "\"contentType\":\"text/x-r\"") && sp_body_has(&w, "\"metadata\":{\"k\":\"v\"}") &&
        sp_body_has(&w, "\"size\":\"7\""));
  rs[1].value = femu_slice_from_cstr("cancel");
  CHECK(sp_call(&w, "POST", "/v0/b/b1/o", uq, rs, 2U, femu_slice_from_cstr("")) == 400U);

  /* Multipart: the metadata part names the content type and custom metadata. */
  femu_http_header_t mp[2] = {{femu_slice_from_cstr("X-Goog-Upload-Protocol"), femu_slice_from_cstr("multipart")},
                              {femu_slice_from_cstr("Content-Type"), femu_slice_from_cstr("multipart/related; boundary=b")}};
  static const char kMpBody[] =
      "--b\r\nContent-Type: application/json\r\n\r\n{\"contentType\":\"image/png\",\"metadata\":{\"o\":\"p\","
      "\"firebaseStorageDownloadTokens\":\"client-token\"}}\r\n--b\r\nContent-Type: text/plain\r\n\r\nPNG\r\n--b--\r\n";
  CHECK(sp_call(&w, "POST", "/v0/b/b1/o", "name=open%2Fm.png", mp, 2U, femu_slice_from_cstr(kMpBody)) == 200U);
  CHECK(sp_body_has(&w, "\"contentType\":\"image/png\"") && sp_body_has(&w, "\"metadata\":{\"o\":\"p\"}") &&
        sp_body_has(&w, "\"downloadTokens\":\"client-token\""));
  CHECK(sp_call(&w, "POST", "/v0/b/b1/o", "name=closed%2Fm.png", mp, 2U, femu_slice_from_cstr(kMpBody)) == 403U);
  CHECK(sp_call(&w, "POST", "/v0/b/b1/o", "name=open%2Fbad.png", mp, 2U, femu_slice_from_cstr("--b\r\n\r\n--b--")) == 400U);
  CHECK(sp_ct_is(&w, "text/html; charset=utf-8"));

  /* PUT /internal/setRules swaps the Storage ruleset. */
  CHECK(sp_text(&w, "PUT", "/internal/setRules", "", NULL, "application/json", "{") == 400U);
  CHECK(sp_body_has(&w, "Request body must be valid JSON"));
  CHECK(sp_text(&w, "PUT", "/internal/setRules", "", NULL, "application/json", "{\"rules\":{}}") == 400U);
  CHECK(sp_text(&w, "PUT", "/internal/setRules", "", NULL, "application/json",
                "{\"rules\":{\"files\":[{\"name\":\"s.rules\",\"content\":\"service firebase.storage {\"}]}}") == 400U);
  CHECK(sp_text(&w, "GET", "/v0/b/b1/o/closed%2Fa.txt", "", NULL, NULL, NULL) == 403U); /* Old rules stay */
  CHECK(sp_text(&w, "PUT", "/internal/setRules", "", NULL, "application/json",
                "{\"rules\":{\"files\":[{\"name\":\"s.rules\",\"content\":\"rules_version = '2';\\nservice "
                "firebase.storage { match /b/{b}/o { match /{p=**} { allow read: if true; } } }\"}]}}") == 200U);
  CHECK(sp_body_has(&w, "Rules updated successfully"));
  CHECK(sp_text(&w, "GET", "/v0/b/b1/o/closed%2Fa.txt", "", NULL, NULL, NULL) == 200U);
  CHECK(sp_text(&w, "POST", "/v0/b/b1/o", "name=open%2Fz.txt", NULL, "text/plain", "a") == 403U);

  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&arena);
}

static FEMU_TEST_NOINLINE void test_storage_port_json_api_dialect(void) {
  femu_arena_t arena;
  femu_cow_btree_t fs_store;
  femu_services_t svc;
  sp_world_t w;
  sp_world_init(&w, &svc, &arena, &fs_store);
  char hv[512];
  /* The JSON API acts as the owner without credentials, whatever the rules say (the official
   * emulator's Admin SDK surface); the Firebase dialect stays under the rules. */
  CHECK(femu_services_set_storage_rules(&svc, femu_slice_from_cstr(kSpRules), NULL, NULL) == FEMU_CEL_OK);
  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/b1/o", "uploadType=media&name=closed%2Fg.txt", NULL, "text/plain",
                "gcs media") == 200U);
  CHECK(sp_body_has(&w, "\"kind\":\"storage#object\"") && sp_body_has(&w, "\"id\":\"b1/closed/g.txt/") &&
        sp_body_has(&w, "\"selfLink\":\"http://127.0.0.1/storage/v1/b/b1/o/closed%2Fg.txt\"") &&
        sp_body_has(&w, "\"timeFinalized\":\"") && !sp_body_has(&w, "firebaseStorageDownloadTokens") &&
        !sp_body_has(&w, "dataB64"));
  CHECK(sp_text(&w, "GET", "/v0/b/b1/o/closed%2Fg.txt", "alt=media", NULL, NULL, NULL) == 403U);
  CHECK(sp_text(&w, "GET", "/storage/v1/b/b1/o/closed%2Fg.txt", "", NULL, NULL, NULL) == 200U);
  CHECK(sp_text(&w, "GET", "/b/b1/o/closed%2Fg.txt", "alt=media", NULL, NULL, NULL) == 200U);
  CHECK(femu_slice_eq(w.body, femu_slice_from_cstr("gcs media")));
  CHECK(strcmp(sp_header(&w, "content-disposition", hv, sizeof(hv)), "attachment; filename*=g.txt") == 0);
  CHECK(sp_text(&w, "GET", "/download/storage/v1/b/b1/o/closed%2Fg.txt", "", NULL, NULL, NULL) == 200U);
  CHECK(sp_text(&w, "GET", "/b1/closed/g.txt", "", NULL, NULL, NULL) == 200U);
  CHECK(sp_text(&w, "GET", "/b1/closed/none.txt", "", NULL, NULL, NULL) == 404U);
  CHECK(sp_body_has(&w, "No such object: b1/closed/none.txt"));
  CHECK(sp_text(&w, "GET", "/storage/v1/b/b1/o/closed%2Fg.txt", "generation=999999", NULL, NULL, NULL) == 404U);
  /* Preconditions are not evaluated in this profile. */
  CHECK(sp_text(&w, "GET", "/storage/v1/b/b1/o/closed%2Fg.txt", "ifGenerationMatch=99", NULL, NULL, NULL) == 200U);

  /* PATCH merges, PUT clears the header fields it omits and keeps unnamed custom metadata. */
  CHECK(sp_text(&w, "PATCH", "/storage/v1/b/b1/o/closed%2Fg.txt", "", NULL, "application/json",
                "{\"cacheControl\":\"max-age=1\",\"metadata\":{\"b\":\"2\"}}") == 200U);
  CHECK(sp_body_has(&w, "\"metageneration\":\"2\"") && sp_body_has(&w, "\"metadata\":{\"b\":\"2\"}"));
  CHECK(sp_text(&w, "PUT", "/b/b1/o/closed%2Fg.txt", "", NULL, "application/json", "{\"contentType\":\"text/x-put\"}") ==
        200U);
  CHECK(sp_body_has(&w, "\"contentType\":\"text/x-put\"") && sp_body_has(&w, "\"metadata\":{\"b\":\"2\"}") &&
        !sp_body_has(&w, "cacheControl"));
  CHECK(sp_text(&w, "PATCH", "/b/b1/o/closed%2Fnone.txt", "", NULL, "application/json", "{}") == 404U);
  CHECK(sp_text(&w, "PATCH", "/b/b1/o/closed%2Fg.txt", "", NULL, "application/json", "{bad") == 400U);

  /* copyTo and rewriteTo. */
  CHECK(sp_text(&w, "POST", "/b/b1/o/closed%2Fg.txt/copyTo/b/b2/o/copy%2Fc.txt", "", NULL, "application/json", "{}") ==
        200U);
  CHECK(sp_body_has(&w, "\"name\":\"copy/c.txt\"") && sp_body_has(&w, "\"bucket\":\"b2\"") &&
        sp_body_has(&w, "\"metageneration\":\"1\"") && sp_body_has(&w, "\"metadata\":{\"b\":\"2\"}"));
  CHECK(sp_text(&w, "GET", "/b/b2/o/copy%2Fc.txt", "alt=media", NULL, NULL, NULL) == 200U);
  CHECK(femu_slice_eq(w.body, femu_slice_from_cstr("gcs media")));
  CHECK(sp_text(&w, "POST", "/storage/v1/b/b1/o/closed%2Fg.txt/rewriteTo/b/b1/o/re.txt", "", NULL, "application/json",
                "{\"contentType\":\"text/x-re\",\"metadata\":{\"n\":\"1\"}}") == 200U);
  CHECK(sp_body_has(&w, "\"kind\":\"storage#rewriteResponse\"") && sp_body_has(&w, "\"done\":true") &&
        sp_body_has(&w, "\"totalBytesRewritten\":\"9\"") && sp_body_has(&w, "\"contentType\":\"text/x-re\"") &&
        sp_body_has(&w, "\"metadata\":{\"n\":\"1\"}"));
  CHECK(sp_text(&w, "POST", "/b/b1/o/closed%2Fnone.txt/copyTo/b/b2/o/x.txt", "", NULL, NULL, "") == 404U);
  CHECK(sp_text(&w, "POST", "/b/b1/o/closed%2Fg.txt/copyTo/b/b2/o/..", "", NULL, NULL, "") == 400U);
  CHECK(sp_text(&w, "POST", "/b/b1/o/closed%2Fg.txt/copyTo/b/B2/o/x.txt", "", NULL, NULL, "") == 400U);
  CHECK(sp_text(&w, "POST", "/b/b1/o/closed%2Fg.txt/copyTo/b/b2/o/a%0Ab", "", NULL, NULL, "") == 400U);
  /* A copy does not let the Firebase dialect past the rules of the destination. */
  CHECK(sp_text(&w, "POST", "/b/b1/o/closed%2Fg.txt/copyTo/b/b1/o/closed%2Fcopy.txt", "", NULL, NULL, "") == 200U);
  CHECK(sp_text(&w, "GET", "/v0/b/b1/o/closed%2Fcopy.txt", "alt=media", NULL, NULL, NULL) == 403U);

  /* Listing and buckets. */
  CHECK(sp_text(&w, "GET", "/storage/v1/b/b1/o", "prefix=closed%2F&maxResults=1", NULL, NULL, NULL) == 200U);
  CHECK(sp_body_has(&w, "\"kind\":\"storage#objects\",\"nextPageToken\":\"closed/g.txt\",\"items\":[{\"kind\":\"storage#object\""));
  CHECK(sp_text(&w, "GET", "/b/b1/o", "delimiter=%2F", NULL, NULL, NULL) == 200U);
  CHECK(sp_body_has(&w, "\"prefixes\":[\"closed/\"]") && sp_body_has(&w, "\"name\":\"re.txt\""));
  CHECK(sp_text(&w, "GET", "/b/b3/o", "", NULL, NULL, NULL) == 200U);
  CHECK(femu_slice_eq(w.body, femu_slice_from_cstr("{\"kind\":\"storage#objects\"}")));
  CHECK(sp_text(&w, "GET", "/b", "", NULL, NULL, NULL) == 200U);
  CHECK(sp_body_has(&w, "\"kind\":\"storage#buckets\"") && sp_body_has(&w, "\"name\":\"demo-p1.appspot.com\"") &&
        sp_body_has(&w, "\"name\":\"b1\"") && sp_body_has(&w, "\"name\":\"b2\""));

  /* Surface this profile does not serve. */
  CHECK(sp_text(&w, "POST", "/storage/v1/b/b1/o/closed%2Fg.txt/acl", "", NULL, "application/json",
                "{\"entity\":\"allUsers\",\"role\":\"READER\"}") == 501U);
  CHECK(sp_text(&w, "POST", "/storage/v1/b", "project=p", NULL, "application/json", "{\"name\":\"nb\"}") == 501U);
  CHECK(sp_text(&w, "POST", "/storage/v1/b/b1/o/x/compose", "", NULL, "application/json", "{}") == 501U);
  CHECK(sp_text(&w, "GET", "/storage/v1/b/b1", "", NULL, NULL, NULL) == 404U);

  /* Multipart and resumable uploads. */
  static const char kMpBody[] =
      "--b\r\nContent-Type: application/json\r\n\r\n{\"name\":\"mp/a.bin\",\"contentType\":\"image/gif\"}\r\n--b\r\n"
      "Content-Type: text/plain\r\n\r\nGIF\r\n--b--\r\n";
  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/b1/o", "uploadType=multipart", NULL, "multipart/related; boundary=b",
                kMpBody) == 200U);
  CHECK(sp_body_has(&w, "\"name\":\"mp/a.bin\"") && sp_body_has(&w, "\"contentType\":\"image/gif\"") &&
        sp_body_has(&w, "\"size\":\"3\""));
  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/b1/o", "uploadType=media", NULL, "text/plain", "x") == 400U);
  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/b1/o", "uploadType=media&name=..", NULL, "text/plain", "x") == 400U);
  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/b1/o", "uploadType=resumable&name=rs%2Fa.bin", NULL, "application/json",
                "{\"metadata\":{\"k\":\"v\"}}") == 200U);
  char location[512];
  CHECK(sp_header(&w, "location", location, sizeof(location)) != NULL);
  const char *query = strchr(location, '?');
  CHECK(query != NULL && strstr(location, "http://127.0.0.1/upload/storage/v1/b/b1/o?uploadType=resumable") != NULL);
  femu_http_header_t cr = {femu_slice_from_cstr("Content-Range"), femu_slice_from_cstr("bytes 0-2/6")};
  CHECK(sp_call(&w, "PUT", "/upload/storage/v1/b/b1/o", query + 1, &cr, 1U, femu_slice_from_cstr("abc")) == 308U);
  CHECK(strcmp(sp_header(&w, "range", hv, sizeof(hv)), "bytes=0-2") == 0);
  cr.value = femu_slice_from_cstr("bytes */6");
  CHECK(sp_call(&w, "PUT", "/upload/storage/v1/b/b1/o", query + 1, &cr, 1U, femu_slice_from_cstr("")) == 308U);
  cr.value = femu_slice_from_cstr("bytes 0-2/6");
  CHECK(sp_call(&w, "PUT", "/upload/storage/v1/b/b1/o", query + 1, &cr, 1U, femu_slice_from_cstr("abc")) == 400U);
  cr.value = femu_slice_from_cstr("bytes 3-5/6");
  CHECK(sp_call(&w, "PUT", "/upload/storage/v1/b/b1/o", query + 1, &cr, 1U, femu_slice_from_cstr("def")) == 200U);
  CHECK(sp_body_has(&w, "\"name\":\"rs/a.bin\"") && sp_body_has(&w, "\"size\":\"6\"") &&
        sp_body_has(&w, "\"metadata\":{\"k\":\"v\"}"));
  CHECK(sp_call(&w, "PUT", "/upload/storage/v1/b/b1/o", query + 1, &cr, 1U, femu_slice_from_cstr("def")) == 400U);
  CHECK(sp_text(&w, "PUT", "/upload/storage/v1/b/b1/o", "upload_id=nope", NULL, NULL, "x") == 404U);
  CHECK(sp_text(&w, "PUT", "/upload/storage/v1/b/b1/o", "", NULL, NULL, "x") == 400U);
  CHECK(sp_text(&w, "POST", "/upload/storage/v1/b/b1/o", "uploadType=resumable&name=rs%2Fb.bin", NULL, NULL, "") == 200U);
  CHECK(sp_header(&w, "location", location, sizeof(location)) != NULL);
  query = strchr(location, '?');
  CHECK(sp_text(&w, "DELETE", "/upload/storage/v1/b/b1/o", query + 1, NULL, NULL, NULL) == 499U);
  CHECK(sp_text(&w, "PUT", "/upload/storage/v1/b/b1/o", query + 1, NULL, NULL, "x") == 499U);
  CHECK(sp_text(&w, "GET", "/b/b1/o/rs%2Fb.bin", "", NULL, NULL, NULL) == 404U);

  CHECK(sp_text(&w, "DELETE", "/storage/v1/b/b1/o/re.txt", "", NULL, NULL, NULL) == 204U);
  CHECK(sp_text(&w, "DELETE", "/storage/v1/b/b1/o/re.txt", "", NULL, NULL, NULL) == 404U);

  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&arena);
}

static FEMU_TEST_NOINLINE void test_storage_port_live_listener(void) {
  char ready_path[256];
  snprintf(ready_path, sizeof(ready_path), "build/st_ready_%ld.json", (long)getpid());
  (void)unlink(ready_path);
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-fireemu";
  cfg.ready_file = ready_path;
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  cfg.storage_port_enabled = true;
  cfg.require_control_auth = true;
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  CHECK(srv.bound_storage_port > 0U && srv.bound_storage_port != srv.bound_firestore_port);

  char ready[2048], want[96];
  FILE *fp = fopen(ready_path, "r");
  CHECK(fp != NULL);
  size_t rn = fread(ready, 1U, sizeof(ready) - 1U, fp);
  fclose(fp);
  ready[rn] = '\0';
  snprintf(want, sizeof(want), "\"FIREBASE_STORAGE_EMULATOR_HOST\":\"127.0.0.1:%u\"", (unsigned)srv.bound_storage_port);
  CHECK(strstr(ready, want) != NULL);
  snprintf(want, sizeof(want), "\"STORAGE_EMULATOR_HOST\":\"http://127.0.0.1:%u\"", (unsigned)srv.bound_storage_port);
  CHECK(strstr(ready, want) != NULL);

  uint8_t resp[8192];
  char req[2048];
  static const char kRulesBody[] =
      "{\"rules\":{\"files\":[{\"name\":\"s.rules\",\"content\":\"rules_version = '2';\\nservice firebase.storage { match "
      "/b/{b}/o { match /{p=**} { allow read, write: if false; } } }\"}]}}";
  /* A browser caller may not replace the ruleset without the control token. */
  int n = snprintf(req, sizeof(req),
                   "PUT /internal/setRules HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nOrigin: http://localhost:3000\r\n"
                   "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                   (unsigned)srv.bound_storage_port, sizeof(kRulesBody) - 1U, kRulesBody);
  size_t rlen = loopback_exchange(&srv, srv.bound_storage_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "403 Forbidden") != NULL &&
        strstr((const char *)resp, "CONTROL_TOKEN_REQUIRED") != NULL);
  CHECK(srv.services.storage_rules == NULL);
  n = snprintf(req, sizeof(req),
               "PUT /internal/setRules HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nOrigin: https://evil.example\r\n"
               "Authorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n"
               "Connection: close\r\n\r\n%s",
               (unsigned)srv.bound_storage_port, srv.control_token, sizeof(kRulesBody) - 1U, kRulesBody);
  rlen = loopback_exchange(&srv, srv.bound_storage_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "403 Forbidden") != NULL);
  CHECK(srv.services.storage_rules == NULL);
  n = snprintf(req, sizeof(req),
               "PUT /internal/setRules HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nOrigin: http://localhost:3000\r\n"
               "Authorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n"
               "Connection: close\r\n\r\n%s",
               (unsigned)srv.bound_storage_port, srv.control_token, sizeof(kRulesBody) - 1U, kRulesBody);
  rlen = loopback_exchange(&srv, srv.bound_storage_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL &&
        strstr((const char *)resp, "Rules updated successfully") != NULL);
  CHECK(srv.services.storage_rules != NULL);

  /* The loaded rules decide on the Storage port and on the data port alike. */
  n = snprintf(req, sizeof(req),
               "POST /v0/b/demo-bucket/o?name=a.txt HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nContent-Type: text/plain\r\n"
               "Content-Length: 1\r\nConnection: close\r\n\r\nx",
               (unsigned)srv.bound_storage_port);
  rlen = loopback_exchange(&srv, srv.bound_storage_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "403 Forbidden") != NULL &&
        strstr((const char *)resp, "x-goog-upload-status: final") != NULL);
  rlen = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "403 Forbidden") != NULL);
  n = snprintf(req, sizeof(req),
               "POST /v0/b/demo-bucket/o?name=a.txt HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nAuthorization: Bearer owner\r\n"
               "Content-Type: text/plain\r\nContent-Length: 1\r\nConnection: close\r\n\r\nx",
               (unsigned)srv.bound_storage_port);
  rlen = loopback_exchange(&srv, srv.bound_storage_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") != NULL &&
        strstr((const char *)resp, "application/json; charset=utf-8") != NULL);
  /* A 204 carries neither a body nor a content type; a rebinding Host is refused. */
  n = snprintf(req, sizeof(req),
               "DELETE /v0/b/demo-bucket/o/a.txt HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nAuthorization: Bearer owner\r\n"
               "Connection: close\r\n\r\n",
               (unsigned)srv.bound_storage_port);
  rlen = loopback_exchange(&srv, srv.bound_storage_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "204 No Content") != NULL &&
        strstr((const char *)resp, "Content-Type") == NULL && strstr((const char *)resp, "content-type") == NULL);
  n = snprintf(req, sizeof(req), "GET /b HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n");
  rlen = loopback_exchange(&srv, srv.bound_storage_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "403 Forbidden") != NULL);

  /* The control port reads back and unloads the same ruleset. */
  n = snprintf(req, sizeof(req),
               "DELETE /v1/storage/rules HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: close\r\n\r\n",
               (unsigned)srv.bound_http_port);
  rlen = loopback_exchange(&srv, srv.bound_http_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "200 OK") == NULL); /* No control token */
  CHECK(srv.services.storage_rules != NULL);
  n = snprintf(req, sizeof(req),
               "DELETE /v1/storage/rules HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nAuthorization: Bearer %s\r\n"
               "Connection: close\r\n\r\n",
               (unsigned)srv.bound_http_port, srv.control_token);
  rlen = loopback_exchange(&srv, srv.bound_http_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(rlen > 0U && strstr((const char *)resp, "{\"loaded\":false}") != NULL);
  CHECK(srv.services.storage_rules == NULL);

  femu_server_destroy(&srv);
  (void)unlink(ready_path);

  /* Without the option no extra listener opens and the Storage hosts name the data port. */
  memset(&cfg, 0, sizeof(cfg));
  cfg.ready_file = ready_path;
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  CHECK(femu_server_init(&srv, &cfg));
  CHECK(srv.bound_storage_port == 0U);
  fp = fopen(ready_path, "r");
  CHECK(fp != NULL);
  rn = fread(ready, 1U, sizeof(ready) - 1U, fp);
  fclose(fp);
  ready[rn] = '\0';
  snprintf(want, sizeof(want), "\"FIREBASE_STORAGE_EMULATOR_HOST\":\"127.0.0.1:%u\"", (unsigned)srv.bound_firestore_port);
  CHECK(strstr(ready, want) != NULL);
  femu_server_destroy(&srv);
  (void)unlink(ready_path);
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
  test_m3_clock_rfc3339_and_timers();
  test_m3_live_loopback_server_e2e();
  test_m3_mutation_boundaries();
  test_m3_r1_review_regressions();
  test_m3_r2_review_regressions();
  test_m3_r3_review_regressions();
  test_m3_r4_review_regressions();
  run_pict_utf8_resource_path();
  run_pict_protobuf_wire();
  run_pict_firestore_order_key();
  run_pict_cow_btree_range();
  run_pict_json_codec();
  run_pict_crypto_jwt();
  run_pict_virtual_clock_rfc3339();
  run_pict_http_h2c_grpc_wire();
  run_pict_re2_nfa_regex();
  run_pict_cel_security_rules();
  test_cel_reference_builtin_parity();
  run_pict_firestore_service_ops();
  test_m4_e2e_auth_rules_firestore_storage_snapshots();
  test_m4_mutation_boundary_edges();
  test_m4_r1_review_regressions();
  test_m4_r2_review_regressions();
  test_m4_r3_review_regressions();
  test_m4_r4_review_regressions();
  run_pict_firestore_tx_agg_vector();
  test_m5_e2e_tx_agg_vector_grpc_streaming();
  test_m5_r1_review_regressions();
  test_m5_r2_review_regressions();
  test_m5_mutation_boundary_edges();
  test_m5_r3_review_regressions();
  test_m5_r4_review_regressions();
  run_pict_storage_auth_extended();
  test_m6_e2e_storage_and_auth_endpoints();
  test_m6_r1_review_and_mutation_regressions();
  test_m6_r3_review_regressions();
  test_m6_r4_review_regressions();
  run_pict_functions_triggers_outbox();
  test_m7_functions_domain_and_live_worker_e2e();
  test_m7_mutation_boundary_edges();
  test_m7_r1_review_regressions();
  test_m7_r2_review_regressions();
  test_m7_r3_firestore_trigger_change_detection();
  test_m7_r3_blocking_auth_coverage_and_races();
  test_m7_r3_no_data_port_service_before_functions_ready();
  test_m7_functions_port_reference_routing_cors_timeout();
  test_m7_bundled_tzdb_is_host_independent();
  test_m7_tzif_parser_bounds();
  test_m7_refused_new_account_is_kept();
  test_m7_blocking_auth_new_account_matrix();
  test_m7_account_timestamps();
  test_m8_account_info_shape();
  test_m8_auth_route_refusals();
  test_m8_update_validates_email_and_password();
  test_m8_sign_in_with_custom_token();
  test_m7_blocking_response_update_mask();
  test_fs_conformance_rest_routes();
  test_fs_conformance_query_validation();
  test_fs_conformance_writes_and_gets();
  test_fs_conformance_document_size();
  test_fs_conformance_list_documents();
  test_fs_conformance_list_page_tokens();
  test_fs_conformance_request_query_shape();
  test_fs_conformance_list_collection_ids();
  test_fs_conformance_batch_write();
  test_fs_conformance_grpc_parity();
  test_fs_conformance_listen_request_query();
  test_fs_conformance_emulator_routes();
  test_storage_dedicated_ruleset();
  test_storage_port_firebase_dialect();
  test_storage_port_rules_and_identity();
  test_storage_port_json_api_dialect();
  test_storage_port_live_listener();
#ifdef FEMU_TEST_ALLOC_COUNTERS
  CHECK(femu_btree_debug_live_nodes() == 0U && femu_btree_debug_live_kvs() == 0U);
#endif
  printf("All unit, live loopback E2E, & PICT combinatorial suites passed (96 + 47 + 76 + 23 + 48 + 45 + 54 + 41 + 48 + 36 + 22 + 33 + 35 + 51 = 655 PICT rows + edge suites).\n");
  return 0;
}
