static FEMU_TEST_NOINLINE void check_cel_let_stacks(femu_arena_t *arena, const femu_cel_eval_req_t *req) {
  char src[16384];
  uint32_t seed = 12345U;
  /* 6x10 counterexample, all admitted sizes, variable-length chains per function, and default budget overflow. */
  for (unsigned row = 0; row <= 317; ++row) {
    unsigned depth = row == 0 ? 6 : row <= 252 ? (row - 1) / 12 + 1 : 21;
    size_t pos = 0;
#define CEL_APPEND(...) do { \
    int n = snprintf(src + pos, sizeof(src) - pos, __VA_ARGS__); \
    CHECK(n > 0 && (size_t)n < sizeof(src) - pos); \
    pos += (size_t)n; \
  } while (0)
    CEL_APPEND("rules_version = '2'; service cloud.firestore { match /databases/{db}/documents { ");
    for (unsigned i = 0; i < depth; ++i) {
      seed = seed * 1664525U + 1013904223U;
      unsigned count = row == 0 || row == 317 ? 10 : row <= 252 ? (row - 1) % 12 : (seed >> 16) % 11;
      CEL_APPEND("function f%u(){", i);
      CEL_APPEND("%s", count ? "let a0=" : "return ");
      if (i + 1 == depth) CEL_APPEND("true;");
      else CEL_APPEND("f%u();", i + 1);
      for (unsigned j = 1; j < count; ++j) CEL_APPEND("let a%u=a%u;", j, j - 1);
      if (count) CEL_APPEND("return a%u;", count - 1);
      CEL_APPEND("}");
    }
    CEL_APPEND("match /probe/{id} { allow get: if f0()");
    if (row == 317) CEL_APPEND(" && f0() && f0() && f0() && f0()");
    CEL_APPEND("; } } }");
#undef CEL_APPEND
    femu_cel_ruleset_t *rs = NULL;
    CHECK(femu_cel_compile(femu_slice_from_cstr(src), &rs, NULL, NULL) == FEMU_CEL_OK);
    femu_cel_eval_res_t res;
    femu_arena_reset_state(arena);
    CHECK(femu_cel_evaluate(rs, req, arena, &res) == FEMU_CEL_OK);
    CHECK(res.decision == (row == 317 ? FEMU_CEL_DECISION_HARD_ERROR : FEMU_CEL_DECISION_ALLOW));
    CHECK(res.max_call_depth == depth);
    if (row == 317) CHECK(res.expressions_evaluated == 1000U);
    femu_cel_destroy(rs);
  }
}
