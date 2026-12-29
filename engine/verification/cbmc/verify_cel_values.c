/* The production ABI includes pointer-bearing unions, opaque rulesets and qsort callbacks. Exercise those objects directly. */
#define FEMU_SCALAR_SCANS 1
#include "../../native/cel/femu_cel.c"
#include <assert.h>

extern bool nondet_bool(void);
extern uint8_t nondet_u8(void);
extern uint16_t nondet_u16(void);
extern uint32_t nondet_u32(void);
extern uint64_t nondet_u64(void);
extern int64_t nondet_i64(void);

void proof_cel_values(void) {
  bool truth = nondet_bool();
  int64_t number = nondet_i64();
  uint64_t bits = nondet_u64();
  double real;
  memcpy(&real, &bits, sizeof real);
  uint8_t c = nondet_u8();
  femu_slice_t bytes = nondet_bool() ? (femu_slice_t){&c, 1U} : (femu_slice_t){NULL, 0U};
  uint16_t unit = nondet_u16();
  femu_cel_val_t b = make_bool_val(truth);
  femu_cel_val_t i = make_int_val(number);
  femu_cel_val_t f = make_float_val(real);
  femu_cel_val_t s = make_str_val(bytes);
  femu_cel_val_t u = make_fragment_val(unit);
  femu_cel_val_t soft = make_soft_err();
  femu_cel_val_t hard = make_hard_err();
  uint64_t observed;
  memcpy(&observed, &f.u.float_v, sizeof observed);
  assert(b.kind == FEMU_CEL_VAL_BOOL && b.u.bool_v == truth);
  assert(i.kind == FEMU_CEL_VAL_INT && i.u.int_v == number);
  assert(f.kind == FEMU_CEL_VAL_FLOAT && observed == bits);
  assert(s.kind == FEMU_CEL_VAL_STRING && s.u.slice_v.ptr == bytes.ptr && s.u.slice_v.len == bytes.len);
  assert(u.kind == FEMU_CEL_VAL_FRAGMENT && u.u.fragment_u16 == unit);
  assert(soft.kind == FEMU_CEL_VAL_SOFT_ERR && hard.kind == FEMU_CEL_VAL_HARD_ERR);
  assert(val_to_kleene4(&b) == (truth ? 1 : 0));
  assert(val_to_kleene4(&hard) == 3 && val_to_kleene4(&soft) == 2 && val_to_kleene4(&i) == 2);
  uint8_t k = nondet_u8();
  femu_cel_val_t v = kleene4_to_val(k);
  assert(v.kind == (k <= 1 ? FEMU_CEL_VAL_BOOL : (k == 3 ? FEMU_CEL_VAL_HARD_ERR : FEMU_CEL_VAL_SOFT_ERR)));
  assert(val_to_kleene4(&v) == (k > 3 ? 2 : k));
  bool other = nondet_bool();
  int64_t second = nondet_i64();
  assert(!same_observation(b, i) && same_observation(b, make_bool_val(other)) == (truth == other));
  assert(same_observation(i, make_int_val(second)) == (number == second));
  assert(same_observation(f, f) == (real == real));
  assert(same_observation(u, make_fragment_val(nondet_u16())));
}

void proof_cel_accessors(void) {
  femu_cel_program_t prog = {0};
  femu_cel_ruleset_t rules = {.program = &prog};
  femu_cel_coverage_t first, second;
  uint8_t version = nondet_u8();
  prog.rules_version = version;
  rules.coverage[0] = nondet_bool() ? &first : NULL;
  rules.coverage[1] = nondet_bool() ? &second : NULL;
  femu_cel_service_t service = (femu_cel_service_t)nondet_u32();
  assert(femu_cel_get_rules_version(NULL) == 2 && femu_cel_get_rules_version(&rules) == version);
  assert(femu_cel_coverage(NULL, service) == NULL);
  femu_cel_coverage_t *selected = femu_cel_coverage(&rules, service);
  assert(selected == (service == FEMU_CEL_SERVICE_FIRESTORE ? rules.coverage[0] :
                      service == FEMU_CEL_SERVICE_STORAGE ? rules.coverage[1] : NULL));
}

/* Compare arbitrary uint32_t pairs and every pair of byte keys of length zero through three, including embedded NUL. */
void proof_cel_comparators(void) {
  uint32_t a = nondet_u32(), b = nondet_u32();
  assert(cel_u32_cmp(&a, &b) == (int)(a > b) - (int)(a < b));
  assert(cel_u32_cmp(&a, &a) == 0);
  uint8_t x[3] = {nondet_u8(), nondet_u8(), nondet_u8()};
  uint8_t y[3] = {nondet_u8(), nondet_u8(), nondet_u8()};
  size_t n = nondet_u8() % 4U, m = nondet_u8() % 4U;
  femu_cel_kv_t entries[] = {{{x, n}, NULL}, {{y, m}, NULL}};
  const femu_cel_kv_t *left = &entries[0], *right = &entries[1];
  size_t j = 0;
  while (j < n && j < m && x[j] == y[j]) j++;
  int order = (j == n || j == m) ? (int)(n > m) - (int)(n < m) : (int)(x[j] > y[j]) - (int)(x[j] < y[j]);
  assert(cel_kv_ptr_cmp(&left, &right) == order);
  assert(cel_kv_ptr_cmp(&right, &left) == -order && cel_kv_ptr_cmp(&left, &left) == 0);
  assert(same_observation(make_str_val(left->key), make_str_val(right->key)) == (order == 0));
}

/* The first match wins, including when both entries carry the same key. */
void proof_cel_map_lookup(void) {
  uint8_t x = nondet_u8(), y = nondet_u8(), z = nondet_u8();
  femu_cel_val_t a = make_bool_val(false), b = make_bool_val(true);
  femu_cel_kv_t entries[] = {{{&x, 1U}, &a}, {{&y, 1U}, &b}};
  size_t n = nondet_u8() % 3U;
  femu_cel_val_t map = {
    .kind = nondet_bool() ? FEMU_CEL_VAL_MAP : FEMU_CEL_VAL_PARTIAL_MAP,
    .u.map_v = {.entries = entries, .count = n},
  };
  femu_slice_t key = {&z, 1U};
  assert(cel_map_lookup(NULL, key) == NULL && cel_map_lookup(&b, key) == NULL);
  assert(cel_map_lookup(&map, key) == (n > 0 && x == z ? &a : (n > 1 && y == z ? &b : NULL)));
}

/* The nearest declaration wins. Compare a two-scope index with the scan used after a failed allocation. */
void proof_cel_scope(void) {
  uint8_t x = nondet_u8(), y = nondet_u8(), z = nondet_u8();
  cel_fn_compiled_t fns[] = {
      {.name = {&x, 1U}, .scope_id = 0U},
      {.name = {&y, 1U}, .scope_id = 1U},
  };
  cel_scope_info_t scopes[] = {{.parent_scope_id = UINT32_MAX}, {.parent_scope_id = 0U}};
  cel_index_slot_t slots[4] = {0};
  femu_cel_program_t rs = {
      .scopes = scopes, .scope_count = 2U, .fns = fns, .fn_count = 2U,
      .fn_index = {.slots = slots, .cap = 4U, .count = 2U, .off = nondet_bool()},
  };
  cel_index_place(slots, 4U, (cel_index_slot_t){fn_key_hash(0U, &x, 1U), 1U});
  cel_index_place(slots, 4U, (cel_index_slot_t){fn_key_hash(1U, &y, 1U), 2U});
  femu_slice_t name = {&z, 1U};
  assert(fn_in_scope(&rs, 1U, name) == (y == z ? 1 : -1));
  assert(resolve_fn_in_scope(&rs, 1U, name) == (y == z ? 1 : (x == z ? 0 : -1)));
  assert(resolve_fn_in_scope(&rs, 0U, name) == (x == z ? 0 : -1));
  assert(resolve_fn_in_scope(&rs, 2U, name) == -1);
}

/* Identical bytes in a different allocation do not intern the same constant. Length is part of the key. */
void proof_cel_constants(void) {
  uint8_t x = nondet_u8(), y = x, z = x;
  cel_const_t constants[] = {
      {.u.i64 = 0, .len = SIZE_MAX},
      {.u.ptr = &x, .len = 1U},
      {.u.f64 = 0.0, .len = SIZE_MAX},
      {.u.ptr = &y, .len = 1U},
  };
  cel_index_slot_t slots[4] = {0};
  bool off = nondet_bool();
  cel_index_place(slots, 4U, (cel_index_slot_t){str_key_hash((uintptr_t)&x, 1U), 2U});
  cel_index_place(slots, 4U, (cel_index_slot_t){str_key_hash((uintptr_t)&y, 1U), 4U});
  const uint8_t *p = nondet_bool() ? &x : (nondet_bool() ? &y : &z);
  size_t n = nondet_bool() ? 1U : 0U;
  uint64_t hash = str_key_hash((uintptr_t)p, n);
  assert(const_with_str(constants, 4U, slots, 4U, off, (femu_slice_t){p, n}, hash) ==
         (n == 0U || p == &z ? -1 : (p == &x ? 1 : 3)));
  assert(const_with_str(constants, 4U, slots, 4U, off, (femu_slice_t){NULL, 0U}, str_key_hash(0U, 0U)) == -1);
}

/* Numeric zero and an empty slice with a null data pointer must have separate bytecode operands. */
void proof_cel_constant_intern(void) {
  cel_const_t items[3] = {0};
  cel_index_slot_t slots[4] = {0};
  bool off = nondet_bool();
  femu_cel_program_t rs = {.consts = items, .const_cap = 3U, .str_index = {.slots = slots, .cap = 4U, .off = off}};
  uint32_t number = 9U, text = 9U, again = 9U;
  assert(add_const(&rs, (cel_const_t){.u.i64 = 0, .len = SIZE_MAX}, &number));
  assert(rs.str_index.count == 0U);
  femu_slice_t empty = {NULL, 0U};
  assert(add_str_const(&rs, empty, &text) && add_str_const(&rs, empty, &again));
  assert(number == 0U && text == 1U && again == 1U && rs.const_count == 2U);
  assert(items[0].len == SIZE_MAX && items[0].u.i64 == 0);
  assert(items[1].len == 0U && items[1].u.ptr == NULL && rs.str_index.count == (off ? 0U : 1U));
}

/* Initial allocation can fail. An invalid entry id disables the index without changing its storage. */
void proof_cel_index_lifecycle(void) {
  cel_index_t ix = {0};
  uint64_t hash = nondet_u64();
  uint32_t id = nondet_u32();
  cel_index_add(&ix, hash, id);
  if (ix.off) {
    assert(ix.slots == NULL && ix.cap == 0U && ix.count == 0U);
  } else {
    assert(id != UINT32_MAX && ix.slots != NULL && ix.cap == 16U && ix.count == 1U);
    assert(ix.slots[hash % 16U].hash == hash && ix.slots[hash % 16U].id1 == id + 1U);
  }
  cel_index_slot_t *before = ix.slots;
  uint64_t count = ix.count;
  cel_index_add(&ix, hash, UINT32_MAX);
  assert(ix.off && ix.slots == before && ix.count == count);
  cel_index_free(&ix);
  assert(!ix.off && ix.slots == NULL && ix.cap == 0U && ix.count == 0U);
}

void proof_cel_scalar_order(void) {
  uint32_t steps = 0U;
  int64_t x = nondet_i64(), y = nondet_i64();
  femu_cel_val_t a = make_int_val(x), b = make_int_val(y), c = make_bool_val(nondet_bool());
  int order = 4;
  assert(cel_compare_ord(&a, &b, &order) && order == (int)(x > y) - (int)(x < y));
  assert(!cel_compare_ord(&c, &b, &order) && !cel_compare_ord(&c, &c, &order));
  assert(cel_strict_equal(&a, &b, &steps) == (x == y) && cel_values_equal(&a, &b, NULL) == (x == y));
  assert(!cel_strict_equal(&a, &c, &steps) && !cel_values_equal(&c, &b, NULL));
}

/* Vary membership independently by changing the two one-byte keys. */
void proof_cel_map_diff(void) {
  uint8_t x = nondet_u8(), y = nondet_u8(), z = nondet_u8();
  bool a = nondet_bool(), b = nondet_bool();
  femu_cel_val_t l = make_bool_val(a), r = make_bool_val(b);
  femu_cel_kv_t left[] = {{{&x, 1U}, &l}}, right[] = {{{&y, 1U}, &r}};
  femu_cel_val_t lm = {.kind = FEMU_CEL_VAL_MAP, .u.map_v = {.entries = left, .count = 1U}};
  femu_cel_val_t rm = {.kind = FEMU_CEL_VAL_MAP, .u.map_v = {.entries = right, .count = 1U}};
  int expected = x == z ? (y == z ? (a == b ? 4 : 3) : 1) : (y == z ? 2 : 0);
  assert(cel_map_diff_key_class(&lm, &rm, (femu_slice_t){&z, 1U}, NULL) == expected);
}

/* All directed graphs on two nodes. A self-loop on node 1 matters only if node 0 can reach it. */
void proof_cel_graph(void) {
  bool aa = nondet_bool(), ab = nondet_bool(), ba = nondet_bool(), bb = nondet_bool();
  uint32_t targets[4] = {0}, first[3] = {0}, memo[2] = {0}, cycle = 2U;
  uint8_t color[2] = {0};
  uint32_t n = 0U;
  if (aa) targets[n++] = 0U;
  if (ab) targets[n++] = 1U;
  first[1] = n;
  if (ba) targets[n++] = 0U;
  if (bb) targets[n++] = 1U;
  first[2] = n;

  uint32_t stack[2] = {0}, top = 0U;
  dfs_call_graph(0U, first, targets, color, memo, stack, &top, &cycle);
  assert(top == 0U && color[0] == 2U && color[1] == (ab ? 2U : 0U));
  assert(cycle == (aa || (ab && ba) ? 0U : (ab && bb ? 1U : 2U)));
  if (cycle == 2U) {
    assert(memo[0] == (ab ? 2U : 1U) && memo[1] == (ab ? 1U : 0U));
  }
  if (color[1] == 0U) dfs_call_graph(1U, first, targets, color, memo, stack, &top, &cycle);
  assert(top == 0U && color[1] == 2U);
  assert(cycle == (aa || (ab && ba) ? 0U : (bb ? 1U : 2U)));
  if (cycle == 2U) assert(memo[0] == (ab ? 2U : 1U) && memo[1] == (ba ? 2U : 1U));
}

/* Visiting 2 first must not hide a cycle at 1, whether the two vertices are in one component or two. */
void proof_cel_cycle_order(void) {
  bool linked = nondet_bool();
  uint32_t first[4] = {0U, 1U, 2U, 3U}, targets[3] = {2U, 1U, 2U};
  if (linked) {
    targets[1] = 2U;
    targets[2] = 1U;
  }
  uint8_t color[3] = {0};
  uint32_t stack[3] = {0}, memo[3] = {0}, top = 0U, cycle = 3U;
  dfs_call_graph(0U, first, targets, color, memo, stack, &top, &cycle);
  assert(top == 0U && color[0] == 2U && color[2] == 2U);
  assert(cycle == (linked ? 1U : 2U));
  if (color[1] == 0U) dfs_call_graph(1U, first, targets, color, memo, stack, &top, &cycle);
  assert(top == 0U && color[1] == 2U && cycle == 1U);
}
