/* Realtime Database rules decisions (native/rtdb/femu_rtdb_rules_eval.c): the cascades of rules/mod.rs, bounded.
 *
 * The rules are three levels on the way to `/a/b` (the root, the exact key `a`, the wildcard `$x`), each with a
 * `.read`, `.write` and `.validate` that is absent or a boolean literal, all chosen freely, and whether the new data
 * holds a node at each level is chosen freely as well (the tree is a stub that answers that and holds no children
 * below). Every allocation may fail (`--malloc-may-fail`); the harness sees whether one did.
 *
 * Compiled with CBMC_RTDB_RULES_ABSTRACT_RUN: `run` answers each rule's literal through cbmc_rtdb_rules_result
 * instead of evaluating its expression (the whole evaluator did not finish in 30 minutes). The expression evaluator
 * is covered by the recorded reads and writes of the reference, its unit tests and the rtdb_rules_eval fuzz target;
 * this proves the composition: which rules are asked, at which level, and how their answers combine.
 *
 * - proof_rtdb_rules_eval_read: a read of `/a/b` (and of each prefix) is allowed exactly when some `.read` on the way
 *   from the root is true (an upper `true` allows whatever is below; nothing else allows), unless an allocation
 *   failed, and then it is denied: never allowed where the rules deny.
 * - proof_rtdb_rules_eval_write: a write of `/a/b` is allowed exactly when some `.write` on the way is true and every
 *   `.validate` on the way whose location the new data holds is true; a failed allocation only ever denies. */

#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* CBMC's library has no body for memchr on this platform; the C standard's. */
void *memchr(const void *s, int c, size_t n) {
  const unsigned char *p = (const unsigned char *)s;
  for (size_t i = 0U; i < n; i++) {
    if (p[i] == (unsigned char)c) return (void *)(p + i);
  }
  return NULL;
}

/* Allocation failures are recorded: the decisions may only deny when one happened. */
static bool g_oom;
static void *harness_malloc(size_t n) {
  void *p = malloc(n);
  if (p == NULL) g_oom = true;
  return p;
}
static void *harness_calloc(size_t n, size_t size) {
  void *p = calloc(n, size);
  if (p == NULL) g_oom = true;
  return p;
}
static void *harness_realloc(void *old, size_t n) {
  void *p = realloc(old, n);
  if (p == NULL) g_oom = true;
  return p;
}
#define malloc harness_malloc
#define calloc harness_calloc
#define realloc harness_realloc
#include "../../native/base/femu_arena.c"
#include "../../native/rtdb/femu_rtdb_rules_eval.c"
#undef malloc
#undef calloc
#undef realloc
#include "../../native/rtdb/femu_rtdb_key.c"
#include "../../native/rtdb/femu_rtdb_path.c"

bool nondet_bool(void);

/* --- Stubs: the tree (whether the new data holds each level) and the rules' descent --- */

static bool g_holds[3];

bool femu_rtdb_tree_get(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path, femu_rtdb_node_info_t *info) {
  memset(info, 0, sizeof(*info));
  (void)tree;
  return path->depth < 3U && g_holds[path->depth];
}

bool femu_rtdb_tree_next_child(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path, const uint8_t *after,
                               size_t after_len, uint8_t *key, size_t cap, size_t *key_len) {
  (void)tree, (void)path, (void)after, (void)after_len, (void)key, (void)cap, (void)key_len;
  return false;
}

const femu_rtdb_rules_level_t *femu_rtdb_rules_descend(const femu_rtdb_rules_level_t *level, const uint8_t *key,
                                                       size_t key_len, const femu_rtdb_rules_child_t **out_wildcard) {
  *out_wildcard = NULL;
  for (size_t i = 0U; i < level->child_count; i++) {
    const femu_rtdb_rules_child_t *child = &level->children[i];
    if (!child->wildcard && child->key_len == key_len && memcmp(child->key, key, key_len) == 0) return child->level;
  }
  if (level->wildcard_index == SIZE_MAX) return NULL;
  *out_wildcard = &level->children[level->wildcard_index];
  return (*out_wildcard)->level;
}

/* --- The rules --- */

static femu_rtdb_rules_expr_t g_nodes[9];
static femu_rtdb_rules_rule_t g_rules[9];
static bool g_present[9], g_value[9];

/* The result of rule `i` (CBMC_RTDB_RULES_ABSTRACT_RUN): its literal. Each rule is asked only at its own level. */
bool cbmc_rtdb_rules_result(const femu_rtdb_rules_rule_t *rule, uint32_t at_depth) {
  size_t i = (size_t)(rule - g_rules);
  assert(i < 9U);
  assert(at_depth == i / 3U);
  return g_value[i];
}

/* Rule `i` (level `i / 3`, kind `i % 3`): absent, or a boolean literal. */
static femu_rtdb_rules_rule_t *make_rule(size_t i) {
  g_present[i] = nondet_bool();
  g_value[i] = nondet_bool();
  if (!g_present[i]) return NULL;
  memset(&g_nodes[i], 0, sizeof(g_nodes[i]));
  g_nodes[i].kind = FEMU_RTDB_RULES_EXPR_BOOL;
  g_nodes[i].boolean = g_value[i] ? 1U : 0U;
  g_nodes[i].first_child = FEMU_RTDB_RULES_NONE;
  g_nodes[i].next_sibling = FEMU_RTDB_RULES_NONE;
  memset(&g_rules[i], 0, sizeof(g_rules[i]));
  g_rules[i].nodes = &g_nodes[i];
  g_rules[i].node_count = 1U;
  g_rules[i].root = 0U;
  return &g_rules[i];
}

static femu_rtdb_rules_level_t g_levels[3];
static femu_rtdb_rules_child_t g_children[2];
static femu_rtdb_rules_t g_file;

static void make_rules(void) {
  static uint8_t k_a[] = "a", k_x[] = "$x";
  memset(g_levels, 0, sizeof(g_levels));
  for (size_t l = 0U; l < 3U; l++) {
    g_levels[l].read = make_rule(3U * l);
    g_levels[l].write = make_rule(3U * l + 1U);
    g_levels[l].validate = make_rule(3U * l + 2U);
    g_levels[l].wildcard_index = SIZE_MAX;
  }
  g_children[0] = (femu_rtdb_rules_child_t){k_a, 1U, false, false, &g_levels[1]};
  g_children[1] = (femu_rtdb_rules_child_t){k_x, 2U, true, false, &g_levels[2]};
  g_levels[0].children = &g_children[0];
  g_levels[0].child_count = 1U;
  g_levels[1].children = &g_children[1];
  g_levels[1].child_count = 1U;
  g_levels[1].wildcard_index = 0U;
  memset(&g_file, 0, sizeof(g_file));
  g_file.ok = true;
  g_file.root = &g_levels[0];
  for (size_t d = 0U; d < 3U; d++) g_holds[d] = nondet_bool();
}

static femu_rtdb_path_t path_of(uint16_t depth) {
  femu_rtdb_path_t path;
  memset(&path, 0, sizeof(path));
  static const char k_text[] = "a/b";
  path.depth = depth;
  path.len = depth == 0U ? 0U : depth == 1U ? 1U : 3U;
  memcpy(path.text, k_text, path.len);
  return path;
}

void proof_rtdb_rules_eval_read(void) {
  make_rules();
  uint16_t depth = nondet_bool() ? 2U : (nondet_bool() ? 1U : 0U);
  femu_rtdb_path_t path = path_of(depth);
  femu_rtdb_requester_t who = {NULL, 0, false};
  g_oom = false;
  bool allowed = femu_rtdb_rules_can_read(&g_file, NULL, &path, NULL, FEMU_RTDB_READ_GET, &who);
  bool some_true = false;
  for (size_t l = 0U; l <= depth; l++) some_true = some_true || (g_present[3U * l] && g_value[3U * l]);
  /* Never allowed unless an upper `.read` is true. */
  assert(!allowed || some_true);
  /* An upper `.read` that is true allows, whatever is below it. */
  assert(allowed || !some_true || g_oom);
}

void proof_rtdb_rules_eval_write(void) {
  make_rules();
  femu_rtdb_path_t path = path_of(2U);
  femu_rtdb_requester_t who = {NULL, 0, false};
  g_oom = false;
  /* `before` and `after` are both the stub; only `after` is asked about. */
  femu_rtdb_tree_t *tree = (femu_rtdb_tree_t *)&g_file;
  bool allowed = femu_rtdb_rules_can_write(&g_file, tree, tree, &path, 1U, &who);
  bool write_true = false, validates = true;
  for (size_t l = 0U; l < 3U; l++) {
    write_true = write_true || (g_present[3U * l + 1U] && g_value[3U * l + 1U]);
    if (g_present[3U * l + 2U] && g_holds[l] && !g_value[3U * l + 2U]) validates = false;
  }
  assert(!allowed || (write_true && validates));
  assert(allowed || !(write_true && validates) || g_oom);
}

/* A number value holds the double as it was given, bit for bit, and nothing else. */
double nondet_double(void);
void proof_rtdb_eval_v_num(void) {
  double n = nondet_double();
  val_t v = v_num(n);
  assert(v.kind == V_NUM);
  assert(memcmp(&v.num, &n, sizeof(n)) == 0);
  assert(!v.b && v.l == 0 && v.len == 0U && v.text == NULL);
}
