#include <assert.h>
#include "../../native/io/femu_config.c"

/* A bounded arena for exactly the four node requests in the two-row construction. */
static toml_node_t slots[4];
static size_t capacity;
static size_t used;

void *femu_arena_alloc_aligned(femu_arena_t *arena, size_t size, size_t alignment) {
  (void)arena;
  assert(size == sizeof(toml_node_t) && alignment == 8U);
  if (used == capacity) return NULL;
  return &slots[used++];
}

static void check_rows(void) {
  used = 0U;
  const femu_slice_t path[] = {femu_slice_from_cstr("appCheck"), femu_slice_from_cstr("apps")};
  toml_t parser = {0};
  toml_node_t root = {.kind = TOML_TABLE};
  toml_node_t *current = &root;
  bool ok = toml_append_table(&parser, &root, path, 2U, 0U, &current);
  assert(ok == (capacity >= 3U) && parser.failed != ok);
  if (!ok) {
    assert(current == &root && (root.first == NULL || root.first->first == NULL));
    return;
  }
  toml_node_t *apps = root.first->first;
  toml_node_t *first = current;
  assert(apps->kind == TOML_TABLE_ARRAY && apps->first == first && first == apps->last);
  toml_node_t one = {.key = femu_slice_from_cstr("i"), .kind = TOML_VALUE, .value_json = femu_slice_from_cstr("1")};
  node_append(first, &one);
  ok = toml_append_table(&parser, &root, path, 2U, 0U, &current);
  assert(ok == (capacity == 4U) && parser.failed != ok);
  assert(apps->first == first && first->first == &one && first->last == &one);
  if (!ok) {
    assert(current == first && apps->last == first && first->next == NULL);
    return;
  }
  assert(current != first && apps->last == current && first->next == current);
  assert(current->first == NULL && current->next == NULL);
  toml_node_t two = {.key = one.key, .kind = TOML_VALUE, .value_json = femu_slice_from_cstr("2")};
  node_append(current, &two);
  toml_buf_t out = {0};
  assert(toml_serialize(&root, &out));
  static const char expected[] = "{\"appCheck\":{\"apps\":[{\"i\":1},{\"i\":2}]}}";
  if (out.oom) {
    assert(out.buf == NULL && out.len == 0U);
  } else {
    assert(out.len == sizeof(expected) - 1U);
    for (size_t i = 0U; i < sizeof(expected); i++) assert(out.buf[i] == expected[i]);
  }
  free(out.buf);
}

#ifdef __CPROVER__
size_t nondet_size(void);
void proof_appcheck_toml_rows(void) {
  capacity = nondet_size();
  __CPROVER_assume(capacity <= 4U);
  check_rows();
}

void proof_appcheck_toml_path(void) {
  uint8_t parent[9], key[5];
  size_t n = nondet_size(), k = nondet_size();
  __CPROVER_assume(n <= sizeof(parent) && k <= sizeof(key));
  bool allowed = femu_slice_eq(femu_slice_from_bytes(parent, n), femu_slice_from_cstr("appCheck")) &&
                 femu_slice_eq(femu_slice_from_bytes(key, k), femu_slice_from_cstr("apps"));
  assert(femu_appcheck_toml_path(parent, n, key, k) == allowed);
}
#else
static void check_header(const char *text, const char *error) {
  used = 0U;
  capacity = 4U;
  char message[256] = {0};
  toml_t parser = {.s = (const uint8_t *)text, .len = strlen(text), .label = "fixture",
                   .err = message, .err_cap = sizeof(message)};
  toml_node_t root = {.kind = TOML_TABLE};
  toml_node_t *current = &root;
  bool ok = toml_header(&parser, &root, &current);
  assert(ok == (error == NULL) && ok != parser.failed);
  if (ok) {
    assert(current != &root && parser.pos == parser.len);
    assert(root.first != NULL && femu_slice_eq(root.first->key, femu_slice_from_cstr("appCheck")));
  } else {
    assert(strstr(message, error) != NULL);
    assert(current == &root);
  }
}

static void check_conflict(toml_kind_t kind) {
  const femu_slice_t path[] = {femu_slice_from_cstr("appCheck"), femu_slice_from_cstr("apps")};
  toml_node_t old = {.key = path[1], .kind = kind};
  toml_node_t parent = {.key = path[0], .kind = TOML_TABLE};
  toml_node_t root = {.kind = TOML_TABLE};
  node_append(&root, &parent);
  node_append(&parent, &old);
  toml_t parser = {0};
  toml_node_t *current = &root;
  used = 0U;
  capacity = 4U;
  assert(!toml_append_table(&parser, &root, path, 2U, 0U, &current));
  assert(parser.failed && current == &root && old.first == NULL && used == 0U);

  toml_t ordinary = {0};
  assert(toml_walk(&ordinary, &root, path, 2U, 0U) == (kind == TOML_TABLE ? &old : NULL));
  assert(ordinary.failed == (kind != TOML_TABLE));
}

int main(void) {
  for (capacity = 0U; capacity <= 4U; capacity++) check_rows();
  check_conflict(TOML_VALUE);
  check_conflict(TOML_TABLE);
  check_header("[appCheck]", NULL);
  check_header("[[appCheck.apps]] # comment", NULL);
  check_header("[[appCheck.apps] ]", "expected ]]");
  check_header("[[appCheck.apps!]", "expected ]]");
  check_header("[[appCheck.apps]] text", "expected the end");
  check_header("[[appCheck]]", "arrays of tables");
  check_header("[[appCheck.apps.more]]", "arrays of tables");
  check_header("[[appCheckX.apps]]", "arrays of tables");
  check_header("[[appCheck.appsX]]", "arrays of tables");
  char header[] = "[[appCheck.apps]]";
  for (size_t i = 2U; i < sizeof(header) - 3U; i++) {
    if (header[i] == '.') continue;
    char saved = header[i];
    header[i] = 'x';
    check_header(header, "arrays of tables");
    header[i] = saved;
  }
  return 0;
}
#endif
