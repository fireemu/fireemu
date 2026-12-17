#include <assert.h>
#include "../../native/io/femu_toml_json.h"
#include "../../native/toml/femu_toml.c"

/* A bounded arena for exactly the node requests of the two-row construction. */
static toml_node_t slots[4];
static size_t capacity;
static size_t used;

void *femu_arena_alloc_aligned(femu_arena_t *arena, size_t size, size_t alignment) {
  (void)arena;
  assert(size == sizeof(toml_node_t) && alignment == 8U);
  if (used == capacity) return NULL;
  return &slots[used++];
}

static toml_key_t key_of(const char *parent, const char *leaf) {
  toml_key_t key = {.count = 2U};
  key.parts[0] = femu_slice_from_cstr(parent);
  key.parts[1] = femu_slice_from_cstr(leaf);
  key.at[0] = 2U;
  key.at[1] = 3U + key.parts[0].len;
  return key;
}

/* A `[[key]]` row as `toml_header` makes it: allocated when the header is read, attached at the next header or EOF. */
static toml_node_t *new_row(toml_t *parser) {
  toml_node_t *row = node_new(parser, femu_slice_from_bytes(NULL, 0U), TOML_TABLE);
  if (row != NULL) row->header_defined = true;
  return row;
}

/* `[[a.rows]]` twice: rows are appended in order under one table of arrays, each failure leaves the tree as it was,
 * and the result serializes as a JSON array of the rows. */
static void check_rows(void) {
  used = 0U;
  const toml_key_t path = key_of("appCheck", "apps");
  toml_t parser = {0};
  toml_node_t root = {.kind = TOML_TABLE, .value_kind = TOML_V_TABLE};
  toml_node_t *first = new_row(&parser);
  if (first == NULL) {
    assert(capacity == 0U && root.first == NULL);
    return;
  }
  bool ok = toml_append_table(&parser, &root, &path, first);
  assert(ok == (capacity >= 3U) && parser.failed != ok);
  if (!ok) {
    assert(root.first == NULL || root.first->first == NULL);
    return;
  }
  toml_node_t *apps = root.first->first;
  assert(apps->kind == TOML_TABLE_ARRAY && apps->first == first && first == apps->last && first->header_defined);
  toml_node_t one = {.key = femu_slice_from_cstr("i"), .kind = TOML_VALUE, .value_kind = TOML_V_INTEGER, .as.integer = 1};
  node_append(&parser, first, &one);
  toml_node_t *second = new_row(&parser);
  if (second == NULL) {
    assert(capacity == 3U && apps->last == first && first->next == NULL);
    return;
  }
  ok = toml_append_table(&parser, &root, &path, second);
  assert(ok && !parser.failed && capacity == 4U);
  assert(apps->first == first && first->first == &one && first->last == &one);
  assert(apps->last == second && first->next == second && second->first == NULL && second->next == NULL);
  toml_node_t two = {.key = one.key, .kind = TOML_VALUE, .value_kind = TOML_V_INTEGER, .as.integer = 2};
  node_append(&parser, second, &two);
  toml_buf_t out = {0};
  bool serialized = toml_serialize(&root, &out);
  assert(serialized == !out.oom);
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
void proof_toml_selection(void) {
  femu_toml_result_t r = {0};
  size_t primary = nondet_size();
  __CPROVER_assume(primary <= 2U);
  if (primary == 1U) r.primary.stage = FEMU_TOML_TABLE;
  if (primary == 2U) r.primary.stage = FEMU_TOML_VALUE;
  bool structural = nondet_size() != 0U;
  if (structural) r.structure.stage = FEMU_TOML_STRUCTURE;
  const femu_toml_diag_t *selected = femu_toml_diagnostic(&r);
  if (structural) assert(selected == &r.structure);
  else if (primary) assert(selected == &r.primary);
  else assert(selected == NULL);
}

void proof_toml_table_rows(void) {
  capacity = nondet_size();
  __CPROVER_assume(capacity <= 4U);
  check_rows();
}
#else
/* A value or a plain table where `[[key]]` appends refuses the row at the key's last part and allocates nothing. */
static void check_conflict(toml_kind_t kind) {
  const toml_key_t path = key_of("appCheck", "apps");
  toml_node_t old = {.key = path.parts[1], .kind = kind};
  toml_node_t parent = {.key = path.parts[0], .kind = TOML_TABLE};
  toml_node_t root = {.kind = TOML_TABLE, .value_kind = TOML_V_TABLE};
  node_append_item(&root, &parent); /* the parser below has no key index, so lookups walk the children */
  node_append_item(&parent, &old);
  femu_toml_diag_t diag = {0};
  toml_t parser = {.s = (const uint8_t *)"[[appCheck.apps]]", .len = 17U, .diag = &diag, .stage = FEMU_TOML_TABLE};
  toml_node_t row = {.kind = TOML_TABLE, .header_defined = true};
  used = 0U;
  capacity = 4U;
  assert(!toml_append_table(&parser, &root, &path, &row));
  assert(parser.failed && old.first == NULL && row.next == NULL && used == 0U);
  assert(diag.line == 1 && diag.column == 12 && strcmp(diag.description, "duplicate key") == 0);
}

int main(void) {
  for (capacity = 0U; capacity <= 4U; capacity++) check_rows();
  check_conflict(TOML_VALUE);
  check_conflict(TOML_TABLE);
  return 0;
}
#endif
