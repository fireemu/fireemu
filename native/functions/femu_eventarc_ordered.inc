#include <string.h>
#include "femu_eventarc_ordered.h"
#include "femu_eventarc_rules.h"
#include "femu_eventarc_scan.h"

typedef struct {
  femu_slice_t src;
  size_t at;
  femu_arena_t *arena;
  femu_serde_diag_t leaf;
} ea_reader_t;

static femu_ea_ordered_error_t ea_leaf(ea_reader_t *r, femu_json_val_t *out) {
  size_t start = r->at;
  const uint8_t *s = r->src.ptr;
  size_t n = r->src.len;
  uint8_t c = s[start];
  if (c == '"') {
    r->at = femu_ea_quoted_end(s, start + 1U, n);
    if (r->at == n) return EA_STRING;
    r->at++;
  } else if (c == '-' || (c >= '0' && c <= '9')) {
    r->at = femu_ea_number_end(s, start, n);
  } else {
    size_t len = femu_ea_literal(s, start, n);
    if (!len) return EA_TOKEN;
    r->at += len;
  }
  femu_slice_t token = femu_slice_from_bytes(s + start, r->at - start);
  femu_json_err_t status = femu_json_parse_preserve_number_kinds(token, r->arena, out);
  if (status == FEMU_JSON_OK) return EA_OK;
  if (status == FEMU_JSON_ERR_OOM) return EA_OOM;
  return femu_serde_json_validate(token, &r->leaf) ? EA_TOKEN : EA_LEAF;
}

static femu_ea_ordered_error_t ea_read(ea_reader_t *r, unsigned depth, femu_json_val_t *out) {
  if (!femu_ea_depth_ok(depth)) return EA_DEPTH;
  uint8_t c = ea_peek(r->src.ptr, r->src.len, r->at, &r->at);
  if (r->at == r->src.len) return EA_TOKEN;
  uint8_t end = femu_ea_container_end(c);
  if (end == 0U) return ea_leaf(r, out);
  bool object = end == '}';
  r->at++;
  size_t count = 0;
  femu_json_obj_node_t *head = NULL, **tail = &head;
  if (ea_peek(r->src.ptr, r->src.len, r->at, &r->at) != end) {
    for (;;) {
      femu_json_val_t key;
      if (object) {
        if (ea_peek(r->src.ptr, r->src.len, r->at, &r->at) != '"') return EA_QUOTE;
        femu_ea_ordered_error_t err = ea_leaf(r, &key);
        if (err != EA_OK) return err;
        if (ea_peek(r->src.ptr, r->src.len, r->at, &r->at) != ':') return EA_COLON;
        r->at++;
      }
      femu_json_obj_node_t *node = femu_arena_alloc(r->arena, sizeof(*node));
      if (!node) return EA_OOM;
      if (object) node->key = key.u.str_val;
      femu_ea_ordered_error_t err = ea_read(r, depth + 1U, &node->val);
      if (err != EA_OK) return err;
      node->next = NULL;
      *tail = node;
      tail = &node->next;
      count++;
      uint32_t after = femu_ea_after_item(ea_peek(r->src.ptr, r->src.len, r->at, &r->at), end);
      if (after == 0U) break;
      if (after == 2U) return object ? EA_OBJECT_END : EA_ARRAY_END;
      r->at++;
    }
  }
  r->at++;
  if (object) {
    femu_json_member_t *members = count ? femu_arena_calloc(r->arena, count, sizeof(*members)) : NULL;
    if (count && !members) return EA_OOM;
    for (size_t i = 0; i < count; i++, head = head->next) {
      members[i] = (femu_json_member_t){head->key, &head->val};
    }
    out->kind = FEMU_JSON_OBJECT;
    out->u.object_val.members = members;
    out->u.object_val.count = count;
  } else {
    femu_json_val_t *items = count ? femu_arena_calloc(r->arena, count, sizeof(*items)) : NULL;
    if (count && !items) return EA_OOM;
    for (size_t i = 0; i < count; i++, head = head->next) items[i] = head->val;
    out->kind = FEMU_JSON_ARRAY;
    out->u.array_val.items = items;
    out->u.array_val.count = count;
  }
  return EA_OK;
}

femu_ea_ordered_diag_t femu_ea_ordered_parse(femu_slice_t input, femu_arena_t *arena, femu_json_val_t *out) {
  ea_reader_t r = {.src = input, .arena = arena};
  femu_ea_ordered_error_t result = ea_read(&r, 0, out);
  if (result == EA_OK) {
    (void)ea_peek(input.ptr, input.len, r.at, &r.at);
    if (r.at != input.len) result = EA_TRAILING;
  }
  return (femu_ea_ordered_diag_t){result, r.leaf};
}

void femu_ea_ordered_render(const femu_ea_ordered_diag_t *diag, char text[FEMU_SERDE_MESSAGE_SIZE]) {
  static const char *const messages[] = {
    "", "unexpected token", "expected '\"'", "expected ':'", "expected ',' or ']'",
    "expected ',' or '}'", "unterminated string", "nesting is too deep",
    "unexpected trailing characters", "", "out of memory"
  };
  if (diag->kind == EA_LEAF) femu_json_render_serde(&diag->leaf, text, FEMU_SERDE_MESSAGE_SIZE);
  else strcpy(text, messages[diag->kind]);
}
