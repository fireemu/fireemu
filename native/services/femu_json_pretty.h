#ifndef FEMU_JSON_PRETTY_H
#define FEMU_JSON_PRETTY_H

#include "femu_services_internal.h"

/* Format a parsed, depth-limited JSON tree. Only the Remote Config server escapes angle brackets. */
static inline void femu_json_indent(femu_sbuf_t *b, unsigned level) {
  femu_sbuf_puts(b, "\n");
  for (unsigned i = 0; i < level; ++i) femu_sbuf_puts(b, "  ");
}

static inline void femu_json_pretty(femu_sbuf_t *b, const femu_json_val_t *value, unsigned level, bool verbatim) {
  bool object = value->kind == FEMU_JSON_OBJECT;
  if (!object && value->kind != FEMU_JSON_ARRAY) {
    femu_slice_t wire;
    if (femu_json_write(value, b->arena, &wire)) { b->oom = true; return; }
    if (verbatim || value->kind != FEMU_JSON_STRING) femu_sbuf_put(b, wire.ptr, wire.len);
    else for (size_t i = 0; i < wire.len; i++) {
      if (wire.ptr[i] == '<') femu_sbuf_puts(b, "\\u003c");
      else if (wire.ptr[i] == '>') femu_sbuf_puts(b, "\\u003e");
      else femu_sbuf_put_byte(b, wire.ptr[i]);
    }
    return;
  }
  femu_sbuf_puts(b, object ? "{" : "[");
  size_t count = object ? value->u.object_val.count : value->u.array_val.count;
  for (size_t i = 0; i < count; ++i) {
    if (i) femu_sbuf_puts(b, ",");
    femu_json_indent(b, level + 1U);
    if (object) {
      const femu_json_member_t *m = &value->u.object_val.members[i];
      femu_json_val_t key = {.kind = FEMU_JSON_STRING, .u.str_val = m->key};
      femu_json_pretty(b, &key, level + 1U, verbatim);
      femu_sbuf_puts(b, ": ");
      femu_json_pretty(b, m->value, level + 1U, verbatim);
    } else femu_json_pretty(b, &value->u.array_val.items[i], level + 1U, verbatim);
  }
  if (count) femu_json_indent(b, level);
  femu_sbuf_puts(b, object ? "}" : "]");
}

#endif
