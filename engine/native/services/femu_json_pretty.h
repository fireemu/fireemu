#ifndef FEMU_JSON_PRETTY_H
#define FEMU_JSON_PRETTY_H

#include "femu_services_internal.h"
#include "femu_pretty_scan.h"
#include "femu_report_text.h"

/* Format a parsed, depth-limited JSON tree. Only the Remote Config server escapes angle brackets. */
static inline void femu_json_indent(femu_sbuf_t *b, unsigned level) {
  femu_sbuf_puts(b, "\n");
  static const char spaces[] = "                                                                ";
  _Static_assert(sizeof(spaces) == 65U, "One indentation chunk is at most 64 bytes.");
  while (level > 0U && !b->oom) {
    size_t bytes = femu_pretty_indent_chunk(level, &level);
    femu_sbuf_put(b, spaces, bytes);
  }
}

static inline void femu_json_pretty(femu_sbuf_t *b, const femu_json_val_t *value, unsigned level, bool verbatim) {
  _Static_assert(FEMU_JSON_OBJECT == 6 && FEMU_JSON_ARRAY == 5 && FEMU_JSON_STRING == 4, "Kinds used by the JSON layout policy.");
  uint32_t kind = femu_pretty_kind(value->kind, verbatim);
  bool object = kind == PRETTY_OBJECT;
  if (!object && kind != PRETTY_ARRAY) {
    femu_slice_t wire;
    if (femu_json_write(value, b->arena, &wire)) { b->oom = true; return; }
    if (kind == PRETTY_SCALAR) femu_sbuf_put(b, wire.ptr, wire.len);
    else for (size_t i = 0; i < wire.len;) {
      size_t end = femu_pretty_escape_at(wire.ptr, i, wire.len, false);
      femu_sbuf_put(b, wire.ptr + i, end - i);
      if (end == wire.len) break;
      femu_sbuf_puts(b, femu_pretty_replacement(wire.ptr[end], true));
      i = end + 1U;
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
