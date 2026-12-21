#include "femu_eventarc.h"
#include "femu_eventarc_ordered.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void tree(femu_ea_buf_t *buf, const femu_json_val_t *v) {
  if (v->kind == FEMU_JSON_OBJECT) {
    femu_ea_buf_puts(buf, "[\"object\",[");
    for (size_t i = 0; i < v->u.object_val.count; ++i) {
      const femu_json_member_t *m = &v->u.object_val.members[i];
      femu_ea_buf_puts(buf, i ? ",[" : "[");
      femu_ea_buf_put_json_str(buf, (const char *)m->key.ptr, m->key.len);
      femu_ea_buf_putc(buf, ',');
      tree(buf, m->value);
      femu_ea_buf_putc(buf, ']');
    }
    femu_ea_buf_puts(buf, "]]");
  } else if (v->kind == FEMU_JSON_ARRAY) {
    femu_ea_buf_puts(buf, "[\"array\",[");
    for (size_t i = 0; i < v->u.array_val.count; ++i) {
      if (i) femu_ea_buf_putc(buf, ',');
      tree(buf, &v->u.array_val.items[i]);
    }
    femu_ea_buf_puts(buf, "]]");
  } else {
    femu_ea_buf_put_json_val(buf, v);
  }
}

void own_event(const uint8_t *data, size_t len) {
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 4096U)) exit(2);
  femu_json_val_t value;
  femu_ea_ordered_diag_t diag = femu_ea_ordered_parse(femu_slice_from_bytes(data, len), &arena, &value);
  femu_ea_buf_t buf;
  femu_ea_buf_init(&buf, 256);
  if (diag.kind == EA_OK) {
    femu_ea_buf_puts(&buf, "{\"value\":");
    tree(&buf, &value);
  } else {
    char message[FEMU_SERDE_MESSAGE_SIZE], error[FEMU_SERDE_MESSAGE_SIZE];
    femu_ea_ordered_render(&diag, message);
    femu_ea_buf_printf(&buf, "{\"line\":%zu,\"column\":%zu,\"message\":", diag.leaf.line, diag.leaf.column);
    femu_ea_buf_put_json_str(&buf, message, strlen(message));
    diag.leaf.line = 0;
    femu_ea_ordered_render(&diag, error);
    femu_ea_buf_puts(&buf, ",\"error\":");
    femu_ea_buf_put_json_str(&buf, error, strlen(error));
  }
  femu_ea_buf_putc(&buf, '}');
  if (buf.oom) exit(2);
  puts(buf.buf);
  femu_ea_buf_free(&buf);
  femu_arena_destroy(&arena);
}
