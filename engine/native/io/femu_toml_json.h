#ifndef FEMU_TOML_JSON_H
#define FEMU_TOML_JSON_H
#include "../toml/femu_toml_buffer.h"

/* Configuration projection after special values have been rejected. */
static bool toml_serialize(const toml_node_t *node, toml_buf_t *out) {
  switch (node->value_kind) {
    case TOML_V_STRING: tb_put_json_string(out, node->as.string); break;
    case TOML_V_BOOLEAN: tb_puts(out, node->as.boolean ? "true" : "false"); break;
    case TOML_V_INTEGER: {
      char digits[21];
      size_t pos = sizeof(digits);
      int64_t value = node->as.integer;
      uint64_t magnitude = value < 0 ? (uint64_t)(-(value + 1)) + 1U : (uint64_t)value;
      do {
        digits[--pos] = (char)('0' + magnitude % 10U);
        magnitude /= 10U;
      } while (magnitude);
      if (value < 0) digits[--pos] = '-';
      tb_put(out, digits + pos, sizeof(digits) - pos);
      break;
    }
    case TOML_V_FLOAT:
      if (!node->as.floating.spelling.len) return false;
      tb_put(out, node->as.floating.spelling.ptr, node->as.floating.spelling.len);
      break;
    case TOML_V_DATETIME: return false;
    case TOML_V_ARRAY:
    case TOML_V_TABLE: {
      bool array = node->value_kind == TOML_V_ARRAY;
      tb_puts(out, array ? "[" : "{");
      for (const toml_node_t *n = node->first; n; n = n->next) {
        if (n != node->first) tb_puts(out, ",");
        if (!array) {
          tb_put_json_string(out, n->key);
          tb_puts(out, ":");
        }
        if (!toml_serialize(n, out)) return false;
      }
      tb_puts(out, array ? "]" : "}");
      break;
    }
  }
  return !out->oom;
}
#endif
