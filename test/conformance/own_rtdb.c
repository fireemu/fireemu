/* Compare the stored number form and bits independently of the Java decimal formatter. */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_rtdb_json.h"

static void hex_text(const uint8_t *data, size_t len) {
  putchar('"');
  for (size_t i = 0; i < len; ++i) printf("%02x", (unsigned)data[i]);
  putchar('"');
}

static void tokens(const femu_rtdb_json_t *node) {
  switch (node->kind) {
    case FEMU_RTDB_JSON_NULL: printf("null"); break;
    case FEMU_RTDB_JSON_BOOL: printf("%s", node->boolean ? "true" : "false"); break;
    case FEMU_RTDB_JSON_NUMBER:
      if (node->number.is_double) {
        uint64_t bits;
        memcpy(&bits, &node->number.d, sizeof(bits));
        printf("[\"d\",\"%016" PRIx64 "\"]", bits);
      } else {
        printf("[\"i\",%" PRId64 "]", node->number.i);
      }
      break;
    case FEMU_RTDB_JSON_STRING:
      printf("[\"s\",");
      hex_text(node->text, node->text_len);
      putchar(']');
      break;
    case FEMU_RTDB_JSON_ARRAY:
      printf("[\"a\",%zu]", node->count);
      for (size_t i = 0; i < node->count; ++i) {
        putchar(',');
        tokens(node->items[i]);
      }
      break;
    case FEMU_RTDB_JSON_OBJECT:
      printf("[\"o\",%zu]", node->count);
      for (size_t i = 0; i < node->count; ++i) {
        putchar(',');
        hex_text(node->members[i].key, node->members[i].key_len);
        putchar(',');
        tokens(node->members[i].value);
      }
      break;
  }
}

static void read_profile(const uint8_t *data, size_t len, femu_rtdb_json_read_opts_t opts) {
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 4096U)) exit(2);
  femu_rtdb_json_read_t result;
  femu_rtdb_json_read_err_t err = femu_rtdb_json_read(data, len, &opts, &arena, &result);
  if (err == FEMU_RTDB_JSON_READ_OOM) exit(2);
  char text[FEMU_RTDB_JSON_DIAG_BYTES];
  if (err == FEMU_RTDB_JSON_READ_SYNTAX) {
    femu_rtdb_json_diag_t syntax = {.kind = FEMU_RTDB_DIAG_SYNTAX};
    femu_rtdb_json_diag_t patch = {.kind = FEMU_RTDB_DIAG_PATCH};
    printf("{\"error\":\"ParseError\",\"message\":\"%s\",", femu_rtdb_json_render_diag(syntax, text));
    printf("\"patch\":\"%s\"}", femu_rtdb_json_render_diag(patch, text));
  } else {
    if (!opts.record_keys) {
      printf("{\"value\":[");
      tokens(result.json);
      printf("]}");
      femu_arena_destroy(&arena);
      return;
    }
    printf("{\"replaced\":%s,\"value\":[", result.replaced ? "true" : "false");
    tokens(result.json);
    printf("],\"keys\":[");
    for (size_t i = 0; i < result.key_count; ++i) {
      const femu_rtdb_json_key_at_t *key = &result.keys[i];
      printf("%s[", i ? "," : "");
      hex_text(key->key, key->key_len);
      printf(",%zu,%zu,%zu]", key->line, key->column, key->depth);
    }
    printf("],\"refusal\":");
    femu_rtdb_json_diag_t diag = femu_rtdb_json_key_diag(result.keys, result.key_count);
    if (diag.kind == FEMU_RTDB_DIAG_KEY) {
      printf("[%zu,%zu,\"%s\"]}", diag.line, diag.column, femu_rtdb_json_render_diag(diag, text));
    } else {
      printf("null}");
    }
  }
  femu_arena_destroy(&arena);
}

void own_rtdb(const uint8_t *data, size_t len) {
  const femu_rtdb_json_read_opts_t profiles[] = {
      {.record_keys = true},
      {.record_keys = true, .lone = FEMU_RTDB_JSON_LONE_REPLACE, .lone_with = '?'},
      {.record_keys = true, .lone = FEMU_RTDB_JSON_LONE_FRAME},
      {.members = FEMU_RTDB_JSON_MEMBERS_OFFICIAL, .lone = FEMU_RTDB_JSON_LONE_REPLACE, .lone_with = '?'},
      {.members = FEMU_RTDB_JSON_MEMBERS_UNION, .lone = FEMU_RTDB_JSON_LONE_REPLACE, .lone_with = '?'},
  };
  putchar('[');
  for (size_t i = 0; i < sizeof profiles / sizeof profiles[0]; i++) {
    if (i) putchar(',');
    read_profile(data, len, profiles[i]);
  }
  puts("]");
}
