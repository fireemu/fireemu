/* Test-only access to the production lexical, calendar and SDK payload entrypoints. */
#include <stdio.h>
#include <stdlib.h>
#include "femu_fs_pipeline.c"
#define invalid rc_invalid
#define tokenize rc_tokenize
#include "femu_remote_config_http.c"
#undef invalid
#undef tokenize
#include "femu_rtdb_rules_eval.h"

int main(void) {
  char *line = NULL;
  size_t cap = 0;
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 262144)) return 1;
  Env env = {.arena = &arena};
  while (getline(&line, &cap, stdin) >= 0) {
    femu_arena_reset_state(&arena);
    femu_json_val_t row, payload;
    if (femu_json_parse(femu_slice_from_cstr(line), &arena, &row) ||
        row.kind != FEMU_JSON_ARRAY || rc_count(&row) != 4) return 2;
    rc_json_t *v = row.u.array_val.items;
    femu_slice_t op = rc_text(v), text = rc_text(v + 1);
    if (rc_eq(op, "read")) {
      femu_rtdb_rules_t *rules = femu_rtdb_rules_load(text.ptr, text.len);
      if (!rules || !rules->ok) return 3;
      femu_rtdb_path_t path = {0};
      femu_rtdb_requester_t who = {.now = v[2].u.int64_val};
      puts(femu_rtdb_rules_can_read(rules, NULL, &path, NULL, FEMU_RTDB_READ_GET, &who) ? "true" : "false");
      femu_rtdb_rules_free(rules);
    } else if (rc_eq(op, "json5")) {
      puts(native_payload(text, &arena, &payload) ? "true" : "false");
    } else if (rc_eq(op, "condition")) {
      puts(femu_rc_matches(text, v + 2, rc_text(v + 3), &arena) ? "true" : "false");
    } else if (rc_eq(op, "upper") || rc_eq(op, "lower")) {
      Value out;
      femu_slice_t encoded;
      if (change_case(&env, text, rc_eq(op, "upper"), &out)) return 7;
      payload = (femu_json_val_t){.kind = FEMU_JSON_STRING, .u.str_val = out.u.slice_val};
      if (femu_json_write(&payload, &arena, &encoded)) return 8;
      fwrite(encoded.ptr, 1, encoded.len, stdout);
      putchar('\n');
    } else if (rc_eq(op, "index") || rc_eq(op, "search")) {
      Tokens tokens;
      if (tokenize(&env, text, rc_eq(op, "search"), &tokens)) return 4;
      putchar('[');
      for (size_t i = 0; i < tokens.count; i++) {
        if (i) putchar(',');
        putchar('"');
        const UChar *s = (const UChar *)tokens.words[i].ptr;
        for (size_t j = 0; j < tokens.words[i].len / sizeof(UChar); j++) printf("\\u%04x", (unsigned)s[j]);
        putchar('"');
      }
      puts("]");
    } else if (rc_eq(op, "extract") || rc_eq(op, "trunc")) {
      Value out;
      bool extract = rc_eq(op, "extract");
      femu_timestamp_t ts = {.seconds = v[2].u.int64_val};
      Error status = calendar(&env, extract, ts, rc_text(v + 3), text, &out);
      if (status == FEMU_SVC_ERR_UNIMPLEMENTED) {
        puts("null");
        continue;
      }
      if (status != FEMU_SVC_OK) return 5;
      printf("%lld\n", (long long)(extract ? out.u.int64_val : out.u.timestamp_val.seconds));
    } else return 6;
  }
  free(line);
  femu_arena_destroy(&arena);
  return ferror(stdin) || ferror(stdout);
}
