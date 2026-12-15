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
  femu_cow_btree_t store;
  femu_btree_init(&store);
  femu_services_t svc;
  if (!femu_services_init(&svc, &store)) return 1;
  femu_profile_set(&svc.profile, FEMU_PROFILE_STRICT);
  svc.rules_disabled = true; /* Isolate index planning in this empty test store. */
  Env env = {.arena = &arena};
  while (getline(&line, &cap, stdin) >= 0) {
    femu_arena_reset_state(&arena);
    femu_json_val_t row, payload;
    if (femu_json_parse(femu_slice_from_cstr(line), &arena, &row) ||
        row.kind != FEMU_JSON_ARRAY || rc_count(&row) != 4) return 2;
    rc_json_t *v = row.u.array_val.items;
    femu_slice_t op = rc_text(v), text = rc_text(v + 1);
    if (rc_eq(op, "strict")) {
      femu_http1_req_t req = {0};
      req.method = femu_slice_from_cstr("POST");
      req.path_raw = femu_slice_from_cstr("/v1/projects/p1/databases/(default)/documents:runQuery");
      if (femu_json_write(v + 1, &arena, &req.body)) return 9;
      uint16_t status = 500;
      const char *reason = NULL, *type = NULL;
      femu_http_header_t headers_out[4];
      size_t count = 0;
      femu_slice_t body = {0};
      (void)femu_services_dispatch_http1(&svc, &req, femu_slice_from_cstr("p1"),
          femu_i128_from_sec_nanos(1788004860LL, 0), &arena, &status, &reason, &type, headers_out, &count, &body);
      if (status == 200) puts("\"OK\"");
      else {
        fwrite(body.ptr, 1, body.len, stdout);
        putchar('\n');
      }
    } else if (rc_eq(op, "rules") || rc_eq(op, "rules_jar")) {
      femu_rtdb_rules_t *rules = femu_rtdb_rules_load(text.ptr, text.len);
      if (!rules || !rules->ok || v[2].kind != FEMU_JSON_ARRAY || rc_count(v + 2) != 5) return 10;
      rc_json_t *args = v[2].u.array_val.items;
      femu_rtdb_path_t path, root = {0}, child;
      femu_rtdb_limits_t limits = {.max_path_bytes = FEMU_RTDB_MAX_PATH_BYTES};
      if (femu_rtdb_path_parse((const uint8_t *)"users/alice", 11, &limits, &path) ||
          femu_rtdb_path_parse((const uint8_t *)"score", 5, &limits, &child)) return 11;
      femu_rtdb_json_read_t parsed[3];
      femu_rtdb_tree_t trees[2];
      for (size_t i = 0; i < 3; i++) {
        femu_slice_t raw;
        if (femu_json_write(args + i, &arena, &raw) ||
            femu_rtdb_json_read(raw.ptr, raw.len, NULL, &arena, parsed + i) != FEMU_RTDB_JSON_READ_OK) return 12;
        if (i && (!femu_rtdb_tree_init(&trees[i-1], NULL) ||
                  femu_rtdb_tree_set(&trees[i-1], &root, parsed[i].json, (femu_rtdb_sv_context_t){1}, NULL))) return 13;
      }
      femu_rtdb_requester_t who = {.auth = parsed[0].json, .now = args[3].u.int64_val,
                                   .jar_dialect = rc_eq(op, "rules_jar")};
      femu_rtdb_query_t query;
      femu_rtdb_query_init(&query, FEMU_RTDB_ORDER_CHILD, &child);
      uint32_t limit = (uint32_t)args[4].u.int64_val;
      if (limit) femu_rtdb_query_limit_to_first(&query, limit);
      bool allowed = rc_eq(rc_text(v + 3), "read")
          ? femu_rtdb_rules_can_read(rules, trees, &path, limit ? &query : NULL, FEMU_RTDB_READ_GET, &who)
          : femu_rtdb_rules_can_write(rules, trees, trees + 1, &path, 1, &who);
      size_t n = 0;
      const femu_rtdb_rules_name_t *indexes = femu_rtdb_rules_index_on(rules, &path, &n);
      printf("[%s,[", allowed ? "true" : "false");
      for (size_t i = 0; i < n; i++) {
        femu_slice_t encoded;
        payload = (rc_json_t){.kind = FEMU_JSON_STRING, .u.str_val = femu_slice_from_bytes(indexes[i].text, indexes[i].len)};
        if (femu_json_write(&payload, &arena, &encoded)) return 14;
        if (i) putchar(',');
        fwrite(encoded.ptr, 1, encoded.len, stdout);
      }
      puts("]]");
      femu_rtdb_tree_destroy(trees);
      femu_rtdb_tree_destroy(trees + 1);
      femu_rtdb_rules_free(rules);
    } else if (rc_eq(op, "payload")) {
      femu_slice_t encoded;
      if (!native_payload(text, &arena, &payload)) puts("[false]");
      else {
        if (femu_json_write(&payload, &arena, &encoded)) return 15;
        fputs("[true,", stdout);
        fwrite(encoded.ptr, 1, encoded.len, stdout);
        puts("]");
      }
    } else if (rc_eq(op, "read")) {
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
        const uint32_t *s = (const uint32_t *)tokens.words[i].ptr;
        for (size_t j = 0; j < tokens.words[i].len / sizeof(*s); j++) {
          uint32_t cp = s[j];
          if (cp <= 0xffff) printf("\\u%04x", cp);
          else printf("\\u%04x\\u%04x", 0xd800 + ((cp - 65536) >> 10), 0xdc00 + (cp & 1023));
        }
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
  femu_services_destroy(&svc);
  femu_btree_destroy(&store);
  free(line);
  femu_arena_destroy(&arena);
  return ferror(stdin) || ferror(stdout);
}
