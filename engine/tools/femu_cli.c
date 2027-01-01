#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "femu_version.h"
#include "femu_bytes_decide.h"
#include "femu_diagnostic.h"
#include "femu_hosting_config.h"
#include "femu_cli_help.h"
#include "femu_cli_doctor.h"
#include "femu_cli_init.h"
#include "femu_cli_exec.h"
#include "femu_cli_boundary_rules.h"
#ifndef _WIN32
#include "femu_cli_diagnostic.h"
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <sys/resource.h>
#include <sys/file.h>
#endif
#include <inttypes.h>
#include <limits.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include "femu_listener_policy.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "femu_arena.h"
#include "femu_json_pretty.h"
#include "femu_cel.h"
#include "femu_clock.h"
#include "femu_appcheck.h"
#include "femu_cli_port_parser.h"
#include "femu_cli_only.h"
#include "femu_config_port_source.h"
#include "femu_auth_signin_config.h"
#include "femu_config.h"
#include "femu_svc_decimal.h"
#include "femu_regular_file.h"
#include "femu_cli_hub_clients.h"
#include "femu_config_show.h"
#include "femu_storage_config.h"
#include "femu_world_clone.h"
#include "femu_firebase_json.h"
#include "femu_firebase_json_decide.h"
#include "femu_product_registry.h"
#include "femu_rtdb_rest.h"
#include "femu_firestore_admin.h"
#include "femu_cow_btree.h"
#include "femu_crypto.h"
#include "femu_functions.h"
#include "femu_tzdb_bundle.h"
#include "femu_json.h"
#include "femu_order_key.h"
#include "femu_pb_groups.h"
#include "femu_profile.h"
#include "femu_ps_service.h"
#include "femu_re2.h"
#include "femu_server.h"
#include "femu_remote_config.h"
#include "femu_triage_rules.h"
#include "femu_services.h"
#include "femu_slice.h"
#include "femu_ui.h"
#include "femu_hub.h"
#include "femu_hub_policy.h"
#include "femu_ui_index.h"
#include "femu_wire.h"

#include "femu_cli_io_policy.h"
#include "femu_cli_discovery.h"
#include "femu_cli_startup.h"
#include "femu_cli_index_policy.h"
#include "femu_cli_launch.h"
#include "femu_text_control.h"

static uint64_t monotonic_ns(void) {
  struct timespec ts = {0};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return cli_clock_ns((uint64_t)ts.tv_sec, (uint64_t)ts.tv_nsec);
}

#ifndef FEMU_RELEASE_CLI
#include "femu_ps_diff.h"
#include "femu_cli_oracle_hex.h"
#include "femu_cli_oracle_scan.h"

static int cmd_diff_pb_order(void) {
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 65536U)) return 1;

  char *line = NULL;
  size_t cap = 0U;
  uint8_t ba[65536] = {0}, bb[65536] = {0};

  while (getline(&line, &cap, stdin) > 0) {
    size_t len = cli_trim_line(line, strlen(line));
    if (len == 0U) continue;
    size_t tab_at = cli_field_end(line, len, 0U);
    if (tab_at == len) return 2;
    char *tab = line + tab_at;
    *tab = '\0';
    const char *ha = line;
    const char *hb = tab + 1;

    size_t la = 0U, lb = 0U;
    if (!decode_hex(ha, strlen(ha), ba, sizeof(ba), &la) ||
        !decode_hex(hb, strlen(hb), bb, sizeof(bb), &lb)) {
      return 2;
    }

    femu_arena_reset_state(&arena);
    femu_value_t va, vb;
    femu_codec_err_t ea = femu_pb_decode_firestore_value(femu_slice_from_bytes(ba, la), &arena, &va);
    femu_codec_err_t eb = femu_pb_decode_firestore_value(femu_slice_from_bytes(bb, lb), &arena, &vb);
    if (ea != FEMU_CODEC_OK || eb != FEMU_CODEC_OK) {
      printf("ERR\t%d\t%d\n", (int)ea, (int)eb);
      continue;
    }
    femu_slice_t ka, kb;
    if (femu_encode_order_key(&va, &arena, &ka) != FEMU_CODEC_OK ||
        femu_encode_order_key(&vb, &arena, &kb) != FEMU_CODEC_OK) {
      return 3;
    }
    int cmp = femu_compare_order_keys(ka, kb);
    printf("OK\t%d\t%zu\t%zu\n", cmp, ka.len, kb.len);
  }

  free(line);
  femu_arena_destroy(&arena);
  return 0;
}

#include "femu_cli_rtdb.inc"

static int cmd_diff_path(void) {
  char *line = NULL;
  size_t cap = 0U;
  uint8_t buf[16384] = {0};

  while (getline(&line, &cap, stdin) > 0) {
    size_t len = cli_trim_line(line, strlen(line));
    /* The empty line denotes the empty byte sequence. */
    size_t blen = 0U;
    if (!decode_hex(line, len, buf, sizeof(buf), &blen)) {
      return 2;
    }
    femu_slice_t s = femu_slice_from_bytes(buf, blen);
    bool utf8_ok = femu_utf8_validate(buf, blen);
    size_t units = 0U;
    (void)femu_utf8_utf16_units(buf, blen, &units);
    bool id_ok = femu_firestore_validate_id(s) == FEMU_PATH_OK;
    bool stored_fn_ok = femu_firestore_validate_field_name(s, false) == FEMU_PATH_OK;
    bool query_fn_ok = femu_firestore_validate_field_name(s, true) == FEMU_PATH_OK;
    femu_doc_path_view_t view;
    bool doc_ok = femu_firestore_parse_document_path(s, &view) == FEMU_PATH_OK;
    printf("%d\t%zu\t%d\t%d\t%d\t%d\t%u\t%u\n",
           utf8_ok ? 1 : 0,
           utf8_ok ? units : 0U,
           id_ok ? 1 : 0,
           stored_fn_ok ? 1 : 0,
           query_fn_ok ? 1 : 0,
           doc_ok ? 1 : 0,
           doc_ok ? view.collection_depth : 0U,
           doc_ok ? view.charged_bytes : 0U);
  }
  free(line);
  return 0;
}

static void print_hex(const uint8_t *p, size_t n) {
  for (size_t i = 0U; i < n; i++) {
    putchar(cli_hex_print_digit(p[i], true));
    putchar(cli_hex_print_digit(p[i], false));
  }
}

typedef struct {
  size_t count;
} cli_scan_ctx_t;

static bool cli_scan_printer(femu_slice_t key, femu_slice_t val, void *user_ctx) {
  cli_scan_ctx_t *ctx = (cli_scan_ctx_t *)user_ctx;
  if (ctx->count > 0U) {
    putchar(',');
  }
  print_hex(key.ptr, key.len);
  putchar('=');
  print_hex(val.ptr, val.len);
  ctx->count += 1U;
  return true;
}

static int cmd_diff_btree(void) {
  femu_cow_btree_t tree;
  femu_btree_init(&tree);

  char *line = NULL;
  size_t cap = 0U;
  uint8_t kb[4096] = {0}, vb[4096] = {0};

  while (getline(&line, &cap, stdin) > 0) {
    size_t len = cli_trim_line(line, strlen(line));
    if (len == 0U) continue;

    char *toks[10] = {0};
    size_t nt = 0U;
    size_t at = 0U;
    while (nt < 10U) {
      toks[nt++] = line + at;
      size_t end = cli_field_end(line, len, at);
      if (end == len) break;
      line[end] = '\0';
      at = end + 1U;
    }
    if (nt == 0U) continue;
    const char *op = toks[0];
    if (strcmp(op, "PUT") == 0 && nt == 3U) {
      size_t kl = 0U, vl = 0U;
      if (!decode_hex(toks[1], strlen(toks[1]), kb, sizeof(kb), &kl) ||
          !decode_hex(toks[2], strlen(toks[2]), vb, sizeof(vb), &vl)) return 2;
      bool chg = false;
      femu_store_err_t e = femu_btree_upsert(
          &tree, femu_slice_from_bytes(kb, kl), femu_slice_from_bytes(vb, vl), &chg);
      printf("PUT\t%d\t%d\t%zu\t%" PRIu64 "\n", (int)e, chg ? 1 : 0, tree.entry_count, tree.commit_version);
    } else if (strcmp(op, "DEL") == 0 && nt == 2U) {
      size_t kl = 0U;
      if (!decode_hex(toks[1], strlen(toks[1]), kb, sizeof(kb), &kl)) return 2;
      bool rem = false;
      femu_store_err_t e = femu_btree_remove(&tree, femu_slice_from_bytes(kb, kl), &rem);
      printf("DEL\t%d\t%d\t%zu\t%" PRIu64 "\n", (int)e, rem ? 1 : 0, tree.entry_count, tree.commit_version);
    } else if (strcmp(op, "GET") == 0 && nt == 2U) {
      size_t kl = 0U;
      if (!decode_hex(toks[1], strlen(toks[1]), kb, sizeof(kb), &kl)) return 2;
      femu_slice_t got;
      bool ok = femu_btree_get(&tree, femu_slice_from_bytes(kb, kl), &got);
      printf("GET\t%d\t", ok ? 1 : 0);
      if (ok) print_hex(got.ptr, got.len);
      putchar('\n');
    } else if (strcmp(op, "SNAP") == 0 && nt == 2U) {
      size_t nl = 0U;
      if (!decode_hex(toks[1], strlen(toks[1]), kb, sizeof(kb), &nl)) return 2;
      femu_store_err_t e = femu_btree_checkpoint(&tree, femu_slice_from_bytes(kb, nl));
      printf("SNAP\t%d\n", e == FEMU_STORE_OK ? 1 : 0);
    } else if (strcmp(op, "RESTORE") == 0 && nt == 2U) {
      size_t nl = 0U;
      if (!decode_hex(toks[1], strlen(toks[1]), kb, sizeof(kb), &nl)) return 2;
      femu_store_err_t e = femu_btree_restore(&tree, femu_slice_from_bytes(kb, nl));
      printf("RESTORE\t%d\t%zu\t%" PRIu64 "\n", e == FEMU_STORE_OK ? 1 : 0, tree.entry_count, tree.commit_version);
    } else if (strcmp(op, "DELSNAP") == 0 && nt == 2U) {
      size_t nl = 0U;
      if (!decode_hex(toks[1], strlen(toks[1]), kb, sizeof(kb), &nl)) return 2;
      femu_store_err_t e = femu_btree_delete_checkpoint(&tree, femu_slice_from_bytes(kb, nl));
      printf("DELSNAP\t%d\n", e == FEMU_STORE_OK ? 1 : 0);
    } else if (strcmp(op, "REBASE") == 0) {
      femu_store_err_t e = femu_btree_rebaseline(&tree);
      printf("REBASE\t%d\n", e == FEMU_STORE_OK ? 1 : 0);
    } else if (strcmp(op, "RESET") == 0) {
      femu_store_err_t e = femu_btree_reset_state(&tree);
      printf("RESET\t%d\t%zu\t%" PRIu64 "\n", e == FEMU_STORE_OK ? 1 : 0, tree.entry_count, tree.commit_version);
    } else if (strcmp(op, "SCAN") == 0 && nt == 8U) {
      int sbk = atoi(toks[1]);
      size_t skl = 0U, ekl = 0U;
      if (!decode_hex(toks[2], strlen(toks[2]), kb, sizeof(kb), &skl)) return 2;
      int ebk = atoi(toks[3]);
      if (!decode_hex(toks[4], strlen(toks[4]), vb, sizeof(vb), &ekl)) return 2;
      bool desc = atoi(toks[5]) != 0;
      size_t off = (size_t)strtoull(toks[6], NULL, 10);
      size_t lim = (size_t)strtoull(toks[7], NULL, 10);
      femu_range_bound_t sb = {(femu_range_bound_kind_t)sbk, femu_slice_from_bytes(kb, skl)};
      femu_range_bound_t eb = {(femu_range_bound_kind_t)ebk, femu_slice_from_bytes(vb, ekl)};
      printf("SCAN\t");
      cli_scan_ctx_t sctx = {0U};
      size_t vis = femu_btree_range_scan(&tree, sb, eb, desc, off, lim, cli_scan_printer, &sctx);
      printf("\t%zu\n", vis);
    } else {
      return 2;
    }
  }

  free(line);
  femu_btree_destroy(&tree);
  return 0;
}

static void print_canonical_json_summary(const femu_json_val_t *v) {
  switch (v->kind) {
    case FEMU_JSON_NULL:
      printf("N");
      break;
    case FEMU_JSON_BOOL:
      printf("B:%d", v->u.bool_val ? 1 : 0);
      break;
    case FEMU_JSON_INT64:
      printf("I:%" PRId64, v->u.int64_val);
      break;
    case FEMU_JSON_UINT64:
      printf("U:%" PRIu64, v->u.uint64_val);
      break;
    case FEMU_JSON_DOUBLE: {
      uint64_t bits = 0ULL;
      memcpy(&bits, &v->u.double_val, sizeof(bits));
      printf("F:%016" PRIx64, cli_json_summary_bits(bits));
      break;
    }
    case FEMU_JSON_STRING:
      printf("S:");
      print_hex(v->u.str_val.ptr, v->u.str_val.len);
      break;
    case FEMU_JSON_ARRAY:
      printf("[");
      for (size_t i = 0U; i < v->u.array_val.count; i++) {
        if (i > 0U) putchar(',');
        print_canonical_json_summary(&v->u.array_val.items[i]);
      }
      printf("]");
      break;
    case FEMU_JSON_OBJECT:
      printf("{");
      for (size_t i = 0U; i < v->u.object_val.count; i++) {
        if (i > 0U) putchar(',');
        print_hex(v->u.object_val.members[i].key.ptr, v->u.object_val.members[i].key.len);
        putchar(':');
        print_canonical_json_summary(v->u.object_val.members[i].value);
      }
      printf("}");
      break;
  }
}

static int cmd_diff_json(void) {
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 65536U)) return 1;

  char *line = NULL;
  size_t cap = 0U;
  uint8_t buf[65536] = {0};

  while (getline(&line, &cap, stdin) > 0) {
    size_t len = cli_trim_line(line, strlen(line));
    size_t blen = 0U;
    if (!decode_hex(line, len, buf, sizeof(buf), &blen)) return 2;

    femu_arena_reset_state(&arena);
    if (!femu_utf8_validate(buf, blen)) {
      printf("ERR\tutf8\n");
      continue;
    }
    /* Match `fireemu_core_types::json::parse` (`allow_nonfinite_float = true`, `max_depth = 64`) */
    femu_json_parse_opts_t opts = {64U, true};
    femu_json_val_t root;
    femu_json_err_t err = femu_json_parse_ex(femu_slice_from_bytes(buf, blen), &arena, opts, &root, NULL);
    if (err != FEMU_JSON_OK) {
      printf("ERR\t%d\n", (int)err);
    } else {
      printf("OK\t");
      print_canonical_json_summary(&root);
      putchar('\n');
    }
  }

  free(line);
  femu_arena_destroy(&arena);
  return 0;
}

/* One f64 bit pattern (16 hex digits) per line: `femu_json_format_f64`'s text, or `NONFINITE`. */
static int cmd_diff_f64(void) {
  char line[64];
  while (fgets(line, sizeof(line), stdin) != NULL) {
    uint64_t bits = strtoull(line, NULL, 16);
    double dv;
    memcpy(&dv, &bits, sizeof(dv));
    char out[FEMU_JSON_F64_MAX_BYTES];
    size_t n = femu_json_format_f64(dv, out);
    if (n == 0U) {
      printf("NONFINITE\n");
    } else {
      printf("%s\n", out);
    }
  }
  return 0;
}

static int cmd_diff_crypto(void) {
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 65536U)) return 1;

  char *line = NULL;
  size_t cap = 0U;
  uint8_t data[16384] = {0}, key[4096] = {0};

  while (getline(&line, &cap, stdin) > 0) {
    size_t len = cli_trim_line(line, strlen(line));
    size_t tab_at = cli_field_end(line, len, 0U);
    if (tab_at == len) return 2;
    char *tab = line + tab_at;
    *tab = '\0';
    size_t dlen = 0U, klen = 0U;
    if (!decode_hex(line, strlen(line), data, sizeof(data), &dlen) ||
        !decode_hex(tab + 1, strlen(tab + 1), key, sizeof(key), &klen)) {
      return 2;
    }

    femu_arena_reset_state(&arena);
    femu_slice_t ds = femu_slice_from_bytes(data, dlen);
    femu_slice_t ks = femu_slice_from_bytes(key, klen);

    uint8_t sha[32], hmac[32];
    femu_sha256(ds, sha);
    femu_hmac_sha256(ks, ds, hmac);
    uint32_t crc = femu_crc32c(ds);

    femu_slice_t b64u, b64s;
    (void)femu_base64url_encode(ds, &arena, &b64u);
    (void)femu_base64_std_encode(ds, &arena, &b64s);

    /* Also test `base64url_decode_ex(..., false)` on `ds` as candidate text to compare vs `jwt.rs` */
    femu_slice_t dec_cand;
    bool cand_ok = femu_base64url_decode_ex(ds, false, &arena, &dec_cand) == FEMU_CRYPTO_OK;

    print_hex(sha, 32U);
    putchar('\t');
    print_hex(hmac, 32U);
    printf("\t%08x\t%.*s\t%.*s\t%d\t",
           crc,
           (int)b64u.len, b64u.len > 0U ? (const char *)b64u.ptr : "",
           (int)b64s.len, b64s.len > 0U ? (const char *)b64s.ptr : "",
           cand_ok ? 1 : 0);
    if (cand_ok) {
      print_hex(dec_cand.ptr, dec_cand.len);
    }
    putchar('\n');
  }

  free(line);
  femu_arena_destroy(&arena);
  return 0;
}

static int cmd_bench(uint64_t iters) {
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 65536U)) return 1;

  /* Same canonical Protobuf composite Value fixture used by the Rust benchmark */
  FILE *fp = fopen("build/bench_fixtures.bin", "rb");
  if (fp == NULL) {
    fprintf(stderr, "Missing build/bench_fixtures.bin (generated by diff-oracle)\n");
    femu_arena_destroy(&arena);
    return 1;
  }
  uint32_t len_a = 0U, len_b = 0U;
  uint8_t *wire_a = NULL, *wire_b = NULL;
  if (fread(&len_a, 4U, 1U, fp) != 1U) goto fixture_error;
  wire_a = (uint8_t *)malloc(len_a);
  if (len_a && (!wire_a || fread(wire_a, 1U, len_a, fp) != len_a)) goto fixture_error;
  if (fread(&len_b, 4U, 1U, fp) != 1U) goto fixture_error;
  wire_b = (uint8_t *)malloc(len_b);
  if (len_b && (!wire_b || fread(wire_b, 1U, len_b, fp) != len_b)) goto fixture_error;
  fclose(fp);

  const char *doc_path_str =
      "projects/my-prod-project-01/databases/(default)/documents/organizations/org_987654/workspaces/ws_alpha/members/user_1234567890";
  femu_slice_t doc_slice = femu_slice_from_cstr(doc_path_str);

  /* Benchmark 1: Protobuf decode + Memcomparable OrderKey encode + memcmp */
  volatile int sink_cmp = 0;
  uint64_t t0 = monotonic_ns();
  for (uint64_t i = 0ULL; i < iters; i++) {
    femu_arena_reset_state(&arena);
    femu_value_t va, vb;
    (void)femu_pb_decode_firestore_value(femu_slice_from_bytes(wire_a, len_a), &arena, &va);
    (void)femu_pb_decode_firestore_value(femu_slice_from_bytes(wire_b, len_b), &arena, &vb);
    femu_slice_t ka, kb;
    (void)femu_encode_order_key(&va, &arena, &ka);
    (void)femu_encode_order_key(&vb, &arena, &kb);
    sink_cmp += femu_compare_order_keys(ka, kb);
  }
  uint64_t dt_decode_cmp = monotonic_ns() - t0;

  /* Benchmark 2: Pre-encoded Memcomparable Index Key comparison (`memcmp` vs AST walk) */
  femu_arena_reset_state(&arena);
  femu_value_t pva, pvb;
  (void)femu_pb_decode_firestore_value(femu_slice_from_bytes(wire_a, len_a), &arena, &pva);
  (void)femu_pb_decode_firestore_value(femu_slice_from_bytes(wire_b, len_b), &arena, &pvb);
  femu_slice_t pka, pkb;
  (void)femu_encode_order_key(&pva, &arena, &pka);
  (void)femu_encode_order_key(&pvb, &arena, &pkb);

  t0 = monotonic_ns();
  for (uint64_t i = 0ULL; i < iters; i++) {
    sink_cmp += femu_compare_order_keys(pka, pkb);
  }
  uint64_t dt_key_cmp = monotonic_ns() - t0;

  /* Benchmark 3: SIMD UTF-8 + Firestore Document Resource Path validation */
  volatile uint32_t sink_bytes = 0U;
  t0 = monotonic_ns();
  for (uint64_t i = 0ULL; i < iters; i++) {
    femu_doc_path_view_t v;
    if (femu_firestore_parse_document_path(doc_slice, &v) == FEMU_PATH_OK) {
      sink_bytes += v.charged_bytes;
    }
  }
  uint64_t dt_path = monotonic_ns() - t0;

  printf("BENCH_C\tdecode_and_order_ns=%.2f\tpreencoded_cmp_ns=%.2f\tpath_parse_ns=%.2f\tsink=%d/%u\n",
         (double)dt_decode_cmp / (double)iters,
         (double)dt_key_cmp / (double)iters,
         (double)dt_path / (double)iters,
         sink_cmp,
         sink_bytes);

  /* --- Milestone 2 Reference Benchmarks --- */
  /* Benchmark 4: 1,000-doc ordered store `checkpoint` + 4 CoW mutations + `restore` */
  femu_cow_btree_t btree;
  femu_btree_init(&btree);
  for (int d = 0; d < 1000; d++) {
    char kb[48], vb[64];
    int kl = snprintf(kb, sizeof(kb), "projects/p1/docs/users/user_%06d", d);
    int vl = snprintf(vb, sizeof(vb), "payload_document_body_%06d_0123456789abcdef", d);
    (void)femu_btree_upsert(&btree, femu_slice_from_bytes((const uint8_t *)kb, (size_t)kl),
                            femu_slice_from_bytes((const uint8_t *)vb, (size_t)vl), NULL);
  }
  uint64_t snap_iters = cli_bench_iterations(iters, 10ULL, 1000ULL);
  volatile size_t sink_snap = 0U;
  t0 = monotonic_ns();
  for (uint64_t i = 0ULL; i < snap_iters; i++) {
    (void)femu_btree_checkpoint(&btree, femu_slice_from_cstr("step"));
    (void)femu_btree_upsert(&btree, femu_slice_from_cstr("projects/p1/docs/users/user_000100"),
                            femu_slice_from_cstr("mutated_1"), NULL);
    (void)femu_btree_upsert(&btree, femu_slice_from_cstr("projects/p1/docs/users/user_000500"),
                            femu_slice_from_cstr("mutated_2"), NULL);
    (void)femu_btree_remove(&btree, femu_slice_from_cstr("projects/p1/docs/users/user_000750"), NULL);
    (void)femu_btree_upsert(&btree, femu_slice_from_cstr("projects/p1/docs/users/user_001005"),
                            femu_slice_from_cstr("inserted_new"), NULL);
    (void)femu_btree_restore(&btree, femu_slice_from_cstr("step"));
    sink_snap += btree.entry_count;
  }
  uint64_t dt_snap = monotonic_ns() - t0;
  femu_btree_destroy(&btree);

  /* Benchmark 5: Zero-copy SIMD JSON parse + `sub` lookup on realistic Auth token payload */
  static const char kAuthJson[] =
      "{\"iss\":\"https://securetoken.google.com/my-prod-project-01\","
      "\"aud\":\"my-prod-project-01\",\"auth_time\":1700000000,"
      "\"user_id\":\"user_9988776655\",\"sub\":\"user_9988776655\","
      "\"iat\":1700000000,\"exp\":1700003600,\"email\":\"alice@example.com\","
      "\"email_verified\":true,\"firebase\":{\"sign_in_provider\":\"password\"}}";
  femu_slice_t json_in = femu_slice_from_bytes((const uint8_t *)kAuthJson, sizeof(kAuthJson) - 1U);
  volatile size_t sink_json = 0U;
  t0 = monotonic_ns();
  for (uint64_t i = 0ULL; i < iters; i++) {
    femu_arena_reset_state(&arena);
    femu_json_val_t jroot;
    if (femu_json_parse(json_in, &arena, &jroot) == FEMU_JSON_OK) {
      const femu_json_val_t *sub = femu_json_object_get(&jroot, femu_slice_from_cstr("sub"));
      if (sub != NULL) sink_json += sub->u.str_val.len;
    }
  }
  uint64_t dt_json = monotonic_ns() - t0;

  /* Benchmark 6: 1 KiB Storage `CRC32C` + `SHA-256` + `Base64url` digest encoding */
  uint8_t blob1k[1024];
  for (size_t i = 0U; i < sizeof(blob1k); i++) blob1k[i] = (uint8_t)(i * 31U + 7U);
  femu_slice_t blob_slice = femu_slice_from_bytes(blob1k, sizeof(blob1k));
  volatile uint32_t sink_crc = 0U;
  t0 = monotonic_ns();
  for (uint64_t i = 0ULL; i < iters; i++) {
    femu_arena_reset_state(&arena);
    uint8_t digest[32];
    uint32_t c = femu_crc32c(blob_slice);
    femu_sha256(blob_slice, digest);
    femu_slice_t b64;
    (void)femu_base64url_encode(femu_slice_from_bytes(digest, 32U), &arena, &b64);
    sink_crc ^= c ^ (uint32_t)b64.len;
  }
  uint64_t dt_crypto = monotonic_ns() - t0;

  printf("BENCH_C_M2\tcow_snap_cycle_ns=%.2f\tjson_parse_ns=%.2f\tcrypto_1k_ns=%.2f\tsink=%zu/%zu/%u\n",
         (double)dt_snap / (double)snap_iters,
         (double)dt_json / (double)iters,
         (double)dt_crypto / (double)iters,
         sink_snap,
         sink_json,
         sink_crc);

  /* --- Milestone 3 Reference Benchmarks --- */
  /* Benchmark 7: RFC 3339 parse + canonical & protobuf-shortest UTC formatting */
  static const char kTsIn[] = "2026-08-29T21:01:00.123456+09:00";
  femu_slice_t ts_in = femu_slice_from_bytes((const uint8_t *)kTsIn, sizeof(kTsIn) - 1U);
  volatile size_t sink_rfc = 0U;
  t0 = monotonic_ns();
  for (uint64_t i = 0ULL; i < iters; i++) {
    femu_i128_t inst;
    char rfc1[FEMU_RFC3339_MAX_BYTES], rfc2[FEMU_RFC3339_MAX_BYTES];
    size_t l1 = 0U, l2 = 0U;
    if (femu_parse_rfc3339(ts_in, &inst, NULL) == FEMU_CLOCK_OK) {
      (void)femu_format_rfc3339(inst, false, rfc1, &l1);
      (void)femu_format_rfc3339(inst, true, rfc2, &l2);
      sink_rfc += l1 + l2;
    }
  }
  uint64_t dt_rfc = monotonic_ns() - t0;

  /* Benchmark 8: Zero-copy HTTP/1.1 parse + Host guard + REST `:commit` path `%`-decode */
  static const char kHttpReq[] =
      "POST /v1/projects/demo-fireemu/databases/(default)/documents/users/alice%3A01:commit HTTP/1.1\r\n"
      "Host: 127.0.0.1:8080\r\n"
      "Content-Type: application/json\r\n"
      "Content-Length: 13\r\n\r\n"
      "{\"writes\":[]}";
  femu_slice_t hreq_slice = femu_slice_from_bytes((const uint8_t *)kHttpReq, sizeof(kHttpReq) - 1U);
  volatile size_t sink_wire = 0U;
  t0 = monotonic_ns();
  for (uint64_t i = 0ULL; i < iters; i++) {
    femu_arena_reset_state(&arena);
    femu_http1_req_t req;
    femu_rest_path_t rp;
    if (femu_http1_parse_request(hreq_slice, FEMU_FIRESTORE_MAX_REQUEST_BYTES, false, &req) == FEMU_WIRE_OK &&
        femu_rest_split_and_decode_path(req.path_raw, &arena, &rp) == FEMU_WIRE_OK) {
      sink_wire += rp.segment_count + rp.custom_method.len;
    }
  }
  uint64_t dt_http_wire = monotonic_ns() - t0;

  printf("BENCH_C_M3\trfc3339_roundtrip_ns=%.2f\thttp1_rest_wire_ns=%.2f\tsink=%zu/%zu\n",
         (double)dt_rfc / (double)iters,
         (double)dt_http_wire / (double)iters,
         sink_rfc,
         sink_wire);

  /* --- Milestone 4 Reference Benchmarks --- */
  /* Benchmark 9a & 9b: Linear-time Thompson/PikeVM regex full-match (email + pathological `(a+)+b` on 22 `'a'`s + `'!'`) */
  femu_re2_prog_t re_email, re_redos;
  (void)femu_re2_compile(
      femu_slice_from_cstr("^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,12}$"), &re_email);
  (void)femu_re2_compile(femu_slice_from_cstr("^(a+)+b$"), &re_redos);

  uint32_t vd[64] = {0}, vs[64], cl[64], nl[64], dpc[192], dsl[192];
  uint8_t dkd[192], ebk[64] = {0};
  int32_t dvl[192], ccaps[64 * FEMU_RE2_MAX_CAPTURE_SLOTS], ncaps[64 * FEMU_RE2_MAX_CAPTURE_SLOTS];
  femu_re2_scratch_t re_sc = {
      64U, vd, vs, cl, nl, dpc, dkd, dsl, dvl, ebk, ccaps, ncaps};

  femu_slice_t email_subj = femu_slice_from_cstr("alice.verified_2026+fstar@fireemu-prod.example.org");
  femu_slice_t redos_subj = femu_slice_from_cstr("aaaaaaaaaaaaaaaaaa!"); /* 18 'a's + '!' */
  volatile size_t sink_re = 0U;
  t0 = monotonic_ns();
  for (uint64_t i = 0ULL; i < iters; i++) {
    bool m = false;
    (void)femu_re2_is_full_match_with_scratch(&re_email, email_subj, &re_sc, &m);
    sink_re += m ? 1U : 0U;
  }
  uint64_t dt_re_email = monotonic_ns() - t0;

  uint64_t redos_iters = cli_bench_iterations(iters, 50ULL, 200ULL);
  t0 = monotonic_ns();
  for (uint64_t i = 0ULL; i < redos_iters; i++) {
    bool m = false;
    (void)femu_re2_is_full_match_with_scratch(&re_redos, redos_subj, &re_sc, &m);
    sink_re += m ? 1U : 0U;
  }
  uint64_t dt_re_redos = monotonic_ns() - t0;
  femu_re2_destroy(&re_email);
  femu_re2_destroy(&re_redos);

  /* Benchmark 10: Flat bytecode CEL Security Rules evaluation (`auth.uid` + `map.diff().affectedKeys().hasOnly` + `matches`) */
  static const char kBenchRules[] =
      "rules_version = '2';\n"
      "service cloud.firestore {\n"
      "  match /databases/{db}/documents {\n"
      "    function validBio(b) {\n"
      "      return b is string && b.size() <= 64 && b.matches('^[a-zA-Z0-9 _.-]+$');\n"
      "    }\n"
      "    match /users/{uid} {\n"
      "      allow update: if request.auth != null && request.auth.uid == uid\n"
      "        && request.resource.data.diff(resource.data).affectedKeys().hasOnly(['bio', 'score'])\n"
      "        && validBio(request.resource.data.bio) && request.resource.data.score >= resource.data.score;\n"
      "    }\n"
      "  }\n"
      "}\n";
  femu_cel_ruleset_t *bench_rules = NULL;
  (void)femu_cel_compile(
      femu_slice_from_bytes((const uint8_t *)kBenchRules, sizeof(kBenchRules) - 1U),
      &bench_rules,
      NULL,
      NULL);

  femu_arena_t fix_arena;
  (void)femu_arena_init(&fix_arena, 16384U);
  femu_json_val_t jold, jnew;
  (void)femu_json_parse(
      femu_slice_from_cstr("{\"mapValue\":{\"fields\":{\"bio\":{\"stringValue\":\"old bio\"},\"role\":{\"stringValue\":\"member\"},\"score\":{\"integerValue\":\"10\"}}}}"),
      &fix_arena,
      &jold);
  (void)femu_json_parse(
      femu_slice_from_cstr("{\"mapValue\":{\"fields\":{\"bio\":{\"stringValue\":\"verified fstar bio\"},\"role\":{\"stringValue\":\"member\"},\"score\":{\"integerValue\":\"42\"}}}}"),
      &fix_arena,
      &jnew);
  femu_value_t fold_v, fnew_v;
  (void)femu_fs_json_to_value(&jold, &fix_arena, &fold_v);
  (void)femu_fs_json_to_value(&jnew, &fix_arena, &fnew_v);
  femu_cel_val_t res_old_cel, res_new_cel;
  (void)femu_cel_make_firestore_resource(
      femu_slice_from_cstr("(default)"), femu_slice_from_cstr("users/alice"), &fold_v, &fix_arena, &res_old_cel);
  (void)femu_cel_make_firestore_resource(
      femu_slice_from_cstr("(default)"), femu_slice_from_cstr("users/alice"), &fnew_v, &fix_arena, &res_new_cel);

  femu_slice_t psegs[5] = {
      femu_slice_from_cstr("databases"),
      femu_slice_from_cstr("(default)"),
      femu_slice_from_cstr("documents"),
      femu_slice_from_cstr("users"),
      femu_slice_from_cstr("alice")};
  femu_cel_eval_req_t creq;
  memset(&creq, 0, sizeof(creq));
  creq.service = FEMU_CEL_SERVICE_FIRESTORE;
  creq.method = FEMU_CEL_METHOD_UPDATE;
  creq.path_segs = psegs;
  creq.path_seg_count = 5U;
  creq.request_time = femu_i128_from_sec_nanos(1788004860LL, 0U);
  creq.auth.present = true;
  creq.auth.uid = femu_slice_from_cstr("alice");
  creq.has_existing_resource = true;
  creq.existing_resource = &res_old_cel;
  creq.include_request_resource = true;
  creq.has_request_resource = true;
  creq.request_resource = &res_new_cel;

  uint64_t cel_iters = cli_bench_iterations(iters, 5ULL, 10000ULL);
  volatile size_t sink_cel = 0U;
  t0 = monotonic_ns();
  for (uint64_t i = 0ULL; i < cel_iters; i++) {
    femu_arena_reset_state(&arena);
    femu_cel_eval_res_t cres;
    if (femu_cel_evaluate(bench_rules, &creq, &arena, &cres) == FEMU_CEL_OK &&
        cres.decision == FEMU_CEL_DECISION_ALLOW) {
      sink_cel += cres.expressions_evaluated;
    }
  }
  uint64_t dt_cel = monotonic_ns() - t0;
  femu_cel_destroy(bench_rules);

  /* Benchmark 11: In-memory Firestore `StructuredQuery` (`where active == true && score >= 500`, `orderBy score DESC`, `limit 10`) over 64 docs */
  femu_cow_btree_t qstore;
  femu_btree_init(&qstore);
  femu_services_t qsvc;
  if (!femu_services_init(&qsvc, &qstore)) {
    femu_btree_destroy(&qstore);
    femu_arena_destroy(&arena);
    return 1;
  }
  for (int d = 0; d < 64; d++) {
    femu_arena_reset_state(&arena);
    char dname[128], jtxt[256];
    int dn = snprintf(dname, sizeof(dname), "projects/p1/databases/(default)/documents/items/item_%03d", d);
    int jn = snprintf(
        jtxt,
        sizeof(jtxt),
        "{\"mapValue\":{\"fields\":{\"active\":{\"booleanValue\":%s},\"score\":{\"integerValue\":\"%d\"}}}}",
        (d % 3 != 0) ? "true" : "false",
        d * 25);
    femu_json_val_t jv;
    femu_value_t fv;
    femu_fs_doc_t out_d;
    (void)femu_json_parse(femu_slice_from_bytes((const uint8_t *)jtxt, (size_t)jn), &arena, &jv);
    (void)femu_fs_json_to_value(&jv, &arena, &fv);
    (void)femu_fs_create_doc(&qsvc,
                             femu_slice_from_bytes((const uint8_t *)dname, (size_t)dn),
                             &fv,
                             NULL,
                             true,
                             femu_i128_from_sec_nanos(1788004860LL, 0U),
                             &arena,
                             &out_d);
  }
  femu_query_filter_t qsubs[2];
  memset(qsubs, 0, sizeof(qsubs));
  qsubs[0].kind = FEMU_FILTER_FIELD;
  qsubs[0].field_path = femu_slice_from_cstr("active");
  qsubs[0].fop = FEMU_QOP_EQUAL;
  qsubs[0].value.kind = FEMU_VAL_BOOL;
  qsubs[0].value.u.bool_val = true;
  qsubs[1].kind = FEMU_FILTER_FIELD;
  qsubs[1].field_path = femu_slice_from_cstr("score");
  qsubs[1].fop = FEMU_QOP_GREATER_THAN_OR_EQUAL;
  qsubs[1].value.kind = FEMU_VAL_INT64;
  qsubs[1].value.u.int64_val = 500;
  femu_query_filter_t qroot;
  memset(&qroot, 0, sizeof(qroot));
  qroot.kind = FEMU_FILTER_AND;
  qroot.subfilters = qsubs;
  qroot.sub_count = 2U;
  femu_query_order_t qord = {femu_slice_from_cstr("score"), true};
  femu_structured_query_t sq;
  memset(&sq, 0, sizeof(sq));
  sq.collection_id = femu_slice_from_cstr("items");
  sq.where = &qroot;
  sq.order_by = &qord;
  sq.order_count = 1U;
  sq.has_limit = true;
  sq.limit = 10U;

  uint64_t q_iters = cli_bench_iterations(iters, 100ULL, 1000ULL);
  volatile size_t sink_q = 0U;
  t0 = monotonic_ns();
  for (uint64_t i = 0ULL; i < q_iters; i++) {
    femu_arena_reset_state(&arena);
    femu_fs_doc_t *qdocs = NULL;
    size_t qcnt = 0U;
    if (femu_fs_run_query(&qsvc,
                          femu_slice_from_cstr("p1"),
                          femu_slice_from_cstr("(default)"),
                          &sq,
                          NULL,
                          true,
                          femu_i128_from_sec_nanos(1788004860LL, 0U),
                          &arena,
                          &qdocs,
                          &qcnt) == FEMU_SVC_OK) {
      sink_q += qcnt;
    }
  }
  uint64_t dt_query = monotonic_ns() - t0;
  femu_services_destroy(&qsvc);
  femu_btree_destroy(&qstore);
  femu_arena_destroy(&fix_arena);

  printf("BENCH_C_M4\tre2_email_ns=%.2f\tre2_redos18_ns=%.2f\tcel_eval_ns=%.2f\tquery_64docs_ns=%.2f\tsink=%zu/%zu/%zu\n",
         (double)dt_re_email / (double)iters,
         (double)dt_re_redos / (double)redos_iters,
         (double)dt_cel / (double)cel_iters,
         (double)dt_query / (double)q_iters,
         sink_re,
         sink_cel,
         sink_q);

  free(wire_a);
  free(wire_b);
  femu_arena_destroy(&arena);
  return 0;

fixture_error:
  fclose(fp);
  free(wire_a);
  free(wire_b);
  femu_arena_destroy(&arena);
  return 1;
}

static int cmd_diff_clock(void) {
  char *line = NULL;
  size_t cap = 0U;
  uint8_t buf[4096] = {0};

  femu_vclock_t vc;
  femu_vclock_init_following(&vc, femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U),
                             femu_i128_zero());

  while (getline(&line, &cap, stdin) > 0) {
    size_t len = cli_trim_line(line, strlen(line));
    if (len == 0U) continue;
    char *toks[6] = {0};
    size_t nt = 0U;
    size_t at = 0U;
    while (nt < 6U) {
      toks[nt++] = line + at;
      size_t end = cli_field_end(line, len, at);
      if (end == len) break;
      line[end] = '\0';
      at = end + 1U;
    }
    const char *op = toks[0];
    if (strcmp(op, "RFC") == 0 && nt == 2U) {
      size_t blen = 0U;
      if (!decode_hex(toks[1], strlen(toks[1]), buf, sizeof(buf), &blen)) return 2;
      femu_i128_t inst;
      if (femu_parse_rfc3339(femu_slice_from_bytes(buf, blen), &inst, NULL) != FEMU_CLOCK_OK) {
        printf("RFC\tERR\n");
      } else {
        char f_std[FEMU_RFC3339_MAX_BYTES], f_pb[FEMU_RFC3339_MAX_BYTES];
        bool ok1 = femu_format_rfc3339(inst, false, f_std, NULL) == FEMU_CLOCK_OK;
        bool ok2 = femu_format_rfc3339(inst, true, f_pb, NULL) == FEMU_CLOCK_OK;
        printf("RFC\tOK\t%" PRId64 "\t%" PRIu64 "\t%s\t%s\n",
               inst.hi, inst.lo, ok1 ? f_std : "ERR", ok2 ? f_pb : "ERR");
      }
    } else if (strcmp(op, "VC_RESET") == 0 && nt == 3U) {
      int64_t start_s = strtoll(toks[1], NULL, 10);
      bool follow = atoi(toks[2]) != 0;
      if (follow) {
        femu_vclock_init_following(&vc, femu_i128_from_sec_nanos(start_s, 0U), femu_i128_zero());
      } else {
        femu_vclock_init_frozen(&vc, femu_i128_from_sec_nanos(start_s, 0U), true);
      }
      printf("VC_RESET\tOK\n");
    } else if (strcmp(op, "VC_SAMPLE") == 0 && nt == 2U) {
      int64_t reading_ns = strtoll(toks[1], NULL, 10);
      femu_i128_t r128 = femu_i128_from_i64(reading_ns);
      femu_i128_t now = femu_vclock_sample(&vc, r128);
      femu_u128_t el = femu_vclock_elapsed_nanos(&vc, r128);
      char rfc[FEMU_RFC3339_MAX_BYTES];
      (void)femu_format_rfc3339(now, false, rfc, NULL);
      printf("VC_SAMPLE\t%s\t%" PRIu64 "\t%u\t%" PRIu64 "\n",
             rfc, vc.revision, vc.backwards_sets, el.lo);
    } else if (strcmp(op, "VC_ADV") == 0 && nt == 3U) {
      int64_t delta_ms = strtoll(toks[1], NULL, 10);
      int64_t reading_ns = strtoll(toks[2], NULL, 10);
      femu_i128_t r128 = femu_i128_from_i64(reading_ns);
      femu_i128_t d;
      (void)femu_i128_from_millis_checked(delta_ms, &d);
      femu_clock_err_t e = femu_vclock_advance(&vc, d, r128);
      femu_u128_t el = femu_vclock_elapsed_nanos(&vc, r128);
      printf("VC_ADV\t%d\t%" PRIu64 "\t%u\t%" PRIu64 "\n",
             e == FEMU_CLOCK_OK ? 1 : 0, vc.revision, vc.backwards_sets, el.lo);
    } else if (strcmp(op, "VC_SET") == 0 && nt == 4U) {
      int64_t target_s = strtoll(toks[1], NULL, 10);
      bool allow_bwd = atoi(toks[2]) != 0;
      int64_t reading_ns = strtoll(toks[3], NULL, 10);
      femu_i128_t r128 = femu_i128_from_i64(reading_ns);
      femu_clock_err_t e = femu_vclock_set(
          &vc, femu_i128_from_sec_nanos(target_s, 0U), allow_bwd, r128);
      femu_u128_t el = femu_vclock_elapsed_nanos(&vc, r128);
      printf("VC_SET\t%d\t%" PRIu64 "\t%u\t%" PRIu64 "\n",
             e == FEMU_CLOCK_OK ? 1 : 0, vc.revision, vc.backwards_sets, el.lo);
    } else {
      return 2;
    }
  }
  free(line);
  return 0;
}

static int cmd_diff_wire(void) {
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 65536U)) return 1;
  char *line = NULL;
  size_t cap = 0U;
  uint8_t b1[8192] = {0}, b2[8192] = {0};

  while (getline(&line, &cap, stdin) > 0) {
    size_t len = cli_trim_line(line, strlen(line));
    if (len == 0U) continue;
    char *toks[6] = {0};
    size_t nt = 0U;
    size_t at = 0U;
    while (nt < 6U) {
      toks[nt++] = line + at;
      size_t end = cli_field_end(line, len, at);
      if (end == len) break;
      line[end] = '\0';
      at = end + 1U;
    }
    femu_arena_reset_state(&arena);
    const char *op = toks[0];
    if (strcmp(op, "HOST") == 0 && nt == 5U) {
      bool is_h2 = atoi(toks[1]) != 0;
      bool single_lbl = atoi(toks[2]) != 0;
      int hcount = atoi(toks[3]);
      size_t hl1 = 0U;
      if (!decode_hex(toks[4], strlen(toks[4]), b1, sizeof(b1), &hl1)) return 2;
      femu_slice_t hs[2];
      hs[0] = femu_slice_from_bytes(b1, hl1);
      hs[1] = hs[0];
      bool ok = femu_host_guard_admits(is_h2, hs, (size_t)hcount, single_lbl);
      printf("HOST\t%d\n", ok ? 1 : 0);
    } else if (strcmp(op, "RESTPATH") == 0 && nt == 2U) {
      size_t pl = 0U;
      if (!decode_hex(toks[1], strlen(toks[1]), b1, sizeof(b1), &pl)) return 2;
      femu_rest_path_t rp;
      femu_wire_err_t e = femu_rest_split_and_decode_path(femu_slice_from_bytes(b1, pl), &arena, &rp);
      if (e != FEMU_WIRE_OK) {
        printf("RESTPATH\tERR\t%d\n", (int)e);
      } else {
        printf("RESTPATH\tOK\t");
        print_hex(rp.custom_method.ptr, rp.custom_method.len);
        putchar('\t');
        for (size_t i = 0U; i < rp.segment_count; i++) {
          if (i > 0U) putchar(',');
          print_hex(rp.segments[i].ptr, rp.segments[i].len);
        }
        putchar('\n');
      }
    } else if (strcmp(op, "GRPCMSG") == 0 && nt == 2U) {
      size_t ml = 0U;
      if (!decode_hex(toks[1], strlen(toks[1]), b2, sizeof(b2), &ml)) return 2;
      femu_slice_t enc;
      (void)femu_grpc_percent_encode_message(femu_slice_from_bytes(b2, ml), &arena, &enc);
      printf("GRPCMSG\t%.*s\n", (int)enc.len, enc.len > 0U ? (const char *)enc.ptr : "");
    } else {
      return 2;
    }
  }
  free(line);
  femu_arena_destroy(&arena);
  return 0;
}

#endif

/* Read one regular configuration or rules file, rejecting embedded NULs and inputs above the specified byte limit. */
static char *read_config_stream(FILE *fp, struct stat *info, size_t limit) {
  size_t capacity = femu_cli_reserve_size(limit, 1U, SIZE_MAX);
  char *buf = capacity ? (char *)malloc(capacity) : NULL;
  size_t n = buf != NULL ? femu_read_regular(buf, capacity, fp) : 0U;
  bool failed = buf && ferror(fp);
  bool nul = buf && !failed && n <= limit && cli_first_nul(buf, n) < n;
  int error = 0;
  switch (cli_config_read_problem(buf != NULL, failed, n, limit, nul)) {
    case CLI_READ_OOM: error = ENOMEM; break;
    case CLI_READ_ERROR: error = errno ? errno : EIO; break;
    case CLI_READ_LARGE: error = EFBIG; break;
    case CLI_READ_NUL: error = EINVAL; break;
    case CLI_READ_OK: if (fstat(fileno(fp), info)) error = errno; break;
  }
  fclose(fp);
  if (error) {
    free(buf);
    errno = error;
    return NULL;
  }
  buf[n] = '\0';
  return buf;
}

char *read_regular_config(const char *path, struct stat *info, size_t limit) {
  struct stat local;
  if (!info) info = &local;
  FILE *fp = femu_open_regular(path, info);
  if (fp == NULL) return NULL;
  return read_config_stream(fp, info, limit);
}

/* --- `up --config` --- */

void print_config_note(void *ctx, const char *text) {
  if (!strncmp(text, "warning: ", 9)) femu_diagnostic_line("warning: %s: %s", (const char *)ctx, text + 9);
  else if (strstr(text, "in firebase.json is not read")) femu_diagnostic_line("warning: %s: %s", (const char *)ctx, text);
  else femu_diagnostic_line("note: %s: %s", (const char *)ctx, text);
}

/* A rules file a configuration names (read from the working directory when relative); `NULL` after printing
 * the reference's `error: <path>: <why>`. A source that does not compile is refused here, before anything
 * listens. */
char *read_compiled_rules(const char *path, size_t *out_len, bool production, femu_cel_ruleset_t **keep) {
  char *text = read_regular_config(path, NULL, FEMU_CONFIG_MAX_BYTES);
  if (text == NULL) {
    femu_diagnostic_line("error: %s: cannot read the rules file", path);
    return NULL;
  }
  *out_len = strlen(text);
  femu_cel_ruleset_t *compiled = NULL;
  uint32_t line = 0U, col = 0U;
  if (femu_cel_compile_lone(femu_slice_from_bytes((const uint8_t *)text, *out_len), production,
                            &compiled, &line, &col) != FEMU_CEL_OK) {
    femu_diagnostic_line("error: %s: does not compile (line %u, column %u)", path, (unsigned)line, (unsigned)col);
    free(text);
    return NULL;
  }
  if (keep != NULL) *keep = compiled;
  else femu_cel_destroy(compiled);
  return text;
}

/* What `up` keeps alive for the server's lifetime. */
typedef struct {
  femu_config_t config;
  bool has_config;
  bool config_discovered;
  bool discovered_json;
  femu_hosting_config_t hosting;
  bool no_config_discovery;
  /* Hash the exact bytes accepted at startup, before releasing temporary sources. */
  uint8_t database_digest[FEMU_FIREBASE_JSON_MAX_DATABASES][32];
  uint8_t index_digest[FEMU_FIREBASE_JSON_MAX_DATABASES][32];
  uint8_t config_index_digest[32];
  uint8_t storage_digest[FEMU_STORAGE_RULE_TARGETS][32];
  char *firestore_rules;
  char *storage_rules;
  femu_storage_targets_t *storage_targets;
  femu_rtdb_bindings_t rtdb;
  char *rtdb_rules_text[FEMU_RTDB_RULE_BINDINGS];
  char project[FEMU_MAX_PROJECT_DB_ID_BYTES + 1U];
  char *hosting_roots_data;
  char *appcheck_config;
  /* The `firebase.json` read (`--firebase-json`, else the configuration's `firebaseJson`). */
  bool has_firebase_json;
  char firebase_json_path[FEMU_FIREBASE_JSON_MAX_PATH];
  femu_firebase_json_t *firebase_json;
  /* The server borrows selected codebases. Reload and shutdown still need paths and database entries. */
  femu_fn_codebase_t *codebases;
  femu_fn_codebase_t fallback;
  char *storage_paths[FEMU_STORAGE_RULE_TARGETS];
  char *rtdb_paths[FEMU_RTDB_RULE_BINDINGS];
  size_t storage_count, database_count;
  femu_firebase_json_database_t *databases;
  /* Pub/Sub's settings (`femu_ps_port.h`), with its own copy of `pubsub.projectNumbers`. */
  femu_ps_settings_t pubsub;
  femu_ps_project_number_t *pubsub_numbers;
  femu_arena_t text_arena;
  const femu_json_val_t *text_indexes;
} up_owned_t;

_Static_assert(sizeof(((up_owned_t *)0)->rtdb_rules_text) / sizeof(char *) == FEMU_RTDB_RULE_BINDINGS,
               "One retained text pointer is required per RTDB binding");

#define UP_REASON_CAP 16384U

/* The source is bounded by 1 MiB. The decoded labels fit in the input length. Reserve extra space for the file name, repeated valid identifiers and cause. */
static char *up_index_reason(femu_slice_t source, const char *path, char fallback[UP_REASON_CAP], size_t *cap) {
  bool fits = cli_reason_capacity(source.len, strlen(path), UP_REASON_CAP, SIZE_MAX, cap);
  char *reason = fits ? malloc(*cap) : NULL;
  if (!reason) {
    *cap = UP_REASON_CAP;
    reason = fallback;
  }
  reason[0] = '\0';
  return reason;
}
#include "femu_cli_reload.inc"

static void up_owned_free(up_owned_t *o) {
  femu_arena_destroy(&o->text_arena);
  if (o->has_config) femu_config_destroy(&o->config);
  if (o->firebase_json) free(o->firebase_json->databases);
  free(o->firebase_json);
  free(o->databases);
  free(o->codebases);
  for (size_t i = 0; i < FEMU_STORAGE_RULE_TARGETS; ++i) free(o->storage_paths[i]);
  for (size_t i = 0; i < FEMU_RTDB_RULE_BINDINGS; ++i) free(o->rtdb_paths[i]);
  femu_arena_destroy(&o->hosting.arena);
  free(o->firestore_rules);
  free(o->storage_rules);
  size_t releases;
  (void)cli_rule_span(o->storage_targets != NULL, o->storage_count, FEMU_STORAGE_RULE_TARGETS, &releases);
  for (size_t i = 0U; i < releases; i++) femu_cel_destroy(o->storage_targets->rules[i]);
  free(o->storage_targets);
  (void)cli_rule_span(true, o->rtdb.count, FEMU_RTDB_RULE_BINDINGS, &releases);
  for (size_t i = 0U; i < releases; i++) free(o->rtdb_rules_text[i]);
  free(o->hosting_roots_data);
  free(o->appcheck_config);
  free(o->pubsub_numbers);
  free(o);
}

static bool trusted_config_owner(uid_t owner) {
  uint32_t scope = cli_owner_scope(owner, geteuid());
  if (scope != CLI_OWNER_SUDO) return scope == CLI_OWNER_DIRECT;
  const char *sudo_uid = getenv("SUDO_UID");
  if (!sudo_uid || !cli_decimal_uid(sudo_uid, strlen(sudo_uid))) return false;
  return strtoull(sudo_uid, NULL, 10) == owner;
}

/* Whether discovery may use the open file `st` that `path` led to. The link itself needs a trusted owner too: the paths in
 * a configuration resolve beside the link, so a foreign link to a trusted file would run the code of the link's owner.
 * A group may write, because `umask 002` gives every file of a user-private group that mode. */
bool femu_trusted_config_file(const char *path, const struct stat *st) {
  struct stat link;
  bool owned = trusted_config_owner(st->st_uid) && !lstat(path, &link) && trusted_config_owner(link.st_uid);
  return !cli_discovery_problem(false, owned, st->st_mode & S_IWOTH);
}

/* Whether the warning that firebase.json of the working directory is untrusted was printed. */
static bool local_firebase_refused;
/* Whether the `firebaseJson` of a discovered configuration was refused. No other firebase.json replaces it. */
static bool linked_firebase_refused;

/* Whether to read the file that the `firebaseJson` of a discovered configuration names. It passes the checks of a
 * discovered file, and its directory those of a parent directory, because its Functions source is code beside it that
 * this process starts. The reader reports a file that cannot be opened. Prints the warning of a refusal. */
bool femu_linked_firebase_trusted(const char *path) {
  char base[FEMU_FIREBASE_JSON_MAX_PATH];
  struct stat here, dir, st;
  bool trusted = femu_firebase_json_join(path, ".", base, sizeof(base)) && !stat(".", &here);
  if (trusted && !stat(base, &dir)) {
    bool working = dir.st_dev == here.st_dev && dir.st_ino == here.st_ino;
    trusted = !cli_discovery_problem(working, trusted_config_owner(dir.st_uid), dir.st_mode & S_IWOTH);
  }
  FILE *fp = trusted ? femu_open_regular(path, &st) : NULL;
  if (fp) {
    trusted = femu_trusted_config_file(path, &st);
    fclose(fp);
  }
  if (!trusted) {
    linked_firebase_refused = true;
    femu_diagnostic_line("warning: config discovery skipped %s because its owner or permissions, or those of its directory, are untrusted; "
                         "pass --firebase-json to use it", path);
  }
  return trusted;
}

/* Keep the nearest candidate open. An untrusted file or parent ends the walk. */
FILE *femu_discover_firebase(char *path, char *base, size_t cap) {
  struct stat st;
  if (cap < sizeof("firebase.json") || stat(".", &st) || (st.st_mode & S_IWOTH)) return NULL;
  strcpy(path, "firebase.json");
  strcpy(base, ".");
  for (;;) {
    FILE *fp = femu_open_regular(path, &st);
    if (fp) {
      if (femu_trusted_config_file(path, &st)) return fp;
      if (!strcmp(path, "firebase.json")) local_firebase_refused = true;
      femu_diagnostic_line("warning: config discovery skipped %s because its owner or permissions are untrusted; pass --firebase-json %s to use it", path, path);
      fclose(fp);
      return NULL;
    }
    if (*base == '.' && !getcwd(base, cap)) return NULL;
    size_t len = strlen(base);
    size_t slash = cli_parent_slash(base, len);
    if (slash == len) return NULL;
    base[slash ? slash : 1U] = 0;
    if (stat(base, &st) || !S_ISDIR(st.st_mode) ||
        cli_discovery_problem(false, trusted_config_owner(st.st_uid), st.st_mode & S_IWOTH)) return NULL;
    if ((size_t)snprintf(path, cap, "%s%sfirebase.json", base, slash ? "/" : "") >= cap) return NULL;
  }
}

/* Read the Functions declarations of firebase.json in the working directory, for a run without a named one. It passes the
 * same trust checks as discovery, because its Functions source is code that this process starts. An absent or refused
 * file leaves `out` as it is and is no error. */
bool femu_load_local_firebase(femu_firebase_json_t *out, char *error, size_t cap) {
  struct stat dir, st;
  if (linked_firebase_refused || stat(".", &dir)) return true;
  FILE *fp = femu_open_regular("firebase.json", &st);
  if (!fp) return true;
  if (cli_discovery_problem(true, true, dir.st_mode & S_IWOTH)) {
    fclose(fp);
    fprintf(stderr, "warning: config discovery skipped firebase.json because any user can write to its directory; "
                    "pass --firebase-json firebase.json to use it\n");
    return true;
  }
  if (!femu_trusted_config_file("firebase.json", &st)) {
    fclose(fp);
    if (!local_firebase_refused) femu_diagnostic_line("warning: config discovery skipped %s because its owner or permissions are untrusted; pass --firebase-json %s to use it", "firebase.json", "firebase.json");
    return true;
  }
  uint8_t *data = malloc(FEMU_FIREBASE_JSON_MAX_BYTES + 1U);
  bool ok = false;
  if (!data) snprintf(error, cap, "firebase.json: out of memory");
  else {
    size_t n = femu_read_regular(data, FEMU_FIREBASE_JSON_MAX_BYTES + 1U, fp);
    if (ferror(fp)) snprintf(error, cap, "firebase.json: cannot read: I/O error");
    else ok = femu_firebase_json_parse_selected(false, &(femu_hosting_config_t){.given = true}, femu_slice_from_bytes(data, n),
                                                "firebase.json", ".", out, NULL, NULL, error, cap);
  }
  free(data);
  fclose(fp);
  return ok;
}

/* Whether `--config` names a firebase.json. A file that cannot be read keeps the error of its own option. */
bool femu_config_is_firebase(const char *path) {
  const char *slash = strrchr(path, '/');
  bool named = !strcmp(slash ? slash + 1 : path, "firebase.json"), versioned = false, section = false;
  struct stat st;
  FILE *fp = femu_open_regular(path, &st);
  if (!fp) return false;
  uint8_t *data = malloc(FEMU_FIREBASE_JSON_MAX_BYTES);
  femu_arena_t arena;
  bool ready = data && femu_arena_init(&arena, 65536U);
  if (ready) {
    size_t n = femu_read_regular(data, FEMU_FIREBASE_JSON_MAX_BYTES, fp);
    femu_json_val_t root;
    /* firebase.json may hold comments, which this blanks. */
    if (n) (void)femu_fbj_mask(data, n);
    if (!ferror(fp) && femu_json_parse(femu_slice_from_bytes(data, n), &arena, &root) == FEMU_JSON_OK && root.kind == FEMU_JSON_OBJECT) {
      static const char *const sections[] = {"emulators", "firestore", "functions", "hosting", "storage",
                                             "database", "auth", "dataconnect", "extensions", "remoteconfig"};
      versioned = femu_json_object_get(&root, femu_slice_from_cstr("schemaVersion")) != NULL;
      for (size_t i = 0; i < sizeof sections / sizeof *sections; i++)
        section = section || femu_json_object_get(&root, femu_slice_from_cstr(sections[i])) != NULL;
      /* A fireemu configuration without its `schemaVersion` must keep the error that asks for it. */
      char foreign[256];
      section = section && femu_firebase_json_check_keys(&root, "", foreign, sizeof foreign);
    }
    femu_arena_destroy(&arena);
  }
  free(data);
  fclose(fp);
  return cli_config_is_firebase(named, versioned, section);
}

/* Judge and read the same open file, even when the candidate is a symlink. */
static bool discover_up_config(const char **path, up_owned_t *o) {
  struct stat dir, toml_stat, json_stat;
  if (stat(".", &dir)) return true;
  if (dir.st_mode & S_IWOTH) {
    struct stat probe;
    if (!lstat("fireemu.toml", &probe) || !lstat("fireemu.json", &probe)) {
      fprintf(stderr, "warning: config discovery skipped a directory writable by any user\n");
    }
    return true;
  }
  FILE *toml = femu_open_regular("fireemu.toml", &toml_stat);
  FILE *json = femu_open_regular("fireemu.json", &json_stat);
  uint32_t local = cli_local_config(toml != NULL, json != NULL);
  bool firebase = local == CLI_LOCAL_NONE;
  char base[FEMU_FIREBASE_JSON_MAX_PATH];
  if (firebase) json = femu_discover_firebase(o->firebase_json_path, base, sizeof(base));
  if (firebase && !json) return true;
  if (local == CLI_LOCAL_CONFLICT) {
    fclose(toml);
    fclose(json);
    fprintf(stderr, "error: both fireemu.toml and fireemu.json exist; remove one or select a file with --config\n");
    return false;
  }
  FILE *fp = toml ? toml : json;
  const struct stat *st = toml ? &toml_stat : &json_stat;
  const char *name = firebase ? o->firebase_json_path : toml ? "fireemu.toml" : "fireemu.json";
  if (!firebase && !femu_trusted_config_file(name, st)) {
    femu_diagnostic_line("warning: config discovery skipped %s because its owner or permissions are untrusted", name);
    fclose(fp);
    return true;
  }
  size_t cap = (firebase ? FEMU_FIREBASE_JSON_MAX_BYTES : FEMU_CONFIG_MAX_BYTES) + 1;
  uint8_t *data = malloc(cap);
  char err[1400] = "out of memory";
  bool ok = false;
  if (data) {
    size_t n = femu_read_regular(data, cap, fp);
    if (ferror(fp)) snprintf(err, sizeof err, "cannot read: I/O error");
    else if (firebase) {
      ok = femu_firebase_json_parse_selected(false, &o->hosting, femu_slice_from_bytes(data, n), name, base, o->firebase_json,
                                    print_config_note, (void *)(uintptr_t)name, err, sizeof err);
      o->discovered_json = ok;
    } else ok = femu_config_parse(femu_slice_from_bytes(data, n), toml != NULL, toml ? "" : name, &o->config,
                                print_config_note, (void *)(uintptr_t)name, err, sizeof err);
  }
  free(data);
  fclose(fp);
  if (!ok && o->hosting.invalid) fprintf(stderr, "error: %s%s\n", err, femu_discovered_hint);
  else if (!ok) femu_config_discovery_error(name, toml != NULL, err);
  else if (!firebase) *path = name;
  return ok;
}

/* Apply the loaded configuration before command-line overrides. */
static bool apply_up_config(femu_server_config_t *cfg, up_owned_t *o) {
  char err[512] = {0};
  o->has_config = true;
  const femu_config_t *c = &o->config;
  cfg->http_port = femu_config_overlay_port(cfg->http_port, c->has_http_port, c->http_port);
  cfg->firestore_port = femu_config_overlay_port(cfg->firestore_port, c->has_firestore_port, c->firestore_port);
  cfg->hosting_port = femu_config_overlay_port(cfg->hosting_port, c->has_hosting_port, c->hosting_port);
  if (c->has_hosting_port) cfg->hosting_port_explicit = true;
  cfg->functions_port = femu_config_overlay_port(cfg->functions_port, c->has_functions_port, c->functions_port);
  if (c->has_storage_port) {
    cfg->storage_port_enabled = true;
    cfg->storage_port = c->storage_port;
  }
  cfg->has_clock_start = c->has_clock_start;
  uint32_t clock = cli_initial_clock(c->has_clock_start, c->clock_frozen);
  if (clock != CLI_CLOCK_UNSET) {
    if (clock == CLI_CLOCK_FREEZE_NOW) {
      struct timespec ts = {0};
      (void)clock_gettime(CLOCK_REALTIME, &ts);
      cfg->clock_start = femu_i128_from_sec_nanos((int64_t)ts.tv_sec, (uint32_t)ts.tv_nsec);
    } else cfg->clock_start = c->clock_start;
    cfg->pinned_clock = clock >= CLI_CLOCK_FREEZE_NOW;
  }
  cfg->has_firestore_create_time = c->has_firestore_create_time;
  cfg->firestore_create_time = c->firestore_create_time;
  cfg->rules_disabled = c->rules_disabled;
  cfg->has_functions_seed = c->has_functions_seed;
  cfg->functions_seed = c->functions_seed;
  cfg->functions_tasks_virtual = c->functions_tasks_virtual;
  cfg->scheduler = c->scheduler;
  cfg->functions_event_mode = c->functions_event_mode;
  cfg->functions_max_running = c->functions_max_running;
  cfg->functions_timers_virtual = c->functions_timers_virtual;
  cfg->functions_date_virtual = c->functions_date_virtual;
  cfg->functions_task_deadline_seconds = c->functions_task_deadline_seconds;
  cfg->events_max_attempts = c->events_max_attempts;
  cfg->functions_task_name_hold_ms = c->functions_task_name_hold_ms;
  cfg->functions_task_name_hold_configured = c->functions_task_name_hold_configured;
  cfg->task_clock_only_caller_times = c->task_clock_only_caller_times;
  cfg->functions_runner = c->functions_runner;
  cfg->functions_manifest = c->has_functions_manifest ? c->functions_manifest : NULL;
  if (c->functions_source[0] != '\0') cfg->functions_dir = c->functions_source;
  if (c->appcheck_json != NULL) cfg->appcheck_config_json = c->appcheck_json;
  if (c->storage_settings != NULL) {
    /* The signing key files are read now, so an unusable one stops the start (the message names the file only). */
    if (!femu_storage_settings_load_keys(c->storage_settings, err, sizeof(err))) {
      femu_diagnostic_line("error: %s", err);
      return false;
    }
    cfg->storage_settings = c->storage_settings;
  }
  cfg->profile = &c->profile;
  return true;
}

/* Reads the `firebase.json` at `path` and applies it over the configuration (reference `main.rs`
 * `load_project_config` 2702-2780, `config.rs` `apply_firestore` 4172): the `(default)` database's rules file
 * replaces `rules.source`, the first selected codebase's source replaces `functions.source`, and under the strict profile
 * every database it declares must have an id production could create (`daemon.rs` 2532). The databases are
 * declared once the services exist (`up_declare_firebase_json`). Flags given on the command line win afterwards.
 * `false` after printing the error. */
static bool apply_up_firebase_json(const char *path, femu_server_config_t *cfg, up_owned_t *o) {
  char err[1400] = {0};
  if (strlen(path) >= sizeof(o->firebase_json_path)) {
    femu_diagnostic_line("error: %s: the path is too long", path);
    return false;
  }
  if (!o->discovered_json) memcpy(o->firebase_json_path, path, strlen(path) + 1U);
  if (!o->discovered_json && !femu_firebase_json_load_selected(o->firebase_json_path, o->config.allow_non_loopback_hosts, &o->hosting, o->firebase_json, print_config_note,
                               (void *)(uintptr_t)o->firebase_json_path, err, sizeof(err))) {
    if (o->hosting.invalid) fprintf(stderr, "error: %s\n", err);
    else femu_diagnostic_line("error: %s", err);
    return false;
  }
  o->has_firebase_json = true;
  if (*o->firebase_json->hosting_reason) femu_hosting_print_note(o->firebase_json_path, o->firebase_json->hosting_reason);
  const femu_firebase_json_t *fb = o->firebase_json;
  cfg->hosts = fb->hosts;
  cfg->http_port = femu_config_overlay_port(cfg->http_port, fb->has_http_port, fb->http_port);
  cfg->firestore_port = femu_config_overlay_port(cfg->firestore_port, fb->has_firestore_port, fb->firestore_port);
  if (fb->has_hosting_port) cfg->hosting_port_explicit = true;
  cfg->hosting_port = femu_config_overlay_port(cfg->hosting_port, fb->has_hosting_port, fb->hosting_port);
  cfg->functions_port = femu_config_overlay_port(cfg->functions_port, fb->has_functions_port, fb->functions_port);
  femu_profile_kind_t kind = cfg->profile != NULL ? cfg->profile->kind : FEMU_PROFILE_EMULATOR;
  if (!femu_firebase_json_check_profile(o->firebase_json, kind, err, sizeof(err))) {
    femu_diagnostic_line("error: %s", err);
    return false;
  }
  memcpy(o->fallback.runtime, fb->functions_runtime, sizeof(o->fallback.runtime));
  memcpy(o->fallback.ignore, fb->functions_ignore, sizeof(o->fallback.ignore));
  memcpy(o->fallback.source, fb->functions_source, sizeof(o->fallback.source));
  cfg->functions_ignore = o->fallback.ignore;
  cfg->functions_runtime = o->fallback.runtime;
  if (o->fallback.source[0]) cfg->functions_dir = o->fallback.source;
  return true;
}

/* Resolve the project before selecting Storage rules, including when Storage is not requested. */
static int apply_up_project(femu_server_config_t *cfg, up_owned_t *o, const char *requested_project, bool discovered, bool start_database,
                             const char *config_path) {
  const femu_firebase_json_t *fb = o->firebase_json;
  if (config_path && !o->has_firebase_json) {
    char sibling[PATH_MAX];
    struct stat info;
    bool exists = femu_firebase_json_join(config_path, "firebase.json", sibling, sizeof sibling) &&
                  !stat(sibling, &info) && S_ISREG(info.st_mode);
    if (cli_skipped_firebase(!o->config_discovered, o->has_firebase_json, exists)) {
      femu_diagnostic_line("%s", FEMU_SKIPPED_FIREBASE_NOTE);
    }
  }
  /* Validate both sources in their original order, after parsing all up options. */
  const femu_firebase_json_database_t *def = femu_firebase_json_database(fb, "(default)");
  const char *paths[] = {o->config.rules_source, def ? def->rules : ""};
  for (size_t i = 0; i < sizeof paths / sizeof paths[0]; ++i) {
    if (!paths[i][0]) continue;
    size_t n = 0U;
    char *rules = read_compiled_rules(paths[i], &n, false, NULL);
    if (!rules) return 1;
    free(o->firestore_rules);
    o->firestore_rules = rules;
    cfg->firestore_rules = femu_slice_from_bytes((const uint8_t *)rules, n);
  }
  int failure = discovered ? 1 : 2;
  o->storage_count = fb->storage_count;
  uint32_t plan = cli_storage_plan(fb->storage_count, fb->storage_count && fb->storage[0].target[0], cfg->storage_disabled);
  if (plan >= CLI_STORAGE_RESOLVE_ONLY) {
    o->storage_targets = calloc(1U, sizeof(*o->storage_targets));
    if (o->storage_targets == NULL) {
      fprintf(stderr, "error: out of memory\n");
      return failure;
    }
  }
  char err[1400] = {0};
  const char *firebase_path = o->has_firebase_json ? o->firebase_json_path : NULL;
  if (!femu_firebase_json_resolve_startup(firebase_path, fb, discovered, requested_project, o->config.auth_project,
                                         o->project, sizeof(o->project), o->storage_targets,
                                         start_database ? &o->rtdb : NULL, err, sizeof(err))) {
    if (o->hosting.target_error) fprintf(stderr, "error: %s\n", err);
    else femu_diagnostic_line("error: %s", err);
    return o->hosting.target_error ? 1 : failure;
  }
  /* The resolver borrows paths from the parser. Watches outlive the parser. */
  for (size_t i = 0; i < o->rtdb.count; ++i) {
    o->rtdb_paths[i] = strdup(o->rtdb.items[i].path);
    if (!o->rtdb_paths[i]) {
      femu_diagnostic_line("femu_cli up: out of memory");
      return failure;
    }
    o->rtdb.items[i].path = o->rtdb_paths[i];
  }
  for (size_t i = 0; i < fb->storage_count; ++i) {
    o->storage_paths[i] = strdup(fb->storage[i].rules);
    if (!o->storage_paths[i]) {
      femu_diagnostic_line("femu_cli up: out of memory");
      return failure;
    }
  }
  cfg->project_id = o->project;
  /* Resolve the project mapping even if no Storage rules are compiled. */
  if (plan == CLI_STORAGE_SKIP || plan == CLI_STORAGE_RESOLVE_ONLY) return 0;
  if (plan != CLI_STORAGE_COMPILE_TARGETS) {
    const char *path = plan == CLI_STORAGE_CANONICAL ? o->config.storage_rules : fb->storage[0].rules;
    if (path[0] == '\0') return 0;
    size_t n = 0U;
    o->storage_rules = read_compiled_rules(path, &n, false, NULL);
    if (o->storage_rules == NULL) return failure;
    cfg->storage_rules = femu_slice_from_bytes((const uint8_t *)o->storage_rules, n);
    return 0;
  }

  for (size_t i = 0U; i < fb->storage_count; i++) {
    size_t n = 0U;
    char *text = read_compiled_rules(fb->storage[i].rules, &n, cfg->profile->lone_surrogates == FEMU_LONE_SURROGATES_PRODUCTION,
                                     &o->storage_targets->rules[i]);
    if (text == NULL) return failure;
    femu_sha256(femu_slice_from_cstr(text), o->storage_digest[i]);
    free(text);
  }
  cfg->storage_targets = o->storage_targets;
  return 0;
}

#ifndef _WIN32
/* A per-user key authenticates only scoped WebChannel checkpoints. Never persist the JWT secret. */
static void up_resume_key(femu_services_t *svc, bool persistent, bool quiet) {
  if (!persistent || svc->profile.kind != FEMU_PROFILE_STRICT) return;
  const char *home = getenv("HOME");
  int dir = home && home[0] == '/' ? open(home, O_RDONLY | O_DIRECTORY | O_CLOEXEC) : -1;
  int fd = -1;
  if (dir >= 0) {
    fd = openat(dir, ".fireemu-wc-resume-v1", O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600);
    close(dir);
  }
  struct stat st;
  bool ok = false;
  if (fd >= 0 && !flock(fd, LOCK_EX) && !fstat(fd, &st) &&
      cli_resume_private(S_ISREG(st.st_mode), st.st_uid == geteuid(), st.st_nlink, st.st_mode & 077U)) {
    uint8_t key[32];
    if (st.st_size != (off_t)sizeof key) {
      ok = ftruncate(fd, 0) == 0 && lseek(fd, 0, SEEK_SET) == 0 &&
           write(fd, svc->wc_resume_key, sizeof key) == (ssize_t)sizeof key;
    } else if (read(fd, key, sizeof key) == (ssize_t)sizeof key) {
      memcpy(svc->wc_resume_key, key, sizeof key);
      ok = true;
    }
  }
  if (fd >= 0) close(fd);
  if (!ok && !quiet)
    fprintf(stderr, "warning: cannot persist the WebChannel resume key in HOME. Listeners may need to clear cached tokens after restart.\n");
}
#endif

/* Declares the databases `firebase.json` names in the services before anything is served. */
static int up_load_index_file(femu_server_t *srv, size_t slot, uint8_t digest[32], const char *database, const char *path) {
  char fallback[UP_REASON_CAP];
  char *text = read_regular_config(path, NULL, FEMU_CONFIG_MAX_BYTES);
  if (text == NULL) {
    if (slot < FEMU_FIREBASE_JSON_MAX_DATABASES &&
        cli_index_input(false, false, 0, FEMU_CONFIG_MAX_BYTES, errno == ENOENT) == CLI_INDEX_NEW) return -1;
    femu_diagnostic_line("error: %s: cannot read the index file", path);
    return 2;
  }
  femu_slice_t source = femu_slice_from_cstr(text);
  size_t cap;
  char *err = up_index_reason(source, path, fallback, &cap);
  int status = up_configure_indexes(&srv->services, database, source, path, err, cap);
  if (status) {
    fputs("error: ", stderr);
    size_t prefix = strlen(path);
    if (strncmp(err, path, prefix) || err[prefix] != ':') {
      femu_diagnostic_text(stderr, path);
      fputs(": ", stderr);
    }
    femu_diagnostic_text(stderr, err);
    fputc('\n', stderr);
  } else femu_sha256(source, digest);
  free(text);
  if (err != fallback) free(err);
  return status;
}

static bool up_validate_database_rules(up_owned_t *o) {
  size_t count;
  if (!cli_rule_span(true, o->rtdb.count, FEMU_RTDB_RULE_BINDINGS, &count)) return false;
  if (!count) return true;
  femu_rtdb_rest_options_t ropts;
  femu_rtdb_rest_options_init(&ropts);
  femu_rtdb_db_t *tmp = femu_rtdb_db_create(&ropts, 1ULL);
  if (!tmp) return false;
  bool all_ok = true;
  for (size_t i = 0U; i < count; i++) {
    const char *path = o->rtdb.items[i].path;
    const char *instance = o->rtdb.items[i].instance;
    char *text = read_regular_config(path, NULL, FEMU_CONFIG_MAX_BYTES);
    char *detail = NULL;
    size_t len = 0U;
    bool ok = text && femu_rtdb_db_load_rules(tmp, 0, femu_slice_from_cstr(instance), femu_slice_from_cstr(text), &detail, &len);
    if (!ok) {
      fputs("error: Failed to load initial Realtime Database rules:\n", stderr);
      size_t trimmed = detail != NULL ? cli_trim_trailing_newlines((const uint8_t *)detail, len) : 0U;
      size_t precision;
      uint32_t reason = cli_rule_diagnostic(detail != NULL, text != NULL, trimmed, INT_MAX, &precision);
      const char *message = reason == CLI_RULE_DETAIL ? detail :
                            reason == CLI_RULE_LOAD_FAILURE ? "cannot load rules" : "cannot read rules file";
      if (reason == CLI_RULE_DETAIL) {
        femu_diagnostic_line("%s:%.*s", path, (int)precision, detail);
      } else {
        femu_diagnostic_line("%s:%s", path, message);
      }
      free(text);
      all_ok = false;
    } else {
      o->rtdb_rules_text[i] = text;
    }
    free(detail);
    if (!all_ok) break;
  }
  femu_rtdb_db_destroy(tmp);
  return all_ok;
}

static bool up_load_database_rules(femu_server_t *srv, const up_owned_t *o) {
  size_t count;
  if (!cli_rule_span(true, o->rtdb.count, FEMU_RTDB_RULE_BINDINGS, &count)) return false;
  for (size_t i = 0U; i < count; i++) {
    const char *path = o->rtdb.items[i].path;
    const char *instance = o->rtdb.items[i].instance;
    void *database = srv->product_ctx[FEMU_PRODUCT_DATABASE];
    const char *text = o->rtdb_rules_text[i];
    char *detail = NULL;
    size_t len = 0U;
    bool ok = database && text &&
              femu_rtdb_server_load_startup_rules(database, femu_slice_from_cstr(instance), femu_slice_from_cstr(text), &detail, &len);
    if (!ok) {
      fputs("error: Failed to load initial Realtime Database rules:\n", stderr);
      size_t trimmed = detail != NULL ? cli_trim_trailing_newlines((const uint8_t *)detail, len) : 0U;
      size_t precision;
      uint32_t reason = cli_rule_diagnostic(detail != NULL, text != NULL, trimmed, INT_MAX, &precision);
      const char *message = reason == CLI_RULE_DETAIL ? detail :
                            reason == CLI_RULE_LOAD_FAILURE ? "cannot load rules" : "cannot read rules file";
      if (reason == CLI_RULE_DETAIL) {
        femu_diagnostic_line("%s:%.*s", path, (int)precision, detail);
      } else {
        femu_diagnostic_line("%s:%s", path, message);
      }
    }
    free(detail);
    if (!ok) return false;
  }
  return true;
}

static int up_seed_remote_config(femu_server_t *srv, const femu_firebase_json_t *config) {
  const char *path = config->remote_template, *base = config->remote_base;
  /* fbj_remote_template already rejected absolute paths and parent components. */
  const char *relative = path + strlen(base);
  if (*relative == '/') ++relative;
  char components[FEMU_FIREBASE_JSON_MAX_PATH], err[512] = {0};
  if (!femu_fbj_relative_template((const uint8_t *)relative, strlen(relative))) {
    femu_diagnostic_line("error: remoteconfig.template %s: invalid relative path", path);
    return 2;
  }
  strcpy(components, relative);
  int fd = open(*base ? base : ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  char *part = components;
  while (fd >= 0) {
    char *slash = strchr(part, '/');
    if (slash) *slash = 0;
    if (*part || !slash) {
      int child = openat(fd, part, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | (slash ? O_DIRECTORY : O_NONBLOCK));
      int saved = errno;
      close(fd);
      fd = child;
      errno = saved;
    }
    if (!slash) break;
    part = slash + 1;
  }
  struct stat info;
  FILE *fp = NULL;
  if (fd >= 0 && !fstat(fd, &info)) {
    if (S_ISREG(info.st_mode)) fp = fdopen(fd, "r");
    else errno = EINVAL;
  }
  if (!fp) {
    int saved = errno;
    if (fd >= 0) close(fd);
    femu_diagnostic_line("error: remoteconfig.template %s: %s", path,
                         saved == ELOOP ? "symlink not allowed" : strerror(saved));
    return 2;
  }
  char *raw = read_config_stream(fp, &info, 4U * 1024U * 1024U);
  bool loaded = raw && femu_rc_seed(srv, femu_slice_from_cstr(raw), err, sizeof err);
  if (!loaded) femu_diagnostic_line("error: remoteconfig.template %s: %s", path, raw ? err : strerror(errno));
  free(raw);
  return loaded ? 0 : 2;
}

static int up_declare_firebase_json(femu_server_t *srv, up_owned_t *o, const char **output, bool explicit_path) {
  if (o->has_firebase_json && o->firebase_json->remote_template[0] && up_seed_remote_config(srv, o->firebase_json)) return 2;
  if (srv->bound_firestore_port == 0U) return 0;
  /* The configuration's `firestore.indexFile` is the default database's index file unless `firebase.json`'s default
   * entry names one (reference `config.rs` 4241, `daemon.rs` 2553). */
  const femu_firebase_json_database_t *def =
      o->has_firebase_json ? femu_firebase_json_database(o->firebase_json, "(default)") : NULL;
  bool has_default_file = def != NULL && def->indexes[0] != '\0';
  bool configured = o->has_config && o->config.firestore_index_file[0] != '\0';
  if (femu_ui_use_config_index(configured, has_default_file)) {
    int status = up_load_index_file(srv, FEMU_FIREBASE_JSON_MAX_DATABASES, o->config_index_digest, "(default)", o->config.firestore_index_file);
    if (status) return status;
    srv->firestore_index_file = o->config.firestore_index_file;
  } else if (has_default_file) {
    srv->firestore_index_file = def->indexes;
  }
  if (*output && !explicit_path && srv->firestore_index_file) *output = srv->firestore_index_file;
  if (!o->has_firebase_json) return 0;
  char err[512] = {0};
  if (!femu_firebase_json_declare(o->firebase_json, &srv->services, err, sizeof(err))) {
    femu_diagnostic_line("error: %s", err);
    return 2;
  }
  /* Each named database's own rules (reference `daemon.rs` 2441-2459): the file its entry names, or none, in which case
   * the database has no ruleset (strict refuses its client requests; it never takes the (default) database's). A file
   * that cannot be read or does not compile stops the start. */
  for (size_t i = 0U; i < o->firebase_json->database_count; i++) {
    const femu_firebase_json_database_t *db = &o->firebase_json->databases[i];
    uint32_t rules = cli_database_rules(!strcmp(db->database, "(default)"), db->rules[0] != '\0');
    if (rules == CLI_DB_DEFAULT) continue;
    size_t n = 0U;
    char *text = NULL;
    if (rules == CLI_DB_COMPILE) {
      text = read_compiled_rules(db->rules, &n, false, NULL);
      if (text == NULL) return 2;
      femu_sha256(femu_slice_from_cstr(text), o->database_digest[i]);
    }
    uint32_t line = 0U, col = 0U;
    femu_cel_err_t cerr = femu_services_declare_database_rules(
        &srv->services, femu_slice_from_cstr(db->database), femu_slice_from_bytes((const uint8_t *)text, n), &line, &col);
    free(text);
    if (cerr != FEMU_CEL_OK) {
      femu_diagnostic_line("error: %s: the rules of database %s cannot be loaded (line %u, column %u)",
              rules == CLI_DB_COMPILE ? db->rules : "firebase.json", db->database, (unsigned)line, (unsigned)col);
      return 2;
    }
  }
  /* Each database's `firestore.indexes.json` (reference `daemon.rs` 2553 and 2627, `control.rs` `load_index_file`): its
   * composite indexes are the database's from the start; only a missing file can be treated as empty. */
  for (size_t i = 0U; i < o->firebase_json->database_count; i++) {
    const femu_firebase_json_database_t *db = &o->firebase_json->databases[i];
    if (db->indexes[0] == '\0') continue;
    int status = up_load_index_file(srv, i, o->index_digest[i], db->database, db->indexes);
    if (status == -1) {
      if (srv->services.profile.kind == FEMU_PROFILE_STRICT && !*output) {
        femu_diagnostic_line("error: %s: cannot read the index file; create {\"indexes\":[],\"fieldOverrides\":[]} or pass --write-missing-indexes", db->indexes);
        return 2;
      }
      femu_diagnostic_line("warning: %s: index file missing; starting with empty indexes", db->indexes);
      continue;
    }
    if (status) return status;
  }
  return 0;
}

#include "femu_cli_auth_artifact.inc"

/* Inspect the destination through the same trusted parent walk as Hub publication. */
int femu_cli_open_export_directory(const char *path) {
  char name[NAME_MAX + 1U], missing[PATH_MAX];
  bool shared;
  int parent = artifact_open_parent(path, name, missing, &shared);
  uint32_t plan = cli_export_plan(parent >= 0, parent < 0 && errno == ENOENT, parent >= 0 && *missing, parent >= 0 && shared);
  if (parent < 0) {
    if (plan == CLI_EXPORT_PARENT_LOOP) errno = ELOOP;
    return -1;
  }
  int fd = -1;
  if (plan == CLI_EXPORT_MISSING) errno = ENOENT;
  else {
    fd = openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd >= 0 && plan == CLI_EXPORT_INSPECT) {
      struct stat st;
      if (fstat(fd, &st) != 0 || !artifact_trusted(&st, false)) {
        close(fd);
        fd = -1;
        errno = EACCES;
      }
    }
  }
  int saved = errno;
  close(parent);
  errno = saved;
  return fd;
}

#include "femu_cli_hub_export.inc"
#include "femu_cli_suite_import.inc"

#include "femu_cli_banner.inc"

static void warn_exposed_listener(const char *name, const char *host, uint16_t port) {
  if (!port || !*host) return;
  struct in_addr ip4;
  struct in6_addr ip6;
  bool v4 = inet_pton(AF_INET, host, &ip4) == 1;
  if (!v4 && inet_pton(AF_INET6, host, &ip6) != 1) return;
  uint8_t first = v4 ? (uint8_t)(ntohl(ip4.s_addr) >> 24) : ip6.s6_addr[12];
  if (femu_peer_loopback(v4, !v4 && IN6_IS_ADDR_V4MAPPED(&ip6), !v4 && IN6_IS_ADDR_LOOPBACK(&ip6), first)) return;
  femu_diagnostic_line("warning: %s listens on %s%s%s:%u, reachable from other hosts without a credential (network.allowNonLoopbackHosts); the control API answers loopback peers only",
          name, v4 ? "" : "[", host, v4 ? "" : "]", (unsigned)port);
}

/* Preserve unknown properties while replacing a member in the parser's sorted object representation. */
static bool index_set(femu_arena_t *arena, femu_json_val_t *obj, const char *key, femu_json_val_t *value) {
  size_t count = obj->u.object_val.count;
  size_t capacity;
  if (!cli_catalog_total(count, 1U, SIZE_MAX / sizeof(femu_json_member_t), &capacity)) return false;
  femu_json_member_t *members = femu_arena_alloc(arena, capacity * sizeof(*members));
  if (!members) return false;
  femu_slice_t name = femu_slice_from_cstr(key);
  size_t n = 0;
  bool inserted = false;
  for (size_t i = 0; i < count; i++) {
    femu_json_member_t old = obj->u.object_val.members[i];
    uint32_t action = cli_index_member(inserted, femu_slice_cmp(old.key, name));
    if (action >= CLI_MEMBER_REPLACE) {
      members[n++] = (femu_json_member_t){name, value};
      inserted = true;
    }
    if (action == CLI_MEMBER_KEEP || action == CLI_MEMBER_INSERT_BEFORE) members[n++] = old;
  }
  if (!inserted) members[n++] = (femu_json_member_t){name, value};
  obj->u.object_val.members = members;
  obj->u.object_val.count = n;
  return true;
}

typedef struct {
  femu_json_val_t *array, *items;
  femu_slice_t *keys;
  size_t capacity;
} index_list_t;

static bool index_list(femu_arena_t *arena, femu_json_val_t *obj, const char *key, size_t extra, index_list_t *list) {
  const femu_json_val_t *old = femu_json_object_get(obj, femu_slice_from_cstr(key));
  if (old && old->kind != FEMU_JSON_ARRAY) return false;
  size_t n = old ? old->u.array_val.count : 0;
  size_t width = sizeof(*list->items) > sizeof(*list->keys) ? sizeof(*list->items) : sizeof(*list->keys);
  if (!cli_catalog_total(n, extra, SIZE_MAX / width, &list->capacity)) return false;
  list->array = femu_arena_alloc(arena, sizeof(*list->array));
  list->items = femu_arena_alloc(arena, list->capacity * sizeof(*list->items));
  list->keys = femu_arena_alloc(arena, list->capacity * sizeof(*list->keys));
  if (!list->array || !list->items || !list->keys) return false;
  *list->array = (femu_json_val_t){.kind = FEMU_JSON_ARRAY, .u.array_val = {list->items, n}};
  for (size_t i = 0; i < n; i++) {
    list->items[i] = old->u.array_val.items[i];
    if (femu_json_write(&list->items[i], arena, &list->keys[i]) != FEMU_JSON_OK) return false;
  }
  return index_set(arena, obj, key, list->array);
}

static bool index_append(femu_arena_t *arena, index_list_t *list, const femu_json_val_t *item, size_t *added) {
  femu_slice_t key;
  if (femu_json_write(item, arena, &key) != FEMU_JSON_OK) return false;
  size_t n = list->array->u.array_val.count;
  for (size_t i = 0; i < n; ++i) if (femu_slice_eq(list->keys[i], key)) return true;
  size_t next, total;
  if (!cli_index_advance(n, list->capacity, *added, SIZE_MAX, &next, &total)) return false;
  list->keys[n] = key;
  list->items[n] = *item;
  list->array->u.array_val.count = next;
  *added = total;
  return true;
}

static bool index_same_string(const femu_json_val_t *a, const femu_json_val_t *b, const char *key) {
  a = femu_json_object_get(a, femu_slice_from_cstr(key));
  b = femu_json_object_get(b, femu_slice_from_cstr(key));
  return a && b && a->kind == FEMU_JSON_STRING && b->kind == FEMU_JSON_STRING && femu_slice_eq(a->u.str_val, b->u.str_val);
}

static bool merge_indexes(femu_arena_t *arena, femu_slice_t input, const femu_missing_report_t *reports,
                          size_t count, femu_slice_t *output, size_t *added) {
  femu_json_val_t root;
  index_list_t composite, overrides;
  if (femu_json_parse(input, arena, &root) != FEMU_JSON_OK || root.kind != FEMU_JSON_OBJECT ||
      !index_list(arena, &root, "indexes", count, &composite) ||
      !index_list(arena, &root, "fieldOverrides", count, &overrides)) return false;
  for (const femu_missing_report_t *r = reports; r; r = r->next) {
    uint32_t report = cli_index_report(r->dropped, r->dropped ? 0U : r->override_offset);
    if (report == CLI_REPORT_DROPPED) continue;
    femu_json_val_t entry;
    if (femu_json_parse(femu_slice_from_cstr(r->fragment), arena, &entry) != FEMU_JSON_OK) return false;
    if (report == CLI_REPORT_COMPOSITE) {
      if (!index_append(arena, &composite, &entry, added)) return false;
      continue;
    }
    const femu_json_val_t *modes = femu_json_object_get(&entry, femu_slice_from_cstr("indexes"));
    if (!modes || modes->kind != FEMU_JSON_ARRAY) return false;
    size_t i = 0;
    for (; i < overrides.array->u.array_val.count; i++) {
      femu_json_val_t *old = &overrides.items[i];
      if (!index_same_string(old, &entry, "collectionGroup") || !index_same_string(old, &entry, "fieldPath")) continue;
      index_list_t existing;
      if (!index_list(arena, old, "indexes", modes->u.array_val.count, &existing)) return false;
      for (size_t j = 0; j < modes->u.array_val.count; ++j)
        if (!index_append(arena, &existing, &modes->u.array_val.items[j], added)) return false;
      break;
    }
    if (i == overrides.array->u.array_val.count && !index_append(arena, &overrides, &entry, added)) return false;
  }
  /* Lookup and deduplication require sorted keys. Reorder only the final display copies. */
  static const char *const order[] = {"indexes", "fieldOverrides", "collectionGroup", "queryScope", "fields"};
  for (size_t i = 0; i <= composite.array->u.array_val.count; ++i) {
    femu_json_val_t *obj = i ? &composite.items[i - 1] : &root;
    if (obj->kind != FEMU_JSON_OBJECT || !obj->u.object_val.count) continue;
    size_t n = obj->u.object_val.count;
    femu_json_member_t *members = femu_arena_alloc(arena, n * sizeof(*members));
    if (!members) return false;
    memcpy(members, obj->u.object_val.members, n * sizeof(*members));
    size_t at = 0;
    for (size_t k = i ? 2 : 0; k < (i ? 5U : 2U); ++k) {
      for (size_t j = at; j < n; ++j) {
        if (!femu_slice_eq(members[j].key, femu_slice_from_cstr(order[k]))) continue;
        femu_json_member_t first = members[j];
        memmove(members + at + 1, members + at, (j - at) * sizeof(*members));
        members[at++] = first;
        break;
      }
    }
    obj->u.object_val.members = members;
  }
  femu_sbuf_t formatted;
  femu_sbuf_init(&formatted, arena, 4096U);
  femu_json_pretty(&formatted, &root, 0U, true);
  femu_sbuf_puts(&formatted, "\n");
  return femu_sbuf_finish_arena(&formatted, output);
}

static bool publish_indexes(const char *path, const femu_missing_report_t *reports, size_t count, size_t *added) {
  char name[NAME_MAX + 1], missing[PATH_MAX], stage[80];
  bool shared;
  int anchor = artifact_open_parent(path, name, missing, &shared);
  if (anchor < 0) return false;
  int parent = artifact_make_parents(anchor, missing, NULL);
  close(anchor);
  if (parent < 0) return false;
  struct stat st;
  bool exists = !fstatat(parent, name, &st, AT_SYMLINK_NOFOLLOW);
  uint32_t action = cli_index_input(exists, exists && S_ISREG(st.st_mode), exists ? st.st_size : 0,
                                    FEMU_CONFIG_MAX_BYTES, !exists && errno == ENOENT);
  bool ok = action != CLI_INDEX_REJECT;
  femu_slice_t input = {0}, output = {0};
  char *data = NULL;
  if (action == CLI_INDEX_READ) {
    data = artifact_read_at(parent, name, &input);
    ok = data != NULL;
  } else input = femu_slice_from_cstr("{}");
  femu_arena_t arena;
  if (ok && femu_arena_init(&arena, 65536)) {
    ok = merge_indexes(&arena, input, reports, count, &output, added);
    uint32_t plan = cli_index_output(ok, *added, exists);
    if (plan >= CLI_INDEX_CREATE) {
      snprintf(stage, sizeof(stage), ".fireemu-indexes-%ld.tmp", (long)getpid());
      ok = artifact_write_at(parent, stage, output);
      if (ok) {
        bool same_parent = artifact_parent_current(path, name, parent);
        struct stat current;
        bool inspected = same_parent && exists && !fstatat(parent, name, &current, AT_SYMLINK_NOFOLLOW);
        uint32_t commit = cli_index_commit(plan, same_parent, inspected && S_ISREG(current.st_mode),
                                           inspected && current.st_dev == st.st_dev, inspected && current.st_ino == st.st_ino);
        if (commit == CLI_INDEX_CREATE) ok = artifact_atomic_publish(parent, stage, name, false);
        else ok = commit == CLI_INDEX_REPLACE && !renameat(parent, stage, parent, name);
        if (!ok) unlinkat(parent, stage, 0);
      }
    }
    femu_arena_destroy(&arena);
  } else ok = false;
  free(data);
  close(parent);
  return ok;
}

static bool write_missing_indexes(const femu_server_t *srv, const up_owned_t *owned, const char *path, bool explicit_path, bool quiet) {
  const femu_missing_report_t *first = NULL;
  size_t count = 0, added = 0;
  for (const femu_missing_report_t *r = srv->services.missing_reports; r; r = r->next) {
    if (r->dropped) {
      femu_diagnostic_line("warning: %" PRIu64 " missing Firestore index report(s) were dropped because the per-run report limit was exceeded", r->dropped);
      continue;
    }
    if (!first) first = r;
    if (!cli_index_target(explicit_path, !strcmp(r->database, "(default)"), !strcmp(first->project, r->project),
                          !strcmp(first->database, r->database))) {
      femu_diagnostic_line("error: --write-missing-indexes cannot merge missing indexes from database(s) (projects/%s/databases/%s) into %s; pass an explicit per-database file path via --write-missing-indexes=<file>", r->project, r->database, path);
      return false;
    }
    count++;
  }
  if (!count) return true;
  if (!publish_indexes(path, first, count, &added)) {
    femu_diagnostic_line("error: writing missing Firestore indexes to %s failed: cannot merge or replace the index document", path);
    return false;
  }
  if (added && owned->has_firebase_json) {
    struct stat written, referenced;
    bool linked = false;
    if (!stat(path, &written)) {
      for (size_t i = 0; i < owned->database_count; i++) {
        const char *indexes = owned->databases[i].indexes;
        if (*indexes && !stat(indexes, &referenced) && written.st_dev == referenced.st_dev &&
            written.st_ino == referenced.st_ino) {
          linked = true;
          break;
        }
      }
    }
    if (!linked) femu_diagnostic_line("note: reference %s in firebase.json under firestore.indexes to load the written indexes", path);
  }
  if (added && !quiet) printf("wrote %zu missing Firestore index(es) to %s\n", added, path);
  return true;
}

static bool load_text_index_document(up_owned_t *owned) {
  const femu_config_t *config = &owned->config;
  const char *path = config->firestore_text_index_file;
  if (!femu_arena_init(&owned->text_arena, 65536)) return false;
  char detail[256];
  const char *why = femu_config_load_text_indexes(config, &owned->text_arena, &owned->text_indexes, detail, sizeof(detail));
  if (why) femu_diagnostic_line("error: %s: %s", path, why);
  return !why;
}

_Static_assert(ART_AUTH == 1 && ART_FIRESTORE == 2 && ART_STORAGE == 4 && ART_DATABASE == 8,
               "The export section mask must match cli_export_sections.");
_Static_assert(FEMU_APPCHECK_TARGET_AUTH != FEMU_APPCHECK_TARGET_APPCHECK,
               "The exclusive Auth and App Check selections must be distinct.");

bool femu_cli_apply_limits(femu_config_t *cfg) {
  const char *threads = getenv("FIREEMU_WORLD_THREADS");
  if (!cfg->has_world_threads) cfg->world_threads_auto = true;
  if (threads) {
    cfg->world_threads_env = true;
    cfg->world_threads_auto = strcmp(threads, "auto") == 0;
    uint64_t count = 0;
    if (!cfg->world_threads_auto &&
        !femu_svc_decimal_bounded((const uint8_t *)threads, 0U, strlen(threads), 256U, &count)) {
      fprintf(stderr, "error: FIREEMU_WORLD_THREADS must be auto or an integer from 0 to 256\n");
      return false;
    }
    cfg->world_threads = (uint32_t)count;
  }
  const char *cors = getenv("FIREEMU_FN_ALLOW_LOCALHOST_ORIGINS");
  if (cors && *cors) {
    cfg->functions_allow_localhost_origins_override = true;
    size_t len = strlen(cors);
    if (!strcmp(cors, "1") || femu_bytes_ieq_lower((const uint8_t *)cors, len, (const uint8_t *)"true", 4U)) {
      cfg->profile.functions_allow_localhost_origins = true;
    } else if (!strcmp(cors, "0") || femu_bytes_ieq_lower((const uint8_t *)cors, len, (const uint8_t *)"false", 5U)) {
      cfg->profile.functions_allow_localhost_origins = false;
    } else {
      fprintf(stderr, "error: FIREEMU_FN_ALLOW_LOCALHOST_ORIGINS must be true, false, 1 or 0\n");
      return false;
    }
  }
  const char *names = getenv("FIREEMU_FN_PASSTHROUGH_ENV");
  if (names) {
    size_t size = strlen(names);
    if (size >= sizeof cfg->profile.functions_passthrough_env) {
      fprintf(stderr, "FIREEMU_FN_PASSTHROUGH_ENV exceeds 4095 bytes\n");
      return false;
    }
    if (size) {
      for (const char *name = names;;) {
        size_t len = strcspn(name, ",");
        if (!femu_fn_env_validate_user_key(true, name, len, NULL, 0U)) {
          fprintf(stderr, "invalid or reserved FIREEMU_FN_PASSTHROUGH_ENV name\n");
          return false;
        }
        if (!name[len]) break;
        name += len + 1U;
      }
    }
    memcpy(cfg->profile.functions_passthrough_env, names, size + 1U);
    cfg->functions_passthrough_env_override = true;
  }
  const struct {
    const char *name;
    uint64_t *value;
    bool *from_env;
    uint64_t fallback;
    uint64_t maximum;
  } limits[] = {
    {"FIREEMU_MAX_CONNECTIONS", &cfg->max_connections, &cfg->max_connections_env, FEMU_CLI_MAX_CONNS, FEMU_SERVER_MAX_CONNS_LIMIT},
    {"FIREEMU_H2_MAX_CONCURRENT_STREAMS", &cfg->h2_max_concurrent_streams, &cfg->h2_max_concurrent_streams_env, 256U, FEMU_H2_MAX_CONCURRENT_STREAMS_LIMIT},
    {"FIREEMU_FN_MAX_OUTBOX_RECORDS", &cfg->functions_max_outbox_records, &cfg->functions_max_outbox_records_env,
     FEMU_FN_MAX_ACTIVE_RECORDS, FEMU_FN_MAX_CONFIGURED_RECORDS},
    {"FIREEMU_MAX_ACTIVE_TRANSACTIONS", &cfg->max_active_transactions, &cfg->max_active_transactions_env, 4096U, 16384U},
    {"FIREEMU_MAX_WORLDS", &cfg->max_worlds, &cfg->max_worlds_env, FEMU_WORLDS_DEFAULT_MAX, FEMU_WORLDS_HARD_MAX},
  };
  for (size_t i = 0; i < sizeof(limits) / sizeof(limits[0]); i++) {
    const char *text = getenv(limits[i].name);
    if (text != NULL && *text != '\0') {
      uint64_t value;
      if (!femu_svc_decimal_bounded((const uint8_t *)text, 0U, strlen(text), limits[i].maximum, &value) || value == 0U) {
        fprintf(stderr, "error: %s must be an integer from 1 to %u\n", limits[i].name, (unsigned)limits[i].maximum);
        return false;
      }
      *limits[i].value = value;
      *limits[i].from_env = true;
    } else if (*limits[i].value == 0U) {
      *limits[i].value = limits[i].fallback;
    }
  }
  return true;
}

#ifndef _WIN32
/* Readiness cannot reserve space against a concurrent writer. Only this relay may block on the inherited description.
 * The reactor writes to a private, bounded nonblocking socket. Diagnostics are best effort under backpressure. */
struct diagnostic_sink { int input, output; };

static void *diagnostic_forward(void *context) {
  struct diagnostic_sink *sink = context;
  char bytes[PIPE_BUF];
  for (;;) {
    ssize_t n = read(sink->input, bytes, sizeof(bytes));
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) break;
    size_t sent = 0U;
    while (sent < (size_t)n) {
      struct pollfd target = {sink->output, POLLOUT, 0};
      int ready = poll(&target, 1, 100);
      if (!ready || (ready < 0 && errno == EINTR)) continue;
      if (!femu_forward_ready(ready > 0, (target.revents & POLLOUT) != 0,
                              (target.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0)) goto done;
      ssize_t written = write(sink->output, bytes + sent, (size_t)n - sent);
      if (written < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
      if (written <= 0) goto done;
      sent += (size_t)written;
    }
  }
done:
  close(sink->output);
  close(sink->input);
  return NULL;
}

static bool diagnostic_redirect(int fd, struct diagnostic_sink *sink) {
  struct stat st;
  if (fstat(fd, &st) != 0) return errno == EBADF;
  if (!femu_capture_stream(S_ISFIFO(st.st_mode), S_ISSOCK(st.st_mode))) return true;
  int pair[2];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) return false;
  const int capacity = 262144;
  (void)setsockopt(pair[0], SOL_SOCKET, SO_RCVBUF, &capacity, sizeof(capacity));
  (void)setsockopt(pair[1], SOL_SOCKET, SO_SNDBUF, &capacity, sizeof(capacity));
  sink->input = pair[0];
  sink->output = fcntl(fd, F_DUPFD_CLOEXEC, 3);
  pthread_t thread;
  if (sink->output >= 0 && !fcntl(pair[0], F_SETFD, FD_CLOEXEC) &&
      !fcntl(pair[1], F_SETFL, O_NONBLOCK) && !pthread_create(&thread, NULL, diagnostic_forward, sink)) {
    (void)pthread_detach(thread);
    int result = dup2(pair[1], fd);
    close(pair[1]);
    return result >= 0;
  }
  if (sink->output >= 0) close(sink->output);
  close(pair[0]);
  close(pair[1]);
  return false;
}
#endif

static void triage_reminder(const femu_services_t *svc, bool daemon, bool log_quiet, bool write_indexes, bool functions) {
  const femu_strict_divergences_t *div = &svc->strict_divergences;
  uint64_t missing = femu_triage_total(svc->rejected_missing_indexes, div->world_missing_indexes, 0, 0, 0);
  if (daemon && missing && !write_indexes)
    femu_diagnostic_line(svc->rejected_missing_indexes
                             ? "note: %" PRIu64 " %s rejected for missing indexes; re-run with --write-missing-indexes to record them."
                             : "note: %" PRIu64 " %s rejected for missing indexes in Test Worlds; see the error message links or run against the root server with --write-missing-indexes to record them.",
                         missing, missing == 1 ? "query" : "queries");
  if (daemon && !log_quiet && div->assertion_port_write)
    femu_diagnostic_line("note: Firestore assertion port/token refused %" PRIu64 " write/transaction/Explain request(s); use the regular FIRESTORE_EMULATOR_HOST client (for example, db.doc(ref.path)).", div->assertion_port_write);
  const struct { const char *name; uint64_t count; const char *fix; } categories[] = {
    {"HTTP_OR_FIRESTORE_LIMIT", div->request_limits, NULL},
    {"AUTH_IDP_ASSERTION", div->auth_idp_assertion, (div->noted & FEMU_NOTE_IDP) ? "Supply matching signer JWKs or remove auth.idpSigners before setting auth.idpAssertions = \"fixture\"." : NULL},
    {"AUTH_EXPIRED_TOKEN", div->auth_expired_token, NULL},
    {"FIRESTORE_MISSING_INDEX", write_indexes ? 0U : missing, NULL},
    {"PUBSUB_OWNER_401", div->pubsub_owner_401, "Set pubsub.authentication.localBearerToken = \"owner\" locally."},
    {"AUTH_UNSIGNED_CUSTOM_TOKEN", div->auth_unsigned_custom_token, "Sign the token or set auth.allowUnsignedCustomTokens = true locally."},
    {"AUTH_SMS_REGION", div->auth_sms_region, "Check smsRegionConfig for the destination region."},
    {"STORAGE_RULES_MISSING", div->storage_rules_missing, "Set storage.rules."},
    {"STORAGE_UNDECLARED_BUCKET", div->storage_undeclared_bucket, "Declare the bucket in storage.buckets."},
    {"RTDB_PATCH_ETAG", div->rtdb_patch_etag, "Use PUT with If-Match."}
  };
  size_t count = sizeof categories / sizeof *categories;
  bool other = false;
  for (size_t i = 0; i < count; ++i) other |= categories[i].count != 0U;
  if (femu_triage_should_emit_summary(daemon, log_quiet, other, missing != 0,
                                      write_indexes, svc->profile.kind == FEMU_PROFILE_STRICT)) {
    fputs("note: strict production-parity refusals:", stderr);
    for (size_t i = 0; i < count; ++i)
      if (categories[i].count) fprintf(stderr, " %s=%" PRIu64, categories[i].name, categories[i].count);
    fputc('\n', stderr);
    for (size_t i = 0; i < count; ++i)
      if (categories[i].count && categories[i].fix) fprintf(stderr, "  %s: %s\n", categories[i].name, categories[i].fix);
    femu_diagnostic_line("note: to separate strict production-parity checks from Fireemu bugs, re-run with --profile emulator or inspect --dump-on-failure.");
    if (functions) femu_diagnostic_line("note: to isolate background trigger races, set functions.eventConcurrency = \"serial\".");
  }
}

/* Say why requests were refused when the project has no rules file, with one to start from. */
static void unruled_reminder(const femu_unruled_denials_t *denials) {
  const struct { const char *file, *key, *rules; uint64_t count; } products[] = {
    {"firestore.rules", "\"firestore\": {\"rules\": \"firestore.rules\"}",
     "rules_version = '2'; service cloud.firestore { match /databases/{db}/documents { match /{document=**} { allow read, write: if true; } } }",
     denials->firestore},
    {"storage.rules", "\"storage\": {\"rules\": \"storage.rules\"}",
     "rules_version = '2'; service firebase.storage { match /b/{bucket}/o { match /{path=**} { allow read, write: if true; } } }",
     denials->storage},
    {"database.rules.json", "\"database\": {\"rules\": \"database.rules.json\"}",
     "{\"rules\": {\".read\": true, \".write\": true}}", denials->database},
  };
  fflush(stdout);
  fputs("note: requests were refused (PERMISSION_DENIED, or HTTP 400 from Cloud Storage) because no Security Rules are configured.\n"
        "Set them in firebase.json (a fireemu.toml or fireemu.json must name it with firebaseJson). "
        "These examples allow everything, so use them only for local tests:\n", stderr);
  for (size_t i = 0; i < sizeof(products) / sizeof(products[0]); i++) {
    if (products[i].count == 0U) continue;
    fprintf(stderr, "  %" PRIu64 " request%s without %s; firebase.json: %s; %s:\n    %s\n", products[i].count,
            products[i].count == 1U ? "" : "s", products[i].file, products[i].key, products[i].file, products[i].rules);
  }
  fflush(stderr);
}

static int cmd_up(int argc, char **argv) {
  /* `--database-port` / `--pubsub-port`, in `femu_product_id_t` order. */
  static const char *const k_product_port_flags[FEMU_PRODUCT_COUNT] = {
      [FEMU_PRODUCT_DATABASE] = "--database-port",
      [FEMU_PRODUCT_PUBSUB] = "--pubsub-port",
      [FEMU_PRODUCT_TASKS] = "--tasks-port",
      [FEMU_PRODUCT_EVENTARC] = "--eventarc-port",
  };
  bool product_flag_given[FEMU_PRODUCT_COUNT] = {false};
  uint16_t product_flag_port[FEMU_PRODUCT_COUNT] = {0U};
  bool storage_flag_given = false;
  uint16_t storage_flag_port = 0U;
  artifact_destination_t destination = {.parent = -1};
  const hub_export_settings_t hub_exporter = {hub_export, &destination};
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  femu_profile_t default_profile = {0};
  femu_profile_init(&default_profile);
  femu_profile_set(&default_profile, FEMU_PROFILE_STRICT);
  femu_profile_set_production_exact(&default_profile, false);
  cfg.profile = &default_profile;
  cfg.functions_date_configured = true;
  cfg.http_port = FEMU_SERVER_DEFAULT_HTTP_PORT;
  cfg.firestore_port = FEMU_SERVER_DEFAULT_FIRESTORE_PORT;
  cfg.hosting_port = 5000U;
  cfg.functions_port = FEMU_SERVER_DEFAULT_FUNCTIONS_PORT;
  const char *requested_project = NULL;
  femu_product_selection_t selection;
  (void)femu_product_selection_parse(NULL, &selection, NULL, 0U);
  const char *import_dir = NULL, *export_dir = NULL;
  const char *pubsub_export_note = "";
  bool export_to_import = false;
  bool no_config_discovery = false;
  const char *hosting_roots_path = NULL;
  char *appcheck_config = NULL;

  /* The configuration first, then the `firebase.json` (`--firebase-json` wins over the configuration's
   * `firebaseJson`), so the flags given beside them override what they say. */
  const char *firebase_json_flag = NULL;
  const char *profile_flag = NULL;
  const char *config_path = NULL;
  /* Validate every --only occurrence before loading files. The last valid occurrence selects the products. */
  bool log_quiet = false, debug = false;
  const char *write_indexes = NULL;
  bool explicit_index_path = false;
  bool assertion_port = false;
  bool inspect = false;
  uint16_t inspect_port = 0;
  for (int i = 2; i < argc; i++) {
    if (!strcmp(argv[i], "--inspect-functions")) {
      int value_at = cli_value_position(i, argc, true, i + 1 < argc && argv[i + 1][0] == '-');
      const char *value = value_at == i ? NULL : argv[value_at];
      i = value_at;
      uint16_t port;
      if (femu_inspect_port(value, &port)) return 2;
      if (port) inspect_port = port;
      inspect = true;
    } else if (!strcmp(argv[i], "--write-missing-indexes") || !strncmp(argv[i], "--write-missing-indexes=", 24)) {
      const char *file = strchr(argv[i], '=');
      if (file && !file[1]) {
        fprintf(stderr, "error: --write-missing-indexes=<file> requires a non-empty file path\n");
        return 2;
      }
      explicit_index_path = file != NULL;
      write_indexes = file ? file + 1 : "firestore.indexes.json";
    } else if (!strcmp(argv[i], "--profile") || !strncmp(argv[i], "--profile=", 10)) {
      profile_flag = argv[i][9] ? argv[i] + 10 : i + 1 < argc ? argv[++i] : NULL;
      femu_profile_kind_t kind;
      if (!profile_flag || !femu_profile_parse(femu_slice_from_cstr(profile_flag), &kind)) {
        fprintf(stderr, "error: --profile expects strict or emulator\n");
        return 2;
      }
      femu_profile_set(&default_profile, kind);
      femu_profile_set_production_exact(&default_profile, false);
    } else if (strcmp(argv[i], "--only") == 0) {
      if (i + 1 == argc) {
        fprintf(stderr, "error: --only needs a list\n");
        return 2;
      }
      if (!femu_product_selection_cli(argv[++i], &selection, "error: ")) return 2;
    } else if (strcmp(argv[i], "--firebase-json") == 0 && i + 1 < argc) {
      firebase_json_flag = argv[++i];
    } else if (strcmp(argv[i], "--config") == 0 && i + 1 < argc) {
      config_path = argv[++i];
    } else if (strcmp(argv[i], "--no-config-discovery") == 0) {
      no_config_discovery = true;
    } else if (!strncmp(argv[i], "--export-on-exit=", 17) || strcmp(argv[i], "--owner-stdin") == 0 ||
               !strcmp(argv[i], "--require-control-token") || !strcmp(argv[i], "--firestore-assertion-port")) {
      assertion_port |= !strcmp(argv[i], "--firestore-assertion-port");
      continue;
    } else if (i + 1 < argc) {
      /* A required value may itself be named --only, for example the path after --ready-file. */
      i = cli_value_position(i, argc, !strcmp(argv[i], "--export-on-exit"), argv[i + 1][0] == '-');
    }
  }
  up_owned_t *owned = calloc(1U, sizeof(*owned));
  femu_firebase_json_t *startup = calloc(1U, sizeof(*startup));
  if (!owned || !startup) {
    free(startup);
    free(owned);
    femu_diagnostic_line("femu_cli up: out of memory");
    return 1;
  }
  owned->firebase_json = startup;
  owned->no_config_discovery = no_config_discovery;
  owned->hosting.given = selection.given;
  owned->hosting.named = selection.hosting;
  if (config_path && !firebase_json_flag && femu_config_is_firebase(config_path)) {
    firebase_json_flag = config_path;
    config_path = NULL;
  }
  uint32_t config_plan = cli_config_plan(config_path != NULL, firebase_json_flag != NULL, owned->no_config_discovery);
  femu_config_cli_profile = profile_flag;
  if (config_plan == CLI_CONFIG_EXPLICIT) {
    if (!femu_config_load_cli(config_path, &owned->config, print_config_note, (void *)(uintptr_t)config_path, NULL, NULL)) {
      up_owned_free(owned);
      return 1;
    }
  } else if (config_plan == CLI_CONFIG_SEARCH) {
    if (!discover_up_config(&config_path, owned)) {
      up_owned_free(owned);
      return 1;
    }
    owned->config_discovered = owned->discovered_json || config_path != NULL;
  }
  femu_config_cli_profile = NULL;
  if (!femu_cli_apply_limits(&owned->config)) {
    up_owned_free(owned);
    return 1;
  }
  cfg.max_conns = (size_t)owned->config.max_connections;
  cfg.h2_max_concurrent_streams = (uint32_t)owned->config.h2_max_concurrent_streams;
  cfg.functions_max_outbox_records = (uint32_t)owned->config.functions_max_outbox_records;
  cfg.max_active_tx = (size_t)owned->config.max_active_transactions;
  cfg.max_worlds = (uint32_t)owned->config.max_worlds;
  cfg.world_threads = owned->config.world_threads;
  cfg.world_threads_auto = owned->config.world_threads_auto;
  bool has_hub_port_flag = false, hub_auto = false;
  uint16_t hub_port = 4400U;
  bool has_ui_port_flag = false, ui_auto = false;
  uint16_t ui_port = 0U;
  if (config_path != NULL && !apply_up_config(&cfg, owned)) {
    up_owned_free(owned);
    return 1;
  }
  {
    char referenced[FEMU_FIREBASE_JSON_MAX_PATH];
    uint32_t plan = cli_firebase_plan(owned->discovered_json, firebase_json_flag != NULL, config_path != NULL,
                                      owned->config.firebase_json[0] != '\0');
    const char *firebase_json = plan == CLI_FIREBASE_DISCOVERED ? owned->firebase_json_path : firebase_json_flag;
    if (plan == CLI_FIREBASE_REFERENCE) {
      if (!femu_firebase_json_join(config_path, owned->config.firebase_json, referenced, sizeof(referenced))) {
        femu_diagnostic_line("error: %s: firebaseJson: the path is too long", config_path);
        up_owned_free(owned);
        return 2;
      }
      if (!owned->config_discovered || femu_linked_firebase_trusted(referenced)) firebase_json = referenced;
    }
    if (firebase_json != NULL && !apply_up_firebase_json(firebase_json, &cfg, owned)) {
      up_owned_free(owned);
      return 1;
    }
  }

  cfg.logging_port = cli_launch_port(4500U, owned->config.has_logging_port, owned->config.logging_port,
                                     startup->has_logging_port, startup->logging_port, false, 0U);
  cfg.logging_pinned = owned->config.has_logging_port || startup->has_logging;
  cfg.logging_host = startup->logging_host;
  cfg.logging_enabled = cfg.logging_port != 0;
  for (int i = 2; i < argc; i++) {
    size_t product_id = 0U;
    while (product_id < (size_t)FEMU_PRODUCT_COUNT && strcmp(argv[i], k_product_port_flags[product_id]) != 0) {
      product_id++;
    }
    if (!strncmp(argv[i], "--profile=", 10) || !strcmp(argv[i], "--firestore-assertion-port")) continue;
    if ((strcmp(argv[i], "--profile") == 0 || strcmp(argv[i], "--config") == 0 || strcmp(argv[i], "--firebase-json") == 0) && i + 1 < argc) {
      ++i; /* applied above */
    } else if (strcmp(argv[i], "--no-config-discovery") == 0) {
      continue; /* applied above */
    } else if (strcmp(argv[i], "--firestore-port") == 0 || strcmp(argv[i], "--http-port") == 0 ||
               strcmp(argv[i], "--auth-port") == 0 || strcmp(argv[i], "--functions-port") == 0 || strcmp(argv[i], "--hosting-port") == 0 ||
               strcmp(argv[i], "--storage-port") == 0) {
      const char *option = argv[i];
      const char *digits = i + 1 < argc ? argv[++i] : NULL;
      uint16_t port;
      if (!digits || !femu_cli_parse_port(digits, &port)) {
        femu_cli_port_error(option, digits);
        free(appcheck_config);
        up_owned_free(owned);
        return 2;
      }
      if (strcmp(option, "--storage-port") == 0) {
        storage_flag_given = true;
        storage_flag_port = port;
      } else if (strcmp(option, "--firestore-port") == 0) cfg.firestore_port = port;
      else if (strcmp(option, "--hosting-port") == 0) {
        cfg.hosting_port = port;
        cfg.hosting_port_explicit = true;
      }
      else if (strcmp(option, "--functions-port") == 0) cfg.functions_port = port;
      else cfg.http_port = port;
    } else if (product_id < (size_t)FEMU_PRODUCT_COUNT && i + 1 < argc) {
      if (!femu_cli_parse_port(argv[i + 1], &product_flag_port[product_id])) {
        femu_cli_port_error(argv[i], argv[i + 1]);
        free(appcheck_config);
        up_owned_free(owned);
        return 2;
      }
      product_flag_given[product_id] = true;
      ++i;
    } else if ((strcmp(argv[i], "--functions") == 0 || strcmp(argv[i], "--functions-dir") == 0) &&
               i + 1 < argc) {
      cfg.functions_dir = argv[++i];
      cfg.functions_runtime = cfg.functions_ignore = NULL;
    } else if (!strcmp(argv[i], "--inspect-functions")) {
      i = cli_value_position(i, argc, true, i + 1 < argc && argv[i + 1][0] == '-');
    } else if (!strcmp(argv[i], "--write-missing-indexes") || !strncmp(argv[i], "--write-missing-indexes=", 24)) {
      continue;
    } else if (strcmp(argv[i], "--runner-script") == 0 && i + 1 < argc) {
      cfg.functions_runner_script = argv[++i];
    } else if (strcmp(argv[i], "--import") == 0 && i + 1 < argc && argv[i + 1][0] != '-') {
      import_dir = argv[++i];
    } else if (!strncmp(argv[i], "--export-on-exit=", 17)) {
      export_dir = argv[i] + 17;
      export_to_import = false;
    } else if (strcmp(argv[i], "--export-on-exit") == 0) {
      int value_at = cli_value_position(i, argc, true, i + 1 < argc && argv[i + 1][0] == '-');
      export_to_import = value_at == i;
      export_dir = export_to_import ? NULL : argv[value_at];
      i = value_at;
    } else if (!strcmp(argv[i], "--test-world-hosting-roots") && i + 1 < argc) {
      hosting_roots_path = argv[++i];
    } else if (strcmp(argv[i], "--ready-file") == 0 && i + 1 < argc) {
      cfg.ready_file = argv[++i];
    } else if (femu_cli_project_flag(argv[i]) && i + 1 < argc) {
      requested_project = argv[++i];
    } else if (strcmp(argv[i], "--owner-stdin") == 0) {
      cfg.owner_stdin = true;
    } else if (strcmp(argv[i], "--require-control-token") == 0) {
      cfg.require_control_auth = true;
    } else if (strcmp(argv[i], "--control-token") == 0 && i + 1 < argc) {
      cfg.control_token_override = argv[++i];
    } else if (strcmp(argv[i], "--only") == 0 && i + 1 < argc) {
      ++i; /* validated above */
    } else if (strcmp(argv[i], "--app-check-config") == 0 && i + 1 < argc) {
      /* A JSON document with an `appCheck` section (the reference's configuration file shape) */
      free(appcheck_config);
      appcheck_config = read_regular_config(argv[++i], NULL, FEMU_CONFIG_MAX_BYTES);
      if (appcheck_config == NULL) {
        femu_diagnostic_line("femu_cli up: cannot read --app-check-config '%s'", argv[i]);
        up_owned_free(owned);
        return 2;
      }
      cfg.appcheck_config_json = appcheck_config;
    } else if (strcmp(argv[i], "--logging-port") == 0) {
      bool automatic = i + 1 < argc && !strcmp(argv[i + 1], "auto");
      cfg.logging_port = 0;
      if (++i == argc || (!automatic && !femu_cli_parse_port(argv[i], &cfg.logging_port))) {
        femu_cli_port_error("--logging-port", argv[i]);
        free(appcheck_config);
        up_owned_free(owned);
        return 2;
      }
      cfg.logging_enabled = automatic || cfg.logging_port;
      cfg.logging_pinned = true;
    } else if (strcmp(argv[i], "--hub-port") == 0) {
      has_hub_port_flag = true;
      hub_auto = i + 1 < argc && strcmp(argv[i + 1], "auto") == 0;
      if (i + 1 == argc || (!hub_auto && !femu_cli_parse_port(argv[i + 1], &hub_port))) {
        femu_cli_port_error("--hub-port", argv[i + 1]);
        free(appcheck_config);
        up_owned_free(owned);
        return 2;
      }
      ++i;
    } else if (strcmp(argv[i], "--ui-port") == 0 && i + 1 < argc) {
      /* The Emulator UI (reference `main.rs` 2096-2100): a port, `auto` (any free port) or 0 (off); defaults to best-effort 4000. */
      has_ui_port_flag = true;
      ui_auto = !strcmp(argv[i + 1], "auto");
      if (!ui_auto && !femu_cli_parse_port(argv[i + 1], &ui_port)) {
        femu_cli_port_error("--ui-port", argv[i + 1]);
        free(appcheck_config);
        up_owned_free(owned);
        return 2;
      }
      ++i;
    } else if (strcmp(argv[i], "--log-verbosity") == 0 && i + 1 < argc) {
      debug = !strcmp(argv[i + 1], "debug");
      if (!femu_cli_verbosity(argv[++i], &log_quiet)) {
        femu_diagnostic_line("error: --log-verbosity \"%s\" is not one of quiet, silent, info, debug", argv[i]);
        free(appcheck_config);
        up_owned_free(owned);
        return 2;
      }
    } else if (strcmp(argv[i], "--clock-start") == 0 && i + 1 < argc) {
      size_t at;
      if (!femu_cli_clock_start(argv[++i], &cfg.clock_start, &at)) {
        femu_diagnostic_line("error: --clock-start: invalid RFC 3339 timestamp at byte %zu", at);
        free(appcheck_config);
        up_owned_free(owned);
        return 2;
      }
      cfg.has_clock_start = true;
      cfg.pinned_clock = !owned->config.clock_realtime;
    } else {
      const char *arg = argv[i];
      if (!strcmp(arg, "--functions") || !strcmp(arg, "--import"))
        femu_diagnostic_line("error: %s needs a directory", arg);
      else if (product_id < FEMU_PRODUCT_COUNT || femu_cli_project_flag(arg) || !strcmp(arg, "--ui-port") ||
               !strcmp(arg, "--test-world-hosting-roots") || !strcmp(arg, "--config") || !strcmp(arg, "--firebase-json") || !strcmp(arg, "--ready-file") ||
               !strcmp(arg, "--log-verbosity") || !strcmp(arg, "--clock-start"))
        femu_diagnostic_line("error: %s needs a value", femu_cli_project_flag(arg) ? "--project" : arg);
      else femu_diagnostic_line("error: unknown argument %s (run `fireemu %s --help` for the options)", arg, argv[1]);
      free(appcheck_config);
      up_owned_free(owned);
      return 2;
    }
  }

  if (hosting_roots_path && (strcmp(argv[1], "up") || !cfg.owner_stdin || !cfg.ready_file)) {
    fprintf(stderr, "error: --test-world-hosting-roots requires up with --owner-stdin and --ready-file\n");
    free(appcheck_config);
    up_owned_free(owned);
    return 2;
  }

  femu_profile_t *profile = owned->has_config ? &owned->config.profile : &default_profile;
  profile->firestore_assertion_port |= assertion_port;
  if (!owned->has_config) profile->functions_allow_localhost_origins = owned->config.profile.functions_allow_localhost_origins;
  if (!owned->has_config) memcpy(profile->functions_passthrough_env, owned->config.profile.functions_passthrough_env,
                                 sizeof profile->functions_passthrough_env);
  if (startup->has_edition && (!owned->has_config || !owned->config.firestore_edition_explicit))
    profile->firestore_enterprise = startup->enterprise;
  const char *cross = getenv("FIREEMU_AUTH_ALLOW_CROSS_PROJECT_ID_TOKENS");
  if (cross && *cross) {
    size_t len = strlen(cross);
    if (!strcmp(cross, "1") || femu_bytes_ieq_lower((const uint8_t *)cross, len, (const uint8_t *)"true", 4U)) {
      profile->auth_allow_cross_project_id_tokens = true;
    } else if (!strcmp(cross, "0") || femu_bytes_ieq_lower((const uint8_t *)cross, len, (const uint8_t *)"false", 5U)) {
      profile->auth_allow_cross_project_id_tokens = false;
    } else {
      fprintf(stderr, "error: FIREEMU_AUTH_ALLOW_CROSS_PROJECT_ID_TOKENS must be true, false, 1 or 0\n");
      free(appcheck_config);
      up_owned_free(owned);
      return 1;
    }
  }
  if (inspect && femu_inspect_runner(cfg.functions_runner)) {
    free(appcheck_config);
    up_owned_free(owned);
    return 1;
  }
  if (inspect) snprintf(profile->functions_inspector, sizeof(profile->functions_inspector), "--inspect=%u", (unsigned)inspect_port);
  if (write_indexes) {
    if (profile->kind != FEMU_PROFILE_STRICT) {
      fprintf(stderr, "error: --write-missing-indexes requires the strict profile (the emulator profile assumes all composite indexes)\n");
      free(appcheck_config);
      up_owned_free(owned);
      return 1;
    }
    profile->missing_indexes = FEMU_MISSING_INDEXES_REPORT;
  }
  femu_firebase_json_storage_port(startup, storage_flag_given, storage_flag_port,
                                  &cfg.storage_port_enabled, &cfg.storage_port);
  cfg.auth_disabled = (selection.appcheck_targets & FEMU_APPCHECK_TARGET_AUTH) == 0U;
  cfg.firestore_disabled = (selection.appcheck_targets & FEMU_APPCHECK_TARGET_FIRESTORE) == 0U;
  if (!cfg.firestore_disabled && owned->config.has_text_index_file && !load_text_index_document(owned)) {
    free(appcheck_config);
    up_owned_free(owned);
    return 1;
  }
  cfg.storage_disabled = (selection.appcheck_targets & FEMU_APPCHECK_TARGET_STORAGE) == 0U;
  bool discovered = cli_project_discovered(owned->has_config, owned->has_firebase_json, owned->no_config_discovery,
                                           owned->config_discovered, firebase_json_flag != NULL);
  bool start_database = cli_start_database(selection.given, selection.named[FEMU_PRODUCT_DATABASE],
                                           owned->config.has_database_port, startup->has_database,
                                           product_flag_given[FEMU_PRODUCT_DATABASE]);
  int project_failure = apply_up_project(&cfg, owned, requested_project, discovered, start_database, config_path);
  if (project_failure) {
    free(appcheck_config);
    up_owned_free(owned);
    return project_failure;
  }
  cfg.appcheck_targets = &selection.appcheck_targets;
  uint32_t exclusive = cli_exclusive_mode(selection.given, selection.appcheck_targets == FEMU_APPCHECK_TARGET_AUTH,
                                           selection.appcheck_targets == FEMU_APPCHECK_TARGET_APPCHECK, selection.hosting,
                                           selection.named, FEMU_PRODUCT_COUNT);
  cfg.extended_appcheck_clock = exclusive == CLI_SELECTION_APPCHECK;
  if (startup->has_hosting) {
    cfg.hosting_config = owned->firebase_json_path;
    cfg.hosting_sites = startup->hosting;
  }
  if (hosting_roots_path) {
    const femu_json_val_t *sites = owned->hosting.sites;
    bool valid = false;
    if (!sites) {
      fprintf(stderr, "error: --test-world-hosting-roots requires configured Hosting sites\n");
    } else if (!(owned->hosting_roots_data = read_regular_config(hosting_roots_path, NULL, FEMU_CONFIG_MAX_BYTES))) {
      femu_diagnostic_line("error: cannot read %s: %s", hosting_roots_path, strerror(errno));
    } else {
      femu_json_val_t *roots = &owned->hosting.ignore_roots;
      size_t count = sites->kind == FEMU_JSON_ARRAY ? sites->u.array_val.count : 1U;
      valid = femu_json_parse(femu_slice_from_cstr(owned->hosting_roots_data), &owned->hosting.arena, roots) == FEMU_JSON_OK &&
              roots->kind == FEMU_JSON_ARRAY && roots->u.array_val.count == count;
      for (size_t i = 0; valid && i < count; ++i) {
        const femu_json_val_t *root = &roots->u.array_val.items[i];
        valid = root->kind == FEMU_JSON_STRING && !memchr(root->u.str_val.ptr, 0, root->u.str_val.len);
      }
      if (!valid) femu_diagnostic_line("error: %s: expected one authored public root per Hosting site", hosting_roots_path);
    }
    if (!valid) {
      free(appcheck_config);
      up_owned_free(owned);
      return 1;
    }
  }
  if (selection.hosting && !cfg.hosting_config) {
    fprintf(stderr, "error: --only hosting requires hosting.public in firebase.json\n");
    free(appcheck_config);
    up_owned_free(owned);
    return 1;
  }
  if (export_to_import) {
    if (import_dir == NULL) {
      fprintf(stderr, "error: --export-on-exit must be used with --import, or be given a directory of its own\n");
      free(appcheck_config);
      up_owned_free(owned);
      return 2;
    }
    export_dir = import_dir;
  }
  bool auth_only_selection = exclusive == CLI_SELECTION_AUTH;
  bool functions_selected = (selection.appcheck_targets & FEMU_APPCHECK_TARGET_FUNCTIONS) != 0U;

  /* A canonical configuration must explicitly link firebase.json, including for Functions. */
  cfg.functions_selected = functions_selected;
  uint32_t functions_source = cli_functions_source(functions_selected, cfg.functions_dir != NULL, owned->has_firebase_json,
                                                    owned->no_config_discovery || owned->has_config,
                                                    startup->has_functions,
                                                    cfg.functions_dir == owned->fallback.source);
  if (functions_source == CLI_FUNCTIONS_DISCOVER) {
    char error[512];
    if (!femu_load_local_firebase(startup, error, sizeof error)) {
      femu_diagnostic_line("error: %s", error);
      free(appcheck_config);
      up_owned_free(owned);
      return 1;
    }
  }
  if (functions_source == CLI_FUNCTIONS_DECLARED ||
      (functions_source == CLI_FUNCTIONS_DISCOVER && startup->has_functions)) {
    char error[512];
    bool accepted = femu_firebase_select_functions(startup, selection.functions_codebase,
                                                  &cfg.codebases, &cfg.codebase_count, error, sizeof error);
    uint32_t result = cli_codebase_result(accepted, cfg.codebase_count, inspect_port);
    if (result != CLI_CODEBASE_OK) {
      fprintf(stderr, "error: %s\n", result == CLI_CODEBASE_DEBUG_PORT
              ? "multiple Functions codebases require a dynamic debugger port" : error);
      free(appcheck_config);
      up_owned_free(owned);
      return 1;
    }
    if (cfg.codebase_count) {
      owned->codebases = calloc(cfg.codebase_count, sizeof(*owned->codebases));
      if (!owned->codebases) {
        femu_diagnostic_line("femu_cli up: out of memory");
        free(appcheck_config);
        up_owned_free(owned);
        return 1;
      }
      memcpy(owned->codebases, cfg.codebases, cfg.codebase_count * sizeof(*owned->codebases));
      cfg.codebases = owned->codebases;
      cfg.functions_dir = cfg.codebases->source;
      cfg.functions_runtime = cfg.codebases->runtime;
      cfg.functions_ignore = cfg.codebases->ignore;
    } else {
      cfg.codebases = NULL;
      cfg.functions_dir = NULL;
    }
  }
  if (functions_source == CLI_FUNCTIONS_OFF) {
    cfg.functions_dir = NULL;
  }
  if (cfg.functions_dir && inspect_port && profile->functions_isolation_function) {
    fprintf(stderr, "error: functions.isolation \"function\" starts several runner processes per codebase, which cannot share one fixed debugger port. Use --inspect-functions=true to assign a dynamic port to each\n");
    free(appcheck_config);
    up_owned_free(owned);
    return 1;
  }

  /* The products with a port of their own: the configuration's `daemon.<name>Port`, then `firebase.json`'s
   * `emulators.<name>`, then the flag; `--only` decides which of them start (`femu_product_registry.h`). */
  {
    femu_product_port_request_t requests[FEMU_PRODUCT_COUNT];
    for (size_t id = 0U; id < (size_t)FEMU_PRODUCT_COUNT; id++) {
      femu_product_port_request_init(&requests[id], (femu_product_id_t)id);
    }
    if (owned->has_config) {
      if (owned->config.has_tasks_port) {
        femu_product_port_request_set(&requests[FEMU_PRODUCT_TASKS], true, owned->config.tasks_port);
      }
      if (owned->config.has_eventarc_port) {
        femu_product_port_request_set(&requests[FEMU_PRODUCT_EVENTARC], true, owned->config.eventarc_port);
      }
      if (owned->config.has_database_port) {
        femu_product_port_request_set(&requests[FEMU_PRODUCT_DATABASE], true, owned->config.database_port);
      }
      if (owned->config.has_pubsub_port) {
        femu_product_port_request_set(&requests[FEMU_PRODUCT_PUBSUB], true, owned->config.pubsub_port);
      }
      cfg.sessions_allow_non_demo_projects = !owned->config.require_demo_prefix;
    }
    if (owned->has_firebase_json) {
      if (startup->has_tasks) {
        femu_product_port_request_set(&requests[FEMU_PRODUCT_TASKS], startup->has_tasks_port,
                                      startup->tasks_port);
      }
      if (startup->has_eventarc) {
        femu_product_port_request_set(&requests[FEMU_PRODUCT_EVENTARC], startup->has_eventarc_port,
                                      startup->eventarc_port);
      }
      if (startup->has_database) {
        femu_product_port_request_set(&requests[FEMU_PRODUCT_DATABASE], startup->has_database_port,
                                      startup->database_port);
      }
      if (startup->has_pubsub) {
        femu_product_port_request_set(&requests[FEMU_PRODUCT_PUBSUB], startup->has_pubsub_port,
                                      startup->pubsub_port);
      }
    }
    for (size_t id = 0U; id < (size_t)FEMU_PRODUCT_COUNT; id++) {
      if (product_flag_given[id]) femu_product_port_request_set(&requests[id], true, product_flag_port[id]);
    }
    bool primary = cfg.hosting_config != NULL || selection.appcheck_targets != 0U || selection.named[FEMU_PRODUCT_DATABASE] || selection.named[FEMU_PRODUCT_PUBSUB];
    bool support_named = selection.named[FEMU_PRODUCT_TASKS] || selection.named[FEMU_PRODUCT_EVENTARC];
    bool support_configured = (selection.named[FEMU_PRODUCT_TASKS] && requests[FEMU_PRODUCT_TASKS].configured) ||
                              (selection.named[FEMU_PRODUCT_EVENTARC] && requests[FEMU_PRODUCT_EVENTARC].configured);
    if (!femu_only_startable(primary, support_named, support_configured)) {
      fprintf(stderr, "error: No emulators to start: Eventarc and Cloud Tasks are support emulators and a standalone --only selection must name a configured emulators.eventarc or emulators.tasks entry\n");
      free(appcheck_config);
      up_owned_free(owned);
      return 1;
    }
    /* The reference starts its Tasks and Eventarc listeners exclusively with a loaded Functions backend. */
    bool starts_functions = cfg.functions_dir != NULL && cfg.functions_dir[0] != '\0';
    bool eventarc_port_explicit = cli_support_port_pinned(product_flag_given[FEMU_PRODUCT_EVENTARC],
                                                            owned->has_config, owned->config.has_eventarc_port,
                                                            owned->has_firebase_json, startup->has_eventarc_port);
    bool tasks_port_explicit = cli_support_port_pinned(product_flag_given[FEMU_PRODUCT_TASKS],
                                                       owned->has_config, owned->config.has_tasks_port,
                                                       owned->has_firebase_json, startup->has_tasks_port);
    requests[FEMU_PRODUCT_TASKS].configured = starts_functions;
    selection.named[FEMU_PRODUCT_TASKS] = starts_functions;
    requests[FEMU_PRODUCT_EVENTARC].configured = starts_functions;
    selection.named[FEMU_PRODUCT_EVENTARC] = starts_functions;
    femu_product_ports_apply(&cfg, &selection, requests);
    if (!eventarc_port_explicit) cfg.product_ports[FEMU_PRODUCT_EVENTARC].relocatable = "Eventarc emulator";
    if (!tasks_port_explicit) cfg.product_ports[FEMU_PRODUCT_TASKS].relocatable = "Cloud Tasks emulator";
    bool hub_config = owned->has_config && owned->config.has_hub_port;
    bool hub_firebase = owned->has_firebase_json && startup->has_hub;
    hub_port = cli_launch_port(hub_port, hub_config, owned->config.hub_port,
                               hub_firebase && startup->has_hub_port, startup->hub_port,
                               has_hub_port_flag, hub_port);
    if (hub_auto || hub_port != 0U) {
      cfg.product_ports[FEMU_HUB_SLOT] = (femu_server_product_port_t){
          .enabled = true, .port = hub_auto ? 0U : hub_port, .ops = &femu_hub_ops,
          .settings = &hub_exporter, .ready_env = "FIREBASE_EMULATOR_HUB",
          .best_effort = femu_hub_best_effort(has_hub_port_flag, hub_config, hub_firebase)};
    }
    bool canonical = owned->has_config && owned->config.has_ui_port;
    bool firebase = owned->has_firebase_json && startup->has_ui;
    bool pinned = has_ui_port_flag || canonical || (firebase && startup->has_ui_port);
    uint16_t port = cli_launch_port(4000U, canonical, owned->config.ui_port,
                                    firebase && startup->has_ui_port, startup->ui_port,
                                    has_ui_port_flag, ui_port);
    uint32_t ui = cli_ui_listener(port, canonical, firebase && !has_ui_port_flag,
                                  startup->has_ui_enabled, startup->ui_enabled);
    bool collision = (!cfg.auth_disabled && port == cfg.http_port) ||
                     (!cfg.firestore_disabled && port == cfg.firestore_port) ||
                     (!cfg.storage_disabled && cfg.storage_port_enabled && port == cfg.storage_port) ||
                     (cfg.hosting_config && port == cfg.hosting_port) || (starts_functions && port == cfg.functions_port) ||
                     (cfg.logging_enabled && port == cfg.logging_port);
    for (size_t id = 0; id < FEMU_SERVER_MAX_PRODUCT_PORTS; ++id)
      collision |= cfg.product_ports[id].enabled && cfg.product_ports[id].port == port;
    if (ui != CLI_UI_DISABLED && collision) {
      if (pinned) {
        fprintf(stderr, "error: UI port %u conflicts with another service; choose a different --ui-port\n", (unsigned)port);
        free(appcheck_config);
        up_owned_free(owned);
        return 1;
      }
      fprintf(stderr, "note: skipping UI because another service uses the default UI port 4000\n");
    } else if (ui_auto || ui != CLI_UI_DISABLED) {
      femu_ui_enable(&cfg, port);
      cfg.product_ports[FEMU_UI_PRODUCT_SLOT].best_effort = !pinned;
    }
    if (cfg.product_ports[FEMU_PRODUCT_PUBSUB].enabled) {
      pubsub_export_note = "note: archive exports exclude Pub/Sub topics and subscriptions. For a Test World checkpoint, "
                           "use POST /v1/sessions/default/snapshots in the same running daemon.\n";
      /* `configured_pubsub_handle` (daemon.rs:3040): the profile, the token, the dead-letter grant rule, the project
       * numbers and the push redelivery floor. */
      femu_ps_settings_t *ps = &owned->pubsub;
      memset(ps, 0, sizeof(*ps));
      ps->strict = cfg.profile != NULL && cfg.profile->kind == FEMU_PROFILE_STRICT;
      ps->dead_letter_grants_required = cfg.profile != NULL && cfg.profile->pubsub_dead_letter_iam;
      ps->seed = FEMU_PS_DEFAULT_SEED;
      if (owned->has_config) {
        ps->local_bearer_token = owned->config.pubsub_local_bearer_token;
        ps->push_minimum_redelivery_nanos = owned->config.pubsub_push_minimum_redelivery_interval_millis * 1000000LL;
        size_t count = owned->config.pubsub_project_number_count;
        if (count > 0U) {
          owned->pubsub_numbers = (femu_ps_project_number_t *)calloc(count, sizeof(femu_ps_project_number_t));
          if (owned->pubsub_numbers == NULL) {
            fprintf(stderr, "femu_cli up: out of memory\n");
            free(appcheck_config);
            up_owned_free(owned);
            return 1;
          }
          for (size_t i = 0U; i < count; i++) {
            owned->pubsub_numbers[i].project = owned->config.pubsub_project_numbers[i].project;
            owned->pubsub_numbers[i].number = owned->config.pubsub_project_numbers[i].number;
          }
          ps->project_numbers = owned->pubsub_numbers;
          ps->project_number_count = count;
        }
      }
      cfg.product_ports[FEMU_PRODUCT_PUBSUB].settings = ps;
    }
    for (size_t id = 0U; id < (size_t)FEMU_PRODUCT_COUNT; id++) {
      if (cfg.product_ports[id].enabled && femu_product_is_placeholder((femu_product_id_t)id)) {
        fprintf(stderr, "note: femu_cli opens the %s port but does not implement the product yet (every request is "
                        "answered 501)\n",
                femu_product_name((femu_product_id_t)id));
      }
    }
  }

  if (cfg.profile->auth_signin_test_phones_present) {
    for (uint8_t i = 0U; i < cfg.profile->auth_signin_test_phone_count; i++) {
      const char *num = cfg.profile->auth_signin_test_phones[i].phone;
      if (!femu_auth_e164_runtime_valid((const uint8_t *)num, strlen(num))) {
        fprintf(stderr, "error: auth.signIn: InvalidPhoneNumber\n");
        free(appcheck_config);
        up_owned_free(owned);
        return 1;
      }
    }
  }

  bool clock_start_pinned = cfg.has_clock_start;
  if (cfg.has_firestore_create_time) {
    cfg.clock_start = femu_server_config_clock_start(&cfg);
    cfg.has_clock_start = true;
    if (femu_i128_cmp(cfg.firestore_create_time, cfg.clock_start) > 0) {
      char created[FEMU_RFC3339_MAX_BYTES], start[FEMU_RFC3339_MAX_BYTES];
      (void)femu_format_rfc3339(cfg.firestore_create_time, false, created, NULL);
      (void)femu_format_rfc3339(cfg.clock_start, false, start, NULL);
      fprintf(stderr, "error: firestore.databaseCreateTime %s is after the clock start %s\n", created, start);
      free(appcheck_config);
      up_owned_free(owned);
      return 1;
    }
  }
  if (cfg.profile->auth_signup_quota_present) {
    const __int128 max_i128 = ((__int128)1 << 126) - 1 + ((__int128)1 << 126);
    __int128 start_ns = femu_i128_to_native(cfg.profile->auth_signup_quota_start);
    __int128 dur_ns = femu_i128_to_native(cfg.profile->auth_signup_quota_duration);
    if (start_ns > max_i128 - dur_ns) {
      fprintf(stderr, "error: auth.quota.signUpQuotaConfig: IntervalOverflow\n");
      free(appcheck_config);
      up_owned_free(owned);
      return 1;
    }
  }
  if (cfg.profile->auth_blocking_functions_configured &&
      (cfg.functions_dir == NULL || cfg.functions_dir[0] == '\0')) {
    fprintf(stderr, "error: auth.blockingFunctions requires a running Functions runtime\n");
    free(appcheck_config);
    up_owned_free(owned);
    return 1;
  }

  if (auth_only_selection) {
    destination.auth_project = cfg.project_id;
    destination.sections = ART_AUTH;
  } else {
    destination.auth_project = NULL;
    destination.sections = cli_export_sections(!cfg.auth_disabled, !cfg.firestore_disabled, !cfg.storage_disabled,
                                                cfg.product_ports[FEMU_PRODUCT_DATABASE].enabled);
  }
  if (export_dir != NULL && !artifact_prepare_destination(&destination, export_dir)) {
    int cause = errno;
    const char *reasons[] = {strerror(cause), k_tenant_refusal};
    femu_diagnostic_line("femu_cli up: unsupported export destination '%s': %s", export_dir, reasons[cause == ENOTSUP]);
    if (destination.parent >= 0) (void)close(destination.parent);
    free(appcheck_config);
    up_owned_free(owned);
    return 2;
  }
  suite_import_t suite = {.root = -1};
  char *import_accounts = NULL;
  femu_slice_t import_document = {0};
  artifact_auth_config_t artifact_config = {0};
  if (import_dir != NULL && !suite_prepare(&suite, import_dir, cfg.project_id, &destination,
                                                &import_document, &import_accounts, &artifact_config)) {
    suite_close(&suite);
    femu_arena_destroy(&artifact_config.arena);
    if (!suite.diagnosed) femu_diagnostic_line("femu_cli up: cannot read export manifest or Auth data in '%s'", import_dir);
    if (destination.parent >= 0) (void)close(destination.parent);
    free(appcheck_config);
    up_owned_free(owned);
    return 2;
  }

  if (!up_validate_database_rules(owned)) {
    suite_close(&suite);
    femu_arena_destroy(&artifact_config.arena);
    free(import_accounts);
    if (destination.parent >= 0) (void)close(destination.parent);
    free(appcheck_config);
    up_owned_free(owned);
    return 1;
  }

  cfg.defer_ready = true;
  femu_server_t srv;
  const char *command = !strcmp(argv[1], "__exec-daemon") ? "exec" : "up";
  bool started = femu_server_init_with_suite_import(&srv, &cfg, import_document,
                                                    import_accounts ? &artifact_config.project : NULL,
                                                    suite.root >= 0 ? suite_restore : NULL, &suite);
  suite_close(&suite);
  femu_arena_destroy(&artifact_config.arena);
  free(import_accounts);
  if (!started) {
    if (destination.parent >= 0) (void)close(destination.parent);
    if (srv.refused_function_count) {
      fprintf(stderr, "error: the Functions codebase \"default\": functions.isolation \"function\" starts one runner process per function, and this codebase serves %" PRIu64 " (the limit is 64); set functions.isolation to \"codebase\" (the default) to serve this codebase from one process\n", srv.refused_function_count);
    } else if (!suite.diagnosed && !srv.bind_failure_reported) {
      fprintf(stderr, "femu_cli %s: failed to initialize server\n", command);
    }
    free(appcheck_config);
    up_owned_free(owned);
    return 1;
  }
#ifndef _WIN32
  up_resume_key(&srv.services, !cfg.owner_stdin && cfg.firestore_port != 0 && srv.bound_firestore_port != 0, log_quiet);
#endif
  if (!log_quiet) {
    warn_exposed_listener("firestore", cfg.hosts.firestore, srv.bound_firestore_port);
    if (!cfg.auth_disabled) warn_exposed_listener("auth", cfg.hosts.auth, srv.bound_http_port);
    warn_exposed_listener("storage", cfg.hosts.storage, srv.bound_storage_port);
    warn_exposed_listener("functions", cfg.hosts.functions, srv.bound_functions_port);
    warn_exposed_listener("tasks", cfg.hosts.tasks, srv.bound_product_port[FEMU_PRODUCT_TASKS]);
    warn_exposed_listener("eventarc", cfg.hosts.eventarc, srv.bound_product_port[FEMU_PRODUCT_EVENTARC]);
    warn_exposed_listener("pubsub", cfg.hosts.pubsub, srv.bound_product_port[FEMU_PRODUCT_PUBSUB]);
    warn_exposed_listener("database", cfg.hosts.database, srv.bound_product_port[FEMU_PRODUCT_DATABASE]);
  }
  if (owned->has_config && owned->config.has_deleted_database_id_cooldown) {
    femu_fs_admin_set_deleted_id_cooldown(&srv.services, owned->config.deleted_database_id_cooldown_seconds);
  }
  srv.services.history_versions = owned->config.history_versions;
  srv.services.history_bytes = owned->config.history_bytes;
  srv.services.fs_text_indexes = owned->text_indexes;
  srv.services.fs_lexical_note_pending = true;
  srv.services.strict_divergences.quiet = log_quiet;
  srv.services.fs_edition_note_pending = !log_quiet;
  srv.services.auth_privacy_note_pending = !log_quiet;
  srv.functions_clock_note_pending = !log_quiet;
  srv.services.fs_sample_seed_set = cfg.has_functions_seed;
  srv.services.fs_sample_seed = cfg.functions_seed;
  srv.services.functions_console_active = !log_quiet;
  srv.services.auth_log_action_codes_active = srv.services.profile.auth_log_action_codes && !log_quiet;
  srv.services.rules_denial_log_active = srv.services.profile.rules_denial_log && !log_quiet;
  if (owned->has_config) {
    srv.ttl_sweep_interval_seconds = owned->config.ttl_sweep_seconds;
    srv.non_loopback_control_auth = owned->config.allow_non_loopback_hosts;
    if (!femu_host_policy_clone(&srv.host_policy, &owned->config.host_policy)) {
      if (destination.parent >= 0) (void)close(destination.parent);
      femu_server_destroy(&srv);
      free(appcheck_config);
      up_owned_free(owned);
      return 1;
    }
  }
  srv.clock_start_pinned = clock_start_pinned;
  bool loaded = up_load_database_rules(&srv, owned);
  int declaration_status = loaded ? up_declare_firebase_json(&srv, owned, &write_indexes, explicit_index_path) : 1;
  if (declaration_status) {
    if (destination.parent >= 0) (void)close(destination.parent);
    femu_server_destroy(&srv);
    free(appcheck_config);
    up_owned_free(owned);
    return declaration_status;
  }
#ifndef _WIN32
  static struct diagnostic_sink sinks[2] = {{-1, -1}, {-1, -1}};
  if (!diagnostic_redirect(STDOUT_FILENO, &sinks[0]) || !diagnostic_redirect(STDERR_FILENO, &sinks[1])) {
    if (destination.parent >= 0) (void)close(destination.parent);
    femu_server_destroy(&srv);
    free(appcheck_config);
    up_owned_free(owned);
    return 1;
  }
#endif
  /* The relay is running, so a reader that is not draining stderr cannot hold up the start. */
  if (!log_quiet && srv.fn_rt && srv.services.profile.kind == FEMU_PROFILE_STRICT && !srv.services.profile.functions_passthrough_env[0])
    fprintf(stderr, "note: strict profile does not inherit host environment variables into Functions; set functions.passthroughEnv = [\"VAR_NAME\"] or FIREEMU_FN_PASSTHROUGH_ENV to forward specific variables.\n");
  if (!log_quiet) {
    up_banner(&srv, &cfg, owned, &selection, config_path, firebase_json_flag, hub_port, write_indexes,
              command, debug);
    fflush(stdout);
  }
  /* Declaration and the banner are the last readers of the parsed configuration. */
  owned->databases = startup->databases;
  owned->database_count = startup->database_count;
  free(owned->firebase_json);
  owned->firebase_json = NULL;
  cfg.logging_host = NULL;
  /* Queue the banner before publishing readiness. A captured stream may still be draining. */
  int ready_error = cfg.ready_file != NULL && *cfg.ready_file ? femu_server_publish_ready(&srv, cfg.ready_file) : 0;
  if (ready_error) fprintf(stderr, "error: ready file: %s (os error %d)\n", strerror(ready_error), ready_error);
  int rc = ready_error ? 1 : up_run_watched(&srv, &cfg, owned);
  if (!log_quiet) femu_cli_announce_stop(srv.stop_signal);
  const femu_unruled_denials_t *denials = &srv.services.unruled_denials;
  if (cli_unruled_report(!strcmp(argv[1], "__exec-daemon"), srv.services.profile.kind == FEMU_PROFILE_STRICT, log_quiet,
                         denials->firestore, denials->storage, denials->database)) unruled_reminder(denials);
  {
    const char *ack_path = getenv("FIREEMU_STOP_ACK_FILE");
    const char *launcher_pid = getenv("FIREEMU_LAUNCHER_PID");
    if (ack_path != NULL && ack_path[0] != '\0' && launcher_pid != NULL && launcher_pid[0] != '\0') {
      char *endp = NULL;
      long lpid = strtol(launcher_pid, &endp, 10);
      if (endp != NULL && *endp == '\0' && lpid > 0 && (pid_t)lpid == getppid()) {
        int afd = open(ack_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
        if (afd >= 0) (void)close(afd);
      }
    }
  }
  femu_worlds_destroy(&srv); /* Join all writers before taking the final refusal counts. */
  triage_reminder(&srv.services, !strcmp(argv[1], "__exec-daemon"), log_quiet, write_indexes != NULL, srv.bound_functions_port != 0 && srv.functions_event_mode != 2U);
  bool indexes_ok = !write_indexes || write_missing_indexes(&srv, owned, write_indexes, explicit_index_path, log_quiet);
  bool export_ok = true;
  if (rc == 0 && export_dir != NULL) {
    femu_ready_file_withdraw(&srv.ready_file);
    destination.sections = cli_export_sections(!srv.auth_disabled, srv.bound_firestore_port != 0U, !srv.services.storage_disabled,
                                                srv.bound_product_port[FEMU_PRODUCT_DATABASE] != 0U);
    femu_hub_omissions_t lost;
    memset(&lost, 0, sizeof(lost));
    hub_export_ctx_t ectx = {&srv, &lost};
    const char *error = artifact_publish(&destination, hub_write_suite, &ectx, NULL);
    char warning[512];
    for (uint32_t cursor = 0U; !error && femu_hub_export_warning(&lost, &cursor, warning, sizeof(warning));) {
      fprintf(stderr, "warning: %s\n", warning);
    }
    if (error) {
      fprintf(stderr, "femu_cli up: cannot export emulator data to '%s': %s%s%s\n", export_dir, error,
              errno ? ": " : "", errno ? strerror(errno) : "");
      export_ok = false;
    } else if (!log_quiet) {
      char cwd[PATH_MAX];
      if (*export_dir == '/' || !getcwd(cwd, sizeof(cwd))) printf("exported to %s\n", export_dir);
      else {
        export_dir += cli_export_prefix(export_dir, strlen(export_dir));
        printf("exported to %s/%s\n", cwd, export_dir);
      }
      fputs(pubsub_export_note, stdout);
    }
  }
  if (destination.parent >= 0) (void)close(destination.parent);
  femu_server_destroy(&srv);
  free(appcheck_config);
  up_owned_free(owned);
#ifndef _WIN32
  /* Allow ordinary captures to drain, with a bounded wait even if another writer won the readiness race. */
  fflush(NULL);
  for (int i = 0; i < 2; i++) {
    struct pollfd relay = {i == 0 ? STDOUT_FILENO : STDERR_FILENO, POLLIN, 0};
    if (sinks[i].input >= 0 && !shutdown(relay.fd, SHUT_WR)) (void)poll(&relay, 1, 100);
  }
#endif
  return cli_shutdown_status(rc, indexes_ok, export_ok);
}

/* The npm snapshot helper reads only the specified file, including Firebase deployment documents. */
static int cmd_test_world_config(int argc, char **argv) {
  if (argc != 3) {
    fprintf(stderr, "error: __test-world-config requires one config path\n");
    return 2;
  }
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 65536U)) return 1;
  femu_json_val_t document;
  bool loaded = femu_config_read_raw_cli(argv[2], &arena, &document);
  uint32_t kind = cli_document_kind(loaded, loaded && femu_json_object_get(&document, femu_slice_from_cstr("schemaVersion")));
  bool ok = kind != CLI_DOCUMENT_INVALID;
  if (kind == CLI_DOCUMENT_FIREBASE) {
    char err[1024];
    char *label = femu_config_display_path(argv[2]);
    ok = femu_firebase_json_check_keys(&document, label ? label : "", err, sizeof(err));
    if (!ok) femu_diagnostic_line("error: %s", err);
    free(label);
  }
  if (ok) {
    femu_slice_t json;
    ok = femu_json_write(&document, &arena, &json) == FEMU_JSON_OK &&
         fwrite(json.ptr, 1, json.len, stdout) == json.len && putchar('\n') != EOF;
  }
  femu_arena_destroy(&arena);
  return ok ? 0 : 1;
}

static int launch_emulators(int argc, char **argv, bool up) {
  /* 両方の起動経路で同じ引数列を使う。分離形式の値と子コマンドは展開しない。 */
  static char *const options[] = {
      "--project", "--only", "--config", "--firebase-json", "--import", "--export-on-exit",
      "--http-port", "--firestore-port", "--auth-port", "--storage-port", "--functions-port",
      "--database-port", "--pubsub-port", "--hub-port", "--ui-port", "--hosting-port",
      "--eventarc-port", "--tasks-port", "--logging-port", "--ready-file", "--functions",
      "--log-verbosity", "--clock-start", "--seed", "--seed-ready-file", "--dump-on-failure",
      "--allow-inherited-emulator-env",
      "--control-token", "--app-check-config"};
  bool manifest = !strcmp(argv[1], "capabilities");
  if (argc > INT_MAX / 2) return 2;
  char **args = calloc((size_t)argc * 2U, sizeof(*args));
  if (!args) return 1;
  args[0] = argv[0];
  args[1] = argv[1];
  int count = 2;
  bool ignored = false;
  for (int i = 2; i < argc; ++i) {
    char *arg = argv[i];
    if (!strcmp(arg, "--")) {
      while (i < argc) args[count++] = argv[i++];
      break;
    }
    /* Never pass firebase-tools credentials to the daemon, plan or diagnostic output. */
    bool attached = !strncmp(arg, "--token=", 8) || !strncmp(arg, "--account=", 10);
    uint32_t skip = femu_exec_global_width(
        !strcmp(arg, "--debug") || !strcmp(arg, "--non-interactive") || attached,
        !strcmp(arg, "--token") || !strcmp(arg, "--account"),
        i + 1 < argc && argv[i + 1][0] && argv[i + 1][0] != '-');
    if (skip == FEMU_GLOBAL_MISSING || (attached && !strchr(arg, '=')[1])) {
      fputs("error: --token and --account require a non-empty value\n", stderr);
      free(args);
      return 2;
    }
    if (skip) {
      ignored = true;
      if (skip == FEMU_GLOBAL_PAIR) ++i;
      continue;
    }
    if (!strcmp(arg, "-c")) arg = "--config";
    if (manifest && !strcmp(arg, "--require-control-token")) continue;
    if (manifest && !strncmp(arg, "--inspect-functions=", 20)) {
      uint16_t port;
      if (femu_inspect_port(arg + 20, &port)) {
        free(args);
        return 2;
      }
      continue;
    }
    int start = count;
    args[count++] = arg;
    bool required = !strcmp(arg, "-P") || !strcmp(arg, "--profile");
    for (size_t j = 0; j < sizeof options / sizeof *options; ++j) {
      char *name = options[j];
      size_t n = strlen(name);
      if (strncmp(arg, name, n)) continue;
      if (!arg[n]) required = strcmp(name, "--export-on-exit") != 0;
      if (arg[n] != '=') continue;
      char *value = arg + n + 1;
      if (femu_exec_missing_value(strlen(value), false, false, false) != FEMU_EXEC_PRESENT) {
        fprintf(stderr, "error: %s needs a non-empty value\n", name);
        free(args);
        return 2;
      }
      if (!strcmp(name, "--export-on-exit")) break;
      args[count - 1] = name;
      args[count++] = value;
      break;
    }
    if (required && i + 1 < argc && strcmp(argv[i + 1], "--")) args[count++] = argv[++i];
    if (manifest && required && (count == start + 1 || args[start + 1][0] == '-')) {
      fprintf(stderr, "error: %s needs a value\n", arg);
      free(args);
      return 2;
    }
    if (manifest && count == start + 2 &&
        (!strcmp(args[start], "--control-token") || !strcmp(args[start], "--app-check-config")))
      count = start;
  }
  if (ignored) fputs("note: fireemu ignores firebase-tools --debug, --non-interactive, --token and --account\n", stderr);
  int result = !up || femu_cli_supervised_up(count, args) ? femu_cli_exec(count, args, NULL, NULL) : cmd_up(count, args);
  free(args);
  return result;
}

int main(int argc, char **argv) {
#ifdef _WIN32
  if (!femu_win_init()) return 1;
#else
  /* Parent runtimes such as Linux Swift Concurrency may spawn children with SIGTERM/SIGINT blocked. */
  {
    sigset_t unblock;
    sigemptyset(&unblock);
    sigaddset(&unblock, SIGTERM);
    sigaddset(&unblock, SIGINT);
    (void)sigprocmask(SIG_UNBLOCK, &unblock, NULL);
  }
  struct rlimit files;
  if (getrlimit(RLIMIT_NOFILE, &files) == 0) {
    const rlim_t targets[] = {16384,
#ifdef OPEN_MAX
                              OPEN_MAX,
#endif
                              10240, 4096, 2048};
    for (size_t i = 0; i < sizeof(targets) / sizeof(targets[0]); ++i) {
      struct rlimit raised = files;
      raised.rlim_cur = targets[i] < files.rlim_max ? targets[i] : files.rlim_max;
      if (raised.rlim_cur > files.rlim_cur && setrlimit(RLIMIT_NOFILE, &raised) == 0) break;
    }
  }
#endif
  if (argc >= 2 && !strcmp(argv[1], "__test-world-config")) return cmd_test_world_config(argc, argv);
  /* Move only a launch command past known global flags, never a value or child argument. */
  int command = 1;
  while (command < argc) {
    char *arg = argv[command];
    uint32_t width = femu_exec_global_width(
        !strcmp(arg, "--debug") || !strcmp(arg, "--non-interactive") || !strncmp(arg, "--project=", 10) ||
          !strncmp(arg, "--config=", 9) || !strncmp(arg, "--token=", 8) || !strncmp(arg, "--account=", 10),
        femu_cli_project_flag(arg) || !strcmp(arg, "-c") || !strcmp(arg, "--config") ||
          !strcmp(arg, "--token") || !strcmp(arg, "--account"),
        command + 1 < argc && argv[command + 1][0] && strcmp(argv[command + 1], "--"));
    if (width == FEMU_GLOBAL_OTHER || width == FEMU_GLOBAL_MISSING) break;
    command += (int)width;
  }
  if (command > 1) {
    if (command == argc || (strcmp(argv[command], "emulators:start") && strcmp(argv[command], "emulators:exec") &&
                            strcmp(argv[command], "up") && strcmp(argv[command], "exec"))) {
      fputs("error: expected emulators:start or emulators:exec after global options\n", stderr);
      return 2;
    }
    char *name = argv[command];
    memmove(argv + 2, argv + 1, (size_t)(command - 1) * sizeof(*argv));
    argv[1] = name;
  }
  int help = femu_cli_help(argc, argv);
  if (help >= 0) return help;
  if (argc >= 2 && !strcmp(argv[1], "__exec-daemon")) return cmd_up(argc, argv);
  bool up = argc >= 2 && (!strcmp(argv[1], "up") || !strcmp(argv[1], "emulators:start"));
  if (up || (argc >= 2 && (!strcmp(argv[1], "capabilities") || !strcmp(argv[1], "exec") || !strcmp(argv[1], "emulators:exec")))) {
    return launch_emulators(argc, argv, up);
  }
  if (argc >= 2 && strcmp(argv[1], "doctor") == 0) return femu_cli_doctor(argc, argv);
  if (argc >= 2 && strcmp(argv[1], "init") == 0) return femu_cli_init(argc, argv);
  if (argc >= 2 && (strcmp(argv[1], "--version") == 0 || strcmp(argv[1], "-V") == 0 || strcmp(argv[1], "version") == 0)) {
    if (argc != 2) {
      fprintf(stderr, "error: usage: fireemu --version\n");
      return 2;
    }
    puts("fireemu " FEMU_VERSION);
    return 0;
  }
  if (argc >= 2 && (strcmp(argv[1], "env") == 0 || strcmp(argv[1], "clock") == 0 ||
                    strcmp(argv[1], "ctl") == 0 || strcmp(argv[1], "emulators:export") == 0)) {
    return femu_cli_hub_clients(argc, argv);
  }
  if (argc >= 2 && !strcmp(argv[1], "config")) {
    return femu_cli_config_show(argc, argv);
  }
#ifndef FEMU_RELEASE_CLI
  if (argc >= 2 && strcmp(argv[1], "diff-pubsub") == 0) {
    return femu_ps_diff_main(stdin, stdout);
  }
  if (argc >= 2 && strcmp(argv[1], "diff-pb-order") == 0) {
    return cmd_diff_pb_order();
  }
  if (argc >= 2 && strcmp(argv[1], "diff-pb-conformance") == 0) {
    /* The service does not export request objects. Exercise its parser, then expose the
     * length-delimited fields of the tested request shapes using the same wire reader. */
    static const char *const methods[] = {NULL, NULL, "Commit", "GetDocument", "RunQuery", "Commit", "BatchGetDocuments"};
    static femu_services_t svc;
    femu_cow_btree_t tree;
    femu_btree_init(&tree);
    femu_arena_t arena;
    if (!femu_arena_init(&arena, 8388608U) || !femu_services_init(&svc, &tree)) return 1;
    char *line = NULL;
    size_t cap = 0U;
    int rc = 0;
    uint8_t wire[65536] = {0};
    while (getline(&line, &cap, stdin) > 0) {
      femu_arena_reset_state(&arena);
      size_t len = 0;
      line[strcspn(line, "\r\n")] = 0;
      if (line[0] < '0' || line[0] > '7' || line[1] != '\t' ||
          !decode_hex(line + 2, strlen(line + 2), wire, sizeof(wire), &len)) {
        rc = 2;
        break;
      }
      int kind = line[0] - '0';
      femu_slice_t input = femu_slice_from_bytes(wire, len);
      if (kind <= 1) {
        femu_slice_t encoded;
        if (kind == 0) {
          if (!femu_fs_roundtrip_pb_value(input, &arena, &encoded)) goto pb_rejected;
        } else {
          femu_fs_doc_t doc = {0};
          if (!femu_fs_pb_to_doc_fields(input, &arena, &doc.name, &doc.fields_map)) goto pb_rejected;
          if (!femu_fs_doc_to_pb(&doc, NULL, &arena, &encoded)) {
            rc = 3;
            break;
          }
        }
        printf("OK ");
        print_hex(encoded.ptr, encoded.len);
        puts("");
        continue;
      }
      if (kind != 7) {
        uint8_t wrapped[sizeof(wire) + 64U];
        if (kind == 2) {
          /* Route a standalone Write through Commit with an unresolvable transaction. */
          static const char db[] = "projects/p/databases/(default)";
          size_t n = 0;
          wrapped[n++] = 10;
          wrapped[n++] = sizeof(db) - 1;
          memcpy(wrapped + n, db, sizeof(db) - 1);
          n += sizeof(db) - 1;
          wrapped[n++] = 26;
          wrapped[n++] = 1;
          wrapped[n++] = 1;
          wrapped[n++] = 18;
          for (size_t v = len;; v >>= 7) {
            wrapped[n++] = (uint8_t)((v & 127U) | (v >= 128U ? 128U : 0U));
            if (v < 128U) break;
          }
          memcpy(wrapped + n, wire, len);
          input = femu_slice_from_bytes(wrapped, n + len);
        }
        char path[96];
        snprintf(path, sizeof(path), "/google.firestore.v1.Firestore/%s", methods[kind]);
        const char *msg = NULL;
        uint32_t status = 0;
        femu_slice_t response;
        if (!femu_services_dispatch_grpc_unary(&svc, femu_slice_from_cstr(path),
              femu_slice_from_cstr("Bearer owner"), input, femu_i128_zero(), &arena, &status, &msg, &response)) {
          rc = 4;
          break;
        }
        if (status == FEMU_GRPC_INTERNAL) {
          /* Prost-style decode errors other than invalid UTF-8 (probed separately via
           * exit status) map to wire rejection in the line protocol. */
          if (msg && strncmp(msg, "failed to decode Protobuf message:", 34) == 0 &&
              !strstr(msg, "invalid string value")) {
            goto pb_rejected;
          }
          rc = 4;
          break;
        }
        /* Invalid paths and transaction failures occur after decoding. */
        if (msg && strncmp(msg, "Malformed ", 10) == 0) goto pb_rejected;
      }
      /* TargetChange.target_ids also exercises packed and unpacked int32 payloads. */
      static const uint32_t fields[] = {
        0, 0, 0xfeU, /* Write: 1..7 */
        0x2eU,       /* GetDocument: 1, 2, 3, 5 */
        0x4e6U,      /* RunQuery: 1, 2, 5, 6, 7, 10 */
        0xeU,        /* Commit: 1, 2, 3 */
        0xbeU,       /* BatchGetDocuments: 1..5, 7 */
        0
      };
      uint32_t pos = 0, end = (uint32_t)len;
      femu_slice_t last[11] = {0};
      size_t count = 0;
      femu_slice_t *repeated = femu_arena_alloc(&arena, (len + 1) * sizeof(*repeated));
      uint32_t *ids = femu_arena_alloc(&arena, (len + 1) * sizeof(*ids));
      if (!repeated || !ids) { rc = 5; break; }
      while (pos < end) {
        uint32_t field, first, next;
        uint8_t wt;
        if (femu_pb_tag(wire, end, pos, end, &field, &wt, &next)) goto pb_rejected;
        pos = next;
        if (kind == 7 && ((field == 1 && wt != 0) || (field == 2 && wt != 0 && wt != 2) ||
                          ((field == 3 || field == 4 || field == 6) && wt != 2))) {
          goto pb_rejected;
        }
        if (kind == 7 && field == 2 && (wt == 0 || wt == 2)) {
          if (!wt && pos == end) goto pb_rejected;
          uint32_t limit = end;
          if (wt == 2 && FemuPbWire_pb_read_len_delim(wire, end, pos, end, &pos, &limit)) goto pb_rejected;
          while (pos < limit) {
            uint64_t id;
            if (FemuPbWire_pb_read_varint64(wire, end, pos, limit, &id, &pos)) goto pb_rejected;
            ids[count++] = (uint32_t)id;
            if (!wt) break;
          }
        } else if (wt == 2 && field <= 10 && (fields[kind] & (1U << field))) {
          if (FemuPbWire_pb_read_len_delim(wire, end, pos, end, &first, &pos)) goto pb_rejected;
          femu_slice_t part = femu_slice_from_bytes(wire + first, pos - first);
          if (field == 2 && (kind == 5 || kind == 6)) repeated[count++] = part;
          else {
            if (kind == 2 && (field == 1 || field == 2 || field == 5 || field == 6))
              last[1] = last[2] = last[5] = last[6] = (femu_slice_t){0};
            last[field] = part;
          }
        } else if (femu_pb_skip(wire, end, wt, pos, end, &pos)) goto pb_rejected;
      }
      printf("OK");
      for (unsigned f = 1; f <= 10; ++f) {
        if (last[f].ptr && (last[f].len || kind == 2 || f != 1)) {
          printf(" %u=", f);
          print_hex(last[f].ptr, last[f].len);
        }
        if (f == 2) for (size_t j = 0; j < count; ++j) {
          if (kind == 7) printf(" 2=%" PRIu32, ids[j]);
          else { printf(" 2="); print_hex(repeated[j].ptr, repeated[j].len); }
        }
      }
      puts("");
      continue;
    pb_rejected:
      puts("ERR");
    }
    free(line);
    femu_services_destroy(&svc);
    femu_btree_destroy(&tree);
    femu_arena_destroy(&arena);
    return rc || ferror(stdin) || ferror(stdout);
  }
  if (argc >= 2 && strcmp(argv[1], "diff-rtdb") == 0) {
    return cmd_diff_rtdb();
  }
  if (argc >= 2 && strcmp(argv[1], "diff-path") == 0) {
    return cmd_diff_path();
  }
  if (argc >= 2 && strcmp(argv[1], "diff-btree") == 0) {
    return cmd_diff_btree();
  }
  if (argc >= 2 && strcmp(argv[1], "diff-json") == 0) {
    return cmd_diff_json();
  }
  if (argc >= 2 && strcmp(argv[1], "diff-f64") == 0) {
    return cmd_diff_f64();
  }
  if (argc >= 2 && strcmp(argv[1], "diff-crypto") == 0) {
    return cmd_diff_crypto();
  }
  if (argc >= 2 && strcmp(argv[1], "diff-clock") == 0) {
    return cmd_diff_clock();
  }
  if (argc >= 2 && strcmp(argv[1], "diff-wire") == 0) {
    return cmd_diff_wire();
  }
  if (argc >= 2 && strcmp(argv[1], "diff-re2") == 0) {
    femu_arena_t arena;
    if (!femu_arena_init(&arena, 65536U)) return 1;
    char *line = NULL;
    size_t cap = 0U;
    uint8_t bpat[8192] = {0}, bsubj[16384] = {0}, brep[8192] = {0};
    while (getline(&line, &cap, stdin) > 0) {
      size_t len = cli_trim_line(line, strlen(line));
      if (len == 0U) continue;
      char *toks[5] = {0};
      size_t nt = 0U;
      size_t at = 0U;
      while (nt < 5U) {
        toks[nt++] = line + at;
        size_t end = cli_field_end(line, len, at);
        if (end == len) break;
        line[end] = '\0';
        at = end + 1U;
      }
      femu_arena_reset_state(&arena);
      if (strcmp(toks[0], "MATCH") == 0 && nt == 3U) {
        size_t pl = 0U, sl = 0U;
        if (!decode_hex(toks[1], strlen(toks[1]), bpat, sizeof(bpat), &pl) ||
            !decode_hex(toks[2], strlen(toks[2]), bsubj, sizeof(bsubj), &sl)) return 2;
        femu_re2_prog_t prog;
        if (femu_re2_compile(femu_slice_from_bytes(bpat, pl), &prog) != FEMU_RE2_OK) {
          printf("MATCH\tERR\n");
        } else {
          bool m = false;
          femu_re2_err_t me = femu_re2_is_full_match(&prog, femu_slice_from_bytes(bsubj, sl), &m);
          femu_re2_destroy(&prog);
          if (me != FEMU_RE2_OK) {
            printf("MATCH\tERR\n");
          } else {
            printf("MATCH\tOK\t%d\n", m ? 1 : 0);
          }
        }
      } else if (strcmp(toks[0], "REPL") == 0 && nt == 4U) {
        size_t pl = 0U, sl = 0U, rl = 0U;
        if (!decode_hex(toks[1], strlen(toks[1]), bpat, sizeof(bpat), &pl) ||
            !decode_hex(toks[2], strlen(toks[2]), bsubj, sizeof(bsubj), &sl) ||
            !decode_hex(toks[3], strlen(toks[3]), brep, sizeof(brep), &rl)) return 2;
        femu_re2_prog_t prog;
        if (femu_re2_compile(femu_slice_from_bytes(bpat, pl), &prog) != FEMU_RE2_OK) {
          printf("REPL\tERR\n");
        } else {
          femu_slice_t out_s;
          femu_re2_err_t re = femu_re2_replace_all(
              &prog, femu_slice_from_bytes(bsubj, sl), femu_slice_from_bytes(brep, rl), &arena, &out_s);
          femu_re2_destroy(&prog);
          if (re != FEMU_RE2_OK) {
            printf("REPL\tERR\n");
          } else {
            printf("REPL\tOK\t");
            print_hex(out_s.ptr, out_s.len);
            putchar('\n');
          }
        }
      } else {
        return 2;
      }
    }
    free(line);
    femu_arena_destroy(&arena);
    return 0;
  }
  if (argc >= 2 && strcmp(argv[1], "diff-cel") == 0) {
    femu_arena_t arena;
    if (!femu_arena_init(&arena, 131072U)) return 1;
    femu_cel_ruleset_t *rules = NULL;
    char *line = NULL;
    size_t cap = 0U;
    static uint8_t bsrc[300000], bpath[4096], buid[1024], bres[16384], breq[16384];
    while (getline(&line, &cap, stdin) > 0) {
      size_t len = cli_trim_line(line, strlen(line));
      if (len == 0U) continue;
      char *toks[8] = {0};
      size_t nt = 0U;
      size_t at = 0U;
      while (nt < 8U) {
        toks[nt++] = line + at;
        size_t end = cli_field_end(line, len, at);
        if (end == len) break;
        line[end] = '\0';
        at = end + 1U;
      }
      femu_arena_reset_state(&arena);
      if (strcmp(toks[0], "COMPILE") == 0 && nt == 2U) {
        size_t sl = 0U;
        if (!decode_hex(toks[1], strlen(toks[1]), bsrc, sizeof(bsrc), &sl)) return 2;
        femu_cel_destroy(rules);
        rules = NULL;
        femu_cel_err_t ce = femu_cel_compile(femu_slice_from_bytes(bsrc, sl), &rules, NULL, NULL);
        printf("COMPILE\t%d\n", ce == FEMU_CEL_OK ? 1 : 0);
      } else if (strcmp(toks[0], "EVAL") == 0 && nt == 7U) {
        int svc_id = atoi(toks[1]);
        int m_id = atoi(toks[2]);
        size_t pl = 0U, ul = 0U, rl = 0U, ql = 0U;
        if (!decode_hex(toks[3], strlen(toks[3]), bpath, sizeof(bpath), &pl) ||
            !decode_hex(toks[4], strlen(toks[4]), buid, sizeof(buid), &ul) ||
            !decode_hex(toks[5], strlen(toks[5]), bres, sizeof(bres), &rl) ||
            !decode_hex(toks[6], strlen(toks[6]), breq, sizeof(breq), &ql)) return 2;
        femu_slice_t segs[128];
        size_t nsegs = 0U;
        size_t st = 0U;
        while (st < pl && bpath[st] == '/') st++;
        for (size_t i = st; i <= pl && nsegs < 128U; i++) {
          if (i == pl || bpath[i] == '/') {
            if (i > st) {
              segs[nsegs++] = femu_slice_from_bytes(bpath + st, i - st);
            }
            st = i + 1U;
          }
        }
        /* Relative doc path after `databases/{db}/documents/` for `resource` wrapper */
        femu_slice_t db_id = nsegs >= 2U ? segs[1] : femu_slice_from_cstr("(default)");
        femu_slice_t rel_doc = femu_slice_from_cstr("users/u1");
        if (nsegs >= 4U) {
          const uint8_t *rp_start = segs[3].ptr;
          const uint8_t *rp_end = segs[nsegs - 1U].ptr + segs[nsegs - 1U].len;
          rel_doc = femu_slice_from_bytes(rp_start, (size_t)(rp_end - rp_start));
        }

        femu_cel_val_t res_cel, req_cel;
        bool has_res = false, has_req = false;
        if (rl > 0U) {
          femu_json_val_t jv;
          femu_value_t fv;
          if (femu_json_parse(femu_slice_from_bytes(bres, rl), &arena, &jv) == FEMU_JSON_OK &&
              femu_fs_json_to_value(&jv, &arena, &fv) &&
              femu_cel_make_firestore_resource(db_id, rel_doc, &fv, &arena, &res_cel)) {
            has_res = true;
          }
        }
        if (ql > 0U) {
          femu_json_val_t jv;
          femu_value_t fv;
          if (femu_json_parse(femu_slice_from_bytes(breq, ql), &arena, &jv) == FEMU_JSON_OK &&
              femu_fs_json_to_value(&jv, &arena, &fv) &&
              femu_cel_make_firestore_resource(db_id, rel_doc, &fv, &arena, &req_cel)) {
            has_req = true;
          }
        }

        femu_cel_eval_req_t er;
        memset(&er, 0, sizeof(er));
        er.service = svc_id == 0 ? FEMU_CEL_SERVICE_FIRESTORE : FEMU_CEL_SERVICE_STORAGE;
        er.method = (femu_cel_method_t)m_id;
        er.path_segs = segs;
        er.path_seg_count = nsegs;
        er.request_time = femu_i128_from_sec_nanos(1788004860LL, 0U);
        if (ul > 0U) {
          er.auth.present = true;
          er.auth.uid = femu_slice_from_bytes(buid, ul);
        }
        er.has_existing_resource = has_res;
        er.existing_resource = has_res ? &res_cel : NULL;
        er.include_request_resource = (m_id == 2 || m_id == 3);
        er.has_request_resource = has_req;
        er.request_resource = has_req ? &req_cel : NULL;

        femu_cel_eval_res_t eres;
        femu_cel_err_t ee = femu_cel_evaluate(rules, &er, &arena, &eres);
        int allow = (ee == FEMU_CEL_OK && eres.decision == FEMU_CEL_DECISION_ALLOW) ? 1 : 0;
        printf("EVAL\t%d\n", allow);
      } else {
        return 2;
      }
    }
    femu_cel_destroy(rules);
    free(line);
    femu_arena_destroy(&arena);
    return 0;
  }
  if (argc >= 2 && strcmp(argv[1], "diff-cel-fuzz") == 0) {
    /* Evaluate one Security Rules CEL expression per input line inside a fixed Firestore v2
     * allow condition and emit one verdict line (`COMPILE_ERR`, `ALLOW`, `DENY`, `SOFT_ERR`,
     * `HARD_ERR`, or `EVAL_ERR`) for differential fuzzing against `fireemu_core_rules`.
     * Accepts optional `--profile emulator|strict` (default `emulator`). */
    bool strict_profile = false;
    for (int ai = 2; ai < argc; ai++) {
      if (strcmp(argv[ai], "--profile") == 0 && ai + 1 < argc) {
        ai++;
        if (strcmp(argv[ai], "strict") == 0) {
          strict_profile = true;
        } else if (strcmp(argv[ai], "emulator") == 0) {
          strict_profile = false;
        } else {
          fprintf(stderr, "diff-cel-fuzz: unknown --profile %s (expected emulator|strict)\n", argv[ai]);
          return 2;
        }
      } else {
        fprintf(stderr, "diff-cel-fuzz: unknown argument %s\n", argv[ai]);
        return 2;
      }
    }
    static const char k_prefix[] =
        "rules_version = '2';\n"
        "service cloud.firestore {\n"
        "  match /databases/{db}/documents/items/{id} {\n"
        "    allow get: if (";
    static const char k_suffix[] =
        ");\n"
        "  }\n"
        "}\n";
    static const char k_doc_json[] =
        "{\"mapValue\":{\"fields\":{"
        "\"i\":{\"integerValue\":\"7\"},"
        "\"f\":{\"doubleValue\":2.5},"
        "\"s\":{\"stringValue\":\"Hello\xF0\x9F\x94\xA5World\"},"
        "\"b\":{\"booleanValue\":true},"
        "\"n\":{\"nullValue\":null},"
        "\"bs\":{\"bytesValue\":\"YWJj\"},"
        "\"arr\":{\"arrayValue\":{\"values\":[{\"integerValue\":\"1\"},{\"integerValue\":\"2\"},{\"integerValue\":\"3\"}]}},"
        "\"obj\":{\"mapValue\":{\"fields\":{\"a\":{\"integerValue\":\"1\"},\"b\":{\"stringValue\":\"two\"}}}}"
        "}}}";

    femu_arena_t res_arena;
    femu_arena_t eval_arena;
    if (!femu_arena_init(&res_arena, 65536U)) return 1;
    if (!femu_arena_init(&eval_arena, 262144U)) {
      femu_arena_destroy(&res_arena);
      return 1;
    }

    femu_slice_t segs[5] = {
        femu_slice_from_cstr("databases"),
        femu_slice_from_cstr("(default)"),
        femu_slice_from_cstr("documents"),
        femu_slice_from_cstr("items"),
        femu_slice_from_cstr("doc1"),
    };
    femu_cel_val_t res_cel;
    femu_json_val_t jv;
    femu_value_t fv;
    if (femu_json_parse(femu_slice_from_cstr(k_doc_json), &res_arena, &jv) != FEMU_JSON_OK ||
        !femu_fs_json_to_value(&jv, &res_arena, &fv) ||
        !femu_cel_make_firestore_resource(femu_slice_from_cstr("(default)"),
                                          femu_slice_from_cstr("items/doc1"),
                                          &fv,
                                          &res_arena,
                                          &res_cel)) {
      femu_arena_destroy(&eval_arena);
      femu_arena_destroy(&res_arena);
      return 1;
    }

    femu_cel_eval_req_t er;
    memset(&er, 0, sizeof(er));
    er.service = FEMU_CEL_SERVICE_FIRESTORE;
    er.method = FEMU_CEL_METHOD_GET;
    er.path_segs = segs;
    er.path_seg_count = 5U;
    er.request_time = femu_i128_from_sec_nanos(1788004860LL, 0U);
    er.auth.present = true;
    er.auth.uid = femu_slice_from_cstr("alice");
    er.has_existing_resource = true;
    er.existing_resource = &res_cel;
    er.include_request_resource = false;
    er.has_request_resource = false;
    er.request_resource = NULL;

    const size_t prefix_len = sizeof(k_prefix) - 1U;
    const size_t suffix_len = sizeof(k_suffix) - 1U;
    char *line = NULL;
    size_t line_cap = 0U;
    char *src_buf = NULL;
    size_t src_cap = 0U;
    ssize_t nread;
    while ((nread = getline(&line, &line_cap, stdin)) > 0) {
      size_t len = cli_trim_line(line, (size_t)nread);
      if (len == 0U) continue;

      size_t need;
      bool fits = cli_reason_capacity(len, prefix_len, suffix_len, SIZE_MAX - 256U, &need);
      if (!fits || need > src_cap) {
        size_t new_cap = need + 256U;
        char *grown = fits ? (char *)realloc(src_buf, new_cap) : NULL;
        if (grown == NULL) {
          free(src_buf);
          free(line);
          femu_arena_destroy(&eval_arena);
          femu_arena_destroy(&res_arena);
          return 1;
        }
        src_buf = grown;
        src_cap = new_cap;
      }
      memcpy(src_buf, k_prefix, prefix_len);
      memcpy(src_buf + prefix_len, line, len);
      memcpy(src_buf + prefix_len + len, k_suffix, suffix_len);

      femu_cel_ruleset_t *rules = NULL;
      femu_slice_t src_slice = femu_slice_from_bytes((const uint8_t *)src_buf, need);
      femu_cel_err_t ce = strict_profile
          ? femu_cel_compile_lone(src_slice, true, &rules, NULL, NULL)
          : femu_cel_compile(src_slice, &rules, NULL, NULL);
      if (ce != FEMU_CEL_OK) {
        puts("COMPILE_ERR");
        continue;
      }

      femu_arena_reset_state(&eval_arena);
      femu_cel_eval_res_t eres;
      femu_cel_err_t ee = femu_cel_evaluate(rules, &er, &eval_arena, &eres);
      femu_cel_destroy(rules);
      if (ee != FEMU_CEL_OK) {
        puts("EVAL_ERR");
      } else if (eres.decision == FEMU_CEL_DECISION_ALLOW) {
        puts("ALLOW");
      } else if (eres.decision == FEMU_CEL_DECISION_DENY) {
        puts("DENY");
      } else if (eres.decision == FEMU_CEL_DECISION_SOFT_ERROR) {
        puts("SOFT_ERR");
      } else if (eres.decision == FEMU_CEL_DECISION_HARD_ERROR) {
        puts("HARD_ERR");
      } else {
        puts("EVAL_ERR");
      }
    }
    free(src_buf);
    free(line);
    femu_arena_destroy(&eval_arena);
    femu_arena_destroy(&res_arena);
    return 0;
  }
  if (argc >= 2 && strcmp(argv[1], "diff-m5") == 0) {
    /* Execute scripted Firestore REST requests (`METHOD\tPATH\tHEX_BODY`) at `t = 1788004860s`
     * and print `HTTP_STATUS\tHEX_RESP_BODY` so `diff-oracle` cross-checks `FieldTransform`s,
     * `RunAggregationQuery`, `findNearest`, and transactions directly against `fireemu_core_firestore`! */
    femu_cow_btree_t ftree;
    femu_btree_init(&ftree);
    femu_services_t svc;
    if (!femu_services_init(&svc, &ftree)) return 1;
    femu_arena_t arena;
    if (!femu_arena_init(&arena, 262144U)) return 1;
    femu_i128_t now = femu_i128_from_sec_nanos(1788004860LL, 0U);

    char *line = NULL;
    size_t cap = 0U;
    ssize_t n;
    uint8_t body_buf[65536] = {0};
    while ((n = getline(&line, &cap, stdin)) > 0) {
      size_t trimmed = cli_trim_line(line, (size_t)n);
      if (trimmed == 0U) continue;
      size_t len = cli_first_nul(line, trimmed);
      size_t tab1 = cli_field_end(line, len, 0U);
      if (tab1 == len) return 2;
      char *t1 = line + tab1;
      *t1 = '\0';
      size_t tab2 = cli_field_end(line, len, tab1 + 1U);
      if (tab2 == len) return 2;
      char *t2 = line + tab2;
      *t2 = '\0';
      size_t blen = 0U;
      if (!decode_hex(t2 + 1, strlen(t2 + 1), body_buf, sizeof(body_buf), &blen)) return 2;

      femu_arena_reset_state(&arena);
      femu_http1_req_t req;
      memset(&req, 0, sizeof(req));
      req.method = femu_slice_from_cstr(line);
      const char *raw_path = t1 + 1;
      const char *qmark = strchr(raw_path, '?');
      if (qmark != NULL) {
        req.path_raw = femu_slice_from_bytes((const uint8_t *)raw_path, (size_t)(qmark - raw_path));
        req.query_raw = femu_slice_from_cstr(qmark + 1);
      } else {
        req.path_raw = femu_slice_from_cstr(raw_path);
      }
      req.body = femu_slice_from_bytes(body_buf, blen);

      uint16_t st = 500U;
      const char *rsn = NULL, *ct = NULL;
      femu_http_header_t xh[4];
      size_t xhc = 0U;
      femu_slice_t rbody = femu_slice_from_bytes(NULL, 0U);
      (void)femu_services_dispatch_http1(
          &svc, &req, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody);
      printf("%u\t", (unsigned)st);
      if (rbody.len > 0U) print_hex(rbody.ptr, rbody.len);
      putchar('\n');
    }
    free(line);
    femu_arena_destroy(&arena);
    femu_services_destroy(&svc);
    femu_btree_destroy(&ftree);
    return 0;
  }
  if (argc >= 2 && strcmp(argv[1], "diff-m6") == 0) {
    /* Execute scripted Storage & Auth HTTP/1.1 requests (`METHOD\tPATH\tAUTH_HDR\tHEX_BODY`,
     * or `RULES\tHEX_RULES_SRC`) at `t = 1788004860s` and print `HTTP_STATUS\tHEX_RESP_BODY`
     * so `diff-oracle` cross-checks Storage listing, preconditions, metadata `PATCH`, and
     * Storage Rules `Method::List` proofs directly against `fireemu_core_storage` & `fireemu_core_rules`! */
    femu_cow_btree_t ftree;
    femu_btree_init(&ftree);
    femu_services_t svc;
    if (!femu_services_init(&svc, &ftree)) return 1;
    femu_arena_t arena;
    if (!femu_arena_init(&arena, 262144U)) return 1;
    femu_i128_t now = femu_i128_from_sec_nanos(1788004860LL, 0U);

    char *line = NULL;
    size_t cap = 0U;
    ssize_t n;
    uint8_t body_buf[65536] = {0};
    while ((n = getline(&line, &cap, stdin)) > 0) {
      size_t trimmed = cli_trim_line(line, (size_t)n);
      if (trimmed == 0U) continue;
      size_t len = cli_first_nul(line, trimmed);
      size_t tab1 = cli_field_end(line, len, 0U);
      if (tab1 == len) return 2;
      char *t1 = line + tab1;
      *t1 = '\0';
      if (strcmp(line, "RULES") == 0) {
        size_t rlen = 0U;
        if (!decode_hex(t1 + 1, strlen(t1 + 1), body_buf, sizeof(body_buf), &rlen)) return 2;
        uint32_t ln = 0U, cl = 0U;
        femu_cel_err_t ce =
            femu_services_set_rules(&svc, femu_slice_from_bytes(body_buf, rlen), &ln, &cl);
        printf("%u\t\n", ce == FEMU_CEL_OK ? 200U : 400U);
        continue;
      }
      size_t tab2 = cli_field_end(line, len, tab1 + 1U);
      if (tab2 == len) return 2;
      char *t2 = line + tab2;
      *t2 = '\0';
      size_t tab3 = cli_field_end(line, len, tab2 + 1U);
      if (tab3 == len) return 2;
      char *t3 = line + tab3;
      *t3 = '\0';
      size_t blen = 0U;
      if (!decode_hex(t3 + 1, strlen(t3 + 1), body_buf, sizeof(body_buf), &blen)) return 2;

      femu_arena_reset_state(&arena);
      femu_http1_req_t req;
      memset(&req, 0, sizeof(req));
      req.method = femu_slice_from_cstr(line);
      const char *raw_path = t1 + 1;
      const char *qmark = strchr(raw_path, '?');
      if (qmark != NULL) {
        req.path_raw = femu_slice_from_bytes((const uint8_t *)raw_path, (size_t)(qmark - raw_path));
        req.query_raw = femu_slice_from_cstr(qmark + 1);
      } else {
        req.path_raw = femu_slice_from_cstr(raw_path);
      }
      const char *auth_str = t2 + 1;
      if (auth_str[0] != '\0') {
        req.headers[req.header_count].name = femu_slice_from_cstr("authorization");
        req.headers[req.header_count].value = femu_slice_from_cstr(auth_str);
        req.header_count++;
      }
      if (req.query_raw.len > 0U &&
          strstr((const char *)req.query_raw.ptr, "uploadType=multipart") != NULL) {
        req.headers[req.header_count].name = femu_slice_from_cstr("content-type");
        req.headers[req.header_count].value =
            femu_slice_from_cstr("multipart/related; boundary=b");
        req.header_count++;
      }
      req.body = femu_slice_from_bytes(body_buf, blen);

      uint16_t st = 500U;
      const char *rsn = NULL, *ct = NULL;
      femu_http_header_t xh[8];
      size_t xhc = 0U;
      femu_slice_t rbody = femu_slice_from_bytes(NULL, 0U);
      (void)femu_services_dispatch_http1(
          &svc, &req, femu_slice_from_cstr("p1"), now, &arena, &st, &rsn, &ct, xh, &xhc, &rbody);
      printf("%u\t", (unsigned)st);
      if (rbody.len > 0U) print_hex(rbody.ptr, rbody.len);
      putchar('\n');
    }
    free(line);
    femu_arena_destroy(&arena);
    femu_services_destroy(&svc);
    femu_btree_destroy(&ftree);
    return 0;
  }
  if (argc >= 2 && strcmp(argv[1], "diff-m7") == 0) {
    char *line = NULL;
    size_t cap = 0U;
    ssize_t n;
    uint8_t b1[16384] = {0}, b2[16384] = {0}, b3[4096] = {0}, b4[4096] = {0};
    while ((n = getline(&line, &cap, stdin)) > 0) {
      size_t trimmed = cli_trim_line(line, (size_t)n);
      if (trimmed == 0U) continue;
      size_t len = cli_first_nul(line, trimmed);
      char *toks[10] = {0};
      size_t nt = 0U;
      size_t at = 0U;
      while (nt < 10U) {
        toks[nt++] = line + at;
        size_t end = cli_field_end(line, len, at);
        if (end == len) break;
        line[end] = '\0';
        at = end + 1U;
      }
      const char *op = toks[0];
      if (strcmp(op, "PAT_PARSE") == 0 && nt == 2U) {
        size_t l1 = 0U;
        if (!decode_hex(toks[1], strlen(toks[1]), b1, sizeof(b1) - 1U, &l1)) return 2;
        b1[l1] = '\0';
        femu_fn_pattern_t pat;
        if (!femu_fn_pattern_parse((const char *)b1, l1, &pat, NULL, 0U)) {
          printf("ERR\n");
        } else {
          printf("OK\t%d\n", femu_fn_pattern_is_document(&pat) ? 1 : 0);
        }
      } else if (strcmp(op, "PAT_MATCH") == 0 && nt == 3U) {
        size_t l1 = 0U, l2 = 0U;
        if (!decode_hex(toks[1], strlen(toks[1]), b1, sizeof(b1) - 1U, &l1) ||
            !decode_hex(toks[2], strlen(toks[2]), b2, sizeof(b2) - 1U, &l2)) {
          return 2;
        }
        b1[l1] = '\0';
        b2[l2] = '\0';
        femu_fn_pattern_t pat;
        femu_fn_captures_t caps;
        if (!femu_fn_pattern_parse((const char *)b1, l1, &pat, NULL, 0U) ||
            !femu_fn_pattern_match(&pat, (const char *)b2, l2, &caps)) {
          printf("NOMATCH\n");
        } else {
          /* Sort capture pairs lexicographically by name to match Rust `BTreeMap` */
          for (uint32_t i = 0U; i < caps.count; i++) {
            for (uint32_t j = i + 1U; j < caps.count; j++) {
              if (strcmp(caps.items[i].name, caps.items[j].name) > 0) {
                femu_fn_capture_pair_t tmp = caps.items[i];
                caps.items[i] = caps.items[j];
                caps.items[j] = tmp;
              }
            }
          }
          printf("MATCH\t");
          for (uint32_t i = 0U; i < caps.count; i++) {
            if (i > 0U) putchar('&');
            printf("%s=%.*s",
                   caps.items[i].name,
                   (int)caps.items[i].value_len,
                   caps.items[i].value_ptr ? caps.items[i].value_ptr : "");
          }
          putchar('\n');
        }
      } else if (strcmp(op, "ENV_KEY") == 0 && nt == 2U) {
        size_t l1 = 0U;
        if (!decode_hex(toks[1], strlen(toks[1]), b1, sizeof(b1) - 1U, &l1)) return 2;
        b1[l1] = '\0';
        printf("%s\n", femu_fn_env_validate_user_key(false, (const char *)b1, l1, NULL, 0U) ? "OK" : "ERR");
      } else if (strcmp(op, "DOTENV") == 0 && nt == 2U) {
        size_t l1 = 0U;
        if (!decode_hex(toks[1], strlen(toks[1]), b1, sizeof(b1) - 1U, &l1)) return 2;
        b1[l1] = '\0';
        femu_fn_env_t env;
        femu_fn_env_init(&env);
        if (!femu_fn_dotenv_parse((const char *)b1, l1, true, false, &env, NULL, 0U)) {
          printf("ERR\n");
        } else {
          /* Sort entries by key to match Rust `BTreeMap` */
          for (size_t i = 0U; i < env.count; i++) {
            for (size_t j = i + 1U; j < env.count; j++) {
              if (strcmp(env.entries[i].key, env.entries[j].key) > 0) {
                femu_fn_env_entry_t tmp = env.entries[i];
                env.entries[i] = env.entries[j];
                env.entries[j] = tmp;
              }
            }
          }
          printf("OK");
          for (size_t i = 0U; i < env.count; i++) {
            printf("\t%s=", env.entries[i].key);
            print_hex((const uint8_t *)env.entries[i].value, strlen(env.entries[i].value));
          }
          putchar('\n');
        }
        femu_fn_env_destroy(&env);
      } else if (strcmp(op, "TZ_FIXED") == 0 && nt == 2U) {
        size_t l1 = 0U;
        if (!decode_hex(toks[1], strlen(toks[1]), b1, sizeof(b1) - 1U, &l1)) return 2;
        b1[l1] = '\0';
        int32_t off = 0;
        if (femu_fn_tz_fixed_offset_seconds((const char *)b1, &off)) {
          printf("OK\t%d\n", (int)off);
        } else {
          printf("ERR\n");
        }
      } else if (strcmp(op, "SCHED_PARSE") == 0 && nt == 2U) {
        size_t l1 = 0U;
        if (!decode_hex(toks[1], strlen(toks[1]), b1, sizeof(b1) - 1U, &l1)) return 2;
        b1[l1] = '\0';
        femu_fn_schedule_t sch;
        printf("%s\n", femu_fn_schedule_parse(false, (const char *)b1, "UTC", &sch, NULL, 0U) ? "OK" : "ERR");
      } else if (strcmp(op, "SCHED_NEXT") == 0 && nt == 4U) {
        size_t l1 = 0U;
        if (!decode_hex(toks[1], strlen(toks[1]), b1, sizeof(b1) - 1U, &l1)) return 2;
        b1[l1] = '\0';
        int32_t off_sec = (int32_t)strtol(toks[2], NULL, 10);
        int64_t after_sec = strtoll(toks[3], NULL, 10);
        if (!diff_sec_fits_ms(after_sec)) return 2;
        femu_fn_schedule_t sch;
        if (!femu_fn_schedule_parse(false, (const char *)b1, "UTC", &sch, NULL, 0U)) {
          printf("ERR\n");
        } else {
          sch.tz_rule = FEMU_FN_TZ_RULE_FIXED;
          sch.tz_zone = NULL;
          sch.tz_offset_sec = off_sec;
          int64_t next_ms = 0;
          if (femu_fn_schedule_next_after(&sch, after_sec * 1000LL, &next_ms)) {
            printf("OK\t%" PRId64 "\n", (int64_t)(next_ms / 1000LL));
          } else {
            printf("NONE\n");
          }
        }
      } else if (strcmp(op, "SCHED_RUNS") == 0 && nt == 6U) {
        size_t l1 = 0U;
        if (!decode_hex(toks[1], strlen(toks[1]), b1, sizeof(b1) - 1U, &l1)) return 2;
        b1[l1] = '\0';
        int32_t off_sec = (int32_t)strtol(toks[2], NULL, 10);
        int64_t from_sec = strtoll(toks[3], NULL, 10);
        int64_t to_sec = strtoll(toks[4], NULL, 10);
        uint32_t max_runs = (uint32_t)strtoul(toks[5], NULL, 10);
        if (!diff_sec_fits_ms(from_sec) || !diff_sec_fits_ms(to_sec)) return 2;
        femu_fn_schedule_t sch;
        if (!femu_fn_schedule_parse(false, (const char *)b1, "UTC", &sch, NULL, 0U)) {
          printf("ERR\n");
        } else {
          sch.tz_rule = FEMU_FN_TZ_RULE_FIXED;
          sch.tz_zone = NULL;
          sch.tz_offset_sec = off_sec;
          int64_t *runs = (int64_t *)calloc(max_runs > 0U ? max_runs : 1U, sizeof(int64_t));
          uint32_t cnt = 0U;
          (void)femu_fn_schedule_runs_between(
              &sch, from_sec * 1000LL, to_sec * 1000LL, max_runs, runs, &cnt, NULL);
          printf("OK\t");
          for (uint32_t i = 0U; i < cnt; i++) {
            if (i > 0U) putchar(',');
            printf("%" PRId64, (int64_t)(runs[i] / 1000LL));
          }
          putchar('\n');
          free(runs);
        }
      } else if (strcmp(op, "TZ_VERSION") == 0 && nt == 1U) {
        printf("%s\t%zu\n", femu_tzdb_version, femu_tzdb_zone_count());
      } else if (strcmp(op, "TZ_RESOLVE") == 0 && nt == 2U) {
        /* How a schedule's zone name resolves: bundled IANA rules, a fixed offset, or refused. */
        size_t l1 = 0U;
        if (!decode_hex(toks[1], strlen(toks[1]), b1, sizeof(b1) - 1U, &l1)) return 2;
        b1[l1] = '\0';
        femu_fn_schedule_t sch;
        if (memchr(b1, '\0', l1) != NULL || l1 == 0U ||
            !femu_fn_schedule_parse(false, "0 0 * * *", (const char *)b1, &sch, NULL, 0U)) {
          printf("ERR\n");
        } else if (sch.tz_rule == FEMU_FN_TZ_RULE_TZIF) {
          printf("IANA\n");
        } else {
          printf("FIXED\t%d\n", (int)sch.tz_offset_sec);
        }
      } else if (strcmp(op, "SCHED_RUNS_TZ") == 0 && nt == 6U) {
        size_t l1 = 0U;
        size_t l2 = 0U;
        if (!decode_hex(toks[1], strlen(toks[1]), b1, sizeof(b1) - 1U, &l1)) return 2;
        b1[l1] = '\0';
        if (!decode_hex(toks[2], strlen(toks[2]), b2, sizeof(b2) - 1U, &l2)) return 2;
        b2[l2] = '\0';
        int64_t from_sec = strtoll(toks[3], NULL, 10);
        int64_t to_sec = strtoll(toks[4], NULL, 10);
        uint32_t max_runs = (uint32_t)strtoul(toks[5], NULL, 10);
        if (!diff_sec_fits_ms(from_sec) || !diff_sec_fits_ms(to_sec)) return 2;
        femu_fn_schedule_t sch;
        if (!femu_fn_schedule_parse(false, (const char *)b1, (const char *)b2, &sch, NULL, 0U)) {
          printf("ERR\n");
        } else {
          int64_t *runs = (int64_t *)calloc(max_runs > 0U ? max_runs : 1U, sizeof(int64_t));
          if (!runs) return 2;
          uint32_t cnt = 0U;
          (void)femu_fn_schedule_runs_between(
              &sch, from_sec * 1000LL, to_sec * 1000LL, max_runs, runs, &cnt, NULL);
          printf("OK\t");
          for (uint32_t i = 0U; i < cnt; i++) {
            if (i > 0U) putchar(',');
            printf("%" PRId64, (int64_t)(runs[i] / 1000LL));
          }
          putchar('\n');
          free(runs);
        }
      } else if (strcmp(op, "RETRY_BACKOFF") == 0 && nt == 5U) {
        femu_fn_retry_policy_t pol;
        pol.max_attempts = 10U;
        pol.min_backoff_ms = strtoull(toks[1], NULL, 10);
        pol.max_backoff_ms = strtoull(toks[2], NULL, 10);
        long md = strtol(toks[3], NULL, 10);
        pol.max_doublings = md < 0 ? UINT32_MAX : (uint32_t)md;
        uint32_t att = (uint32_t)strtoul(toks[4], NULL, 10);
        printf("OK\t%" PRIu64 "\n", femu_fn_retry_backoff_for_failure(&pol, att));
      } else if (strcmp(op, "EV_STEP") == 0 && nt == 9U) {
        uint8_t st = (uint8_t)strtoul(toks[1], NULL, 10);
        uint32_t att = (uint32_t)strtoul(toks[2], NULL, 10);
        uint8_t act = (uint8_t)strtoul(toks[3], NULL, 10);
        uint32_t max_att = (uint32_t)strtoul(toks[4], NULL, 10);
        uint64_t now_ms = strtoull(toks[5], NULL, 10);
        uint64_t due_ms = strtoull(toks[6], NULL, 10);
        uint64_t ev_ep = strtoull(toks[7], NULL, 10);
        uint64_t cur_ep = strtoull(toks[8], NULL, 10);
        bool ok = FemuFunctionsSpec_fn_event_step(
            act, max_att, now_ms, due_ms, ev_ep, cur_ep, &st, &att);
        printf("%d\t%u\t%u\n", ok ? 1 : 0, (unsigned)st, att);
      } else if (strcmp(op, "EVID_UUID") == 0 && nt == 2U) {
        size_t l1 = 0U;
        if (!decode_hex(toks[1], strlen(toks[1]), b1, sizeof(b1) - 1U, &l1)) return 2;
        b1[l1] = '\0';
        char uuid[37];
        femu_fn_event_id_uuid((const char *)b1, uuid);
        printf("OK\t%s\n", uuid);
      } else if (strcmp(op, "EVID_STORAGE") == 0 && nt == 2U) {
        size_t l1 = 0U;
        if (!decode_hex(toks[1], strlen(toks[1]), b1, sizeof(b1) - 1U, &l1)) return 2;
        b1[l1] = '\0';
        char sid[32];
        femu_fn_storage_event_id((const char *)b1, sid);
        printf("OK\t%s\n", sid);
      } else if (strcmp(op, "SUB_ID") == 0 && nt == 6U) {
        size_t l1 = 0U, l2 = 0U, l3 = 0U, l5 = 0U;
        if (!decode_hex(toks[1], strlen(toks[1]), b1, sizeof(b1) - 1U, &l1) ||
            !decode_hex(toks[2], strlen(toks[2]), b2, sizeof(b2) - 1U, &l2) ||
            !decode_hex(toks[3], strlen(toks[3]), b3, sizeof(b3) - 1U, &l3) ||
            !decode_hex(toks[5], strlen(toks[5]), b4, sizeof(b4) - 1U, &l5)) {
          return 2;
        }
        b1[l1] = '\0'; b2[l2] = '\0'; b3[l3] = '\0'; b4[l5] = '\0';
        uint8_t gen = (uint8_t)strtoul(toks[4], NULL, 10);
        char sub[256];
        femu_fn_pubsub_subscription_id(
            (const char *)b1, (const char *)b2, (const char *)b3, gen, (const char *)b4, sub, sizeof(sub));
        printf("OK\t%s\n", sub);
      } else {
        return 2;
      }
    }
    free(line);
    return 0;
  }
  if (argc >= 2 && strcmp(argv[1], "bench") == 0) {
    uint64_t iters = argc >= 3 ? (uint64_t)strtoull(argv[2], NULL, 10) : 500000ULL;
    return cmd_bench(iters);
  }
#endif
  return argc < 2 ? femu_cli_usage() : femu_cli_unknown_command(argv[1]);
}
