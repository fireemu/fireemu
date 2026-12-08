/* libFuzzer / AFL++ 共通のファズハーネス。
 *
 * 1ファイルに全ターゲットを置き、-DFEMU_FUZZ_TARGET_<NAME> で1つを選んでビルドする
 * （scripts/run-fuzz.sh が全ターゲットを順にビルド・実行する）。
 * 外部から届くバイト列を直接解釈する層（JSON・HTTP/1.1・HPACK/gRPC・RE2・CEL・Functionsの
 * 設定パーサー）を対象にし、ASan+UBSanでメモリ安全性と未定義動作を、ハーネス内のabort()で
 * 往復不変条件を検査する。
 *
 * -DFEMU_FUZZ_STANDALONE を付けると、libFuzzerなしでコーパスのファイルを再生するmain()が入る
 * （Apple clangにはlibFuzzerランタイムが無いため、回帰コーパスの再生はこちらで行う）。 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_arena.h"
#include "femu_cel.h"
#include "femu_cow_btree.h"
#include "femu_functions.h"
#include "femu_json.h"
#include "femu_re2.h"
#include "femu_services.h"
#include "femu_slice.h"
#include "femu_wire.h"

#define FUZZ_REQUIRE(cond)                                                      \
  do {                                                                          \
    if (!(cond)) {                                                              \
      fprintf(stderr, "fuzz invariant violated: %s (%s:%d)\n", #cond, __FILE__, \
              __LINE__);                                                        \
      abort();                                                                  \
    }                                                                           \
  } while (0)

/* 入力を最初の区切りバイトで2つに分ける（区切りが無ければ後半は空）。 */
__attribute__((unused)) static void fuzz_split(const uint8_t *data, size_t size, uint8_t sep, femu_slice_t *head, femu_slice_t *tail) {
  const uint8_t *cut = size > 0U ? memchr(data, sep, size) : NULL;
  if (cut == NULL) {
    *head = femu_slice_from_bytes(data, size);
    *tail = femu_slice_from_bytes(data + size, 0U);
  } else {
    *head = femu_slice_from_bytes(data, (size_t)(cut - data));
    *tail = femu_slice_from_bytes(cut + 1, size - (size_t)(cut - data) - 1U);
  }
}

/* NUL終端のC文字列を受けるAPI用に、入力の複製をヒープに作る（ASanが終端越えの読み出しを検出できる）。 */
__attribute__((unused)) static char *fuzz_dup_cstr(femu_slice_t s) {
  char *out = malloc(s.len + 1U);
  FUZZ_REQUIRE(out != NULL);
  if (s.len > 0U) memcpy(out, s.ptr, s.len);
  out[s.len] = '\0';
  return out;
}

#if defined(FEMU_FUZZ_TARGET_JSON)
/* JSON: 解析に成功した入力は、正規化して書き出したものを再解析・再書き出しすると同じバイト列になる。 */
static int fuzz_one(const uint8_t *data, size_t size) {
  femu_arena_t arena;
  if (!femu_arena_init_bounded(&arena, 4096U, 64U * 1024U * 1024U)) return 0;
  femu_json_val_t root;
  if (femu_json_parse(femu_slice_from_bytes(data, size), &arena, &root) == FEMU_JSON_OK) {
    femu_slice_t first;
    if (femu_json_write(&root, &arena, &first) == FEMU_JSON_OK) {
      femu_json_val_t again;
      FUZZ_REQUIRE(femu_json_parse(first, &arena, &again) == FEMU_JSON_OK);
      femu_slice_t second;
      if (femu_json_write(&again, &arena, &second) == FEMU_JSON_OK) {
        FUZZ_REQUIRE(first.len == second.len);
        FUZZ_REQUIRE(first.len == 0U || memcmp(first.ptr, second.ptr, first.len) == 0);
      }
    }
  }
  femu_arena_destroy(&arena);
  return 0;
}

#elif defined(FEMU_FUZZ_TARGET_HTTP1)
/* HTTP/1.1: 生のリクエストを解析し、通ったものをサービス層のRESTディスパッチャ
 * （Firestore・Auth・Storage・Rules）へそのまま渡す。 */
static int fuzz_one(const uint8_t *data, size_t size) {
  femu_http1_req_t req;
  memset(&req, 0, sizeof(req));
  if (femu_http1_parse_request(femu_slice_from_bytes(data, size), 1024U * 1024U, true, &req) != FEMU_WIRE_OK) {
    return 0;
  }
  femu_arena_t arena;
  if (!femu_arena_init_bounded(&arena, 8192U, 64U * 1024U * 1024U)) return 0;
  femu_cow_btree_t tree;
  femu_btree_init(&tree);
  femu_services_t svc;
  if (femu_services_init(&svc, &tree)) {
    femu_i128_t now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
    /* 同じリクエストを2回流し、1回目が作った状態の上でも安全に処理できることを確かめる。 */
    for (int round = 0; round < 2; round++) {
      uint16_t status = 0U;
      const char *reason = NULL, *content_type = NULL;
      femu_http_header_t extra[16];
      size_t extra_count = 0U;
      femu_slice_t body = femu_slice_from_bytes(NULL, 0U);
      if (femu_services_dispatch_http1(&svc, &req, femu_slice_from_cstr("demo-project"), now, &arena, &status,
                                       &reason, &content_type, extra, &extra_count, &body)) {
        FUZZ_REQUIRE(status >= 100U && status <= 599U);
        FUZZ_REQUIRE(extra_count <= 16U);
        FUZZ_REQUIRE(body.len == 0U || body.ptr != NULL);
      }
    }
    femu_services_destroy(&svc);
  }
  femu_btree_destroy(&tree);
  femu_arena_destroy(&arena);
  return 0;
}

#elif defined(FEMU_FUZZ_TARGET_H2_GRPC)
/* HTTP/2・HPACK・gRPC: フレームヘッダ、HPACKヘッダブロック（動的テーブルを2ブロックで共有）、
 * gRPCメッセージ枠、RESTパス分解、接続プロトコル判定。 */
static int fuzz_one(const uint8_t *data, size_t size) {
  femu_slice_t in = femu_slice_from_bytes(data, size);
  femu_arena_t arena;
  if (!femu_arena_init_bounded(&arena, 4096U, 16U * 1024U * 1024U)) return 0;

  femu_h2_frame_hdr_t fh;
  (void)femu_h2_parse_frame_header(in, &fh);
  (void)femu_wire_sniff_connection_proto(in);
  (void)femu_origin_is_loopback(in);

  femu_slice_t payload;
  size_t consumed = 0U;
  if (femu_grpc_parse_message(in, &payload, &consumed) == FEMU_WIRE_OK) {
    FUZZ_REQUIRE(consumed <= size && payload.len <= consumed);
  }

  femu_hpack_table_t dyn;
  femu_hpack_table_init(&dyn, 4096U);
  femu_h2_req_headers_t headers;
  femu_slice_t first, second;
  fuzz_split(data, size, 0xFFU, &first, &second);
  (void)femu_hpack_decode_request_headers_ex(first, &dyn, &arena, &headers);
  (void)femu_hpack_decode_request_headers_ex(second, &dyn, &arena, &headers);
  (void)femu_hpack_decode_request_trailers(second, &dyn, &arena);
  (void)femu_hpack_decode_request_headers(in, &arena, &headers);

  femu_rest_path_t path;
  (void)femu_rest_split_and_decode_path(in, &arena, &path);
  femu_slice_t encoded;
  (void)femu_grpc_percent_encode_message(in, &arena, &encoded);

  femu_arena_destroy(&arena);
  return 0;
}

#elif defined(FEMU_FUZZ_TARGET_GRPC_DISPATCH)
/* gRPC単項・サーバーストリーミングRPC: 「メソッド名 \n Protobuf本文」をFirestoreのgRPCディスパッチャへ渡す。 */
static int fuzz_one(const uint8_t *data, size_t size) {
  static const char *const methods[] = {
      "GetDocument", "CreateDocument", "UpdateDocument", "DeleteDocument", "ListDocuments",
      "BatchGetDocuments", "BeginTransaction", "Commit", "Rollback", "RunQuery",
      "RunAggregationQuery", "ListCollectionIds", "BatchWrite", "PartitionQuery"};
  if (size < 1U) return 0;
  char grpc_path[96];
  snprintf(grpc_path, sizeof(grpc_path), "/google.firestore.v1.Firestore/%s",
           methods[data[0] % (sizeof(methods) / sizeof(methods[0]))]);
  femu_slice_t pb = femu_slice_from_bytes(data + 1, size - 1U);

  femu_arena_t arena;
  if (!femu_arena_init_bounded(&arena, 8192U, 64U * 1024U * 1024U)) return 0;
  femu_cow_btree_t tree;
  femu_btree_init(&tree);
  femu_services_t svc;
  if (femu_services_init(&svc, &tree)) {
    femu_i128_t now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
    for (int round = 0; round < 2; round++) {
      uint32_t grpc_status = 0U;
      const char *grpc_msg = NULL;
      uint8_t *framed = NULL;
      size_t framed_len = 0U;
      bool mutated = false;
      (void)femu_services_dispatch_grpc_framed(&svc, femu_slice_from_cstr(grpc_path),
                                               femu_slice_from_cstr("Bearer owner"), pb, now, &arena,
                                               &grpc_status, &grpc_msg, &framed, &framed_len, &mutated);
      FUZZ_REQUIRE(grpc_status <= 16U);
      FUZZ_REQUIRE(framed_len == 0U || framed != NULL);
      free(framed);
    }
    femu_services_destroy(&svc);
  }
  femu_btree_destroy(&tree);
  femu_arena_destroy(&arena);
  return 0;
}

#elif defined(FEMU_FUZZ_TARGET_RE2)
/* RE2: 「パターン \n 本文 \n 置換文字列」。コンパイルできたパターンで全体一致・置換・分割を実行する。 */
static int fuzz_one(const uint8_t *data, size_t size) {
  femu_slice_t pattern, rest, text, replacement;
  fuzz_split(data, size, '\n', &pattern, &rest);
  fuzz_split(rest.ptr, rest.len, '\n', &text, &replacement);

  femu_re2_prog_t prog;
  if (femu_re2_compile(pattern, &prog) != FEMU_RE2_OK) return 0;
  femu_arena_t arena;
  if (femu_arena_init_bounded(&arena, 4096U, 32U * 1024U * 1024U)) {
    bool matched = false;
    (void)femu_re2_is_full_match(&prog, text, &matched);
    femu_slice_t replaced;
    (void)femu_re2_replace_all(&prog, text, replacement, &arena, &replaced);
    femu_slice_t *parts = NULL;
    size_t part_count = 0U;
    if (femu_re2_split(&prog, text, &arena, &parts, &part_count) == FEMU_RE2_OK) {
      size_t total = 0U;
      for (size_t i = 0; i < part_count; i++) total += parts[i].len;
      FUZZ_REQUIRE(total <= text.len);
    }
    femu_arena_destroy(&arena);
  }
  femu_re2_destroy(&prog);
  return 0;
}

#elif defined(FEMU_FUZZ_TARGET_CEL)
/* CEL: セキュリティルールのソースをコンパイルする（エラー位置の報告を含む）。 */
static int fuzz_one(const uint8_t *data, size_t size) {
  femu_cel_ruleset_t *rules = NULL;
  uint32_t err_line = 0U, err_col = 0U;
  if (femu_cel_compile(femu_slice_from_bytes(data, size), &rules, &err_line, &err_col) == FEMU_CEL_OK) {
    FUZZ_REQUIRE(rules != NULL);
    (void)femu_cel_get_rules_version(rules);
    femu_cel_destroy(rules);
  } else {
    FUZZ_REQUIRE(rules == NULL);
  }
  return 0;
}

#elif defined(FEMU_FUZZ_TARGET_FUNCTIONS)
/* Cloud Functions: 先頭バイトで対象を選ぶ。
 * 0: パスパターンの解析と照合  1: dotenv  2: cron/Grocスケジュール  3: 関数マニフェストJSON */
static int fuzz_one(const uint8_t *data, size_t size) {
  if (size < 1U) return 0;
  uint8_t which = (uint8_t)(data[0] % 4U);
  femu_slice_t in = femu_slice_from_bytes(data + 1, size - 1U);
  char err[256];
  err[0] = '\0';

  if (which == 0U) {
    femu_slice_t raw, doc_path;
    fuzz_split(in.ptr, in.len, '\n', &raw, &doc_path);
    char *raw_c = fuzz_dup_cstr(raw);
    char *doc_c = fuzz_dup_cstr(doc_path);
    femu_fn_pattern_t pat;
    if (femu_fn_pattern_parse(raw_c, raw.len, &pat, err, sizeof(err))) {
      (void)femu_fn_pattern_is_document(&pat);
      femu_fn_captures_t caps;
      memset(&caps, 0, sizeof(caps));
      if (femu_fn_pattern_match(&pat, doc_c, doc_path.len, &caps)) {
        FUZZ_REQUIRE(caps.count <= FEMU_FN_MAX_PATTERN_CAPTURES);
      }
    }
    free(raw_c);
    free(doc_c);
  } else if (which == 1U) {
    char *content = fuzz_dup_cstr(in);
    for (int validate = 0; validate < 2; validate++) {
      femu_fn_env_t env;
      femu_fn_env_init(&env);
      (void)femu_fn_dotenv_parse(content, in.len, validate == 1, false, &env, err, sizeof(err));
      for (size_t i = 0; i < env.count; i++) {
        FUZZ_REQUIRE(env.entries[i].key != NULL && env.entries[i].value != NULL);
      }
      femu_fn_env_destroy(&env);
    }
    free(content);
  } else if (which == 2U) {
    femu_slice_t expr, tz;
    fuzz_split(in.ptr, in.len, '\n', &expr, &tz);
    /* 埋め込みNULはC文字列APIでは表現できないので、その入力は捨てる。 */
    if (memchr(expr.ptr, 0, expr.len) == NULL && memchr(tz.ptr, 0, tz.len) == NULL) {
      char *expr_c = fuzz_dup_cstr(expr);
      char *tz_c = fuzz_dup_cstr(tz);
      femu_fn_schedule_t sched;
      if (femu_fn_schedule_parse(expr_c, tz.len > 0U ? tz_c : NULL, &sched, err, sizeof(err))) {
        static const int64_t anchors[] = {0LL, 1767225600000LL, 1143961200000LL, 4102444800000LL};
        for (size_t a = 0; a < sizeof(anchors) / sizeof(anchors[0]); a++) {
          int64_t next_ms = 0;
          if (femu_fn_schedule_next_after(&sched, anchors[a], &next_ms)) {
            FUZZ_REQUIRE(next_ms > anchors[a]);
          }
          int64_t runs[8];
          uint32_t run_count = 0U;
          bool truncated = false;
          if (femu_fn_schedule_runs_between(&sched, anchors[a], anchors[a] + 86400000LL * 3, 8U, runs, &run_count,
                                            &truncated)) {
            FUZZ_REQUIRE(run_count <= 8U);
            for (uint32_t i = 0; i < run_count; i++) {
              FUZZ_REQUIRE(runs[i] > anchors[a] && runs[i] <= anchors[a] + 86400000LL * 3);
              FUZZ_REQUIRE(i == 0U || runs[i] > runs[i - 1U]);
            }
          }
        }
      }
      free(expr_c);
      free(tz_c);
    }
  } else {
    char *manifest = fuzz_dup_cstr(in);
    femu_fn_registry_t reg;
    femu_fn_registry_init(&reg);
    (void)femu_fn_registry_load_manifest_json(&reg, manifest, in.len, "demo-project.appspot.com", 1767225600000LL,
                                              err, sizeof(err));
    (void)femu_fn_registry_find(&reg, "f");
    (void)femu_fn_registry_find_http(&reg, "us-central1", "f");
    femu_fn_registry_destroy(&reg);
    free(manifest);
  }
  FUZZ_REQUIRE(memchr(err, 0, sizeof(err)) != NULL);
  return 0;
}

#else
#error "Select one fuzz target with -DFEMU_FUZZ_TARGET_<NAME>"
#endif

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* サイズ0でも有効なポインタを渡す（NULL+0の算術を避ける）。 */
  static const uint8_t empty[1] = {0U};
  return fuzz_one(size > 0U ? data : empty, size);
}

#ifdef FEMU_FUZZ_STANDALONE
/* コーパス再生用のmain(): 引数のファイルを1つずつ読み、ターゲットに流す。 */
int main(int argc, char **argv) {
  size_t replayed = 0U;
  for (int i = 1; i < argc; i++) {
    FILE *f = fopen(argv[i], "rb");
    if (f == NULL) {
      fprintf(stderr, "cannot open %s\n", argv[i]);
      return 1;
    }
    fseek(f, 0, SEEK_END);
    long file_len = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (file_len < 0) {
      fclose(f);
      return 1;
    }
    /* 入力ちょうどの大きさで確保し、ASanが末尾越えの読み出しを検出できるようにする。 */
    uint8_t *buf = malloc(file_len > 0 ? (size_t)file_len : 1U);
    if (buf == NULL) {
      fclose(f);
      return 1;
    }
    size_t got = fread(buf, 1U, (size_t)file_len, f);
    fclose(f);
    if (got == (size_t)file_len) {
      uint8_t *exact = malloc(got > 0U ? got : 1U);
      if (exact != NULL) {
        if (got > 0U) memcpy(exact, buf, got);
        (void)LLVMFuzzerTestOneInput(exact, got);
        free(exact);
        replayed++;
      }
    }
    free(buf);
  }
  printf("replayed %zu inputs\n", replayed);
  return 0;
}
#endif
