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

#elif defined(FEMU_FUZZ_TARGET_WS)
#include "FemuWsSpec.h"
#include "femu_ws.h"
/* WebSocket（RFC 6455）: 先頭1バイトで上限を選び、残りをクライアントのバイト列として
 * フレーム解析・マスク解除・再組み立てに通す（femu_product_port.cのws_drainと同じ順）。
 * 解析できたフレームは、サーバー側の符号化で同じ長さに戻ることも確かめる。 */
static int fuzz_one(const uint8_t *data, size_t size) {
  if (size < 1U) return 0;
  static const size_t limits[4] = {0U, 3U, 125U, 70000U};
  size_t max = limits[data[0] % 4U];
  size_t len = size - 1U;
  uint8_t *buf = malloc(len > 0U ? len : 1U);
  FUZZ_REQUIRE(buf != NULL);
  if (len > 0U) memcpy(buf, data + 1, len);
  /* 同じバイト列をハンドシェイクの鍵としても使う（長さの上限と空白の扱い）。 */
  char accept[FEMU_WS_ACCEPT_KEY_CHARS + 1U];
  if (femu_ws_accept_key(femu_slice_from_bytes(buf, len), accept)) {
    FUZZ_REQUIRE(strlen(accept) == FEMU_WS_ACCEPT_KEY_CHARS && accept[27] == '=');
  } else {
    FUZZ_REQUIRE(len > 256U && accept[0] == '\0');
  }
  femu_ws_assembler_t a;
  femu_ws_assembler_init(&a, max);
  size_t off = 0U;
  while (off < len) {
    femu_ws_frame_t f;
    femu_ws_status_t st = femu_ws_decode_frame(buf + off, len - off, (uint64_t)max, &f);
    if (st == FEMU_WS_NEED_MORE) break;
    if (st != FEMU_WS_OK) {
      FUZZ_REQUIRE(st >= FEMU_WS_ERR_RESERVED_BITS && st <= FEMU_WS_ERR_TOO_BIG);
      uint16_t code = femu_ws_close_code_for(st);
      FUZZ_REQUIRE(FemuWsSpec_ws_close_code_sendable(code));
      break;
    }
    FUZZ_REQUIRE(f.consumed >= 6U && f.consumed <= len - off);
    FUZZ_REQUIRE(f.payload.len <= max && f.payload.ptr + f.payload.len == buf + off + f.consumed);
    FUZZ_REQUIRE(f.opcode <= 2U || (f.opcode >= 8U && f.opcode <= 10U));
    FUZZ_REQUIRE(f.opcode <= 2U || (f.fin && f.payload.len <= 125U));
    uint8_t hdr[FEMU_WS_MAX_SERVER_HEADER];
    size_t hn = femu_ws_encode_header(hdr, sizeof(hdr), f.opcode, (uint64_t)f.payload.len);
    /* The client's header is the server's plus the mask key, or longer for a non-minimal length. */
    FUZZ_REQUIRE(hn + 4U <= f.consumed - f.payload.len);
    FUZZ_REQUIRE((hdr[0] & 0x0FU) == f.opcode && (hdr[1] & 0x80U) == 0U);
    off += f.consumed;
    femu_ws_message_t m;
    st = femu_ws_assembler_push(&a, f.fin, f.opcode, f.payload, &m);
    if (st != FEMU_WS_OK) {
      FUZZ_REQUIRE(st >= FEMU_WS_ERR_UNKNOWN_OPCODE && st <= FEMU_WS_ERR_OOM);
      break;
    }
    if (m.kind == FEMU_WS_MSG_TEXT) FUZZ_REQUIRE(femu_utf8_validate(m.payload.ptr, m.payload.len));
    if (m.kind == FEMU_WS_MSG_TEXT || m.kind == FEMU_WS_MSG_BINARY) FUZZ_REQUIRE(m.payload.len <= max);
    if (m.kind == FEMU_WS_MSG_CLOSE && m.has_close_code) FUZZ_REQUIRE(FemuWsSpec_ws_close_code_sendable(m.close_code));
    FUZZ_REQUIRE(a.len <= max && a.cap <= max);
  }
  femu_ws_assembler_destroy(&a);
  free(buf);
  return 0;
}

#elif defined(FEMU_FUZZ_TARGET_PWHASH)
#include "femu_auth_internal.h"
#include "femu_pwhash.h"
/* 取り込みパスワードハッシュ（accounts:batchCreateのhashAlgorithm）: 入力を改行で
 * 「オプションのJSON」「passwordHashのbase64」「saltのbase64」「パスワード」に分ける。
 * - base64は、妥当と判定した文字列だけが復号でき、長さは入力の3/4を超えない。
 * - 受理したオプションは作業量の上限に収まる（BCRYPTと128バイト超のPBKDF出力を除く）。
 * - 上限に収まり導出が軽い仕様は、照合が決定的で、保存形式へ書いて読み戻した照合と一致する。 */
static bool fuzz_pwhash_cheap(const femu_pwhash_spec_t *spec, femu_slice_t hash) {
  switch (spec->algorithm) {
    case FEMU_PWHASH_MD5:
    case FEMU_PWHASH_SHA: return spec->rounds <= 64U;
    case FEMU_PWHASH_HMAC: return true;
    case FEMU_PWHASH_PBKDF: return spec->rounds <= 16U;
    case FEMU_PWHASH_FIREBASE_SCRYPT: return spec->memory_cost <= 6U && spec->rounds <= 2U;
    case FEMU_PWHASH_STANDARD_SCRYPT: return spec->log_n <= 6U && spec->block_size <= 2U && spec->parallelization <= 2U;
    case FEMU_PWHASH_BCRYPT:
      return hash.len > 7U && hash.ptr[0] == '$' && hash.ptr[4] == '0' && (hash.ptr[5] == '4' || hash.ptr[5] == '5') && hash.ptr[6] == '$';
    case FEMU_PWHASH_ARGON2: return spec->memory_kib <= 64U && spec->iterations <= 2U;
    default: return false;
  }
}

static int fuzz_one(const uint8_t *data, size_t size) {
  femu_arena_t arena;
  if (!femu_arena_init_bounded(&arena, 4096U, 16U * 1024U * 1024U)) return 0;
  femu_slice_t options_text, rest, hash_text, salt_text, password;
  fuzz_split(data, size, (uint8_t)'\n', &options_text, &rest);
  fuzz_split(rest.ptr, rest.len, (uint8_t)'\n', &hash_text, &rest);
  fuzz_split(rest.ptr, rest.len, (uint8_t)'\n', &salt_text, &password);
  femu_slice_t hash = femu_slice_from_bytes((const uint8_t *)"", 0U), salt = hash;
  bool hash_valid = femu_pwhash_base64_valid(hash_text);
  bool hash_read = femu_pwhash_base64_decode(hash_text, &arena, &hash);
  FUZZ_REQUIRE(!hash_read || hash_valid);
  FUZZ_REQUIRE(!hash_read || hash.len <= hash_text.len / 4U * 3U + 2U);
  if (!femu_pwhash_base64_decode(salt_text, &arena, &salt)) salt = femu_slice_from_bytes((const uint8_t *)"", 0U);
  femu_json_val_t options;
  femu_pwhash_spec_t spec;
  if (hash_read && femu_json_parse(femu_svc_arena_dup(&arena, options_text), &arena, &options) == FEMU_JSON_OK) {
    const char *refusal = femu_pwhash_spec_from_options(&options, &arena, &spec);
    if (refusal == NULL) {
      bool bounded = femu_pwhash_within_work_bounds(&spec, hash);
      FUZZ_REQUIRE(bounded || spec.algorithm == FEMU_PWHASH_BCRYPT ||
                   (spec.algorithm == FEMU_PWHASH_PBKDF && hash.len > FEMU_PWHASH_MAX_PBKDF_OUTPUT_BYTES));
      if (bounded && fuzz_pwhash_cheap(&spec, hash)) {
        bool first = femu_pwhash_verify(&spec, password, salt, hash);
        FUZZ_REQUIRE(first == femu_pwhash_verify(&spec, password, salt, hash));
        femu_slice_t stored;
        if (auth_imported_hash_encode(&spec, hash, salt, &arena, &stored)) {
          FUZZ_REQUIRE(auth_password_hash_is_imported(stored));
          auth_imported_verdict_t verdict = auth_imported_hash_check(true, stored, password, &arena);
          if (verdict != AUTH_IMPORTED_OOM) {
            bool keyless = spec.algorithm == FEMU_PWHASH_HMAC && spec.key.len == 0U;
            FUZZ_REQUIRE(verdict == (keyless ? AUTH_IMPORTED_FAILURE : (first ? AUTH_IMPORTED_MATCH : AUTH_IMPORTED_NO_MATCH)));
          }
        }
      }
    } else {
      FUZZ_REQUIRE(refusal[0] == '\0' || strlen(refusal) > 8U);
    }
  }
  /* 保存形式として読めない文字列は、導出せずに「一致しない」と答える。 */
  if (size < 64U && (size == 0U || memchr(data, '}', size) == NULL)) {
    FUZZ_REQUIRE(auth_imported_hash_check(true, femu_slice_from_bytes(data, size), password, &arena) != AUTH_IMPORTED_MATCH);
  }
  femu_arena_destroy(&arena);
  return 0;
}

#elif defined(FEMU_FUZZ_TARGET_PUBSUB)
#include "femu_ps_filter.h"
#include "femu_ps_label.h"
#include "femu_ps_message.h"
#include "femu_ps_name.h"
/* Pub/Sub（native/pubsub）: 先頭1バイトで対象を選び、残りを外部入力として渡す。
 * 0: 購読フィルタの構文解析と評価（256バイト超・入れ子・壊れたUTF-8を含む）。受理したら木の不変条件を確かめる。
 * 1: トピック名・購読名の解析。受理したら書き戻しが入力と一致する。
 * 2: メッセージの検査（0xFFで区切った鍵と値の組。0xFFはUTF-8に現れない）。受理したら鍵・値にNULが無い。
 * 3: ラベルの検査（0xFFで鍵と値に分ける）。 */
static size_t ps_split(const uint8_t *data, size_t size, femu_slice_t *parts, size_t max) {
  size_t n = 0U;
  size_t start = 0U;
  for (size_t i = 0U; i <= size && n < max; i++) {
    if (i == size || data[i] == 0xFFU) {
      parts[n++] = femu_slice_from_bytes(data + start, i - start);
      start = i + 1U;
    }
  }
  return n;
}

static int fuzz_one(const uint8_t *data, size_t size) {
  if (size < 1U) return 0;
  uint8_t mode = data[0] % 4U;
  const uint8_t *in = data + 1;
  size_t len = size - 1U;
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  if (mode == 0U) {
    femu_ps_filter_t *f = malloc(sizeof(*f));
    FUZZ_REQUIRE(f != NULL);
    if (femu_ps_filter_parse(f, in, len, &err)) {
      FUZZ_REQUIRE(len <= FEMU_PS_FILTER_MAX_BYTES && f->node_count <= len && f->strings_len <= len);
      FUZZ_REQUIRE(f->source_len == 0U || (f->source_len == len && memcmp(f->source, in, len) == 0));
      FUZZ_REQUIRE(f->node_count == 0U || f->root < f->node_count);
      for (uint16_t i = 0U; i < f->node_count; i++) {
        const femu_ps_filter_node_t *node = &f->nodes[i];
        if (node->kind >= FEMU_PS_FILTER_NOT) {
          FUZZ_REQUIRE(node->a < i && (node->kind == FEMU_PS_FILTER_NOT || node->b < i));
        } else {
          FUZZ_REQUIRE((size_t)node->a + node->b <= f->strings_len && (size_t)node->c + node->d <= f->strings_len);
        }
      }
      static const char *const keys[] = {"a", "b.with.dot", "", "AND"};
      static const char *const values[] = {"blue", "", "blue-1", "a\"b\\c"};
      femu_ps_attr_t attrs[4];
      for (size_t i = 0U; i < 4U; i++) {
        attrs[i].key = femu_slice_from_bytes((const uint8_t *)keys[i], strlen(keys[i]));
        attrs[i].value = femu_slice_from_bytes((const uint8_t *)values[i], strlen(values[i]));
      }
      bool all = femu_ps_filter_matches(f, attrs, 4U);
      bool none = femu_ps_filter_matches(f, NULL, 0U);
      FUZZ_REQUIRE(f->node_count != 0U || (all && none));
    } else {
      FUZZ_REQUIRE(err.code == FEMU_PS_INVALID_ARGUMENT && f->node_count == 0U);
    }
    free(f);
  } else if (mode == 1U) {
    femu_ps_name_t name;
    for (int kind = 0; kind < 2; kind++) {
      bool ok = kind == 0 ? femu_ps_topic_name_parse(femu_slice_from_bytes(in, len), &name, &err)
                          : femu_ps_subscription_name_parse(femu_slice_from_bytes(in, len), &name, &err);
      if (ok) {
        char back[600];
        size_t n = femu_ps_name_format(&name, kind == 0 ? "topics" : "subscriptions", back, sizeof(back));
        FUZZ_REQUIRE(n == len && memcmp(back, in, len) == 0);
        FUZZ_REQUIRE(memchr(name.id.ptr, 0, name.id.len) == NULL);
      } else {
        FUZZ_REQUIRE(err.code == FEMU_PS_INVALID_ARGUMENT);
      }
      femu_ps_error_reset(&err);
    }
  } else if (mode == 2U) {
    femu_slice_t parts[64];
    size_t n = ps_split(in, len, parts, 64U);
    femu_ps_attr_t attrs[31];
    size_t count = 0U;
    for (size_t i = 1U; i + 1U < n && count < 31U; i += 2U) {
      bool dup = femu_ps_attr_find(attrs, count, parts[i]) != NULL;
      if (!dup) attrs[count++] = (femu_ps_attr_t){parts[i], parts[i + 1U]};
    }
    femu_ps_message_t msg = {parts[0], attrs, count, n % 2U == 0U && n > 0U ? parts[n - 1U] : parts[0]};
    if (femu_ps_message_validate(&msg, &err)) {
      for (size_t i = 0U; i < count; i++) {
        FUZZ_REQUIRE(attrs[i].key.len > 0U && memchr(attrs[i].key.ptr, 0, attrs[i].key.len) == NULL);
        FUZZ_REQUIRE(attrs[i].value.len == 0U || memchr(attrs[i].value.ptr, 0, attrs[i].value.len) == NULL);
      }
    } else {
      FUZZ_REQUIRE(err.code == FEMU_PS_INVALID_ARGUMENT && (err.message != NULL || err.out_of_memory));
    }
  } else {
    femu_slice_t parts[2];
    size_t n = ps_split(in, len, parts, 2U);
    femu_slice_t value = n == 2U ? parts[1] : femu_slice_from_bytes(in, 0U);
    if (femu_ps_label_validate(parts[0], value, &err)) {
      FUZZ_REQUIRE(parts[0].len > 0U && parts[0].len <= 63U * 4U && value.len <= 63U * 4U);
    } else {
      FUZZ_REQUIRE(err.code == FEMU_PS_INVALID_ARGUMENT);
    }
  }
  femu_ps_error_reset(&err);
  return 0;
}

#elif defined(FEMU_FUZZ_TARGET_PS_PB)
#include "femu_arena.h"
#include "femu_ps_pb_resource.h"
#include "generated/femu_ps_pb_schema.h"
/* Pub/Subのprotobuf符号化（native/pubsub/femu_ps_pb_wire.c）: 先頭1バイトでメッセージ型（87種）、次の1バイトで
 * アリーナの上限（小さい上限では資源エラーの経路を通す）を選び、残りを外部入力として復号する。
 * 受理したら: 符号化の長さが`encoded_len`と一致する。符号化したものは必ず復号でき、もう一度符号化しても同じバイト列になる。
 * Topic・Subscription・UpdateTopicRequest・UpdateSubscriptionRequestは未対応フィールドの検査も通す。
 * 拒否したら: prostの拒否（文言あり、スタックは101以下）か資源エラーのどちらか。 */
static int fuzz_one(const uint8_t *data, size_t size) {
  if (size < 2U) return 0;
  const femu_ps_pb_desc_t *desc = &femu_ps_pb_descs[data[0] % (uint32_t)FEMU_PS_PB_T_COUNT];
  size_t bound = (data[1] & 1U) != 0U ? (size_t)2048U : (size_t)8U * 1024U * 1024U;
  const uint8_t *in = data + 2;
  size_t len = size - 2U;
  femu_arena_t arena;
  if (!femu_arena_init_bounded(&arena, 1024U, bound)) return 0;
  femu_ps_pb_error_t perr;
  femu_ps_pb_msg_t *msg = femu_ps_pb_decode(&arena, desc, in, len, &perr);
  if (msg == NULL) {
    FUZZ_REQUIRE(perr.status == FEMU_PS_PB_ERR_DECODE || perr.status == FEMU_PS_PB_ERR_RESOURCE);
    FUZZ_REQUIRE(perr.stack_len <= 101U);
    FUZZ_REQUIRE(perr.status != FEMU_PS_PB_ERR_DECODE || perr.description[0] != '\0');
    femu_ps_buf_t text;
    femu_ps_buf_init(&text);
    femu_ps_pb_error_format(&perr, &text);
    FUZZ_REQUIRE(text.failed || text.len > 0U);
    femu_ps_buf_free(&text);
    femu_arena_destroy(&arena);
    return 0;
  }
  femu_ps_buf_t first;
  femu_ps_buf_init(&first);
  if (femu_ps_pb_encode(msg, &first)) {
    FUZZ_REQUIRE(femu_ps_pb_encoded_len(msg) == (uint64_t)first.len);
    femu_arena_t again_arena;
    if (femu_arena_init_bounded(&again_arena, 1024U, (size_t)64U * 1024U * 1024U)) {
      femu_ps_pb_msg_t *again = femu_ps_pb_decode(&again_arena, desc, (const uint8_t *)first.ptr, first.len, &perr);
      FUZZ_REQUIRE(again != NULL);
      femu_ps_buf_t second;
      femu_ps_buf_init(&second);
      if (femu_ps_pb_encode(again, &second)) {
        FUZZ_REQUIRE(second.len == first.len && (first.len == 0U || memcmp(first.ptr, second.ptr, first.len) == 0));
      }
      femu_ps_buf_free(&second);
      femu_arena_destroy(&again_arena);
    }
  }
  femu_ps_buf_free(&first);
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  bool ok = true;
  if (desc == FEMU_PS_PB_DESC_TOPIC) {
    ok = femu_ps_pb_validate_topic_options(msg, (data[1] & 2U) != 0U, &err);
  } else if (desc == FEMU_PS_PB_DESC_SUBSCRIPTION) {
    ok = femu_ps_pb_validate_subscription_options(msg, &err);
  } else if (desc == FEMU_PS_PB_DESC_UPDATE_TOPIC_REQUEST) {
    ok = femu_ps_pb_validate_topic_update_options(msg, (data[1] & 2U) != 0U, &err);
  } else if (desc == FEMU_PS_PB_DESC_UPDATE_SUBSCRIPTION_REQUEST) {
    ok = femu_ps_pb_validate_subscription_update_mask(
        femu_ps_pb_sub(msg, FEMU_PS_PB_UPDATE_SUBSCRIPTION_REQUEST__UPDATE_MASK), &err);
  } else if (desc == FEMU_PS_PB_DESC_DURATION) {
    femu_ps_pb_time_t t;
    ok = femu_ps_pb_duration_read(msg, (data[1] & 2U) != 0U, &t, &err);
    FUZZ_REQUIRE(!ok || (t.seconds >= 0 && t.nanos >= 0 && t.nanos <= 999999999));
  }
  FUZZ_REQUIRE(ok == (err.code == FEMU_PS_OK));
  FUZZ_REQUIRE(ok || err.code == FEMU_PS_UNIMPLEMENTED || err.code == FEMU_PS_INVALID_ARGUMENT);
  femu_ps_error_reset(&err);
  femu_arena_destroy(&arena);
  return 0;
}

#elif defined(FEMU_FUZZ_TARGET_RTDB_REGEX)
#include "../rtdb12b/femu_rtdb_regex_probe.h"
#include "../rtdb12b/femu_rtdb_java21_case.c"
#include "../rtdb12b/femu_rtdb_regex_admission.c"
#include "../rtdb12b/femu_rtdb_regex_admission_dfa.c"
/* RTDBのRulesの正規表現リテラルの受け入れ判定: 先頭1バイトがフラグ（bit0が`/i`）、残りがパターン。
   製品の判定（rt12b_admit経由のfemu_rtdb_rules_regex_admit）と、テスト専用の第2実装（test/rtdb12b）に同じ入力を掛け、
   答えが一致すること（どちらかが自前の上限で止まった場合は、製品が受理していないこと）を確かめる。
   第2実装については、既定の上限と小さい上限の両方で判定し、作業量とメモリが上限に収まること、同じ入力は同じ答えに
   なること、小さい上限が答えを変えるなら必ず「上限超過」になること（拒否が受理に化けない）も確かめる。 */
static int fuzz_one(const uint8_t *data, size_t size) {
  if (size == 0U) return 0;
  bool ci = (data[0] & 1U) != 0U;
  const uint8_t *pattern = data + 1;
  size_t len = size - 1U;

  femu_rtdb_regex_admission_t full, again, small;
  femu_rtdb_err_t err = femu_rtdb_regex_admission_check(pattern, len, ci, NULL, &full);
  FUZZ_REQUIRE((err == FEMU_RTDB_OK) == (full.kind != FEMU_RTDB_REGEX_UNCHECKED_OOM));
  FUZZ_REQUIRE(full.kind <= FEMU_RTDB_REGEX_UNCHECKED_OOM);
  FUZZ_REQUIRE(full.message == femu_rtdb_regex_admission_message(full.kind));
  FUZZ_REQUIRE((full.kind == FEMU_RTDB_REGEX_ADMITTED) == (full.message == NULL));
  FUZZ_REQUIRE(full.work <= FEMU_RTDB_REGEX_DEFAULT_MAX_WORK);
  FUZZ_REQUIRE(full.peak_bytes <= FEMU_RTDB_REGEX_DEFAULT_MAX_BYTES);

  (void)femu_rtdb_regex_admission_check(pattern, len, ci, NULL, &again);
  if (full.kind != FEMU_RTDB_REGEX_UNCHECKED_OOM && again.kind != FEMU_RTDB_REGEX_UNCHECKED_OOM) {
    FUZZ_REQUIRE(again.kind == full.kind && again.work == full.work && again.peak_bytes == full.peak_bytes);
  }

  femu_rtdb_regex_admission_limits_t limits = {.max_work = 1U + ((uint64_t)(data[0] >> 1) << 9), .max_bytes = (size_t)1U << 20};
  (void)femu_rtdb_regex_admission_check(pattern, len, ci, &limits, &small);
  FUZZ_REQUIRE(small.work <= limits.max_work && small.peak_bytes <= limits.max_bytes);
  if (small.kind != FEMU_RTDB_REGEX_UNCHECKED_OOM && full.kind != FEMU_RTDB_REGEX_UNCHECKED_OOM) {
    FUZZ_REQUIRE(small.kind == full.kind || small.kind == FEMU_RTDB_REGEX_REFUSED_LIMIT);
  }

  rt12b_answer_t product = rt12b_admit(pattern, len, ci);
  FUZZ_REQUIRE(product != RT12B_UNKNOWN);
  if (product != RT12B_OOM && full.kind != FEMU_RTDB_REGEX_UNCHECKED_OOM) {
    switch (full.kind) {
      case FEMU_RTDB_REGEX_ADMITTED: FUZZ_REQUIRE(product == RT12B_OK || product == RT12B_LIMIT); break;
      case FEMU_RTDB_REGEX_REFUSED_RESOURCE: FUZZ_REQUIRE(product == RT12B_RESOURCE || product == RT12B_LIMIT); break;
      case FEMU_RTDB_REGEX_REFUSED_CASE_RANGE: FUZZ_REQUIRE(product == RT12B_CASE_RANGE || product == RT12B_LIMIT); break;
      case FEMU_RTDB_REGEX_REFUSED_GRAMMAR: FUZZ_REQUIRE(product == RT12B_GRAMMAR || product == RT12B_LIMIT); break;
      case FEMU_RTDB_REGEX_REFUSED_ENCODING: FUZZ_REQUIRE(product == RT12B_ENCODING); break;
      default: break; /* 第2実装の上限: 比べる答えが無い */
    }
  }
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
