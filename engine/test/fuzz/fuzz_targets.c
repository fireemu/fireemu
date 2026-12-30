/* Shared fuzz harness for libFuzzer / AFL++.
 *
 * All targets live in one file; select one at build time with -DFEMU_FUZZ_TARGET_<NAME>
 * (scripts/run-fuzz.sh builds and runs each target in sequence).
 * Targets layers that directly parse untrusted bytes (JSON, HTTP/1.1, HPACK/gRPC, RE2, CEL,
 * and Functions config parsers), checking memory safety and UB with ASan+UBSan and
 * round-trip invariants via abort() in the harness.
 *
 * With -DFEMU_FUZZ_STANDALONE, includes a main() that replays corpus files without libFuzzer
 * (used for regression corpus replay on Apple clang, which lacks the libFuzzer runtime). */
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

/* Split input in two at the first separator byte (second half is empty if absent). */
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

/* Heap-duplicate input for APIs expecting a NUL-terminated C string (lets ASan catch over-reads). */
__attribute__((unused)) static char *fuzz_dup_cstr(femu_slice_t s) {
  char *out = malloc(s.len + 1U);
  FUZZ_REQUIRE(out != NULL);
  if (s.len > 0U) memcpy(out, s.ptr, s.len);
  out[s.len] = '\0';
  return out;
}

#if defined(FEMU_FUZZ_TARGET_JSON)
/* JSON: canonicalized output of any accepted input must re-parse and re-emit identical bytes. */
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
/* HTTP/1.1: parse a raw request and pass accepted ones straight into the service-layer REST
 * dispatchers (Firestore, Auth, Storage, Rules). */
static int fuzz_one(const uint8_t *data, size_t size) {
  femu_http1_req_t req;
  memset(&req, 0, sizeof(req));
  /* As the listeners parse: with caller-owned bytes for the origin-form of `http://host?q`, so that target reaches the
   * dispatcher as `/?q` (the entry points without them answer it FEMU_WIRE_ERR_OOM). A single-label Host is admitted
   * as before. */
  static uint8_t origin_bytes[FEMU_HTTP1_MAX_HEADER_BYTES];
  femu_http1_origin_t origin = {origin_bytes, sizeof(origin_bytes), 0U};
  femu_host_policy_t policy;
  memset(&policy, 0, sizeof(policy));
  policy.single_label = true;
  if (femu_http1_parse_request_with_policy(femu_slice_from_bytes(data, size), 1024U * 1024U, &policy, false, &origin,
                                           &req) != FEMU_WIRE_OK) {
    return 0;
  }
  femu_arena_t arena;
  if (!femu_arena_init_bounded(&arena, 8192U, 64U * 1024U * 1024U)) return 0;
  femu_cow_btree_t tree;
  femu_btree_init(&tree);
  femu_services_t svc;
  if (femu_services_init(&svc, &tree)) {
    femu_i128_t now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
    /* Replay the same request a second time to verify it is safe on top of state created by the first. */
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
static bool fuzz_accept_field(void *ctx, femu_slice_t name, femu_slice_t value) {
  (void)ctx;
  (void)name;
  (void)value;
  return true;
}

/* HTTP/2, HPACK, gRPC: frame header, HPACK header block (dynamic table shared across 2 blocks),
 * gRPC message framing, REST path decomposition, and connection protocol detection. */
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
  /* The frame check and the decoder agree on when a message is whole, and only gzip may grow or fail after it. */
  for (uint8_t encoding = 0U; encoding < 4U; encoding++) {
    uint32_t wire = 0U;
    femu_wire_err_t head = femu_grpc_frame(in, encoding, &wire);
    femu_wire_err_t body = femu_grpc_decode(in, encoding, &arena, &payload, &consumed);
    if (head != FEMU_WIRE_OK) FUZZ_REQUIRE(body == head && consumed == 0U && payload.len == 0U);
    if (head == FEMU_WIRE_OK && encoding != FEMU_ENCODING_GZIP) FUZZ_REQUIRE(body == FEMU_WIRE_OK && payload.ptr == in.ptr + 5);
    if (body == FEMU_WIRE_OK) {
      FUZZ_REQUIRE(consumed == 5U + (size_t)wire && consumed <= size && payload.len <= FEMU_FIRESTORE_MAX_REQUEST_BYTES);
      for (size_t i = 0U; i < payload.len; i += 4096U) (void)*(volatile const uint8_t *)(payload.ptr + i);
    }
    femu_arena_reset_state(&arena);
  }

  femu_hpack_table_t dyn;
  femu_hpack_table_init(&dyn, 4096U);
  femu_h2_req_headers_t headers;
  femu_slice_t first, second;
  fuzz_split(data, size, 0xFFU, &first, &second);
  /* The request decoder is the field decoder plus request checks: both see an HPACK error at the same block and
   * leave the table in the same state. */
  static femu_hpack_table_t pure;
  femu_hpack_table_init(&pure, 4096U);
  femu_wire_err_t r1 = femu_hpack_decode_request_headers_ex(first, &dyn, &arena, &headers);
  bool rejected = false;
  femu_wire_err_t p1 = femu_hpack_decode_fields(first, &pure, &arena, false, fuzz_accept_field, NULL, &rejected);
  FUZZ_REQUIRE(!rejected && (r1 == FEMU_WIRE_ERR_HPACK) == (p1 == FEMU_WIRE_ERR_HPACK));
  if (p1 == FEMU_WIRE_OK) {
    FUZZ_REQUIRE(pure.count == dyn.count && pure.used_bytes == dyn.used_bytes && pure.max_bytes == dyn.max_bytes);
  }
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
/* gRPC unary and server-streaming RPCs: pass "method\nProtobuf body" to the Firestore gRPC dispatcher. */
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
/* RE2: "pattern\ntext\nreplacement". Run full-match, replace, and split on compiled patterns. */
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
      /* A 4-byte supplementary UTF-8 scalar split mid-surrogate emits two 3-byte
       * lone-surrogate / U+FFFD encodings (4 -> 6 bytes). */
      FUZZ_REQUIRE(total <= text.len + (text.len / 4U) * 2U);
    }
    femu_arena_destroy(&arena);
  }
  femu_re2_destroy(&prog);
  return 0;
}

#elif defined(FEMU_FUZZ_TARGET_CEL)
/* CEL: compile security rule source (including error location reporting). */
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
/* Cloud Functions: first byte selects target.
 * 0: path pattern parse and match  1: dotenv  2: cron/Groc schedule  3: function manifest JSON */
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
    /* Embedded NUL cannot be represented in C-string APIs, so discard such inputs. */
    if (memchr(expr.ptr, 0, expr.len) == NULL && memchr(tz.ptr, 0, tz.len) == NULL) {
      char *expr_c = fuzz_dup_cstr(expr);
      char *tz_c = fuzz_dup_cstr(tz);
      femu_fn_schedule_t sched;
      for (unsigned strict = 0; strict < 2; ++strict) {
        if (!femu_fn_schedule_parse(strict != 0, expr_c, tz.len > 0U ? tz_c : NULL, &sched, err, sizeof(err))) continue;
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
    (void)femu_fn_registry_find(&reg, "f", NULL);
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
/* WebSocket (RFC 6455): first byte selects limits, remainder is fed as client bytes through
 * frame parsing, unmasking, and reassembly (same order as ws_drain in femu_product_port.c).
 * Also verifies parsed frames re-encode to the same length on the server side. */
static int fuzz_one(const uint8_t *data, size_t size) {
  if (size < 1U) return 0;
  static const size_t limits[4] = {0U, 3U, 125U, 70000U};
  size_t max = limits[data[0] % 4U];
  size_t len = size - 1U;
  uint8_t *buf = malloc(len > 0U ? len : 1U);
  FUZZ_REQUIRE(buf != NULL);
  if (len > 0U) memcpy(buf, data + 1, len);
  /* Reuse the same bytes as the handshake key. Any length is allowed; reject only if it contains
   * bytes refused by the reference HeaderValue::to_str (control chars other than tab, 0x7F, >= 0x80). */
  bool key_ok = true;
  for (size_t i = 0U; i < len; i++) {
    if (buf[i] == 0x7FU || (buf[i] < 0x20U && buf[i] != '\t') || buf[i] >= 0x80U) key_ok = false;
  }
  char accept[FEMU_WS_ACCEPT_KEY_CHARS + 1U];
  bool accepted = femu_ws_accept_key(femu_slice_from_bytes(buf, len), accept);
  FUZZ_REQUIRE(accepted == key_ok);
  if (accepted) {
    FUZZ_REQUIRE(strlen(accept) == FEMU_WS_ACCEPT_KEY_CHARS && accept[27] == '=');
  } else {
    FUZZ_REQUIRE(accept[0] == '\0');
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
/* Imported password hashes (hashAlgorithm in accounts:batchCreate): split input on newlines into
 * options JSON, passwordHash base64, salt base64, and password.
 * - Only strings deemed valid base64 decode, and decoded length never exceeds 3/4 of input.
 * - Accepted options stay within work limits (except BCRYPT and PBKDF outputs over 128 bytes).
 * - For lightweight specs within limits, verification is deterministic and matches round-tripping through storage format. */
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
  /* Strings that do not parse as storage format return mismatch without deriving. */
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
/* Pub/Sub (native/pubsub): first byte selects target; remainder is untrusted input.
 * 0: subscription filter parse and eval (including >256 bytes, nesting, invalid UTF-8); verify AST invariants if accepted.
 * 1: topic/subscription name parsing; if accepted, formatting matches input.
 * 2: message validation (0xFF-delimited key/value pairs; 0xFF never appears in UTF-8); accepted keys/values contain no NUL.
 * 3: label validation (0xFF splits key and value). */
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
    femu_ps_message_t msg = {parts[0], attrs, count, n % 2U == 0U && n > 0U ? parts[n - 1U] : parts[0], 0U};
    if (femu_ps_message_validate(&msg, false, FEMU_PS_USER_PUBLISH, &err)) {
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
/* Pub/Sub protobuf codec (native/pubsub/femu_ps_pb_wire.c): first byte picks message type (87 kinds),
 * second byte picks arena bound (small bound exercises resource-error paths), remainder is decoded.
 * If accepted: encoded length matches encoded_len, encoded bytes decode and re-encode identically.
 * Topic, Subscription, UpdateTopicRequest, and UpdateSubscriptionRequest also run unsupported-field checks.
 * If rejected: either a prost decode error (non-empty description, stack <= 101) or a resource error. */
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
/* RTDB Rules regex literal admission: first byte holds flags (bit0 is `/i`), remainder is pattern.
   Feed the same input to the product check (femu_rtdb_rules_regex_admit via rt12b_admit) and the test-only
   second implementation (test/rtdb12b), verifying they agree (if either hits its own limit, the product
   must not accept). For the second implementation, run with both default and smaller limits to verify work
   and memory stay within bounds, determinism holds, and a smaller limit can only turn a decision into
   limit-exceeded (never turning rejection into acceptance). */
#define RT12B_FUZZ_PRODUCT_STEPS 1000000U
#define RT12B_FUZZ_SECOND_WORK (1ULL << 20)
static int fuzz_one(const uint8_t *data, size_t size) {
  if (size == 0U) return 0;
  bool ci = (data[0] & 1U) != 0U;
  const uint8_t *pattern = data + 1;
  size_t len = size - 1U;

  /* Lowered bounds on both sides keep one input under the fuzzer's 10 s timeout under ASan (at the full bounds,
     the product takes seconds of native CPU on nested counts of wide classes and the second implementation more);
     a lowered bound only turns an answer into its bound's refusal, which the comparison below allows. The full
     bounds are measured by verification/rtdb-12b/measure_regex_bounds.py and asked by the differential oracle. */
  femu_rtdb_rules_regex_debug_max_work(RT12B_FUZZ_PRODUCT_STEPS);
  const femu_rtdb_regex_admission_limits_t bounds = {RT12B_FUZZ_SECOND_WORK, FEMU_RTDB_REGEX_DEFAULT_MAX_BYTES};
  femu_rtdb_regex_admission_t full, again, small;
  femu_rtdb_err_t err = femu_rtdb_regex_admission_check(pattern, len, ci, &bounds, &full);
  FUZZ_REQUIRE((err == FEMU_RTDB_OK) == (full.kind != FEMU_RTDB_REGEX_UNCHECKED_OOM));
  FUZZ_REQUIRE(full.kind <= FEMU_RTDB_REGEX_UNCHECKED_OOM);
  FUZZ_REQUIRE(full.message == femu_rtdb_regex_admission_message(full.kind));
  FUZZ_REQUIRE((full.kind == FEMU_RTDB_REGEX_ADMITTED) == (full.message == NULL));
  FUZZ_REQUIRE(full.work <= RT12B_FUZZ_SECOND_WORK);
  FUZZ_REQUIRE(full.peak_bytes <= FEMU_RTDB_REGEX_DEFAULT_MAX_BYTES);

  (void)femu_rtdb_regex_admission_check(pattern, len, ci, &bounds, &again);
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
      default: break; /* Second-implementation limit: no answer to compare against. */
    }
  }
  return 0;
}

#elif defined(FEMU_FUZZ_TARGET_PS_REGISTRY)
#include "femu_arena.h"
#include "femu_ps_pb_delivery.h"
#include "femu_ps_registry.h"
#include "generated/femu_ps_pb_schema.h"
/* Pub/Sub registry (native/pubsub/femu_ps_registry.c) and delivery message conversion (femu_ps_pb_delivery.c).
 * First byte picks profile (bit0: strict) and path (bit1-2).
 * Path 0: read remainder as an op sequence on one registry (names from a small set induce collisions, recreates, deletes).
 *         After each op: successful create exists with readable policy; deleting a topic makes its subscriptions report
 *         `_deleted-topic_` and clears the topic's subscription list; SetIamPolicy with mismatched etag leaves policy unchanged;
 *         exhausting strict pagination visits every item once in name order; failures always carry a code.
 * Path 1: decode remainder as Subscription; if valid, register and re-serialize (must encode).
 * Path 2: decode remainder as an ack token (accepted ones round-trip); also exercise push endpoint validation.
 * Path 3: parse remainder as Pull, Acknowledge, ModifyAckDeadline, StreamingPull, Seek, UpdateSnapshot, or UpdateSubscription. */
static femu_slice_t psr_s(const char *text) {
  return femu_slice_from_bytes((const uint8_t *)text, strlen(text));
}

static const char *const kPsrTopics[] = {"projects/p-one/topics/t-0", "projects/p-one/topics/t-1",
                                         "projects/q-two/topics/t-0", "projects/p-one/topics/ab"};
static const char *const kPsrSubs[] = {"projects/p-one/subscriptions/s-0", "projects/p-one/subscriptions/s-1",
                                       "projects/p-one/subscriptions/s-2", "projects/q-two/subscriptions/s-0",
                                       "projects/p-one/subscriptions/1x"};
static const char *const kPsrSnaps[] = {"projects/p-one/snapshots/n-0", "projects/q-two/snapshots/n-0", "",
                                        "projects/p-one/snapshots/goog-x"};

static void psr_check_failure(bool ok, femu_ps_error_t *err) {
  FUZZ_REQUIRE(ok == (err->code == FEMU_PS_OK));
  FUZZ_REQUIRE(ok || err->message != NULL || err->out_of_memory);
  femu_ps_error_reset(err);
}

/* Walks every strict page of `names` with `page_size` and requires the pages to partition the list in order. */
static void psr_walk_pages(femu_ps_registry_t *reg, const char *context, const femu_ps_names_t *names,
                           int32_t page_size) {
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  char token[FEMU_PS_PAGE_TOKEN_LEN + 1U];
  token[0] = '\0';
  size_t seen = 0U;
  for (size_t guard = 0U; guard <= names->count; guard++) {
    femu_ps_page_t page;
    bool ok = femu_ps_registry_paginate(reg, psr_s(context), names->items, names->count, page_size, psr_s(token), true,
                                        &page, &err);
    if (!ok) {
      /* Only memory can fail here: the size is valid and the token was just issued. */
      FUZZ_REQUIRE(err.code == FEMU_PS_RESOURCE_EXHAUSTED);
      femu_ps_error_reset(&err);
      return;
    }
    FUZZ_REQUIRE(page.first == seen && page.count <= (size_t)page_size);
    seen += page.count;
    if (page.next_page_token.len == 0U) {
      FUZZ_REQUIRE(seen == names->count);
      return;
    }
    FUZZ_REQUIRE(page.count == (size_t)page_size && page.next_page_token.len == FEMU_PS_PAGE_TOKEN_LEN);
    memcpy(token, page.next_page_token.ptr, FEMU_PS_PAGE_TOKEN_LEN);
    token[FEMU_PS_PAGE_TOKEN_LEN] = '\0';
  }
  FUZZ_REQUIRE(false);
}

static void psr_op_create_topic(femu_ps_registry_t *reg, femu_slice_t topic, femu_ps_error_t *err) {
  femu_ps_topic_t t;
  memset(&t, 0, sizeof(t));
  t.name = topic;
  bool ok = femu_ps_registry_create_topic(reg, &t, err);
  if (ok) {
    femu_ps_policy_t policy;
    FUZZ_REQUIRE(femu_ps_registry_topic_exists(reg, topic));
    FUZZ_REQUIRE(femu_ps_registry_get_policy(reg, topic, &policy, err) && policy.etag.len == 4U);
    FUZZ_REQUIRE(!policy.has_version && policy.binding_count == 0U);
  }
  psr_check_failure(ok, err);
}

static void psr_op_delete_topic(femu_ps_registry_t *reg, femu_slice_t topic, femu_ps_error_t *err) {
  femu_ps_names_t attached = {NULL, 0U};
  bool listed = femu_ps_registry_topic_subscriptions(reg, topic, &attached, err);
  femu_ps_error_reset(err);
  bool ok = femu_ps_registry_delete_topic(reg, topic, err);
  if (ok) {
    FUZZ_REQUIRE(!femu_ps_registry_topic_exists(reg, topic));
    for (size_t i = 0U; listed && i < attached.count; i++) {
      femu_slice_t reported = femu_ps_registry_reported_topic(reg, attached.items[i]);
      FUZZ_REQUIRE(reported.len == 15U && memcmp(reported.ptr, "_deleted-topic_", 15U) == 0);
    }
    femu_ps_names_t after = {NULL, 0U};
    femu_ps_error_t probe;
    femu_ps_error_init(&probe);
    if (femu_ps_registry_topic_subscriptions(reg, topic, &after, &probe)) FUZZ_REQUIRE(after.count == 0U);
    femu_ps_names_free(&after);
    femu_ps_error_reset(&probe);
  }
  femu_ps_names_free(&attached);
  psr_check_failure(ok, err);
}

static void psr_op_create_subscription(femu_ps_registry_t *reg, femu_slice_t sub, femu_slice_t topic, uint8_t a,
                                       uint8_t b, femu_ps_error_t *err) {
  femu_ps_subscription_config_t c;
  memset(&c, 0, sizeof(c));
  c.name = sub;
  c.topic = topic;
  c.ack_deadline_seconds = (uint32_t)(a >> 2U) * 12U;
  c.retain_acked_messages = (b & 0x80U) != 0U;
  c.has_message_retention = (b & 0x40U) != 0U;
  c.message_retention.seconds = (int64_t)(b >> 3U) * 100000LL;
  c.has_retry_policy = (b & 0x20U) != 0U;
  c.retry_minimum_backoff.seconds = (int64_t)(a >> 4U) * 50LL;
  c.retry_maximum_backoff.seconds = (int64_t)(a >> 2U) * 12LL;
  c.has_dead_letter_policy = (a & 0x08U) != 0U;
  c.dead_letter_topic = psr_s(kPsrTopics[(a >> 4U) % 4U]);
  c.max_delivery_attempts = (uint32_t)(b >> 1U);
  bool ok = femu_ps_registry_create_subscription(reg, &c, err);
  if (ok) {
    femu_ps_subscription_config_t got;
    FUZZ_REQUIRE(femu_ps_registry_get_subscription(reg, sub, &got, err));
    FUZZ_REQUIRE(got.ack_deadline_seconds >= 10U && got.ack_deadline_seconds <= 600U);
    FUZZ_REQUIRE(got.topic.len == topic.len && memcmp(got.topic.ptr, topic.ptr, topic.len) == 0);
  }
  psr_check_failure(ok, err);
}

static void psr_op_update_subscription(femu_ps_registry_t *reg, femu_slice_t sub, uint8_t a, bool strict,
                                       femu_ps_error_t *err) {
  femu_ps_subscription_update_t u;
  memset(&u, 0, sizeof(u));
  u.set_ack_deadline = (a & 1U) != 0U;
  u.ack_deadline_seconds = (uint32_t)a * 3U;
  u.set_retry_policy = (a & 2U) != 0U;
  u.has_retry_policy = (a & 4U) != 0U;
  u.retry_maximum_backoff.seconds = (int64_t)a * 3LL;
  u.set_message_retention = (a & 8U) != 0U;
  u.has_message_retention = (a & 16U) != 0U;
  u.message_retention.seconds = (int64_t)a * 20000LL;
  femu_ps_subscription_config_t before, after;
  bool had = femu_ps_registry_get_subscription(reg, sub, &before, err);
  uint32_t ack_before = had ? before.ack_deadline_seconds : 0U;
  femu_ps_error_reset(err);
  bool ok = femu_ps_registry_update_subscription(reg, sub, &u, strict, err);
  if (!ok && had) {
    femu_ps_error_t probe;
    femu_ps_error_init(&probe);
    /* A refused update changes nothing. */
    FUZZ_REQUIRE(femu_ps_registry_get_subscription(reg, sub, &after, &probe));
    FUZZ_REQUIRE(after.ack_deadline_seconds == ack_before);
    femu_ps_error_reset(&probe);
  }
  psr_check_failure(ok, err);
}

/* A write with the live etag changes the etag; a stale one changes nothing. */
static void psr_op_policy(femu_ps_registry_t *reg, femu_slice_t resource, uint8_t a, femu_ps_error_t *err) {
  femu_ps_policy_t policy;
  if (!femu_ps_registry_get_policy(reg, resource, &policy, err)) {
    femu_ps_error_reset(err);
    return;
  }
  char live[FEMU_PS_ETAG_MAX_LEN + 1U];
  size_t live_len = policy.etag.len;
  FUZZ_REQUIRE(live_len <= FEMU_PS_ETAG_MAX_LEN);
  memcpy(live, policy.etag.ptr, live_len);
  femu_slice_t member = psr_s("user:a@example.com");
  femu_ps_binding_t binding = {psr_s("roles/pubsub.publisher"), &member, 1U};
  bool stale = (a & 2U) != 0U;
  femu_slice_t etag = stale ? psr_s("AAAAAAAA") : femu_slice_from_bytes((const uint8_t *)live, live_len);
  bool ok = femu_ps_registry_set_policy(reg, resource, etag, true, 1U, &binding, (a & 4U) != 0U ? 1U : 0U, &policy,
                                        err);
  FUZZ_REQUIRE(!stale || !ok);
  if (ok) FUZZ_REQUIRE(policy.etag.len != live_len || memcmp(policy.etag.ptr, live, live_len) != 0);
  if (!ok && err->code == FEMU_PS_FAILED_PRECONDITION) {
    femu_ps_error_t probe;
    femu_ps_error_init(&probe);
    FUZZ_REQUIRE(femu_ps_registry_get_policy(reg, resource, &policy, &probe));
    FUZZ_REQUIRE(policy.etag.len == live_len && memcmp(policy.etag.ptr, live, live_len) == 0);
    femu_ps_error_reset(&probe);
  }
  psr_check_failure(ok, err);
}

static void psr_op_list(femu_ps_registry_t *reg, uint8_t a, uint8_t b) {
  femu_ps_names_t names = {NULL, 0U};
  bool first = (a & 1U) != 0U;
  bool topics = (a & 2U) != 0U;
  femu_slice_t project = psr_s(first ? "p-one" : "q-two");
  bool ok = topics ? femu_ps_registry_list_topics(reg, project, &names)
                   : femu_ps_registry_list_subscriptions(reg, project, &names);
  if (ok) {
    for (size_t i = 1U; i < names.count; i++) {
      size_t n = names.items[i - 1U].len < names.items[i].len ? names.items[i - 1U].len : names.items[i].len;
      int c = memcmp(names.items[i - 1U].ptr, names.items[i].ptr, n);
      FUZZ_REQUIRE(c < 0 || (c == 0 && names.items[i - 1U].len < names.items[i].len));
    }
    const char *context = topics ? (first ? "projects/p-one/topics" : "projects/q-two/topics")
                                 : (first ? "projects/p-one/subscriptions" : "projects/q-two/subscriptions");
    psr_walk_pages(reg, context, &names, (int32_t)(b % 3U) + 1);
  }
  femu_ps_names_free(&names);
}

static void psr_ops(const uint8_t *in, size_t len, bool strict) {
  femu_ps_registry_t *reg = femu_ps_registry_new();
  if (reg == NULL) return;
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  int64_t now = 0;
  for (size_t at = 0U; at + 2U < len; at += 3U) {
    uint8_t op = in[at] % 12U;
    uint8_t a = in[at + 1U];
    uint8_t b = in[at + 2U];
    femu_slice_t topic = psr_s(kPsrTopics[a % 4U]);
    femu_slice_t sub = psr_s(kPsrSubs[b % 5U]);
    if (op == 0U) {
      psr_op_create_topic(reg, topic, &err);
    } else if (op == 1U) {
      psr_op_delete_topic(reg, topic, &err);
    } else if (op == 2U) {
      psr_op_create_subscription(reg, sub, topic, a, b, &err);
    } else if (op == 3U) {
      psr_check_failure(femu_ps_registry_delete_subscription(reg, sub, &err), &err);
    } else if (op == 4U) {
      psr_op_update_subscription(reg, sub, a, strict, &err);
    } else if (op == 5U) {
      femu_ps_snapshot_t snap;
      femu_ps_snapshot_source_t source = {(a & 1U) != 0U, now - (int64_t)a * 3600000000000LL};
      bool ok = femu_ps_registry_create_snapshot(reg, psr_s(kPsrSnaps[a % 4U]), sub, NULL, 0U, now, &source, &snap,
                                                 &err);
      FUZZ_REQUIRE(!ok || (snap.expire_at_nanos > now && snap.name.len > 0U));
      psr_check_failure(ok, &err);
    } else if (op == 6U) {
      psr_check_failure(femu_ps_registry_delete_snapshot(reg, psr_s(kPsrSnaps[a % 4U]), now, &err), &err);
    } else if (op == 7U) {
      psr_op_policy(reg, (a & 1U) != 0U ? topic : sub, a, &err);
    } else if (op == 8U) {
      psr_op_list(reg, a, b);
    } else if (op == 9U) {
      /* Any token and size: a refusal is INVALID_ARGUMENT (or memory), an answer stays inside the list. */
      femu_ps_names_t names = {NULL, 0U};
      if (femu_ps_registry_list_topics(reg, psr_s("p-one"), &names)) {
        femu_ps_page_t page;
        size_t take = len - at - 3U < 40U ? len - at - 3U : 40U;
        bool ok = femu_ps_registry_paginate(reg, psr_s("projects/p-one/topics"), names.items, names.count,
                                            (int32_t)a - 3, femu_slice_from_bytes(in + at + 3U, take), strict, &page,
                                            &err);
        FUZZ_REQUIRE(!ok || page.first + page.count <= names.count);
        FUZZ_REQUIRE(ok || err.code == FEMU_PS_INVALID_ARGUMENT || err.code == FEMU_PS_RESOURCE_EXHAUSTED);
        femu_ps_error_reset(&err);
      }
      femu_ps_names_free(&names);
    } else if (op == 10U) {
      now += (int64_t)a * 3600000000000LL;
      femu_ps_registry_clear_project(reg, psr_s((b & 1U) != 0U ? "p-one" : "q-two"));
    } else {
      femu_ps_names_t names = {NULL, 0U};
      bool ok = femu_ps_registry_list_topic_snapshots(reg, topic, now, &names, &err);
      femu_ps_names_free(&names);
      psr_check_failure(ok, &err);
    }
  }
  femu_ps_registry_free(reg);
}

static void psr_tokens(const uint8_t *in, size_t len) {
  char internal[FEMU_PS_ACK_INTERNAL_LEN + 1U];
  femu_slice_t input = femu_slice_from_bytes(in, len);
  if (femu_ps_ack_token_decode(input, internal)) {
    uint64_t seed = 0U;
    char wire[FEMU_PS_ACK_WIRE_LEN + 1U];
    FUZZ_REQUIRE(femu_ps_ack_token_seed(psr_s(internal), &seed));
    size_t n = femu_ps_ack_token_encode(seed, len == FEMU_PS_ACK_REST_WIRE_LEN, wire);
    FUZZ_REQUIRE(n == len && memcmp(wire, in, len) == 0);
  }
  if (femu_ps_pb_push_endpoint_is_http_uri(input)) (void)femu_ps_pb_push_endpoint_is_https(input);
  if (femu_ps_pb_push_endpoint_is_local(input)) FUZZ_REQUIRE(len > 7U && memcmp(in, "http://", 7U) == 0);
}

static void psr_subscription(femu_arena_t *arena, femu_ps_registry_t *reg, const uint8_t *in, size_t len,
                             bool strict) {
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  femu_ps_pb_error_t perr;
  femu_ps_pb_msg_t *msg = femu_ps_pb_decode(arena, FEMU_PS_PB_DESC_SUBSCRIPTION, in, len, &perr);
  femu_ps_subscription_config_t config;
  if (msg != NULL && femu_ps_pb_subscription_read_with_policy(arena, msg, strict, &config, &err)) {
    femu_ps_topic_t topic;
    memset(&topic, 0, sizeof(topic));
    topic.name = config.topic;
    (void)femu_ps_registry_create_topic(reg, &topic, &err);
    femu_ps_error_reset(&err);
    if (femu_ps_registry_create_subscription(reg, &config, &err)) {
      femu_ps_pb_msg_t *back = femu_ps_pb_subscription_of(arena, reg, config.name, strict, &err);
      if (back != NULL) {
        femu_ps_buf_t bytes;
        femu_ps_buf_init(&bytes);
        femu_ps_pb_normalize(back);
        (void)femu_ps_pb_encode(back, &bytes);
        FUZZ_REQUIRE(bytes.failed || bytes.len > 0U);
        femu_ps_buf_free(&bytes);
      }
    }
  }
  femu_ps_error_reset(&err);
}

static void psr_requests(femu_arena_t *arena, femu_ps_registry_t *reg, const uint8_t *in, size_t len, bool strict) {
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  femu_ps_topic_t topic;
  memset(&topic, 0, sizeof(topic));
  topic.name = psr_s("projects/p-one/topics/t-0");
  femu_ps_subscription_config_t config;
  memset(&config, 0, sizeof(config));
  config.name = psr_s("projects/p-one/subscriptions/s-0");
  config.topic = topic.name;
  config.ack_deadline_seconds = 10U;
  if (femu_ps_registry_create_topic(reg, &topic, &err)) (void)femu_ps_registry_create_subscription(reg, &config, &err);
  femu_ps_error_reset(&err);
  uint8_t which = in[0] % 7U;
  const femu_ps_pb_desc_t *desc =
      which == 0U   ? FEMU_PS_PB_DESC_PULL_REQUEST
      : which == 1U ? FEMU_PS_PB_DESC_ACKNOWLEDGE_REQUEST
      : which == 2U ? FEMU_PS_PB_DESC_MODIFY_ACK_DEADLINE_REQUEST
      : which == 3U ? FEMU_PS_PB_DESC_STREAMING_PULL_REQUEST
      : which == 4U ? FEMU_PS_PB_DESC_SEEK_REQUEST
      : which == 5U ? FEMU_PS_PB_DESC_UPDATE_SNAPSHOT_REQUEST
                    : FEMU_PS_PB_DESC_UPDATE_SUBSCRIPTION_REQUEST;
  femu_ps_pb_error_t perr;
  femu_ps_pb_msg_t *msg = femu_ps_pb_decode(arena, desc, in + 1, len - 1U, &perr);
  if (msg == NULL) return;
  bool ok;
  if (which == 0U) {
    femu_ps_pb_pull_t out;
    ok = femu_ps_pb_pull_request_read(reg, msg, strict, &out, &err);
    FUZZ_REQUIRE(!ok || !strict || out.max_messages > 0U);
  } else if (which == 1U) {
    femu_ps_pb_ack_t out;
    ok = femu_ps_pb_acknowledge_request_read(arena, msg, strict, &out, &err);
    FUZZ_REQUIRE(!ok || !strict || out.ack_id_count > 0U);
  } else if (which == 2U) {
    femu_ps_pb_ack_t out;
    ok = femu_ps_pb_modify_ack_deadline_request_read(arena, msg, strict, &out, &err);
    FUZZ_REQUIRE(!ok || !strict || out.ack_deadline_seconds <= 600U);
  } else if (which == 3U) {
    femu_ps_pb_stream_open_t open;
    femu_ps_pb_stream_frame_t frame;
    (void)femu_ps_pb_streaming_pull_open_read(reg, msg, strict, &open, &err);
    femu_ps_error_reset(&err);
    ok = femu_ps_pb_streaming_pull_frame_read(arena, msg, strict, &frame, &err);
    FUZZ_REQUIRE(!ok || frame.lease_seconds == 0U || (frame.lease_seconds >= 10U && frame.lease_seconds <= 600U));
    for (size_t i = 0U; ok && strict && i < frame.modify_count; i++) FUZZ_REQUIRE(frame.modify_seconds[i] <= 600U);
  } else if (which == 4U) {
    femu_ps_pb_seek_t out;
    ok = femu_ps_pb_seek_request_read(msg, strict, &out, &err);
  } else if (which == 5U) {
    femu_slice_t name;
    const femu_ps_attr_t *labels = NULL;
    size_t count = 0U;
    ok = femu_ps_pb_update_snapshot_request_read(arena, msg, &name, &labels, &count, &err);
  } else {
    femu_slice_t name;
    femu_ps_subscription_update_t update;
    ok = femu_ps_pb_subscription_update_read(arena, reg, msg, strict, &name, &update, &err);
    if (ok) {
      femu_ps_error_t apply;
      femu_ps_error_init(&apply);
      (void)femu_ps_registry_update_subscription(reg, name, &update, strict, &apply);
      femu_ps_error_reset(&apply);
    }
  }
  FUZZ_REQUIRE(ok == (err.code == FEMU_PS_OK));
  FUZZ_REQUIRE(ok || err.message != NULL || err.out_of_memory);
  femu_ps_error_reset(&err);
}

static int fuzz_one(const uint8_t *data, size_t size) {
  if (size < 1U) return 0;
  bool strict = (data[0] & 1U) != 0U;
  uint32_t mode = (uint32_t)(data[0] >> 1U) & 3U;
  const uint8_t *in = data + 1;
  size_t len = size - 1U;
  if (mode == 0U) {
    psr_ops(in, len, strict);
    return 0;
  }
  if (mode == 2U) {
    psr_tokens(in, len);
    return 0;
  }
  femu_arena_t arena;
  if (!femu_arena_init_bounded(&arena, (size_t)4096U, (size_t)1024U * 1024U)) return 0;
  femu_ps_registry_t *reg = femu_ps_registry_new();
  if (reg != NULL && mode == 1U) {
    psr_subscription(&arena, reg, in, len, strict);
  } else if (reg != NULL && len >= 1U) {
    psr_requests(&arena, reg, in, len, strict);
  }
  femu_ps_registry_free(reg);
  femu_arena_destroy(&arena);
  return 0;
}

#elif defined(FEMU_FUZZ_TARGET_PS_DELIVERY)
#include "femu_ps_dead_letter.h"
#include "femu_ps_delivery.h"
#include "femu_ps_registry.h"
/* Pub/Sub publish/delivery (native/pubsub/femu_ps_publish.c, femu_ps_delivery.c, femu_ps_clock.c) and dead-lettering (femu_ps_dead_letter.c).
 * Interpret input as 3-byte operations on one registry (small name set triggers recreates, deletes, cross-subscription ops).
 * Ops: create/delete topic & subscription, publish (attributes, ordering key, NUL, oversized), pull, ack, deadline change (0s, huge),
 * expiration, clock switch, advancing/rewinding logical and delivery clocks.
 * Checks: failures always carry a code; successful publish returns one ID per message; pulled ack IDs are 20 bytes and distinct,
 * leased right after pull, no longer leased after ack; unknown or foreign-subscription IDs ack nothing. */
static femu_slice_t psd_s(const char *text) {
  return femu_slice_from_bytes((const uint8_t *)text, strlen(text));
}

static const char *const kPsdTopics[] = {"projects/p-one/topics/t-0", "projects/p-one/topics/t-1",
                                         "projects/q-two/topics/t-0"};
static const char *const kPsdSubs[] = {"projects/p-one/subscriptions/s-0", "projects/p-one/subscriptions/s-1",
                                       "projects/q-two/subscriptions/s-0"};
static const char *const kPsdFilters[] = {"", "attributes:a", "attributes.a = \"b\"", "NOT attributes:x"};
#define PSD_KEPT 16U

typedef struct {
  femu_ps_registry_t *reg;
  int64_t logical;
  int64_t ahead;
  /* The most recent ack ids each subscription returned. */
  char ids[3][PSD_KEPT][FEMU_PS_ACK_ID_LEN + 1U];
  size_t id_count[3];
} psd_t;

static void psd_check(bool ok, femu_ps_error_t *err) {
  FUZZ_REQUIRE(ok == (err->code == FEMU_PS_OK));
  FUZZ_REQUIRE(ok || err->message != NULL || err->out_of_memory);
  femu_ps_error_reset(err);
}

static femu_ps_times_t psd_times(const psd_t *s) { return femu_ps_times(s->logical, s->logical + s->ahead); }

static void psd_remember(psd_t *s, size_t sub, const char *id) {
  size_t slot = s->id_count[sub] % PSD_KEPT;
  memcpy(s->ids[sub][slot], id, FEMU_PS_ACK_ID_LEN + 1U);
  s->id_count[sub]++;
}

static size_t psd_known(const psd_t *s, size_t sub) { return s->id_count[sub] < PSD_KEPT ? s->id_count[sub] : PSD_KEPT; }

static void psd_create_subscription(psd_t *s, uint8_t a, uint8_t b) {
  femu_ps_subscription_config_t c;
  memset(&c, 0, sizeof(c));
  c.name = psd_s(kPsdSubs[a % 3U]);
  c.topic = psd_s(kPsdTopics[(a >> 2U) % 3U]);
  c.ack_deadline_seconds = (b & 1U) != 0U ? 10U : 600U;
  c.enable_message_ordering = (b & 2U) != 0U;
  c.filter = psd_s(kPsdFilters[(b >> 2U) & 3U]);
  c.has_message_retention = (b & 0x10U) != 0U;
  c.message_retention.seconds = 600;
  c.has_retry_policy = (b & 0x20U) != 0U;
  c.retry_minimum_backoff.seconds = (int64_t)((a >> 4U) & 3U);
  c.retry_maximum_backoff.seconds = 8;
  c.has_dead_letter_policy = (b & 0x40U) != 0U;
  c.dead_letter_topic = psd_s(kPsdTopics[1]);
  c.max_delivery_attempts = 5U;
  c.push_endpoint = (b & 0x80U) != 0U ? psd_s("http://localhost:8080/push") : psd_s("");
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  psd_check(femu_ps_registry_create_subscription(s->reg, &c, &err), &err);
}

static void psd_publish(psd_t *s, uint8_t a, uint8_t b) {
  static const uint8_t kNul[] = {'k', 0U};
  static uint8_t big[FEMU_PS_MAX_ATTR_VALUE_BYTES + 1U];
  memset(big, 'v', sizeof(big));
  femu_ps_attr_t attrs[2] = {{psd_s("a"), psd_s((b & 1U) != 0U ? "b" : "c")}, {psd_s("x"), psd_s("1")}};
  switch ((b >> 1U) & 7U) {
    case 5: attrs[1].key = femu_slice_from_bytes(kNul, 2U); break;
    case 6: attrs[1].value = femu_slice_from_bytes(big, sizeof(big)); break;
    case 7: attrs[1].key = psd_s("goog-x"); break;
    default: break;
  }
  femu_ps_message_t messages[4];
  size_t count = (size_t)(a >> 6U) + ((b & 0x80U) != 0U ? 0U : 1U);
  for (size_t i = 0U; i < count; i++) {
    messages[i].data = psd_s(i == 0U ? "" : "d");
    messages[i].attrs = attrs;
    messages[i].attr_count = (size_t)((b >> 4U) & 1U) + ((b & 0x20U) != 0U ? 1U : 0U);
    messages[i].ordering_key = (b & 0x40U) != 0U ? psd_s(i % 2U == 0U ? "k1" : "k2") : psd_s("");
    if (messages[i].attr_count == 0U && messages[i].data.len == 0U) messages[i].data = psd_s("e");
  }
  femu_ps_published_t published;
  femu_ps_published_init(&published);
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  bool ok = femu_ps_publish(s->reg, psd_s(kPsdTopics[a % 3U]), messages, count, s->logical, &published, &err);
  if (ok) {
    FUZZ_REQUIRE(published.count == count);
    for (size_t i = 0U; i < published.count; i++) {
      FUZZ_REQUIRE(published.messages[i]->message_id.len == FEMU_PS_MESSAGE_ID_LEN);
      FUZZ_REQUIRE(published.messages[i]->publish_nanos == s->logical);
    }
  }
  femu_ps_published_free(&published);
  psd_check(ok, &err);
}

static void psd_pull(psd_t *s, uint8_t a, uint8_t b) {
  size_t sub = a % 3U;
  femu_ps_pull_request_t request;
  memset(&request, 0, sizeof(request));
  request.max = (size_t)(b & 7U);
  request.separate_unkeyed = (b & 8U) != 0U;
  request.has_ack_deadline = (b & 0x10U) != 0U;
  request.ack_deadline_nanos = (int64_t)((b >> 5U) + 1U) * 1000000000LL;
  femu_ps_pull_result_t result;
  femu_ps_pull_result_init(&result);
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  bool ok = femu_ps_pull(s->reg, psd_s(kPsdSubs[sub]), &request, psd_times(s), &result, &err);
  if (ok) {
    FUZZ_REQUIRE(result.received_count <= request.max);
    femu_slice_t ids[8];
    for (size_t i = 0U; i < result.received_count; i++) {
      const femu_ps_received_t *r = &result.received[i];
      FUZZ_REQUIRE(r->ack_id_len == FEMU_PS_ACK_ID_LEN && memcmp(r->ack_id, "ack-", 4U) == 0);
      FUZZ_REQUIRE(r->delivery_attempt >= 1U);
      for (size_t j = 0U; j < i; j++) FUZZ_REQUIRE(memcmp(result.received[j].ack_id, r->ack_id, FEMU_PS_ACK_ID_LEN) != 0);
      ids[i] = femu_slice_from_bytes((const uint8_t *)r->ack_id, r->ack_id_len);
      psd_remember(s, sub, r->ack_id);
    }
    /* Every lease just granted is outstanding (the shortest lease is one second). */
    size_t kept = result.received_count;
    femu_ps_error_t probe;
    femu_ps_error_init(&probe);
    if (femu_ps_retain_outstanding_ack_ids(s->reg, psd_s(kPsdSubs[sub]), ids, &kept, psd_times(s), &probe)) {
      FUZZ_REQUIRE(kept == result.received_count);
    }
    femu_ps_error_reset(&probe);
  }
  femu_ps_pull_result_free(&result);
  psd_check(ok, &err);
}

static void psd_acknowledge(psd_t *s, uint8_t a, uint8_t b) {
  size_t sub = a % 3U;
  size_t from = (b & 0x80U) != 0U ? (sub + 1U) % 3U : sub;
  femu_slice_t ids[4];
  size_t count = 0U;
  size_t known = psd_known(s, from);
  for (size_t i = 0U; i < (size_t)(b & 3U) && known > 0U; i++) {
    ids[count++] = femu_slice_from_bytes((const uint8_t *)s->ids[from][(b + i) % known], FEMU_PS_ACK_ID_LEN);
  }
  /* An id nobody issued: an altered last digit of a real one, or a fixed forgery. */
  char forged[FEMU_PS_ACK_ID_LEN + 1U] = "ack-ffffffffffffffff";
  if (known > 0U && (b & 4U) != 0U) {
    memcpy(forged, s->ids[from][0], FEMU_PS_ACK_ID_LEN + 1U);
    forged[FEMU_PS_ACK_ID_LEN - 1U] = forged[FEMU_PS_ACK_ID_LEN - 1U] == '0' ? '1' : '0';
  }
  femu_slice_t lone = femu_slice_from_bytes((const uint8_t *)forged, FEMU_PS_ACK_ID_LEN);
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  size_t acked = 0U;
  bool ok = femu_ps_acknowledge(s->reg, psd_s(kPsdSubs[sub]), &lone, 1U, &acked, &err);
  /* A forgery or an altered id acknowledges nothing (the generator repeats no id within a run). */
  if (ok && (b & 4U) != 0U) FUZZ_REQUIRE(acked == 0U);
  psd_check(ok, &err);
  ok = femu_ps_acknowledge(s->reg, psd_s(kPsdSubs[sub]), ids, count, &acked, &err);
  if (ok) {
    FUZZ_REQUIRE(acked <= count);
    /* Ids of another subscription acknowledge nothing here. */
    if (from != sub) FUZZ_REQUIRE(acked == 0U);
    size_t kept = count;
    femu_ps_error_t probe;
    femu_ps_error_init(&probe);
    if (from == sub && femu_ps_retain_outstanding_ack_ids(s->reg, psd_s(kPsdSubs[sub]), ids, &kept, psd_times(s), &probe)) {
      FUZZ_REQUIRE(kept == 0U);
    }
    femu_ps_error_reset(&probe);
  }
  psd_check(ok, &err);
}

static void psd_modify(psd_t *s, uint8_t a, uint8_t b) {
  static const uint32_t kSeconds[] = {0U, 1U, 10U, 600U, 601U, 0x7FFFFFFFU, 0xFFFFFFFFU, 3U};
  size_t sub = a % 3U;
  size_t known = psd_known(s, sub);
  femu_slice_t ids[2];
  uint32_t seconds[2];
  size_t count = 0U;
  for (size_t i = 0U; i < (size_t)(b & 1U) + 1U && known > 0U; i++) {
    ids[count] = femu_slice_from_bytes((const uint8_t *)s->ids[sub][(b >> 1U) % known], FEMU_PS_ACK_ID_LEN);
    seconds[count++] = kSeconds[((b >> 4U) + i) & 7U];
  }
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  bool ok = (a & 0x80U) != 0U
                ? femu_ps_modify_ack_deadlines(s->reg, psd_s(kPsdSubs[sub]), ids, seconds, count, psd_times(s), &err)
                : femu_ps_modify_ack_deadline(s->reg, psd_s(kPsdSubs[sub]), ids, count, seconds[0], psd_times(s), &err);
  psd_check(ok, &err);
}

static void psd_step_clock(psd_t *s, uint8_t a, uint8_t b) {
  static const int64_t kSteps[] = {0, 1, 999999999, 1000000000, 10000000000, 600000000000, -1000000000, 3600000000000};
  int64_t step = kSteps[b & 7U];
  if ((a & 0x40U) != 0U) {
    s->ahead += step < 0 ? -step : step;
  } else {
    s->logical += step;
  }
}

/* Dead-letter forwarding (femu_ps_dead_letter.c): a pull that forwards, a retry of every pending transfer, the
 * authority switches, project numbers taken from the input (NUL, control bytes, leading zeros, too long), and the
 * service agent's grants. Checks: a pull never completes more transfers than it reserved; the pending list agrees
 * with `has_pending`, names only subscriptions with a dead-letter policy, and only its configured topic; an accepted
 * number is a valid one and reads back; without enforcement every transfer is authorized. */
static void psd_pull_forwarding(psd_t *s, uint8_t a, uint8_t b) {
  size_t sub = a % 3U;
  femu_ps_pull_request_t request;
  memset(&request, 0, sizeof(request));
  request.max = (size_t)(b & 7U);
  request.separate_unkeyed = (b & 8U) != 0U;
  femu_ps_pull_result_t result;
  femu_ps_pull_result_init(&result);
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  size_t forwarded = 0U;
  bool ok = femu_ps_pull_forwarding(s->reg, psd_s(kPsdSubs[sub]), &request, psd_times(s), &result, &forwarded, &err);
  if (ok) {
    FUZZ_REQUIRE(forwarded <= result.dead_letter_count);
    for (size_t i = 0U; i < result.received_count; i++) psd_remember(s, sub, result.received[i].ack_id);
  }
  femu_ps_pull_result_free(&result);
  psd_check(ok, &err);
}

static void psd_pending(psd_t *s, uint8_t b) {
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  if ((b & 1U) != 0U) {
    size_t forwarded = 0U;
    psd_check(femu_ps_retry_pending_dead_letters(s->reg, s->logical, &forwarded, &err), &err);
  }
  femu_ps_forwards_t forwards;
  bool ok = femu_ps_pending_dead_letters(s->reg, &forwards, &err);
  if (ok) {
    FUZZ_REQUIRE((forwards.count > 0U) == femu_ps_has_pending_dead_letters(s->reg));
    for (size_t i = 0U; i < forwards.count; i++) {
      femu_ps_sub_ref_t ref;
      FUZZ_REQUIRE(femu_ps_registry_sub_ref(s->reg, forwards.items[i].source_subscription, &ref));
      FUZZ_REQUIRE(ref.config->has_dead_letter_policy);
      FUZZ_REQUIRE(forwards.items[i].dead_letter_topic.len == ref.config->dead_letter_topic.len &&
                   memcmp(forwards.items[i].dead_letter_topic.ptr, ref.config->dead_letter_topic.ptr,
                          forwards.items[i].dead_letter_topic.len) == 0);
    }
  }
  femu_ps_forwards_free(&forwards);
  psd_check(ok, &err);
}

static void psd_authority(psd_t *s, const uint8_t *in, size_t len, size_t at, uint8_t a, uint8_t b) {
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  switch (a & 3U) {
    case 0:
      femu_ps_set_dead_letter_iam_enforcement(s->reg, (b & 1U) != 0U);
      if ((b & 2U) != 0U) femu_ps_set_dead_letter_grants_required(s->reg, (b & 4U) != 0U);
      break;
    case 1: {
      /* The number is the next (b & 31) input bytes, as they are. */
      size_t n = (size_t)(b & 31U);
      if (n > len - at) n = len - at;
      femu_ps_project_number_t pair = {psd_s((a & 4U) != 0U ? "q-two" : "p-one"),
                                       (b & 0x80U) != 0U ? psd_s("42") : femu_slice_from_bytes(in + at, n)};
      bool ok = femu_ps_set_project_numbers(s->reg, &pair, 1U, &err);
      femu_slice_t got;
      if (ok) {
        FUZZ_REQUIRE(femu_ps_project_number_ok(pair.number.ptr, pair.number.len));
        FUZZ_REQUIRE(femu_ps_project_number(s->reg, pair.project, &got) && got.len == pair.number.len &&
                     memcmp(got.ptr, pair.number.ptr, got.len) == 0);
      } else {
        FUZZ_REQUIRE(!femu_ps_project_number_ok(pair.number.ptr, pair.number.len) || err.out_of_memory);
      }
      psd_check(ok, &err);
      break;
    }
    case 2: {
      /* The grant of the service agent of number 42 (or another member) on a subscription or a topic. */
      femu_slice_t member = psd_s((b & 1U) != 0U ? "serviceAccount:service-42@gcp-sa-pubsub.iam.gserviceaccount.com"
                                                 : "serviceAccount:service-43@gcp-sa-pubsub.iam.gserviceaccount.com");
      bool on_sub = (b & 2U) != 0U;
      femu_slice_t resource = psd_s(on_sub ? kPsdSubs[(a >> 2U) % 3U] : kPsdTopics[(a >> 2U) % 3U]);
      femu_ps_binding_t binding;
      binding.role = psd_s((b & 4U) != 0U ? (on_sub ? "roles/pubsub.subscriber" : "roles/pubsub.publisher")
                                          : "roles/owner");
      binding.members = &member;
      binding.member_count = 1U;
      femu_ps_policy_t policy;
      if (femu_ps_registry_get_policy(s->reg, resource, &policy, &err)) {
        femu_slice_t etag = policy.etag;
        psd_check(femu_ps_registry_set_policy(s->reg, resource, etag, true, 1U, &binding, (b & 8U) != 0U ? 0U : 1U,
                                              &policy, &err),
                  &err);
      } else {
        femu_ps_error_reset(&err);
      }
      break;
    }
    default: {
      femu_slice_t source = psd_s(kPsdSubs[(a >> 2U) % 3U]);
      femu_slice_t topic = psd_s(kPsdTopics[(a >> 4U) % 3U]);
      bool authorized = femu_ps_dead_letter_authorized(s->reg, source, topic);
      if (!femu_ps_dead_letter_iam_enforced(s->reg) || !femu_ps_dead_letter_grants_required(s->reg)) {
        FUZZ_REQUIRE(authorized);
      }
      break;
    }
  }
}

static void psd_run(psd_t *s, const uint8_t *in, size_t len) {
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  for (size_t i = 0U; i + 3U <= len; i += 3U) {
    uint8_t op = in[i], a = in[i + 1U], b = in[i + 2U];
    switch (op % 18U) {
      case 0: {
        femu_ps_topic_t t;
        memset(&t, 0, sizeof(t));
        t.name = psd_s(kPsdTopics[a % 3U]);
        psd_check(femu_ps_registry_create_topic(s->reg, &t, &err), &err);
        break;
      }
      case 1: psd_check(femu_ps_registry_delete_topic(s->reg, psd_s(kPsdTopics[a % 3U]), &err), &err); break;
      case 2: psd_create_subscription(s, a, b); break;
      case 3: psd_check(femu_ps_registry_delete_subscription(s->reg, psd_s(kPsdSubs[a % 3U]), &err), &err); break;
      case 4:
      case 5: psd_publish(s, a, b); break;
      case 6:
      case 7: psd_pull(s, a, b); break;
      case 8: psd_acknowledge(s, a, b); break;
      case 9: psd_modify(s, a, b); break;
      case 10:
        if ((a & 1U) != 0U) {
          femu_ps_expire_all(s->reg, psd_times(s));
        } else {
          psd_check(femu_ps_expire_lapsed(s->reg, psd_s(kPsdSubs[a % 3U]), psd_times(s), &err), &err);
        }
        break;
      case 11: psd_check(femu_ps_convert_to_lease_clock(s->reg, psd_s(kPsdSubs[a % 3U]), psd_times(s), &err), &err); break;
      case 12: {
        int64_t at = 0;
        (void)femu_ps_next_deadline(s->reg, psd_times(s), &at);
        femu_ps_set_push_minimum_redelivery_interval(s->reg, (int64_t)(b & 3U) * 1000000000LL - 1);
        break;
      }
      case 13:
      case 14: psd_pull_forwarding(s, a, b); break;
      case 15: psd_pending(s, b); break;
      case 16: psd_authority(s, in, len, i + 3U, a, b); break;
      default: psd_step_clock(s, a, b); break;
    }
  }
}

static int fuzz_one(const uint8_t *data, size_t size) {
  if (size > 3U * 4096U) return 0;
  psd_t s;
  memset(&s, 0, sizeof(s));
  s.reg = femu_ps_registry_new();
  if (s.reg == NULL) return 0;
  femu_ps_set_seed(s.reg, size > 0U ? data[0] : 0U);
  s.logical = 1700000000000000000LL;
  psd_run(&s, data, size);
  femu_ps_registry_free(s.reg);
  return 0;
}

#elif defined(FEMU_FUZZ_TARGET_RTDB_JSON)
#include "femu_rtdb_json.h"

/* A Realtime Database request body: the byte decoding the emulator profile shares with the official emulator, then
   every reading of the JSON text, the rendering of what was read, the REST reading of the bytes, and the value
   written to a tree and answered in every form. What is read and rendered must read again to the same text. */
static void rtdb_json_render_checked(const femu_rtdb_json_t *json, femu_arena_t *arena) {
  femu_rtdb_text_t compact = {NULL, 0U, 0U};
  femu_rtdb_text_t pretty = {NULL, 0U, 0U};
  femu_rtdb_text_t again = {NULL, 0U, 0U};
  femu_rtdb_json_read_t read;
  if (!femu_rtdb_json_render(json, FEMU_RTDB_JSON_COMPACT, &compact) ||
      !femu_rtdb_json_render(json, FEMU_RTDB_JSON_PRETTY, &pretty)) {
    abort();
  }
  if (!femu_utf8_validate(compact.bytes, compact.len) || !femu_utf8_validate(pretty.bytes, pretty.len)) abort();
  /* The compact text and the pretty text are the same value. */
  if (femu_rtdb_json_read(compact.bytes, compact.len, NULL, arena, &read) == FEMU_RTDB_JSON_READ_OK) {
    if (!femu_rtdb_json_render(read.json, FEMU_RTDB_JSON_COMPACT, &again)) abort();
    if (again.len != compact.len || memcmp(again.bytes, compact.bytes, compact.len) != 0) abort();
    again.len = 0U;
    if (femu_rtdb_json_read(pretty.bytes, pretty.len, NULL, arena, &read) != FEMU_RTDB_JSON_READ_OK) abort();
    if (!femu_rtdb_json_render(read.json, FEMU_RTDB_JSON_COMPACT, &again)) abort();
    if (again.len != compact.len || memcmp(again.bytes, compact.bytes, compact.len) != 0) abort();
  }
  femu_rtdb_text_free(&again);
  femu_rtdb_text_free(&pretty);
  femu_rtdb_text_free(&compact);
}

static int fuzz_one(const uint8_t *data, size_t size) {
  static const femu_rtdb_json_read_opts_t readings[] = {
    {FEMU_RTDB_JSON_LONE_REFUSE, 0U, FEMU_RTDB_JSON_MEMBERS_LAST, 0U, false, false},
    {FEMU_RTDB_JSON_LONE_REFUSE, 0U, FEMU_RTDB_JSON_MEMBERS_LAST, 0U, false, true},
    {FEMU_RTDB_JSON_LONE_REFUSE, 0U, FEMU_RTDB_JSON_MEMBERS_LAST, 0U, true, false},
    {FEMU_RTDB_JSON_LONE_FRAME, 0U, FEMU_RTDB_JSON_MEMBERS_LAST, 0U, false, false},
    {FEMU_RTDB_JSON_LONE_FRAME, 0U, FEMU_RTDB_JSON_MEMBERS_LAST, 0U, true, false},
    {FEMU_RTDB_JSON_LONE_REPLACE, 0xFFFDU, FEMU_RTDB_JSON_MEMBERS_LAST, 0U, true, false},
    {FEMU_RTDB_JSON_LONE_REPLACE_ALL, 0xFFFDU, FEMU_RTDB_JSON_MEMBERS_LAST, 0U, false, false},
    {FEMU_RTDB_JSON_LONE_REPLACE, 0x10FFFFU, FEMU_RTDB_JSON_MEMBERS_UNION, 0U, false, false},
    {FEMU_RTDB_JSON_LONE_REPLACE, (uint32_t)'?', FEMU_RTDB_JSON_MEMBERS_OFFICIAL, 0U, false, false},
    {FEMU_RTDB_JSON_LONE_REPLACE, (uint32_t)'?', FEMU_RTDB_JSON_MEMBERS_OFFICIAL, 1U, false, false},
  };
  static const femu_rtdb_body_method_t methods[] = {FEMU_RTDB_BODY_PUT, FEMU_RTDB_BODY_POST, FEMU_RTDB_BODY_PATCH};
  femu_arena_t arena;
  const uint8_t *text = NULL;
  size_t text_len = 0U;
  bool utf8 = false;
  if (femu_rtdb_body_malformed_len(data, size) > 3U) abort();
  if (!femu_arena_init_bounded(&arena, 4096U, 32U << 20)) return 0;
  if (femu_rtdb_body_decode(data, size, &arena, &text, &text_len, &utf8)) {
    if (!femu_utf8_validate(text, text_len) || utf8 != femu_utf8_validate(data, size)) abort();
    for (size_t i = 0U; i < sizeof(readings) / sizeof(readings[0]); i++) {
      femu_rtdb_json_read_t read;
      femu_rtdb_json_read_err_t err = femu_rtdb_json_read(text, text_len, &readings[i], &arena, &read);
      if (err != FEMU_RTDB_JSON_READ_OK) {
        if (read.json != NULL || read.keys != NULL) abort();
        continue;
      }
      if (read.consumed > text_len || (!readings[i].prefix && read.consumed != text_len)) abort();
      if (!readings[i].record_keys && read.key_count != 0U) abort();
      rtdb_json_render_checked(read.json, &arena);
      (void)femu_rtdb_json_writes_nothing(read.json);
      size_t extra = 0U;
      (void)femu_rtdb_body_extra_key_bytes(read.json, &extra);
      if (i == 0U) {
        /* The value at the root of a tree, answered in every form. */
        femu_rtdb_tree_t tree;
        femu_rtdb_path_t root;
        femu_rtdb_sv_context_t context = {1};
        femu_rtdb_path_root(&root);
        if (femu_rtdb_tree_init(&tree, NULL)) {
          if (femu_rtdb_tree_set(&tree, &root, read.json, context, NULL) == FEMU_RTDB_OK) {
            const femu_rtdb_json_t *answer = NULL;
            if (femu_rtdb_json_output(&tree, &root, FEMU_RTDB_FORMAT_PLAIN, &arena, &answer) == FEMU_RTDB_OK) {
              rtdb_json_render_checked(answer, &arena);
            }
            if (femu_rtdb_json_output(&tree, &root, FEMU_RTDB_FORMAT_EXPORT, &arena, &answer) == FEMU_RTDB_OK) {
              rtdb_json_render_checked(answer, &arena);
            }
            if (femu_rtdb_json_wire(&tree, &root, &arena, &answer) == FEMU_RTDB_OK) {
              rtdb_json_render_checked(answer, &arena);
            }
          }
          femu_rtdb_tree_destroy(&tree);
        }
      }
    }
  }
  for (size_t m = 0U; m < sizeof(methods) / sizeof(methods[0]); m++) {
    for (int strict = 0; strict <= 1; strict++) {
      femu_rtdb_body_t body;
      femu_rtdb_body_err_t err = femu_rtdb_body_read(data, size, methods[m], strict != 0, &arena, &body);
      if (err == FEMU_RTDB_BODY_OK && body.json != NULL) {
        femu_rtdb_limits_t limits = femu_rtdb_limits_production();
        femu_rtdb_path_t root;
        femu_rtdb_path_root(&root);
        rtdb_json_render_checked(body.json, &arena);
        (void)femu_rtdb_body_push_fits(body.json, &root, 20U, &limits);
        if (strict != 0 && (!body.utf8 || body.replaced_lone_surrogate)) abort();
      }
      if (err == FEMU_RTDB_BODY_EMPTY && size != 0U) abort();
    }
  }
  femu_arena_destroy(&arena);
  return 0;
}

#elif defined(FEMU_FUZZ_TARGET_PS_NET)
#include "femu_ps_grpc.h"
#include "femu_ps_rest.h"
#include "femu_ps_rest_json.h"
#include "femu_ps_service.h"
#include "femu_ps_push.h"
#include "femu_ps_stream.h"
#include "femu_ps_pb_wire.h"
#include "generated/femu_ps_pb_schema.h"
/* Pub/Sub as served over the network (native/pubsub/femu_ps_rest.c, femu_ps_grpc.c): one service, then a sequence of
 * requests read from the input. The first byte picks the profile and whether a bearer token is configured. Each
 * record is [kind][selector][length hi][length lo][payload]: kind bit 0 picks gRPC or REST, bits 1-2 the credential
 * (none, the right token, a wrong one, an API key), bits 3-7 advance the clock; the selector picks the method and
 * path (two projects, so cross-project names come up); the payload is the request body or the protobuf message.
 * Invariants: a gRPC reply carries a response only with status OK and a message only without it; a wait is offered
 * only by a strict Pull; in the strict profile a missing credential (with a token configured) and a wrong one are
 * always refused, before the request is read. A
 * REST reply has a status in 200..599, and a JSON reply is JSON (`femu_ps_serde_json_check`). */
static const char *const kPsnGrpc[] = {
    "/google.pubsub.v1.Publisher/CreateTopic",         "/google.pubsub.v1.Publisher/UpdateTopic",
    "/google.pubsub.v1.Publisher/Publish",             "/google.pubsub.v1.Publisher/GetTopic",
    "/google.pubsub.v1.Publisher/ListTopics",          "/google.pubsub.v1.Publisher/ListTopicSubscriptions",
    "/google.pubsub.v1.Publisher/ListTopicSnapshots",  "/google.pubsub.v1.Publisher/DeleteTopic",
    "/google.pubsub.v1.Publisher/DetachSubscription",  "/google.pubsub.v1.Subscriber/CreateSubscription",
    "/google.pubsub.v1.Subscriber/GetSubscription",    "/google.pubsub.v1.Subscriber/UpdateSubscription",
    "/google.pubsub.v1.Subscriber/ListSubscriptions",  "/google.pubsub.v1.Subscriber/DeleteSubscription",
    "/google.pubsub.v1.Subscriber/ModifyAckDeadline",  "/google.pubsub.v1.Subscriber/Acknowledge",
    "/google.pubsub.v1.Subscriber/Pull",               "/google.pubsub.v1.Subscriber/ModifyPushConfig",
    "/google.pubsub.v1.Subscriber/GetSnapshot",        "/google.pubsub.v1.Subscriber/ListSnapshots",
    "/google.pubsub.v1.Subscriber/CreateSnapshot",     "/google.pubsub.v1.Subscriber/UpdateSnapshot",
    "/google.pubsub.v1.Subscriber/DeleteSnapshot",     "/google.pubsub.v1.Subscriber/Seek",
    "/google.pubsub.v1.Subscriber/StreamingPull",      "/google.pubsub.v1.Publisher/Nope"};
static const char *const kPsnMethods[] = {"GET", "PUT", "POST", "PATCH", "DELETE"};
static const char *const kPsnPaths[] = {"/v1/projects/demo-app/topics/t-0",
                                        "/v1/projects/demo-app/topics/t-0:publish",
                                        "/v1/projects/demo-app/topics",
                                        "/v1/projects/demo-app/topics/t-0/subscriptions",
                                        "/v1/projects/demo-app/subscriptions/s-0",
                                        "/v1/projects/demo-app/subscriptions/s-0:pull",
                                        "/v1/projects/demo-app/subscriptions/s-0:acknowledge",
                                        "/v1/projects/demo-app/subscriptions/s-0:modifyAckDeadline",
                                        "/v1/projects/demo-app/subscriptions/s-0:seek",
                                        "/v1/projects/demo-app/subscriptions",
                                        "/v1/projects/demo-app/snapshots/n-0",
                                        "/v1/projects/other-app/topics/t-0:publish",
                                        "/v1/projects/other-app/subscriptions/s-0:pull",
                                        "/v1/projects/demo-app/subscriptions/s-0:modifyPushConfig"};

static femu_slice_t psn_s(const char *text) { return femu_slice_from_bytes((const uint8_t *)text, strlen(text)); }

/* Whether a reply that ends a stream is well formed: a status message only with a failure, never a response. */
static void psn_check_end(const femu_ps_grpc_reply_t *reply) {
  FUZZ_REQUIRE(reply->response.len == 0U);
  if (reply->status == FEMU_PS_GRPC_OK) FUZZ_REQUIRE(reply->message.len == 0U);
}

/* One StreamingPull step on `*slot` (a stream is made when there is none and dropped once it ends): the payload as
 * the next request, then (selector bit 6) a half-close, then a delivery with the budget empty or (bit 7) full. A
 * delivered response is OK, decodes as a StreamingPullResponse, holds 1..100 messages and fits tonic's bound. */
static void psn_stream_step(femu_ps_service_t *svc, femu_ps_stream_t **slot, uint8_t selector, femu_slice_t payload,
                            femu_ps_reading_t at) {
  if (*slot == NULL) *slot = femu_ps_stream_new(svc);
  if (*slot == NULL) return;
  femu_ps_grpc_reply_t reply;
  femu_ps_grpc_reply_init(&reply);
  bool open = femu_ps_stream_receive(*slot, payload, at, &reply);
  if (open) {
    FUZZ_REQUIRE(reply.status == FEMU_PS_GRPC_OK && reply.message.len == 0U);
    if ((selector & 0x40U) != 0U) {
      open = femu_ps_stream_half_close(*slot, &reply);
      FUZZ_REQUIRE(!open || (svc->strict && reply.status == FEMU_PS_GRPC_OK));
    }
  }
  if (open) {
    size_t queued = (selector & 0x80U) != 0U ? FEMU_PS_STREAM_OUTPUT_BUDGET : 0U;
    open = femu_ps_stream_deliver(*slot, queued, at, &reply);
    if (open && reply.response.len > 0U) {
      FUZZ_REQUIRE(reply.status == FEMU_PS_GRPC_OK && reply.message.len == 0U);
      FUZZ_REQUIRE(reply.response.len <= FEMU_PS_GRPC_MAX_MESSAGE_BYTES);
      femu_arena_t arena;
      if (femu_arena_init(&arena, 4096U)) {
        femu_ps_pb_error_t perr;
        femu_ps_pb_msg_t *decoded = femu_ps_pb_decode(&arena, FEMU_PS_PB_DESC_STREAMING_PULL_RESPONSE,
                                                      (const uint8_t *)reply.response.ptr, reply.response.len, &perr);
        FUZZ_REQUIRE(decoded != NULL || perr.status != FEMU_PS_PB_ERR_DECODE);
        if (decoded != NULL) {
          uint32_t count = femu_ps_pb_count(decoded, FEMU_PS_PB_STREAMING_PULL_RESPONSE__RECEIVED_MESSAGES);
          FUZZ_REQUIRE(count >= 1U && count <= FEMU_PS_STREAM_BATCH_MAX);
        }
        femu_arena_destroy(&arena);
      }
    }
  }
  if (!open) {
    psn_check_end(&reply);
    femu_ps_stream_free(*slot);
    *slot = NULL;
  }
  femu_ps_grpc_reply_free(&reply);
}

/* Push (femu_ps_push.h) on untrusted bytes: the endpoint rule only lets loopback http through, the response reader
 * ends with a status or a reason and never reads past what it is given, and the body escapes every control byte so
 * the endpoint sees one JSON document. */
static void psn_push_step(uint8_t selector, femu_slice_t payload) {
  femu_ps_push_endpoint_t endpoint;
  const char *why = NULL;
  if (femu_ps_push_endpoint_parse(payload, &endpoint, &why)) {
    FUZZ_REQUIRE(femu_slice_eq(endpoint.host, psn_s("127.0.0.1")) || femu_slice_eq(endpoint.host, psn_s("localhost")) ||
                 femu_slice_eq(endpoint.host, psn_s("::1")));
    FUZZ_REQUIRE(endpoint.path.len >= 1U && endpoint.path.ptr[0] == '/');
    for (size_t i = 0U; i < endpoint.path.len; i++) {
      uint8_t c = endpoint.path.ptr[i];
      FUZZ_REQUIRE(c != '\r' && c != '\n' && c != ' ' && c != '\t' && c != '#');
    }
    femu_ps_buf_t request;
    femu_ps_buf_init(&request);
    femu_ps_push_request(&request, &endpoint, psn_s("{}"), 0U, psn_s(""), NULL);
    if (!request.failed) {
      /* The request line and four headers, then the blank line: nothing in the endpoint adds a header. */
      size_t lines = 0U;
      for (size_t i = 0U; i + 1U < request.len; i++) lines += (request.ptr[i] == '\r' && request.ptr[i + 1U] == '\n');
      FUZZ_REQUIRE(lines == 6U && request.len >= 2U && memcmp(request.ptr + request.len - 2U, "{}", 2U) == 0);
    }
    femu_ps_buf_free(&request);
  } else {
    FUZZ_REQUIRE(why != NULL);
  }
  uint16_t status = 0U;
  why = NULL;
  switch (femu_ps_push_response_read(payload.ptr, payload.len, (selector & 1U) != 0U, &status, &why)) {
    case FEMU_PS_PUSH_RESPONSE_DONE: FUZZ_REQUIRE(status <= 999U); break; /* three digits, "078" included */
    case FEMU_PS_PUSH_RESPONSE_ERROR: FUZZ_REQUIRE(why != NULL); break;
    case FEMU_PS_PUSH_RESPONSE_MORE: FUZZ_REQUIRE((selector & 1U) == 0U); break;
  }
  femu_ps_attr_t attr = {payload, payload};
  femu_ps_stored_t stored;
  memset(&stored, 0, sizeof(stored));
  stored.message_id = psn_s("1");
  stored.publish_nanos = (int64_t)selector * 1000000007LL;
  stored.message.data = payload;
  stored.message.attrs = &attr;
  stored.message.attr_count = 1U;
  stored.message.ordering_key = payload;
  femu_ps_buf_t body;
  femu_ps_buf_init(&body);
  femu_ps_push_body(&body, psn_s("projects/p/subscriptions/s"), &stored, selector, (selector & 2U) != 0U);
  if (!body.failed) {
    for (size_t i = 0U; i < body.len; i++) FUZZ_REQUIRE((uint8_t)body.ptr[i] >= 0x20U && (uint8_t)body.ptr[i] != 0x7fU);
  }
  femu_ps_buf_free(&body);
}

static int fuzz_one(const uint8_t *data, size_t size) {
  if (size < 1U) return 0;
  femu_ps_settings_t settings;
  memset(&settings, 0, sizeof(settings));
  settings.strict = (data[0] & 1U) != 0U;
  settings.local_bearer_token = (data[0] & 2U) != 0U ? "tok" : NULL;
  settings.dead_letter_grants_required = (data[0] & 4U) != 0U;
  settings.seed = FEMU_PS_DEFAULT_SEED;
  femu_ps_reading_t at = {1767323045000000000LL, 1000000000ULL, (data[0] & 8U) != 0U};
  femu_ps_service_t svc;
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  if (!femu_ps_service_init(&svc, &settings, at, &err)) {
    femu_ps_error_reset(&err);
    return 0;
  }
  static const char *const kAuth[] = {NULL, "Bearer tok", "Bearer nope", NULL};
  femu_ps_stream_t *streams[2] = {NULL, NULL};
  size_t pos = 1U;
  for (int steps = 0; steps < 64 && size - pos >= 4U; steps++) {
    uint8_t kind = data[pos], selector = data[pos + 1U];
    size_t len = ((size_t)data[pos + 2U] << 8U) | data[pos + 3U];
    pos += 4U;
    if (len > size - pos) len = size - pos;
    femu_slice_t payload = femu_slice_from_bytes(data + pos, len);
    pos += len;
    at.logical += (int64_t)(kind >> 3U) * 250000000LL;
    at.wall_nanos += (uint64_t)(kind >> 3U) * 250000000ULL;
    size_t credential = (size_t)((kind >> 1U) & 3U);
    bool api_key = credential == 3U;
    bool none = kAuth[credential] == NULL && !api_key;
    if ((kind & 1U) != 0U && selector >= 252U) {
      psn_push_step(selector, payload); /* 252..255 are methods 18..21, which other selectors reach as well */
    } else if ((kind & 1U) != 0U && selector % 26U == 24U) {
      psn_stream_step(&svc, &streams[(selector >> 5U) & 1U], selector, payload, at);
    } else if ((kind & 1U) != 0U) {
      femu_slice_t auth = kAuth[credential] != NULL ? psn_s(kAuth[credential]) : psn_s("");
      femu_ps_grpc_reply_t reply;
      femu_ps_grpc_reply_init(&reply);
      FUZZ_REQUIRE(femu_ps_grpc_unary(&svc, psn_s(kPsnGrpc[selector % 26U]), &auth, auth.len > 0U ? 1U : 0U,
                                      api_key, payload, at, &reply));
      FUZZ_REQUIRE(reply.status == FEMU_PS_GRPC_OK ? reply.message.len == 0U : reply.response.len == 0U);
      FUZZ_REQUIRE(!reply.may_wait || (settings.strict && selector % 26U == 16U));
      /* Only the strict profile enforces the token (authentication.rs); a wrong one is refused there with or
       * without a configured token. */
      if (settings.strict && settings.local_bearer_token != NULL && none) {
        FUZZ_REQUIRE(reply.status == FEMU_PS_GRPC_PERMISSION_DENIED);
      }
      if (settings.strict && credential == 2U) FUZZ_REQUIRE(reply.status == FEMU_PS_GRPC_UNAUTHENTICATED);
      femu_ps_grpc_reply_free(&reply);
    } else {
      femu_http_header_t headers[2];
      size_t header_count = 0U;
      if (kAuth[credential] != NULL) {
        headers[header_count].name = psn_s("authorization");
        headers[header_count++].value = psn_s(kAuth[credential]);
      }
      femu_ps_rest_request_t request;
      memset(&request, 0, sizeof(request));
      request.method = psn_s(kPsnMethods[selector % 5U]);
      request.path = psn_s(kPsnPaths[(selector / 5U) % 14U]);
      request.query = api_key ? psn_s("key=k") : psn_s("");
      request.headers = headers;
      request.header_count = header_count;
      request.body = payload;
      femu_ps_rest_reply_t reply;
      femu_ps_rest_reply_init(&reply);
      femu_ps_rest_handle(&svc, &request, at, &reply);
      FUZZ_REQUIRE(reply.status >= 200U && reply.status <= 599U);
      FUZZ_REQUIRE(!reply.may_wait || settings.strict);
      if (reply.content_type != NULL && strstr(reply.content_type, "json") != NULL && reply.body.len > 0U) {
        femu_ps_buf_t checked;
        femu_ps_buf_init(&checked);
        FUZZ_REQUIRE(femu_ps_serde_json_check(femu_slice_from_bytes((const uint8_t *)reply.body.ptr, reply.body.len),
                                              &checked));
        femu_ps_buf_free(&checked);
      }
      femu_ps_rest_reply_free(&reply);
    }
  }
  femu_ps_stream_free(streams[0]);
  femu_ps_stream_free(streams[1]);
  femu_ps_service_destroy(&svc);
  return 0;
}

#elif defined(FEMU_FUZZ_TARGET_H2_CONN)
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include "femu_server.h"
/* The h2c frame loop of the Firestore listener (process_h2c_buffer in native/io/femu_server.c) over a real loopback
 * connection: one server for the whole run, and per input a connection that sends the preface, an empty SETTINGS
 * frame and then the input as is. Invariants: everything the server sends parses as HTTP/2 frames no longer than
 * the default SETTINGS_MAX_FRAME_SIZE, nothing follows its GOAWAY, and once the client closes, the server
 * releases the connection. */
static femu_server_t h2c_srv;
static bool h2c_ready;

static size_t h2c_active_conns(void) {
  size_t n = 0U;
  for (size_t i = 0U; i < FEMU_SERVER_MAX_CONNS; i++) n += h2c_srv.conns[i].active ? 1U : 0U;
  return n;
}

static int fuzz_one(const uint8_t *data, size_t size) {
  if (!h2c_ready) {
    femu_server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.project_id = "demo-fuzz";
    cfg.pinned_clock = true;
    cfg.clock_start = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
    FUZZ_REQUIRE(femu_server_init(&h2c_srv, &cfg));
    h2c_ready = true;
  }
  static const uint8_t kStart[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";
  size_t total = sizeof(kStart) - 1U + size;
  uint8_t *out = malloc(total > 0U ? total : 1U);
  FUZZ_REQUIRE(out != NULL);
  memcpy(out, kStart, sizeof(kStart) - 1U);
  if (size > 0U) memcpy(out + sizeof(kStart) - 1U, data, size);
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  FUZZ_REQUIRE(fd >= 0 && femu_set_nonblocking_cloexec(fd));
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = htons(h2c_srv.bound_firestore_port);
  (void)connect(fd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr));
  static uint8_t in[1U << 18];
  size_t sent = 0U, got = 0U, parsed = 0U;
  bool peer_closed = false, goaway_seen = false;
  int idle = 0;
  for (int spin = 0; spin < 4000 && idle < 4 && !peer_closed; spin++) {
    bool progressed = femu_server_step(&h2c_srv, idle > 0 ? 1 : 0);
    if (sent < total) {
      ssize_t w = write(fd, out + sent, total - sent);
      if (w > 0) {
        sent += (size_t)w;
        progressed = true;
      }
    }
    for (;;) {
      if (got == sizeof(in)) { /* keep the unparsed tail; checked frames are dropped */
        memmove(in, in + parsed, got - parsed);
        got -= parsed;
        parsed = 0U;
        if (got == sizeof(in)) break;
      }
      ssize_t r = read(fd, in + got, sizeof(in) - got);
      if (r == 0) peer_closed = true;
      if (r <= 0) break;
      got += (size_t)r;
      progressed = true;
    }
    while (got - parsed >= 9U) {
      femu_h2_frame_hdr_t fh;
      FUZZ_REQUIRE(femu_h2_parse_frame_header(femu_slice_from_bytes(in + parsed, got - parsed), &fh) == FEMU_WIRE_OK);
      FUZZ_REQUIRE(fh.length <= 16384U);
      if (got - parsed - 9U < fh.length) break;
      FUZZ_REQUIRE(!goaway_seen);
      goaway_seen = fh.type == FEMU_H2_FRAME_GOAWAY;
      parsed += 9U + fh.length;
    }
    idle = progressed ? 0 : idle + 1;
  }
  close(fd);
  free(out);
  for (int spin = 0; spin < 200 && h2c_active_conns() > 0U; spin++) (void)femu_server_step(&h2c_srv, 1);
  FUZZ_REQUIRE(h2c_active_conns() == 0U);
  return 0;
}

#elif defined(FEMU_FUZZ_TARGET_RTDB_REST)
#include "femu_rtdb_rest.h"

/* One REST request of the Realtime Database against a database holding a known value. The input: a byte choosing
   the method, a byte of options (bit 0 strict, bit 1 locked, bit 2 the owner credential), the target up to `\n`, header
   lines `Name: value` up to an empty line, then the body. Invariants: every request is answered with a status this
   layer makes; a request that is not answered 200 or 204 changes nothing; a JSONP answer calls an identifier path. */
static const char k_rtdb_rest_seed[] = "{\"a\":{\"x\":1,\".priority\":2},\"b\":[1,2],\"c\":\"s\"}";

static unsigned rtdb_rest_send(femu_rtdb_db_t *db, const char *method, femu_slice_t target,
                               const femu_rtdb_header_t *headers, size_t header_count, femu_slice_t body,
                               femu_rtdb_response_t *response) {
  femu_rtdb_request_t request;
  request.method = femu_slice_from_cstr(method);
  request.target = target;
  request.headers = headers;
  request.header_count = header_count;
  request.body = body;
  memset(response, 0, sizeof(*response));
  femu_rtdb_rest_handle(db, &request, 1792408481564LL, false, response);
  return response->status;
}

/* The export of the whole default namespace, as the owner reads it (heap; the caller frees it). */
static char *rtdb_rest_snapshot(femu_rtdb_db_t *db, size_t *len) {
  static const femu_rtdb_header_t owner = {{(const uint8_t *)"Authorization", 13U}, {(const uint8_t *)"Bearer owner", 12U}};
  femu_rtdb_response_t response;
  FUZZ_REQUIRE(rtdb_rest_send(db, "GET", femu_slice_from_cstr("/.json?format=export"), &owner, 1U,
                              femu_slice_from_bytes((const uint8_t *)"", 0U), &response) == 200U);
  char *copy = malloc(response.body.len + 1U);
  FUZZ_REQUIRE(copy != NULL);
  if (response.body.len > 0U) memcpy(copy, response.body.bytes, response.body.len);
  *len = response.body.len;
  femu_rtdb_response_free(&response);
  return copy;
}

static int fuzz_one(const uint8_t *data, size_t size) {
  static const char *const methods[] = {"GET", "PUT", "POST", "DELETE", "PATCH", "OPTIONS", "HEAD", "get"};
  static const uint16_t statuses[] = {200U, 204U, 304U, 400U, 401U, 403U, 404U, 405U, 412U, 413U, 500U};
  if (size < 2U) return 0;
  const char *method = methods[data[0] & 7U];
  uint8_t flags = data[1];
  femu_slice_t rest = femu_slice_from_bytes(data + 2, size - 2U), target, tail;
  fuzz_split(rest.ptr, rest.len, (uint8_t)'\n', &target, &tail);
  femu_rtdb_header_t headers[16];
  size_t header_count = 0U;
  if (flags & 4U) {
    headers[header_count].name = femu_slice_from_cstr("Authorization");
    headers[header_count].value = femu_slice_from_cstr("Bearer owner");
    header_count++;
  }
  while (tail.len > 0U) {
    femu_slice_t line, after;
    fuzz_split(tail.ptr, tail.len, (uint8_t)'\n', &line, &after);
    tail = after;
    if (line.len == 0U) break;
    const uint8_t *colon = memchr(line.ptr, ':', line.len);
    if (colon == NULL || header_count == sizeof(headers) / sizeof(headers[0])) continue;
    size_t name_len = (size_t)(colon - line.ptr);
    size_t value_at = name_len + 1U;
    while (value_at < line.len && line.ptr[value_at] == (uint8_t)' ') value_at++;
    headers[header_count].name = femu_slice_from_bytes(line.ptr, name_len);
    headers[header_count].value = femu_slice_from_bytes(line.ptr + value_at, line.len - value_at);
    header_count++;
  }
  femu_rtdb_rest_options_t options;
  femu_rtdb_rest_options_init(&options);
  femu_rtdb_options_init(&options.core, (flags & 1U) != 0U);
  options.credentials_strict = (flags & 1U) != 0U;
  options.inspect_needs_owner = (flags & 3U) != 0U;
  options.rules = (flags & 2U) != 0U ? FEMU_RTDB_RULES_DENY_ALL : FEMU_RTDB_RULES_ALLOW_ALL;
  options.arena_max_bytes = 64U * 1024U * 1024U;
  femu_rtdb_db_t *db = femu_rtdb_db_create(&options, 7U);
  FUZZ_REQUIRE(db != NULL);
  static const femu_rtdb_header_t owner = {{(const uint8_t *)"Authorization", 13U}, {(const uint8_t *)"Bearer owner", 12U}};
  femu_rtdb_response_t response;
  FUZZ_REQUIRE(rtdb_rest_send(db, "PUT", femu_slice_from_cstr("/.json"), &owner, 1U,
                              femu_slice_from_cstr(k_rtdb_rest_seed), &response) == 200U);
  femu_rtdb_response_free(&response);
  size_t before_len = 0U, after_len = 0U;
  char *before = rtdb_rest_snapshot(db, &before_len);
  /* The target is copied to the heap so that a read past its end is seen. */
  uint8_t *target_copy = malloc(target.len + 1U);
  FUZZ_REQUIRE(target_copy != NULL);
  if (target.len > 0U) memcpy(target_copy, target.ptr, target.len);
  unsigned status = rtdb_rest_send(db, method, femu_slice_from_bytes(target_copy, target.len), headers, header_count,
                                   tail, &response);
  bool known = false;
  for (size_t i = 0U; i < sizeof(statuses) / sizeof(statuses[0]); i++) known = known || status == statuses[i];
  FUZZ_REQUIRE(known);
  FUZZ_REQUIRE(response.header_count <= FEMU_RTDB_RESPONSE_MAX_HEADERS);
  FUZZ_REQUIRE(response.body.len == 0U || response.body.bytes != NULL);
  const char *type = femu_rtdb_response_header(&response, "Content-Type");
  if (type != NULL && strncmp(type, "application/javascript", 22U) == 0) {
    FUZZ_REQUIRE(response.body.len > 5U && memcmp(response.body.bytes, "/**/ ", 5U) == 0);
    const uint8_t *open = memchr(response.body.bytes, '(', response.body.len);
    FUZZ_REQUIRE(open != NULL);
    if (!options.core.production_shapes) {
      FUZZ_REQUIRE(femu_rtdb_callback_is_safe(response.body.bytes + 5, (size_t)(open - response.body.bytes) - 5U));
    }
  }
  femu_rtdb_response_free(&response);
  char *after = rtdb_rest_snapshot(db, &after_len);
  if (status != 200U && status != 204U) {
    FUZZ_REQUIRE(after_len == before_len && (before_len == 0U || memcmp(before, after, before_len) == 0));
  }
  free(before);
  free(after);
  free(target_copy);
  femu_rtdb_db_destroy(db);
  return 0;
}

#elif defined(FEMU_FUZZ_TARGET_UI_PATH)
#include "femu_ui.h"
#include "femu_ui_assets.h"

/* The Emulator UI's path rules (native/ui): the static-file classification against an independent restatement of
   the reference `resolve_with`, the embedded table never answering a name with `..` or the configuration file, the
   forwarded-path rule against a decode-then-split restatement, and the page rendering never letting `<` of the
   configuration through. */
static bool uip_has_dotdot(const uint8_t *p, size_t n) {
  for (size_t i = 0U; i + 1U < n; i++) {
    if (p[i] == '.' && p[i + 1U] == '.') return true;
  }
  return false;
}

static int uip_hex(uint8_t c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

/* Decodes the whole path first, then looks for a `.` or `..` segment. */
static bool uip_forward_oracle(const uint8_t *p, size_t n) {
  uint8_t *d = malloc(n + 1U);
  FUZZ_REQUIRE(d != NULL);
  size_t m = 0U;
  for (size_t i = 0U; i < n; i++) {
    if (p[i] == '%' && i + 2U < n && uip_hex(p[i + 1U]) >= 0 && uip_hex(p[i + 2U]) >= 0) {
      d[m++] = (uint8_t)(uip_hex(p[i + 1U]) * 16 + uip_hex(p[i + 2U]));
      i += 2U;
    } else {
      d[m++] = p[i];
    }
  }
  bool ok = true;
  size_t start = 0U;
  for (size_t i = 0U; i <= m; i++) {
    if (i < m && d[i] != '/') continue;
    size_t len = i - start;
    if ((len == 1U && d[start] == '.') || (len == 2U && d[start] == '.' && d[start + 1U] == '.')) ok = false;
    start = i + 1U;
  }
  free(d);
  return ok;
}

static int fuzz_one(const uint8_t *data, size_t size) {
  if (size > 8192U) return 0;
  /* Classification. */
  size_t off = 0U;
  femu_ui_path_class_t cls = femu_ui_path_classify(data, size, &off);
  FUZZ_REQUIRE(off <= size);
  for (size_t i = 0U; i < off; i++) FUZZ_REQUIRE(data[i] == '/');
  FUZZ_REQUIRE(off == size || data[off] != '/');
  const uint8_t *rel = data + off;
  size_t rlen = size - off;
  bool is_index = rlen == 0U || (rlen == 10U && memcmp(rel, "index.html", 10U) == 0);
  bool refused = !is_index && ((rlen == 15U && memcmp(rel, "fireemu-ui.json", 15U) == 0) || uip_has_dotdot(rel, rlen));
  bool is_assets = rlen >= 7U && (rel[0] == 'a' || rel[0] == 'A') && memcmp(rel + 1U, "ssets/", 6U) == 0;
  bool file_only = !is_index && !refused &&
                   (is_assets || rel[0] == '.' || (memchr(rel, '/', rlen) == NULL && memchr(rel, '.', rlen) != NULL));
  femu_ui_path_class_t want = is_index    ? FEMU_UI_PATH_INDEX
                              : refused   ? FEMU_UI_PATH_REFUSED
                              : file_only ? FEMU_UI_PATH_FILE_ONLY
                                          : FEMU_UI_PATH_FILE_OR_ROUTE;
  FUZZ_REQUIRE(cls == want);
  /* Resolution against the embedded bundle. */
  size_t index = (size_t)-1;
  femu_ui_asset_kind_t kind =
      femu_ui_asset_resolve(femu_slice_from_bytes(data, size), femu_ui_bundle_files, femu_ui_bundle_file_count, &index);
  if (kind == FEMU_UI_ASSET_FILE) {
    FUZZ_REQUIRE(index < femu_ui_bundle_file_count);
    const char *name = femu_ui_bundle_files[index].path;
    FUZZ_REQUIRE(strlen(name) == rlen && memcmp(name, rel, rlen) == 0);
    FUZZ_REQUIRE(!uip_has_dotdot(rel, rlen) && strcmp(name, "fireemu-ui.json") != 0);
    FUZZ_REQUIRE(femu_ui_content_type(femu_slice_from_cstr(name)) != NULL);
  } else if (kind == FEMU_UI_ASSET_INDEX) {
    FUZZ_REQUIRE(cls == FEMU_UI_PATH_INDEX || cls == FEMU_UI_PATH_FILE_OR_ROUTE);
  } else {
    FUZZ_REQUIRE(cls == FEMU_UI_PATH_REFUSED || cls == FEMU_UI_PATH_FILE_ONLY);
  }
  /* The forwarded-path rule. */
  FUZZ_REQUIRE(femu_ui_forward_path_ok(femu_slice_from_bytes(data, size)) == uip_forward_oracle(data, size));
  /* The browser checks never read past the input. */
  femu_slice_t whole = femu_slice_from_bytes(data, size);
  bool controls = femu_ui_has_control_chars(whole);
  if (femu_ui_host_is_local(whole)) FUZZ_REQUIRE(!controls);
  /* The page: the input as the configuration text. */
  femu_arena_t arena;
  if (!femu_arena_init(&arena, size * 6U + 4096U)) return 0;
  femu_slice_t page;
  static const femu_ui_bundle_file_t k_page[1] = {
      {"index.html", (const uint8_t *)"<html><head></head></html>", 26U, 26U, false}};
  FUZZ_REQUIRE(femu_ui_render_index(k_page, 1U, whole, femu_slice_from_cstr("00"), &arena, &page));
  size_t lt = 0U;
  for (size_t i = 0U; i < page.len; i++) lt += page.ptr[i] == '<' ? 1U : 0U;
  /* The page's own tags (`<html>`, `<head>`, `</head>`, `</html>`) and the script's two. */
  FUZZ_REQUIRE(lt == 6U);
  femu_arena_destroy(&arena);
  return 0;
}

#elif defined(FEMU_FUZZ_TARGET_RTDB_RULES)
#include "femu_rtdb_rules.h"
#include "femu_rtdb_rules_script.h"
/* Realtime Database Rules file loading and expression syntax/static checks (native/rtdb/femu_rtdb_rules_*.c).
 * First byte chooses input wrapping: 0=parse remainder as file, 1=wrap as `.read` expression,
 * 2=wrap as regex literal body, 3=wrap as `.validate` expression under `$w`.
 * If the second byte is non-zero, fail the corresponding allocation index (exercises OOM paths).
 * Checks: no crashes; result is always parsed, rejected (with line:col and message), or OOM; deterministic.
 * Parsed trees are consistent (children in byte order with no duplicates, expr nodes in bounds, root type is bool,
 * named children resolve to themselves via descend, and keys with lone surrogates are unreachable).
 * OOM never yields success; lowering regex work limit can only turn accept into reject, never the reverse. */
static void fuzz_rules_level(const femu_rtdb_rules_level_t *level, size_t depth) {
  FUZZ_REQUIRE(depth <= 1001U);
  const femu_rtdb_rules_rule_t *rules[3] = {level->read, level->write, level->validate};
  for (size_t r = 0U; r < 3U; r++) {
    const femu_rtdb_rules_rule_t *rule = rules[r];
    if (rule == NULL) continue;
    FUZZ_REQUIRE(rule->kind == r && rule->check_error == NULL);
    FUZZ_REQUIRE(rule->node_count > 0U && rule->root < rule->node_count);
    FUZZ_REQUIRE(rule->nodes[rule->root].types.values == FEMU_RTDB_RULES_T_BOOL);
    FUZZ_REQUIRE(rule->places[rule->text_len].line >= 1U && rule->anchor.line >= 1U && rule->anchor.column >= 1U);
    for (uint32_t i = 0U; i < rule->node_count; i++) {
      const femu_rtdb_rules_expr_t *node = &rule->nodes[i];
      FUZZ_REQUIRE(node->start <= node->end && node->end <= rule->text_len && node->at <= rule->text_len);
      FUZZ_REQUIRE((uint64_t)node->text_off + node->text_len <= rule->pool_len);
      uint32_t count = 0U;
      uint32_t last = FEMU_RTDB_RULES_NONE;
      for (uint32_t c = node->first_child; c != FEMU_RTDB_RULES_NONE; c = rule->nodes[c].next_sibling) {
        FUZZ_REQUIRE(c < rule->node_count && c != i && count < rule->node_count);
        last = c;
        count++;
      }
      FUZZ_REQUIRE(count == node->child_count && last == node->last_child);
    }
    for (uint32_t i = 0U; i < rule->second_unit_count; i++) {
      FUZZ_REQUIRE(rule->second_units[i].index < rule->text_len);
      FUZZ_REQUIRE(rule->text[rule->second_units[i].index] >= 0x10000U);
    }
  }
  size_t wildcards = 0U;
  for (size_t i = 0U; i < level->child_count; i++) {
    const femu_rtdb_rules_child_t *child = &level->children[i];
    FUZZ_REQUIRE(child->level != NULL && child->key_len > 0U);
    if (i > 0U) {
      const femu_rtdb_rules_child_t *prev = &level->children[i - 1U];
      size_t common = prev->key_len < child->key_len ? prev->key_len : child->key_len;
      int order = memcmp(prev->key, child->key, common);
      FUZZ_REQUIRE(order < 0 || (order == 0 && prev->key_len < child->key_len));
    }
    FUZZ_REQUIRE(child->wildcard == (child->key[0] == '$'));
    FUZZ_REQUIRE(!(child->wildcard && child->unmatchable));
    const femu_rtdb_rules_child_t *via = NULL;
    const femu_rtdb_rules_level_t *found = femu_rtdb_rules_descend(level, child->key, child->key_len, &via);
    if (child->wildcard) {
      wildcards++;
      FUZZ_REQUIRE(level->wildcard_index == i && found == child->level && via == child);
    } else if (child->unmatchable) {
      FUZZ_REQUIRE(found != child->level);
    } else {
      FUZZ_REQUIRE(found == child->level && via == NULL);
    }
    fuzz_rules_level(child->level, depth + 1U);
  }
  FUZZ_REQUIRE(wildcards <= 1U && (wildcards == 1U) == (level->wildcard_index != SIZE_MAX));
}

/* The outcome of a load as text (malloc'ed), NULL when memory ran out anywhere. */
static char *fuzz_rules_outcome(const uint8_t *text, size_t len, bool *loaded) {
  femu_rtdb_rules_t *rules = femu_rtdb_rules_load(text, len);
  *loaded = false;
  if (rules == NULL) return NULL;
  if (rules->status != FEMU_RTDB_OK) {
    FUZZ_REQUIRE(rules->status == FEMU_RTDB_ERR_OOM);
    FUZZ_REQUIRE(!rules->ok && rules->root == NULL && rules->error == NULL && rules->diagnostic_count == 0U);
    femu_rtdb_rules_free(rules);
    return NULL;
  }
  femu_rtdb_rules_script_out_t out;
  memset(&out, 0, sizeof(out));
  if (rules->ok) {
    FUZZ_REQUIRE(rules->root != NULL && rules->error == NULL && rules->diagnostic_count == 0U);
    FUZZ_REQUIRE(!rules->diagnostics_truncated);
    fuzz_rules_level(rules->root, 0U);
    femu_rtdb_rules_script_dump(&out, rules);
    *loaded = true;
  } else {
    FUZZ_REQUIRE(rules->error != NULL && rules->error->line >= 1U && rules->error->column >= 1U);
    FUZZ_REQUIRE(rules->error->message != NULL && rules->error->message[rules->error->message_len] == '\0');
    FUZZ_REQUIRE(rules->diagnostic_count <= 64U);
    FUZZ_REQUIRE(rules->root != NULL || (rules->diagnostic_count == 0U && !rules->diagnostics_truncated));
    for (size_t i = 0U; i < rules->diagnostic_count; i++) {
      FUZZ_REQUIRE(rules->diagnostics[i]->line >= 1U && rules->diagnostics[i]->column >= 1U);
    }
    char *detail = NULL;
    size_t detail_len = 0U;
    if (femu_rtdb_rules_error_detail(rules, &detail, &detail_len)) {
      FUZZ_REQUIRE(detail_len > 0U && detail[detail_len - 1U] == '\n' && detail[detail_len] == '\0');
      free(detail);
    }
    femu_rtdb_rules_script_outcome(&out, rules);
  }
  femu_rtdb_rules_free(rules);
  if (out.failed || out.text == NULL) {
    free(out.text);
    *loaded = false;
    return NULL;
  }
  return out.text;
}

static int fuzz_one(const uint8_t *data, size_t size) {
  if (size < 2U) return 0;
  uint8_t wrap = data[0] & 3U;
  uint8_t fail = data[1];
  const uint8_t *in = data + 2;
  size_t len = size - 2U;
  static const char *const heads[4] = {"", "{\"rules\":{\".read\":\"", "{\"rules\":{\".read\":\"'x'.matches(/",
                                       "{\"rules\":{\"$w\":{\".validate\":\""};
  static const char *const tails[4] = {"", "\"}}", "/)\"}}", "\"}}}"};
  size_t head_len = strlen(heads[wrap]), tail_len = strlen(tails[wrap]);
  /* When wrapping, JSON-escape `"`, `\`, and control bytes so expression characters arrive verbatim (up to 6x). */
  uint8_t *text = (uint8_t *)malloc(head_len + len * 6U + tail_len + 1U);
  if (text == NULL) return 0;
  size_t at = 0U;
  memcpy(text, heads[wrap], head_len);
  at += head_len;
  for (size_t i = 0U; i < len; i++) {
    if (wrap != 0U && (in[i] == '"' || in[i] == '\\' || in[i] < 0x20U)) {
      at += (size_t)snprintf((char *)text + at, 7U, "\\u%04x", (unsigned)in[i]);
    } else {
      text[at++] = in[i];
    }
  }
  memcpy(text + at, tails[wrap], tail_len);
  at += tail_len;
  uint8_t *exact = (uint8_t *)malloc(at > 0U ? at : 1U);
  if (exact == NULL) {
    free(text);
    return 0;
  }
  memcpy(exact, text, at);
  free(text);

  /* Keep per-load work small so fuzzing does not stall in regex determinization. */
  femu_rtdb_rules_regex_debug_max_work(2000000U);
  bool loaded = false, again_loaded = false;
  char *first = fuzz_rules_outcome(exact, at, &loaded);
  char *again = fuzz_rules_outcome(exact, at, &again_loaded);
  FUZZ_REQUIRE(first != NULL && again != NULL);
  FUZZ_REQUIRE(loaded == again_loaded && strcmp(first, again) == 0);
  free(again);

  /* Lower work limit further: acceptance may turn into rejection, never rejection into acceptance. */
  femu_rtdb_rules_regex_debug_max_work(20000U);
  bool small_loaded = false;
  char *small = fuzz_rules_outcome(exact, at, &small_loaded);
  FUZZ_REQUIRE(small != NULL);
  FUZZ_REQUIRE(!small_loaded || loaded);
  FUZZ_REQUIRE(!small_loaded || strcmp(small, first) == 0);
  free(small);
  femu_rtdb_rules_regex_debug_max_work(2000000U);

  if (fail != 0U) {
    /* Allocation failure: either OOM or the failing allocation index was never reached (same result). */
    size_t nth = fail < 128U ? (size_t)fail : (size_t)(fail - 127U) * 37U;
    femu_rtdb_rules_debug_fail_at(nth);
    bool failed_loaded = false;
    char *failed = fuzz_rules_outcome(exact, at, &failed_loaded);
    size_t allocs = femu_rtdb_rules_debug_allocs();
    femu_rtdb_rules_debug_fail_at(0U);
    if (failed != NULL) {
      FUZZ_REQUIRE(allocs < nth || !failed_loaded || loaded);
      if (allocs < nth) FUZZ_REQUIRE(failed_loaded == loaded && strcmp(failed, first) == 0);
      free(failed);
    }
  }
  femu_rtdb_rules_regex_debug_max_work(0U);
  free(first);
  free(exact);
  return 0;
}

#elif defined(FEMU_FUZZ_TARGET_RTDB_RULES_EVAL)
#include "femu_rtdb_json.h"
#include "femu_rtdb_rules.h"
#include "femu_rtdb_rules_eval.h"
/* The decisions of Realtime Database rules (native/rtdb/femu_rtdb_rules_eval.c). The input: a byte of options (bit 0
   an `auth` object, bit 1 the jar dialect, bits 2-3 the read kind), then an expression up to `\n`, a JSON value up to
   `\n`, and a key. The expression E is loaded as the `.read` and `.write` of `/t/$k`, and `!(E)` as those of
   `/n/$k`; the value is stored at both `/t` and `/n`. Invariants: nothing crashes; E and !(E) are never both
   allowed (an error makes both false, never both true); the same decision twice is the same; no evaluation passes
   the work bound. */
static void fuzz_eval_escape(char *out, size_t *w, femu_slice_t text) {
  for (size_t i = 0U; i < text.len; i++) {
    uint8_t b = text.ptr[i];
    if (b == '"' || b == '\\') {
      out[(*w)++] = '\\';
      out[(*w)++] = (char)b;
    } else if (b < 0x20U) {
      *w += (size_t)snprintf(out + *w, 7U, "\\u%04x", b);
    } else {
      out[(*w)++] = (char)b;
    }
  }
}

static int fuzz_one(const uint8_t *data, size_t size) {
  static const char k_auth[] = "{\"uid\":\"u1\",\"provider\":\"password\",\"token\":{\"sub\":\"u1\",\"admin\":true},\"n\":[1,\"a\"]}";
  if (size < 1U || size > 4096U) return 0;
  uint8_t flags = data[0];
  femu_slice_t expr, rest, value, key;
  fuzz_split(data + 1, size - 1U, (uint8_t)'\n', &expr, &rest);
  fuzz_split(rest.ptr, rest.len, (uint8_t)'\n', &value, &key);
  /* Four copies of the expression, each byte escaped to at most 6 bytes, and the fixed text around them. */
  char *text = malloc(expr.len * 24U + 256U);
  FUZZ_REQUIRE(text != NULL);
  size_t w = 0U;
  static const char *const k_parts[] = {"{\"rules\":{\"t\":{\"$k\":{\".read\":\"", "\",\".write\":\"",
                                        "\"}},\"n\":{\"$k\":{\".read\":\"!(", ")\",\".write\":\"!(", ")\"}}}}"};
  for (size_t p = 0U; p < 5U; p++) {
    size_t part_len = strlen(k_parts[p]);
    memcpy(text + w, k_parts[p], part_len);
    w += part_len;
    if (p < 4U) fuzz_eval_escape(text, &w, expr);
  }
  femu_rtdb_rules_t *rules = femu_rtdb_rules_load((const uint8_t *)text, w);
  free(text);
  if (rules == NULL) return 0;
  if (!rules->ok) {
    femu_rtdb_rules_free(rules);
    return 0;
  }
  femu_arena_t arena;
  FUZZ_REQUIRE(femu_arena_init(&arena, 4096U));
  femu_rtdb_limits_t limits = femu_rtdb_limits_production();
  femu_rtdb_tree_t tree;
  FUZZ_REQUIRE(femu_rtdb_tree_init(&tree, &limits));
  femu_rtdb_json_read_t read;
  femu_rtdb_sv_context_t context = {1700000000000LL};
  femu_rtdb_path_t t, n;
  FUZZ_REQUIRE(femu_rtdb_path_parse((const uint8_t *)"t", 1U, &limits, &t) == FEMU_RTDB_OK);
  FUZZ_REQUIRE(femu_rtdb_path_parse((const uint8_t *)"n", 1U, &limits, &n) == FEMU_RTDB_OK);
  if (femu_rtdb_json_read(value.ptr, value.len, NULL, &arena, &read) == FEMU_RTDB_JSON_READ_OK) {
    (void)femu_rtdb_tree_set(&tree, &t, read.json, context, NULL);
    (void)femu_rtdb_tree_set(&tree, &n, read.json, context, NULL);
  }
  femu_rtdb_path_t at_t, at_n;
  if (femu_rtdb_path_child(&t, key.ptr, key.len, &at_t) != FEMU_RTDB_OK ||
      femu_rtdb_path_child(&n, key.ptr, key.len, &at_n) != FEMU_RTDB_OK) {
    FUZZ_REQUIRE(femu_rtdb_path_child(&t, (const uint8_t *)"k", 1U, &at_t) == FEMU_RTDB_OK);
    FUZZ_REQUIRE(femu_rtdb_path_child(&n, (const uint8_t *)"k", 1U, &at_n) == FEMU_RTDB_OK);
  }
  const femu_rtdb_json_t *auth = NULL;
  if (flags & 1U) {
    FUZZ_REQUIRE(femu_rtdb_json_read((const uint8_t *)k_auth, sizeof(k_auth) - 1U, NULL, &arena, &read) ==
                 FEMU_RTDB_JSON_READ_OK);
    auth = read.json;
  }
  femu_rtdb_requester_t who = {auth, 1700000000000LL, (flags & 2U) != 0U};
  femu_rtdb_read_kind_t kind = (femu_rtdb_read_kind_t)((flags >> 2) % 3U);
  femu_rtdb_rules_debug_reset_work_high_water();
  bool read_t = femu_rtdb_rules_can_read(rules, &tree, &at_t, NULL, kind, &who);
  bool read_n = femu_rtdb_rules_can_read(rules, &tree, &at_n, NULL, kind, &who);
  FUZZ_REQUIRE(!(read_t && read_n));
  FUZZ_REQUIRE(femu_rtdb_rules_can_read(rules, &tree, &at_t, NULL, kind, &who) == read_t);
  bool write_t = femu_rtdb_rules_can_write(rules, &tree, &tree, &at_t, 1U, &who);
  bool write_n = femu_rtdb_rules_can_write(rules, &tree, &tree, &at_n, 1U, &who);
  FUZZ_REQUIRE(!(write_t && write_n));
  FUZZ_REQUIRE(femu_rtdb_rules_debug_work_high_water() <= FEMU_RTDB_RULES_MAX_WORK);
  femu_rtdb_tree_destroy(&tree);
  femu_arena_destroy(&arena);
  femu_rtdb_rules_free(rules);
  return 0;
}

#elif defined(FEMU_FUZZ_TARGET_FS_WEBCHANNEL)
#include "femu_fs_webchannel.h"
#include "femu_rtdb_rest.h"

/* Firestore's WebChannel (native/services/femu_fs_webchannel.c). The first byte picks one of three checks:
   0: a form field read by `femu_wc_form_get` against an independent last-wins split and decode;
   1: `femu_wc_frame` against its definition (decimal UTF-16 length, a newline, the text);
   2: a hub driven by a request sequence (handshakes, forward maps, back channels, acknowledgements, terminations,
      time and closed connections): every 200 body is framed, the session table stays within its bound, and the
      hub frees everything (ASan). */
static int wcf_hex(uint8_t c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

/* `+` as a space and `%XX` decoded (anything else literal); the caller compares only valid UTF-8 results. */
static size_t wcf_decode(const uint8_t *p, size_t n, uint8_t *out) {
  size_t m = 0U;
  for (size_t i = 0U; i < n; i++) {
    if (p[i] == '+') {
      out[m++] = ' ';
    } else if (p[i] == '%' && i + 2U < n + 0U && wcf_hex(p[i + 1U]) >= 0 && wcf_hex(p[i + 2U]) >= 0) {
      out[m++] = (uint8_t)(wcf_hex(p[i + 1U]) * 16 + wcf_hex(p[i + 2U]));
      i += 2U;
    } else {
      out[m++] = p[i];
    }
  }
  return m;
}

/* The frame's prefix is the UTF-16 length of the rest. */
static void wcf_require_framed(femu_slice_t body) {
  size_t i = 0U;
  uint64_t declared = 0U;
  while (i < body.len && body.ptr[i] >= '0' && body.ptr[i] <= '9') {
    declared = declared * 10U + (uint64_t)(body.ptr[i] - '0');
    i++;
  }
  FUZZ_REQUIRE(i > 0U && i < body.len && body.ptr[i] == '\n');
  const uint8_t *text = body.ptr + i + 1U;
  size_t len = body.len - i - 1U;
  FUZZ_REQUIRE(femu_utf8_validate(text, len));
  uint64_t units = 0U;
  for (size_t j = 0U; j < len;) {
    uint8_t b = text[j];
    size_t w = b < 0x80U ? 1U : (b < 0xE0U ? 2U : (b < 0xF0U ? 3U : 4U));
    units += w == 4U ? 2U : 1U;
    j += w;
  }
  FUZZ_REQUIRE(units == declared);
}

static void wcf_form(const uint8_t *data, size_t size) {
  static const char *const k_keys[] = {"count", "ofs", "req0___data__", "a b", "%"};
  const char *key = k_keys[size > 0U ? data[0] % 5U : 0U];
  femu_slice_t form = femu_slice_from_bytes(size > 1U ? data + 1U : NULL, size > 1U ? size - 1U : 0U);
  femu_arena_t arena;
  FUZZ_REQUIRE(femu_arena_init(&arena, 4096U));
  femu_slice_t got;
  bool found = femu_wc_form_get(form, key, &arena, &got);
  const char token[] = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  femu_http1_req_t channel = {0};
  channel.body = channel.query_raw = form;
  uint32_t mode = femu_fs_assertion_request(NULL, 0U, &channel, &arena, token, false, false, false);
  FUZZ_REQUIRE(mode <= 2U);
  femu_http_header_t header = {femu_slice_from_cstr("x-fireemu-assertion-token"), femu_slice_from_cstr(token)};
  FUZZ_REQUIRE(femu_fs_assertion_request(&header, 1U, &channel, &arena, token, false, false, false) ==
               (mode == 0U ? 1U : 2U));
  uint8_t *dk = malloc(form.len + 1U);
  uint8_t *dv = malloc(form.len + 1U);
  FUZZ_REQUIRE(dk != NULL && dv != NULL);
  bool want_found = false;
  size_t want_len = 0U;
  const uint8_t *want_raw = NULL;
  size_t want_raw_len = 0U;
  size_t start = 0U;
  for (size_t i = 0U; i <= form.len; i++) {
    if (i < form.len && form.ptr[i] != '&') continue;
    if (i > start) {
      size_t eq = start;
      while (eq < i && form.ptr[eq] != '=') eq++;
      size_t kl = wcf_decode(form.ptr + start, eq - start, dk);
      if (femu_utf8_validate(dk, kl) && kl == strlen(key) && (kl == 0U || memcmp(dk, key, kl) == 0)) {
        want_found = true;
        want_raw = eq < i ? form.ptr + eq + 1U : NULL;
        want_raw_len = eq < i ? i - eq - 1U : 0U;
      }
    }
    start = i + 1U;
  }
  /* A key that decodes to invalid UTF-8 is replaced lossily and can never equal an ASCII key: the oracle skips it. */
  FUZZ_REQUIRE(found == want_found);
  if (found) {
    want_len = wcf_decode(want_raw, want_raw_len, dv);
    FUZZ_REQUIRE(femu_utf8_validate(got.ptr, got.len));
    if (femu_utf8_validate(dv, want_len)) {
      FUZZ_REQUIRE(got.len == want_len && (want_len == 0U || memcmp(got.ptr, dv, want_len) == 0));
    }
  }
  free(dk);
  free(dv);
  femu_arena_destroy(&arena);
}

static void wcf_frame(const uint8_t *data, size_t size) {
  if (!femu_utf8_validate(data, size)) return;
  femu_arena_t arena;
  FUZZ_REQUIRE(femu_arena_init(&arena, 256U));
  femu_slice_t out;
  FUZZ_REQUIRE(femu_wc_frame(femu_slice_from_bytes(data, size), &arena, &out));
  wcf_require_framed(out);
  FUZZ_REQUIRE(out.len >= size && (size == 0U || memcmp(out.ptr + out.len - size, data, size) == 0));
  femu_arena_destroy(&arena);
}

typedef struct {
  uint32_t draws;
  size_t sent;
} wcf_ctx_t;

static bool wcf_random(void *ctx, uint8_t *out, size_t len) {
  wcf_ctx_t *c = (wcf_ctx_t *)ctx;
  c->draws++;
  for (size_t i = 0U; i < len; i++) out[i] = (uint8_t)(c->draws * 31U + i);
  return true;
}

static void wcf_send(void *ctx, void *conn, uint64_t conn_gen, femu_slice_t origin, bool keep_alive,
                     const femu_wc_reply_t *reply) {
  (void)conn;
  (void)conn_gen;
  (void)origin;
  (void)keep_alive;
  ((wcf_ctx_t *)ctx)->sent++;
  if (reply->status == 200U && reply->body.len > 0U) wcf_require_framed(reply->body);
}

/* Pushes the map back (a JSON array holding it), as a stream answering every message would. */
static bool wcf_deliver(void *ctx, femu_wc_hub_t *hub, femu_wc_session_t *s, femu_slice_t json, uint64_t now_ms,
                        uint32_t *code, const char **message) {
  (void)ctx;
  if (json.len > 0U && json.ptr[0] == '"') {
    *code = 3U;
    *message = "refused";
    return false;
  }
  uint8_t buf[512];
  if (json.len + 2U > sizeof(buf)) return femu_wc_session_push(hub, s, femu_slice_from_cstr("[1]"), now_ms);
  buf[0] = '[';
  memcpy(buf + 1U, json.ptr, json.len);
  buf[json.len + 1U] = ']';
  (void)femu_wc_session_push(hub, s, femu_slice_from_bytes(buf, json.len + 2U), now_ms);
  return true;
}

static void wcf_closed(void *ctx, femu_wc_session_t *s) {
  (void)ctx;
  (void)s;
}

static void wcf_hub(const uint8_t *data, size_t size) {
  wcf_ctx_t ctx = {0U, 0U};
  femu_wc_stream_ops_t ops = {wcf_deliver, wcf_closed, NULL};
  femu_wc_hub_t *hub = femu_wc_hub_create((size > 0U && (data[0] & 1U) != 0U), wcf_send, &ctx, wcf_random, &ctx, &ops);
  FUZZ_REQUIRE(hub != NULL);
  femu_wc_hub_set_map_byte_limit(hub, 64U);
  char sids[4][40];
  size_t sid_count = 0U;
  int conns[4];
  uint64_t now = 1000U;
  size_t at = 1U;
  /* Each step is three bytes (operation, argument, body length) and, for a POST with a body, the body. */
  while (at + 3U <= size) {
    uint8_t op = data[at];
    uint8_t arg = data[at + 1U];
    size_t body_len = (size_t)data[at + 2U];
    at += 3U;
    if (body_len > size - at) body_len = size - at;
    femu_slice_t body = femu_slice_from_bytes(data + at, body_len);
    femu_wc_kind_t kind = (op & 0x80U) != 0U ? FEMU_WC_LISTEN : FEMU_WC_WRITE;
    const char *sid = sid_count > 0U ? sids[arg % sid_count] : "none";
    char q[256];
    femu_wc_request_t req;
    memset(&req, 0, sizeof(req));
    req.kind = kind;
    req.method = femu_slice_from_cstr("POST");
    req.origin = (op & 0x40U) != 0U ? femu_slice_from_cstr("http://localhost") : femu_slice_from_bytes(NULL, 0U);
    req.query = femu_slice_from_cstr(q);
    void *conn = &conns[arg & 3U];
    bool run = true;
    switch (op & 7U) { /* 6 and 7: an over-bound body; bit 6: an origin; bit 7: Listen */
      case 0:
        snprintf(q, sizeof(q), "database=projects%%2Fp%%2Fdatabases%%2F(default)&VER=8&RID=1");
        req.body = body;
        at += body_len;
        break;
      case 1:
        snprintf(q, sizeof(q), "VER=8&RID=2&SID=%s&AID=%u", sid, (unsigned)(arg & 7U));
        req.body = body;
        at += body_len;
        break;
      case 2:
        snprintf(q, sizeof(q), "VER=8&RID=rpc&SID=%s&AID=%u&TYPE=xmlhttp&CI=%u", sid, (unsigned)(arg & 7U),
                 (unsigned)(arg >> 7));
        req.method = femu_slice_from_cstr("GET");
        break;
      case 3:
        snprintf(q, sizeof(q), "VER=8&SID=%s&TYPE=terminate", sid);
        break;
      case 4:
        now += (uint64_t)arg * 1000U;
        femu_wc_tick(hub, now);
        run = false;
        break;
      case 5:
        femu_wc_conn_closed(hub, conn, now);
        run = false;
        break;
      default: {
        snprintf(q, sizeof(q), "SID=%s", sid);
        femu_arena_t arena;
        FUZZ_REQUIRE(femu_arena_init(&arena, 256U));
        femu_wc_reply_t r;
        femu_wc_oversized(hub, kind, femu_slice_from_cstr(q), req.origin, &arena, &r);
        femu_arena_destroy(&arena);
        run = false;
        break;
      }
    }
    if (!run) continue;
    femu_arena_t arena;
    FUZZ_REQUIRE(femu_arena_init(&arena, 4096U));
    femu_wc_reply_t reply;
    femu_wc_handle(hub, &req, now, conn, 1U, true, &arena, &reply);
    if (reply.action == FEMU_WC_REPLY_FULL && reply.status == 200U && reply.body.len > 0U) {
      wcf_require_framed(reply.body);
    }
    if (reply.session_id.len > 0U && reply.session_id.len < sizeof(sids[0])) {
      size_t slot = sid_count < 4U ? sid_count++ : (size_t)(arg & 3U);
      memcpy(sids[slot], reply.session_id.ptr, reply.session_id.len);
      sids[slot][reply.session_id.len] = '\0';
    }
    FUZZ_REQUIRE(femu_wc_session_count(hub) <= FEMU_WC_MAX_SESSIONS);
    femu_arena_destroy(&arena);
  }
  femu_wc_hub_destroy(hub);
}

static int fuzz_one(const uint8_t *data, size_t size) {
  if (size == 0U) return 0;
  switch (data[0] % 3U) {
    case 0:
      wcf_form(data + 1U, size - 1U);
      break;
    case 1:
      wcf_frame(data + 1U, size - 1U);
      break;
    default:
      wcf_hub(data + 1U, size - 1U);
      break;
  }
  return 0;
}

#elif defined(FEMU_FUZZ_TARGET_TOML)
#include "femu_config.h"
/* TOML configuration reader: an accepted document becomes JSON the configuration reader can parse; a refused one
 * leaves a NUL-terminated diagnostic; the whole configuration path never accepts what the TOML layer refused. */
static int fuzz_one(const uint8_t *data, size_t size) {
  femu_arena_t arena;
  if (!femu_arena_init_bounded(&arena, 4096U, 64U * 1024U * 1024U)) return 0;
  femu_slice_t text = femu_slice_from_bytes(data, size);
  char err[256];
  memset(err, 'x', sizeof(err));
  femu_slice_t json;
  bool ok = femu_config_toml_to_json(text, "f", &arena, &json, err, sizeof(err));
  if (ok) {
    femu_json_val_t root;
    FUZZ_REQUIRE(femu_json_parse_preserve_number_kinds(json, &arena, &root) == FEMU_JSON_OK);
    FUZZ_REQUIRE(root.kind == FEMU_JSON_OBJECT);
  } else {
    FUZZ_REQUIRE(memchr(err, '\0', sizeof(err)) != NULL && err[0] != '\0');
  }
  char cfg_err[256] = {0};
  if (femu_config_parse(text, true, "f", NULL, NULL, NULL, cfg_err, sizeof(cfg_err))) FUZZ_REQUIRE(ok);
  femu_arena_destroy(&arena);
  return 0;
}

#elif defined(FEMU_FUZZ_TARGET_REST_JSON)
#include "femu_serde_json.h"

static int fuzz_one(const uint8_t *data, size_t size) {
  char message[FEMU_SERDE_MESSAGE_SIZE];
  femu_serde_diag_t diag;
  if (!femu_serde_json_validate(femu_slice_from_bytes(data, size), &diag)) {
    femu_json_render_serde(&diag, message, sizeof message);
    FUZZ_REQUIRE(memchr(message, 0, sizeof(message)) != NULL);
    FUZZ_REQUIRE(strstr(message, " at line ") != NULL && strstr(message, " column ") != NULL);
  }
  return 0;
}

#elif defined(FEMU_FUZZ_TARGET_FS_JSON_SYNTAX)
#include "femu_arena.h"
#include "femu_fs_json_syntax.h"
#include "femu_json.h"
/* Firestore REST JSON syntax parser and request_body wrapper: exercises both production lenient grammar and
 * official emulator 1.22.0 grammar, streaming vs non-streaming error framing, :executePipeline gating,
 * emulator RFC 8259 fallback, UTF-8 validity of every diagnostic, and bounded-arena OOM paths. */
static void fs_js_check_err_json(femu_slice_t path, uint16_t status, femu_slice_t body) {
  FUZZ_REQUIRE(status == 400U || status == 501U);
  FUZZ_REQUIRE(body.len > 0U && body.ptr != NULL);
  FUZZ_REQUIRE(femu_utf8_validate(body.ptr, body.len));
  femu_arena_t check_arena;
  if (!femu_arena_init_bounded(&check_arena, 4096U, 16U * 1024U * 1024U)) return;
  femu_json_val_t root;
  FUZZ_REQUIRE(femu_json_parse(body, &check_arena, &root) == FEMU_JSON_OK);
  const femu_json_val_t *wrap = &root;
  if (femu_fs_json_syntax_is_streaming_path(path)) {
    FUZZ_REQUIRE(root.kind == FEMU_JSON_ARRAY && root.u.array_val.count == 1U);
    wrap = &root.u.array_val.items[0];
  }
  FUZZ_REQUIRE(wrap->kind == FEMU_JSON_OBJECT);
  const femu_json_val_t *err = femu_json_object_get(wrap, femu_slice_from_cstr("error"));
  FUZZ_REQUIRE(err != NULL && err->kind == FEMU_JSON_OBJECT && err->u.object_val.count == 3U);
  const femu_json_val_t *jcode = femu_json_object_get(err, femu_slice_from_cstr("code"));
  const femu_json_val_t *jmsg = femu_json_object_get(err, femu_slice_from_cstr("message"));
  const femu_json_val_t *jstat = femu_json_object_get(err, femu_slice_from_cstr("status"));
  FUZZ_REQUIRE(jcode != NULL && jcode->kind == FEMU_JSON_INT64 && jcode->u.int64_val == (int64_t)status);
  FUZZ_REQUIRE(jmsg != NULL && jmsg->kind == FEMU_JSON_STRING && jmsg->u.str_val.len > 0U);
  FUZZ_REQUIRE(jstat != NULL && jstat->kind == FEMU_JSON_STRING);
  /* Verify wire key order: {"error":{"code":...,"message":...,"status":...}} */
  const char *prefix = femu_fs_json_syntax_is_streaming_path(path) ? "[{\"error\":{\"code\":" : "{\"error\":{\"code\":";
  size_t plen = strlen(prefix);
  FUZZ_REQUIRE(body.len > plen && memcmp(body.ptr, prefix, plen) == 0);
  femu_arena_destroy(&check_arena);
}

static int fuzz_one(const uint8_t *data, size_t size) {
  if (size < 1U) return 0;
  static const char *const kPaths[4] = {
      "/v1/projects/p/databases/(default)/documents:commit",
      "/v1/projects/p/databases/(default)/documents:runQuery",
      "/v1/projects/p/databases/(default)/documents:batchGet",
      "/v1/projects/p/databases/(default)/documents:executePipeline",
  };
  uint8_t flags = data[0];
  bool tight = (flags & 1U) != 0U;
  bool official = (flags & 2U) != 0U;
  bool strict = (flags & 4U) != 0U;
  femu_slice_t path = femu_slice_from_cstr(kPaths[(flags >> 3U) & 3U]);
  femu_slice_t in = femu_slice_from_bytes(data + 1U, size - 1U);
  size_t bound = tight ? 2048U : (size_t)16U * 1024U * 1024U;

  femu_arena_t arena;
  if (!femu_arena_init_bounded(&arena, 1024U, bound)) return 0;
  femu_json_val_t val;
  femu_json_esf_error_t diag;
  femu_json_esf_status_t parsed = femu_json_esf_parse(in, official, &arena, &val, &diag);
  if (parsed == FEMU_JSON_ESF_OK && val.kind == FEMU_JSON_OBJECT)
    (void)femu_json_object_get(&val, femu_slice_from_cstr("a"));
  if (parsed == FEMU_JSON_ESF_ERR_SYNTAX) {
    if (diag.has_position) {
      FUZZ_REQUIRE(diag.position <= in.len && diag.context_start <= diag.position);
    }
    femu_slice_t rendered;
    bool ok = femu_json_esf_render(&diag, in, &arena, &rendered);
    if (ok) FUZZ_REQUIRE(rendered.ptr && rendered.len && femu_utf8_validate(rendered.ptr, rendered.len));
  }
  femu_arena_destroy(&arena);

  if (!femu_arena_init_bounded(&arena, 1024U, bound)) return 0;
  uint16_t http_status = 0U;
  const char *reason = NULL;
  const char *ct = NULL;
  femu_slice_t out_body = {0};
  femu_fs_json_syntax_status_t rst =
      femu_fs_json_syntax_parse_rest_body(path, in, strict, &arena, &val, &http_status, &reason, &ct, &out_body);
  if (rst == FEMU_FS_JSON_SYNTAX_OK) {
    if (in.len == 0U) {
      FUZZ_REQUIRE(val.kind == FEMU_JSON_OBJECT && val.u.object_val.count == 0U);
    } else if (val.kind == FEMU_JSON_OBJECT) {
      (void)femu_json_object_get(&val, femu_slice_from_cstr("fields"));
    }
  } else if (rst == FEMU_FS_JSON_SYNTAX_ERR_SYNTAX) {
    FUZZ_REQUIRE(reason != NULL && ct != NULL);
    fs_js_check_err_json(path, http_status, out_body);
  }
  femu_arena_destroy(&arena);
  return 0;
}

#else
#error "Select one fuzz target with -DFEMU_FUZZ_TARGET_<NAME>"
#endif

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* Pass a valid pointer even for size 0 (avoid NULL+0 arithmetic). */
  static const uint8_t empty[1] = {0U};
  return fuzz_one(size > 0U ? data : empty, size);
}

#ifdef FEMU_FUZZ_STANDALONE
/* main() for corpus replay: read each argument file and feed it to the target. */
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
    /* Allocate the exact input size so ASan can catch over-reads past the end. */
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
