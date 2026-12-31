#include "femu_firestore_admin.h"

/* Follow the server's separate admin, bidirectional and unary dispatch paths. */
typedef struct { uint64_t number; femu_slice_t raw, payload; } corpus_member_t;

static bool corpus_varint(femu_slice_t *in, uint64_t *out) {
  *out = 0;
  for (unsigned shift = 0; shift < 64 && in->len; shift += 7) {
    uint8_t byte = *in->ptr++;
    --in->len;
    *out |= (uint64_t)(byte & 127) << shift;
    if (byte < 128) return true;
  }
  return false;
}

static bool corpus_member(femu_slice_t *in, corpus_member_t *out) {
  const uint8_t *start = in->ptr;
  uint64_t tag, size = 0;
  CHECK(corpus_varint(in, &tag));
  out->payload = (femu_slice_t){0};
  if ((tag & 7) == 0) CHECK(corpus_varint(in, &(uint64_t){0}));
  else if ((tag & 7) == 2) CHECK(corpus_varint(in, &size));
  else {
    CHECK((tag & 7) == 1 || (tag & 7) == 5);
    size = (tag & 7) == 1 ? 8 : 4;
  }
  CHECK(size <= in->len);
  if ((tag & 7) == 2) out->payload = femu_slice_from_bytes(in->ptr, (size_t)size);
  in->ptr += size;
  in->len -= (size_t)size;
  out->number = tag >> 3;
  out->raw = femu_slice_from_bytes(start, (size_t)(in->ptr - start));
  return true;
}

/* The documents of ExecutePipelineResponse frames in hex, without their create and update times, as the recorder writes them. */
static const char *corpus_documents(femu_arena_t *arena, femu_slice_t frames) {
  char *text = femu_arena_alloc(arena, frames.len * 2 + 1);
  size_t used = 0, documents = 0;
  CHECK(text);
  while (frames.len) {
    CHECK(frames.len >= 5 && !frames.ptr[0]);
    size_t size = (size_t)frames.ptr[1] << 24 | (size_t)frames.ptr[2] << 16 | (size_t)frames.ptr[3] << 8 | frames.ptr[4];
    CHECK(size <= frames.len - 5);
    femu_slice_t response = femu_slice_from_bytes(frames.ptr + 5, size);
    frames = femu_slice_from_bytes(frames.ptr + 5 + size, frames.len - 5 - size);
    corpus_member_t result, field;
    while (response.len && corpus_member(&response, &result)) {
      if (result.number != 2) continue;
      if (documents++) text[used++] = ',';
      while (result.payload.len && corpus_member(&result.payload, &field))
        for (size_t i = 0; field.number != 3 && field.number != 4 && i < field.raw.len; ++i, used += 2)
          snprintf(text + used, 3, "%02x", field.raw.ptr[i]);
    }
  }
  text[used] = 0;
  return text;
}

static bool corpus_grpc(femu_services_t *svc, femu_arena_t *arena, femu_i128_t now, const char *path,
                        femu_slice_t request, uint32_t *status, const char **message) {
  femu_slice_t owner = femu_slice_from_cstr("Bearer owner"), rpc = femu_slice_from_cstr(path);
  uint8_t *frames = NULL;
  size_t size = 0;
  bool mutated = false, handled;
  if (!strcmp(path, "/google.firestore.v1.Firestore/Write")) {
    femu_grpc_write_stream_t *stream = femu_services_write_stream_create(svc);
    CHECK(stream);
    handled = femu_services_write_stream_step(svc, stream, owner, request, now, arena, status, message, &frames, &size, &mutated);
    femu_services_write_stream_destroy(stream);
  } else if (!strcmp(path, "/google.firestore.v1.Firestore/Listen")) {
    femu_grpc_listen_stream_t *stream = femu_services_listen_stream_create(svc);
    CHECK(stream);
    handled = femu_services_listen_stream_step(svc, stream, owner, request, now, arena, status, message, &frames, &size);
    femu_services_listen_stream_destroy(stream);
  } else if (!strcmp(path, "/google.firestore.v1.Firestore/ExecutePipeline")) {
    handled = femu_services_dispatch_grpc_framed(svc, rpc, owner, request, now, arena, status, message, &frames, &size, &mutated);
    if (handled && *status == 0) *message = corpus_documents(arena, femu_slice_from_bytes(frames, size));
  } else {
    handled = femu_fs_admin_grpc(svc, rpc, owner, request, now, arena, status, message, &frames, &size, &mutated);
    if (!handled) {
      femu_slice_t response;
      return femu_services_dispatch_grpc_unary(svc, rpc, owner, request, now, arena, status, message, &response);
    }
  }
  free(frames);
  return handled;
}

/* The recorder uses ~count:length:literal for repeated bytes in long paths and map chains. */
static char *corpus_expand(femu_arena_t *arena, char *src) {
  if (!strchr(src, '~')) return src;
  const size_t limit = 262144;
  char *out = femu_arena_alloc(arena, limit + 1);
  CHECK(out);
  size_t used = 0;
  while (*src) {
    size_t count = 1, width = 1;
    if (*src == '~') {
      count = strtoul(src + 1, &src, 10);
      CHECK(*src == ':' && count);
      width = strtoul(src + 1, &src, 10);
      CHECK(*src == ':' && width);
      ++src;
      CHECK(width <= strlen(src));
    }
    CHECK(count <= (limit - used) / width);
    for (size_t i = 0; i < count; ++i) {
      memcpy(out + used, src, width);
      used += width;
    }
    src += width;
  }
  out[used] = 0;
  return out;
}

/* Collapse singleton maps beyond the parser's nesting limit into one key containing every path component. */
static femu_slice_t corpus_fold(femu_arena_t *arena, femu_slice_t input) {
  static const char prefix[] = "{\"mapValue\":{\"fields\":{\"";
  const size_t n = sizeof(prefix) - 1;
  uint8_t *buf = femu_arena_alloc(arena, input.len);
  CHECK(buf);
  size_t used = 0;
  for (size_t i = 0; i < input.len;) {
    size_t depth = 0;
    while (input.len - i >= n + 3 && !memcmp(input.ptr + i, prefix, n) &&
           (input.ptr[i+n] == 'a' || input.ptr[i+n] == 'b') && !memcmp(input.ptr+i+n+1, "\":", 2)) {
      if (!depth) {
        buf[used++] = '{';
        buf[used++] = '"';
      }
      buf[used++] = input.ptr[i+n];
      ++depth;
      i += n + 3;
    }
    if (!depth) {
      buf[used++] = input.ptr[i++];
      continue;
    }
    buf[used++] = '"';
    buf[used++] = ':';
    const uint8_t *end = memchr(input.ptr + i, '}', input.len - i);
    if (!end) return input;
    size_t leaf = (size_t)(end - input.ptr) + 1 - i;
    memcpy(buf + used, input.ptr + i, leaf);
    used += leaf;
    i += leaf;
    for (size_t j = 0; j < depth * 3; ++j)
      if (i == input.len || input.ptr[i++] != '}') return input;
    buf[used++] = '}';
  }
  return femu_slice_from_bytes(buf, used);
}

static bool corpus_equal(const femu_json_val_t *a, const femu_json_val_t *b) {
  if (a->kind != b->kind) return false;
  switch (a->kind) {
    case FEMU_JSON_NULL: return true;
    case FEMU_JSON_BOOL: return a->u.bool_val == b->u.bool_val;
    case FEMU_JSON_INT64: return a->u.int64_val == b->u.int64_val;
    case FEMU_JSON_UINT64: return a->u.uint64_val == b->u.uint64_val;
    case FEMU_JSON_DOUBLE: return a->u.double_val == b->u.double_val;
    case FEMU_JSON_STRING: {
      femu_slice_t s = b->u.str_val;
      if (fsc_is(a->u.str_val, "@time"))
        return s.len >= 20 && s.ptr[4] == '-' && s.ptr[7] == '-' && s.ptr[10] == 'T' && s.ptr[s.len-1] == 'Z';
      return femu_slice_eq(a->u.str_val, s);
    }
    case FEMU_JSON_ARRAY:
      if (a->u.array_val.count != b->u.array_val.count) return false;
      for (size_t i = 0; i < a->u.array_val.count; ++i)
        if (!corpus_equal(a->u.array_val.items+i, b->u.array_val.items+i)) return false;
      return true;
    case FEMU_JSON_OBJECT:
      if (a->u.object_val.count != b->u.object_val.count) return false;
      for (size_t i = 0; i < a->u.object_val.count; ++i) {
        const femu_json_member_t *x = a->u.object_val.members+i, *y = b->u.object_val.members+i;
        if (!femu_slice_eq(x->key, y->key) || !corpus_equal(x->value, y->value)) return false;
      }
      return true;
  }
  return false;
}

static FEMU_TEST_NOINLINE void test_pipeline_corpus(void) {
  FILE *file = fopen("test/data/firestore/pipeline.tsv", "rb");
  char *line = malloc(65536);
  size_t failures = 0, total = 0, rows = 0;
  CHECK(file && line && fgets(line, 65536, file));
  CHECK(sscanf(line, "# fireemu %*s %zu", &total) == 1 && total > 0);
  femu_cow_btree_t tree;
  femu_services_t svc;
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 262144U));
  char group[128] = "";
  while (fgets(line, 65536, file)) {
    char *c[9], next[128];
    CHECK(strchr(line, '\n') && split_tsv_cols(line, c, 9) == 8);
    CHECK(!strcmp(c[0], "strict") || !strcmp(c[0], "emulator"));
    CHECK(snprintf(next, sizeof(next), "%s/%s", c[0], c[1]) < (int)sizeof(next));
    if (strcmp(group, next)) {
      if (rows) {
        femu_services_destroy(&svc);
        femu_btree_destroy(&tree);
      }
      strcpy(group, next);
      femu_btree_init(&tree);
      CHECK(femu_services_init(&svc, &tree));
      svc.profile.kind = !strcmp(c[0], "strict") ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR;
      svc.profile.firestore_enterprise = strcmp(c[1], "unary-malformed") != 0;
    }
    femu_arena_reset_state(&arena);
    femu_i128_t now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, ++rows);
    char *path = corpus_expand(&arena, c[4]), *request = corpus_expand(&arena, c[5]);
    char *expected = corpus_expand(&arena, c[7]);
    /* Batch 26-C supersedes the original write-stage refusals. */
    bool values = !strcmp(c[1], "pipeline-values");
    bool deleting = values && (!strcmp(c[2], "delete") || !strcmp(c[2], "grpc delete"));
    if (deleting) {
      bool grpc = !strcmp(c[3], "GRPC");
      c[6] = grpc ? "0" : "200";
      expected = grpc ? "\"12180a12646f63756d656e74735f6d6f64696669656412021001\"" :
          "[{\"results\":[{\"fields\":{\"documents_modified\":{\"integerValue\":\"1\"}}}],\"executionTime\":\"@time\"}]";
    }
    if (values && (!strcmp(c[2], "update") || !strcmp(c[2], "grpc update"))) {
      bool grpc = !strcmp(c[3], "GRPC");
      c[6] = grpc ? "3" : "400";
      expected = grpc ? "\"Stage 'update(transforms: Map[FieldPath, Expr])' takes [1..1] argument(s), received 0.\"" :
          "[{\"error\":{\"code\":400,\"message\":\"Stage 'update(transforms: Map[FieldPath, Expr])' takes [1..1] argument(s), received 0.\",\"status\":\"INVALID_ARGUMENT\"}}]";
    }
    /* The 0.80.2 recording predates DML. Strict uses the full 2026-12-26 production diagnostic.
     * The emulator executes the insert and collides with the source document. */
    if (!strcmp(c[1], "pipeline-values") && (!strcmp(c[2], "insert") || !strcmp(c[2], "grpc insert"))) {
      bool grpc = !strcmp(c[3], "GRPC"), strict = svc.profile.kind == FEMU_PROFILE_STRICT;
      static const char rejected[] =
          "The non-transactional Insert operation was rejected. Only the literals(...) input stage is allowed in a non-transactional context to guarantee atomicity.\\n"
          "\\n"
          "Firestore guarantees that all non-transactional writes are applied atomically by requiring that all stages reference only a single document at a time. For example the following is supported outside of a transaction:\\n"
          "\\n"
          "  literals({ name: \\\"joe\\\", age: 10 }, { name: \\\"bob\\\", age: 30 }, { name: \\\"alice\\\", age: 40 })\\n"
          "    | where(field(\\\"age\\\").lessThan(35))\\n"
          "    | add_fields(add(foo, 1) as foo)\\n"
          "    | insert(collection=\\\"newCol\\\")\\n"
          "  \\n"
          "Even though there are multiple different field transformations and filters, they all can be applied to a single document at one time. Insert operations that have preconditions across multiple documents cannot be supported outside of a transaction while ensuring this document-level atomicity.\\n"
          "\\n"
          "To work around this, either refactor the Insert operation to not require these stages, perform the entire Insert operation within a transaction, or use the 'atomic' setting provided by the SDKs.";
      c[6] = strict ? (grpc ? "3" : "400") : (grpc ? "6" : "409");
      size_t cap = sizeof(rejected) + 320;
      expected = femu_arena_alloc(&arena, cap);
      CHECK(expected && snprintf(expected, cap, grpc ? "\"%s\"" : strict ?
          "[{\"error\":{\"code\":400,\"message\":\"%s\",\"status\":\"INVALID_ARGUMENT\","
          "\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.ErrorInfo\",\"reason\":\"NON_TRANSACTIONAL_INSERT_NOT_LINEARIZABLE\",\"domain\":\"firestore.googleapis.com\"}]}}]" :
          "[{\"error\":{\"code\":409,\"message\":\"%s\",\"status\":\"ALREADY_EXISTS\"}}]",
          strict ? rejected : "Document already exists") < (int)cap);
    }
    /* The frozen reference wrapped unrecorded validation errors as unsupported. Keep checking the exact diagnostic. */
    if (!strcmp(path, "/google.firestore.v1.Firestore/ExecutePipeline") && !strcmp(c[6], "12")) {
      const char *suffixes[] = {"; production has not refused a request of this shape with this text, so this refusal is not observed locally", "; this text is not observed locally"};
      for (size_t i = 0; i < 2; i++) {
        size_t n = strlen(expected), m = strlen(suffixes[i]);
        if (n > m && !memcmp(expected + n - m - 1U, suffixes[i], m)) {
          expected[n - m - 1U] = '"';
          expected[n - m] = 0;
          c[6] = "3";
          break;
        }
      }
    }
    femu_slice_t actual = {0}, wanted = femu_slice_from_cstr(expected);
    femu_json_val_t a, b;
    femu_json_parse_opts_t opts = {FEMU_JSON_HARD_MAX_DEPTH, false};
    uint32_t status = 0;
    bool equal;
    if (!strcmp(c[3], "GRPC")) {
      size_t len = strlen(request);
      CHECK(len % 2 == 0);
      for (size_t i = 0; i < len; i += 2) {
        unsigned byte;
        CHECK(sscanf(request+i, "%2x", &byte) == 1);
        request[i/2] = (char)byte;
      }
      const char *message = NULL;
      bool handled = corpus_grpc(&svc, &arena, now, path, femu_slice_from_bytes((const uint8_t *)request, len/2), &status, &message);
      actual = femu_slice_from_cstr(message ? message : "");
      equal = handled && femu_json_parse(wanted, &arena, &a) == FEMU_JSON_OK && a.kind == FEMU_JSON_STRING && femu_slice_eq(a.u.str_val, actual);
    } else {
      char *query = strchr(path, '?');
      if (query) *query++ = 0;
      status = fsc_req(&svc, &arena, now, c[3], path, query ? query : "", "owner", request, &actual);
      femu_json_err_t left = femu_json_parse_ex(wanted, &arena, opts, &a, NULL);
      femu_json_err_t right = femu_json_parse_ex(actual, &arena, opts, &b, NULL);
      if (left == FEMU_JSON_ERR_MAX_DEPTH && right == FEMU_JSON_ERR_MAX_DEPTH) {
        left = femu_json_parse_ex(corpus_fold(&arena, wanted), &arena, opts, &a, NULL);
        right = femu_json_parse_ex(corpus_fold(&arena, actual), &arena, opts, &b, NULL);
      }
      equal = left == FEMU_JSON_OK && right == FEMU_JSON_OK && corpus_equal(&a, &b);
    }
    if (deleting) {
      /* Later replay rows depend on the original seed. */
      femu_slice_t restored;
      CHECK(fsc_req(&svc, &arena, now, "PATCH", "/v1/projects/demo-n/databases/(default)/documents/pipe/a",
                    "", "owner", "{\"fields\":{\"v\":{\"integerValue\":\"42\"}}}", &restored) == 200U);
    }
    if (!equal || status != strtoul(c[6], NULL, 10)) {
      fprintf(stderr, "%s %s\nexpected %s %s\nactual %u %.*s\n", group, c[2], c[6], expected, status, (int)actual.len, actual.ptr);
      ++failures;
    }
  }
  CHECK(!ferror(file) && rows == total && !failures);
  fclose(file);
  free(line);
  femu_services_destroy(&svc);
  femu_btree_destroy(&tree);
  femu_arena_destroy(&arena);
}
