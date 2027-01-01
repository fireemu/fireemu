#include "femu_fs_read_fast.h"

/* The short ways through a query against the plain one: an early stop, a bounded heap and rows returned as stored must
 * answer with the same bytes as a full scan, a full sort and a decoded row (`femu_fs_debug_query_reference`). */

size_t femu_fs_debug_query_visits(void);
size_t femu_fs_debug_query_raw_rows(void);
void femu_fs_debug_query_reference(bool on);

typedef struct {
  uint8_t b[16384];
  size_t n;
} qf_pb_t;

static uint32_t qf_seed;
static uint32_t qf_rand(uint32_t below) {
  qf_seed = qf_seed * 1664525U + 1013904223U;
  return (qf_seed >> 8) % below;
}

static void qf_byte(qf_pb_t *p, uint8_t v) {
  CHECK(p->n < sizeof(p->b));
  if (p->n < sizeof(p->b)) p->b[p->n++] = v;
}

static void qf_raw(qf_pb_t *p, const void *s, size_t n) {
  for (size_t i = 0U; i < n; i++) qf_byte(p, ((const uint8_t *)s)[i]);
}

static void qf_varint(qf_pb_t *p, uint64_t v) {
  for (; v >= 128U; v >>= 7) qf_byte(p, (uint8_t)(v | 128U));
  qf_byte(p, (uint8_t)v);
}

static void qf_len(qf_pb_t *p, uint32_t field, const void *s, size_t n) {
  qf_varint(p, field << 3 | 2U);
  qf_varint(p, n);
  qf_raw(p, s, n);
}

static void qf_text(qf_pb_t *p, uint32_t field, const char *s) { qf_len(p, field, s, strlen(s)); }

/* A map entry `field: { 1: key, 2: value }`. */
static void qf_entry(qf_pb_t *p, uint32_t field, const char *key, const qf_pb_t *value) {
  qf_pb_t *e = calloc(1U, sizeof(*e));
  qf_text(e, 1U, key);
  qf_len(e, 2U, value->b, value->n);
  qf_len(p, field, e->b, e->n);
  free(e);
}

static void qf_int(qf_pb_t *p, int64_t v) {
  qf_byte(p, 0x10U);
  qf_varint(p, (uint64_t)v);
}

static void qf_double(qf_pb_t *p, double v) {
  qf_byte(p, 0x19U);
  qf_raw(p, &v, 8U);
}

static void qf_vector(qf_pb_t *p, size_t dims, bool ints) {
  qf_pb_t *map = calloc(4U, sizeof(*map)), *list = map + 1, *item = map + 2, *value = map + 3;
  qf_text(value, 17U, "__vector__");
  qf_entry(map, 1U, "__type__", value);
  for (size_t i = 0U; i < dims; i++) {
    item->n = 0U;
    if (ints && i == 0U) qf_int(item, 3);
    else qf_double(item, (double)i * 0.5);
    qf_len(list, 1U, item->b, item->n);
  }
  value->n = 0U;
  qf_len(value, 9U, list->b, list->n);
  qf_entry(map, 1U, "value", value);
  qf_len(p, 6U, map->b, map->n);
  free(map);
}

/* One random value. The keys of its maps ascend, unless `odd` asks for the forms an encoder does not write. */
static void qf_value(qf_pb_t *p, uint32_t depth, bool odd) {
  static const char *const words[] = {"", "a", "zeta", "\xc3\xa9\xe6\x97\xa5", "a longer piece of text to carry along"};
  static const char *const keys[] = {"A", "a", "b", "b.c", "long-key-name", "\xc3\xa9"};
  qf_pb_t *t = calloc(2U, sizeof(*t)), *u = t + 1;
  uint32_t kind = qf_rand(depth < 4U ? 13U : 9U);
  if (odd && qf_rand(12U) == 0U) {
    switch (qf_rand(10U)) {
      case 0U: qf_raw(p, "\x10\x85\x00", 3U); break;                 /* a long varint */
      case 1U: qf_raw(p, "\x08\x05", 2U); break;                     /* a boolean of five */
      case 2U: qf_vector(p, 3U, true); break;                        /* a vector with an integer */
      case 3U: qf_raw(p, "\x10\x01\x10\x02", 4U); break;             /* one value after another */
      case 4U: qf_raw(p, "\x8a\x01\x81\x00\x78", 5U); break;         /* a long length */
      case 5U: qf_raw(p, "\x52\x04\x08\x00\x10\x00", 6U); break;     /* a timestamp with its zeros */
      case 6U: qf_raw(p, "\x32\x0c\x0a\x04\x0a\x00\x12\x00\x0a\x04\x0a\x00\x12\x00", 14U); break; /* no value */
      case 7U: qf_raw(p, "\x8a\x01\x02" "a\xff", 5U); break;       /* a text that is not UTF-8 */
      case 8U: qf_raw(p, "\x2a\x01\xc3", 3U); break;                /* nor is this reference */
      default: qf_raw(p, "\x42\x09\x09\x00\x00\x00\x00\x00\x00\x59\x40", 11U); break; /* latitude 100 */
    }
    free(t);
    return;
  }
  switch (kind) {
    case 0U: qf_raw(p, "\x58\x00", 2U); break;
    case 1U: qf_raw(p, qf_rand(2U) ? "\x08\x01" : "\x08\x00", 2U); break;
    case 2U: qf_int(p, qf_rand(2U) ? (int64_t)qf_rand(100000U) - 50000 : (qf_rand(2U) ? INT64_MIN : INT64_MAX)); break;
    case 3U: qf_double(p, qf_rand(4U) ? (double)qf_rand(1000U) / 7.0 : (qf_rand(2U) ? -0.0 : (double)NAN)); break;
    case 4U: qf_text(p, 17U, words[qf_rand(5U)]); break;
    case 5U: qf_text(p, 18U, words[qf_rand(3U)]); break;
    case 6U: qf_text(p, 5U, FSC_NAME "/c/other"); break;
    case 7U: { /* a timestamp; a zero is left out */
      uint32_t s = qf_rand(3U), ns = qf_rand(3U);
      if (s) { qf_byte(t, 0x08U); qf_varint(t, s == 1U ? 1700000000U : (uint64_t)-5LL); }
      if (ns) { qf_byte(t, 0x10U); qf_varint(t, ns * 1000U); }
      qf_len(p, 10U, t->b, t->n);
      break;
    }
    case 8U: { /* a point; an encoder writes its zeros, others may leave them out */
      double lat = qf_rand(3U) ? 12.5 : 0.0, lng = qf_rand(3U) ? -170.25 : 0.0;
      if (lat != 0.0 || !odd) { qf_byte(t, 0x09U); qf_raw(t, &lat, 8U); }
      if (lng != 0.0 || !odd) { qf_byte(t, 0x11U); qf_raw(t, &lng, 8U); }
      qf_len(p, 8U, t->b, t->n);
      break;
    }
    case 9U: qf_vector(p, qf_rand(6U), false); break;
    case 10U: { /* an array, without an array directly in it */
      for (uint32_t i = qf_rand(4U); i > 0U; i--) {
        u->n = 0U;
        do {
          u->n = 0U;
          qf_value(u, depth + 1U, odd);
        } while (u->n > 0U && u->b[0] == 0x4aU);
        qf_len(t, 1U, u->b, u->n);
      }
      qf_len(p, 9U, t->b, t->n);
      break;
    }
    default: { /* a map, often empty */
      uint32_t skip = qf_rand(3U);
      for (uint32_t i = 0U; skip > 0U && i < 6U; i++) {
        if (qf_rand(3U) < skip) continue;
        u->n = 0U;
        qf_value(u, depth + 1U, odd);
        qf_entry(t, 1U, keys[odd && qf_rand(8U) == 0U ? qf_rand(6U) : i], u);
      }
      qf_len(p, 6U, t->b, t->n);
      break;
    }
  }
  free(t);
}

/* Stores the entries of a document as they are, past every write path, so that rows no writer makes are read too. */
static void qf_store(sf_ctx_t *c, const char *id, const qf_pb_t *entries) {
  static const uint8_t header[28] = {'F', 'P', 'B', '2', 1, 2, 3, 4, 0, 0, 0, 0, 5, 0, 0, 0, 1, 2, 3, 4, 0, 0, 0, 0, 6, 0, 0, 0};
  qf_pb_t *row = calloc(1U, sizeof(*row));
  qf_raw(row, header, sizeof(header));
  qf_raw(row, entries->b, entries->n);
  char name[256];
  snprintf(name, sizeof(name), FSC_NAME "/%s", id);
  CHECK(femu_btree_upsert(&c->tree, femu_slice_from_cstr(name), femu_slice_from_bytes(row->b, row->n), NULL) == FEMU_STORE_OK);
  free(row);
}

/* Runs the query on both ways and compares the status, the message and every byte. The answer of the short way stays in
 * `*out` when it is asked for. */
static uint32_t qf_same(sf_ctx_t *c, const qf_pb_t *query, uint8_t **out, size_t *out_len) {
  qf_pb_t *req = calloc(1U, sizeof(*req));
  qf_text(req, 1U, FSC_NAME);
  qf_len(req, 2U, query->b, query->n);
  uint8_t *framed[2] = {NULL, NULL};
  size_t len[2] = {0U, 0U};
  uint32_t status[2] = {99U, 99U};
  char message[2][256] = {"", ""};
  for (int plain = 0; plain < 2; plain++) {
    const char *text = NULL;
    bool mutated = false;
    femu_fs_debug_query_reference(plain != 0);
    CHECK(femu_services_dispatch_grpc_framed(
        &c->svc, femu_slice_from_cstr("/google.firestore.v1.Firestore/RunQuery"), femu_slice_from_cstr("Bearer owner"),
        femu_slice_from_bytes(req->b, req->n), c->now, &c->arena, &status[plain], &text, &framed[plain], &len[plain], &mutated));
    snprintf(message[plain], sizeof(message[plain]), "%s", text ? text : "");
    femu_arena_destroy(&c->arena);
    CHECK(femu_arena_init(&c->arena, 262144U));
  }
  femu_fs_debug_query_reference(false);
  CHECK(status[0] == status[1] && strcmp(message[0], message[1]) == 0);
  CHECK(len[0] == len[1] && (len[0] == 0U || memcmp(framed[0], framed[1], len[0]) == 0));
  free(req);
  free(framed[1]);
  if (out) {
    *out = framed[0];
    *out_len = len[0];
  } else {
    free(framed[0]);
  }
  return status[0];
}

static void qf_from(qf_pb_t *q, const char *collection, bool group) {
  qf_pb_t *from = calloc(1U, sizeof(*from));
  qf_text(from, 2U, collection);
  if (group) qf_raw(from, "\x18\x01", 2U);
  qf_len(q, 2U, from->b, from->n);
  free(from);
}

static void qf_field(qf_pb_t *p, uint32_t field, const char *path) {
  uint8_t ref[64];
  size_t n = strlen(path);
  ref[0] = 0x12U;
  ref[1] = (uint8_t)n;
  memcpy(ref + 2, path, n);
  qf_len(p, field, ref, n + 2U);
}

static void qf_order(qf_pb_t *q, const char *path, bool descending) {
  qf_pb_t *order = calloc(1U, sizeof(*order));
  qf_field(order, 1U, path);
  qf_byte(order, 0x10U);
  qf_byte(order, descending ? 2U : 1U);
  qf_len(q, 4U, order->b, order->n);
  free(order);
}

static void qf_window(qf_pb_t *q, uint32_t offset, uint32_t limit) {
  if (limit != UINT32_MAX) {
    uint8_t wrapped[8] = {0x08U, (uint8_t)(limit | 128U), (uint8_t)(limit >> 7)};
    qf_len(q, 5U, wrapped, 3U);
  }
  if (offset) {
    qf_byte(q, 0x30U);
    qf_varint(q, offset);
  }
}

static size_t qf_names(const uint8_t *framed, size_t len, char *out, size_t cap) {
  static const char prefix[] = FSC_NAME "/";
  size_t count = 0U, used = 0U;
  out[0] = '\0';
  for (size_t i = 0U; i + sizeof(prefix) < len; i++) {
    /* The name is the first field of the document. */
    if (framed[i] != 0x0aU || memcmp(framed + i + 2U, prefix, sizeof(prefix) - 1U) != 0) continue;
    size_t n = framed[i + 1U] - (sizeof(prefix) - 1U);
    used += (size_t)snprintf(out + used, cap - used, "%s%.*s", count ? "," : "", (int)n, (const char *)framed + i + 1U + sizeof(prefix));
    count++;
  }
  return count;
}

/* `orderBy(__name__, desc).limit(n)` reads n documents from the end, plus its offset. With `__id<n>__` names, which
 * sort by number before every other name, the order is the numeric one. */
static FEMU_TEST_NOINLINE void test_fs_query_name_descending(void) {
  sf_ctx_t c;
  sf_open(&c, FEMU_PROFILE_EMULATOR);
  qf_pb_t *p = calloc(3U, sizeof(*p)), *value = p + 1, *q = p + 2;
  qf_int(value, 7);
  qf_entry(p, 1U, "v", value);
  char id[64], names[512];
  for (int i = 0; i < 500; i++) {
    snprintf(id, sizeof(id), "c/d%03d", i);
    qf_store(&c, id, p);
  }
  /* Documents below the last ones, and a neighbour: none of them is a result. */
  qf_store(&c, "c/d499/sub/x", p);
  qf_store(&c, "c0/d", p);
  for (int n = 0; n <= 8; n++) {
    if (n) {
      snprintf(id, sizeof(id), "edge/d%d", n);
      qf_store(&c, id, p);
    }
    if (n && n < 6) continue;
    femu_slice_t page;
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/edge", "pageSize=7", "owner", NULL, &page) == 200U);
    CHECK(fsc_count(page, "\"name\":") == (size_t)(n < 7 ? n : 7));
    CHECK(fsc_has(page, "nextPageToken") == (n > 7));
  }
  for (int i = 0; i < 50; i++) {
    snprintf(id, sizeof(id), "pages/d%02d", i);
    qf_store(&c, id, p);
  }
  qf_store(&c, "pages/d03/sub/x", p);
  char token[1024] = "", params[1100];
  for (int first = 0; first < 50; first += 7) {
    snprintf(params, sizeof(params), "pageSize=7%s%s", first ? "&pageToken=" : "", token);
    femu_slice_t rb;
    size_t before = femu_fs_debug_query_visits();
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/pages", params, "owner", NULL, &rb) == 200U);
    CHECK(femu_fs_debug_query_visits() - before <= 9U);
    for (int j = 0; j < 50; j++) {
      snprintf(id, sizeof(id), "/pages/d%02d\"", j);
      CHECK(fsc_has(rb, id) == (j >= first && j < first + 7));
    }
    CHECK(fsc_json_str(rb, "nextPageToken", token, sizeof(token)) == (first + 7 < 50));
  }
  qf_store(&c, "pages/__id123__", p);
  qf_store(&c, "pages/absent/sub/x", p);
  const char *list_cases[] = {"pageSize=7", "pageSize=7&orderBy=v%20desc", "pageSize=7&showMissing=true"};
  for (size_t i = 0; i < sizeof(list_cases) / sizeof(list_cases[0]); i++) {
    femu_slice_t fast, plain;
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/pages", list_cases[i], "owner", NULL, &fast) == 200U);
    CHECK(fsc_count(fast, "\"name\":") == 7U && fsc_has(fast, "nextPageToken"));
    if (i != 1U) CHECK(fsc_has(fast, "/pages/__id123__"));
    CHECK(fsc_has(fast, "/pages/absent\"") == (i == 2U));
    uint8_t *copy = malloc(fast.len);
    CHECK(copy != NULL);
    memcpy(copy, fast.ptr, fast.len);
    femu_fs_debug_query_reference(true);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/pages", list_cases[i], "owner", NULL, &plain) == 200U);
    femu_fs_debug_query_reference(false);
    CHECK(femu_slice_eq(plain, femu_slice_from_bytes(copy, fast.len)));
    free(copy);
  }
  /* Move the last row to the front without changing membership. Only the edited row should be sent. */
  {
    sf7_listen_t listener;
    sf7_listen_open(&listener, &c);
    qf_pb_t *wire = calloc(4U, sizeof(*wire));
    CHECK(wire != NULL);
    qf_from(wire, "c", false);
    qf_order(wire, "v", false);
    qf_text(wire + 1, 1U, FSC_NAME);
    qf_len(wire + 1, 2U, wire->b, wire->n);
    qf_len(wire + 2, 2U, wire[1].b, wire[1].n);
    qf_raw(wire + 2, "\x28\x01", 2U);
    qf_text(wire + 3, 1U, "projects/p1/databases/(default)");
    qf_len(wire + 3, 2U, wire[2].b, wire[2].n);
    sf7_listen_send(&listener, wire[3].b, wire[3].n);
    CHECK(listener.documents == 500U);
    wire->n = wire[1].n = 0U;
    qf_int(wire + 1, 1);
    qf_entry(wire, 1U, "v", wire + 1);
    qf_store(&c, "c/d499", wire);
    sf7_listen_sync(&listener);
    CHECK(listener.documents == 1U && !listener.deletes);
    femu_services_listen_stream_destroy(listener.ls);
    free(wire);
    qf_store(&c, "c/d499", p);
  }
  static const struct { bool descending; uint32_t offset, limit; const char *want; size_t count; } cases[] = {
      {true, 0U, 3U, "c/d499,c/d498,c/d497", 3U}, {true, 2U, 2U, "c/d497,c/d496", 2U},
      {false, 0U, 3U, "c/d000,c/d001,c/d002", 3U}, {false, 1U, 1U, "c/d001", 1U},
      {true, 499U, 5U, "c/d000", 1U}, {true, 500U, 5U, "", 0U}};
  for (size_t i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
    q->n = 0U;
    qf_from(q, "c", false);
    qf_order(q, "__name__", cases[i].descending);
    qf_window(q, cases[i].offset, cases[i].limit);
    uint8_t *framed;
    size_t len, before = femu_fs_debug_query_visits();
    CHECK(qf_same(&c, q, &framed, &len) == 0U);
    CHECK(qf_names(framed, len, names, sizeof(names)) == cases[i].count && strcmp(names, cases[i].want) == 0);
    free(framed);
    /* The plain way visits the collection whole: 500 documents and the one below a document. */
    size_t visits = femu_fs_debug_query_visits() - before - 501U;
    size_t window = cases[i].offset + cases[i].limit;
    CHECK(visits <= (window < 500U ? window + 1U : 501U));
    CHECK(window >= 500U || visits >= window);
  }
  static const char *const mixed[] = {"n/__id9__", "n/__id10__", "n/__id-3__", "n/10", "n/9", "n/a", "n/B"};
  for (size_t i = 0U; i < sizeof(mixed) / sizeof(mixed[0]); i++) qf_store(&c, mixed[i], p);
  for (int descending = 0; descending < 2; descending++) {
    q->n = 0U;
    qf_from(q, "n", false);
    qf_order(q, "__name__", descending != 0);
    qf_window(q, 0U, 5U);
    uint8_t *framed;
    size_t len;
    CHECK(qf_same(&c, q, &framed, &len) == 0U);
    (void)qf_names(framed, len, names, sizeof(names));
    CHECK(strcmp(names, descending ? "n/a,n/B,n/9,n/10,n/__id10__" : "n/__id-3__,n/__id9__,n/__id10__,n/10,n/9") == 0);
    free(framed);
  }
  free(p);
  sf_close(&c);
}

/* Random collections with many ties under all orders, offsets, limits and cursors. A `limitToLast` reaches the server as the
 * reversed order with a limit, so both directions of every order cover it. */
static FEMU_TEST_NOINLINE void test_fs_query_bounded_heap(void) {
  qf_pb_t *p = calloc(4U, sizeof(*p)), *value = p + 1, *q = p + 2, *cursor = p + 3;
  static const uint32_t limits[] = {1U, 2U, 7U, 40U, 200U, UINT32_MAX};
  static const uint32_t offsets[] = {0U, 1U, 13U, 150U};
  size_t refused = 0U, ran = 0U;
  for (uint32_t set = 0U; set < 13U; set++) {
    sf_ctx_t c;
    sf_open(&c, FEMU_PROFILE_EMULATOR);
    qf_seed = 20261224U + set;
    uint32_t count = set == 12U ? 0U : 1U + qf_rand(160U);
    for (uint32_t i = 0U; i < count; i++) {
      char id[64];
      p->n = value->n = 0U;
      qf_int(value, (int64_t)qf_rand(5U));
      if (qf_rand(10U)) qf_entry(p, 1U, "a", value);
      value->n = 0U;
      if (qf_rand(2U)) qf_int(value, (int64_t)qf_rand(3U));
      else qf_text(value, 17U, qf_rand(2U) ? "x" : "y");
      qf_entry(p, 1U, "b", value);
      snprintf(id, sizeof(id), "%s/%s%u", qf_rand(3U) ? "c" : (qf_rand(2U) ? "p/1/c" : "p-0/1/c"), set % 3U == 2U ? "" : "d", qf_rand(1000U));
      if (set % 4U == 3U && qf_rand(4U) == 0U) snprintf(id, sizeof(id), "c/__id%u__", qf_rand(100U));
      qf_store(&c, id, p);
    }
    /* Every combination of these seven choices once, dealt out over twelve collections. The last one is empty. */
    for (uint32_t k = set % 12U; k < 4U * 2U * 2U * 4U * 2U * 6U * 4U; k += 12U) {
      uint32_t orders = k % 4U, down = k / 4U % 2U, name = k / 8U % 2U, sides = k / 16U % 4U, group = k / 64U % 2U;
      uint32_t limit = limits[k / 128U % 6U], offset = offsets[k / 768U];
      q->n = 0U;
      qf_from(q, "c", group != 0U);
      if (orders != 0U) qf_order(q, orders == 3U ? "b" : "a", down != 0U);
      if (orders == 2U) qf_order(q, "b", qf_rand(2U) != 0U);
      if (name) qf_order(q, "__name__", down != 0U);
      for (uint32_t side = 7U; (orders == 1U || orders == 2U) && side < 9U; side++) {
        if ((sides >> (side - 7U) & 1U) == 0U) continue;
        cursor->n = value->n = 0U;
        qf_int(value, (int64_t)qf_rand(5U));
        qf_len(cursor, 1U, value->b, value->n);
        if (qf_rand(2U)) qf_raw(cursor, "\x10\x01", 2U);
        qf_len(q, side, cursor->b, cursor->n);
      }
      qf_window(q, offset, limit);
      ran++;
      if (qf_same(&c, q, NULL, NULL) != 0U) refused++;
    }
    sf_close(&c);
  }
  CHECK(refused == 0U && ran == 3072U + 256U);
  free(p);
}

/* Rows of every kind of value, whole and through a mask. Half of the collections hold forms no encoder writes: those
 * rows are decoded, and answer, or fail, as before. */
static FEMU_TEST_NOINLINE void test_fs_query_raw_rows(void) {
  /* The reference codec also accepts slow-path answers, so check route boundaries directly. */
  CHECK(!femu_fs_scalar_key(0U) && !femu_fs_scalar_key(FEMU_QOP_ARRAY_CONTAINS));
  for (uint32_t op = FEMU_QOP_LESS_THAN; op <= FEMU_QOP_NOT_EQUAL; op++) CHECK(femu_fs_scalar_key(op));
  CHECK(femu_fs_default_budget(42U, 42U, 64U) && femu_fs_default_budget(42U, 64U, 42U));
  CHECK(!femu_fs_default_budget(41U, 42U, 64U) && !femu_fs_default_budget(64U, 64U, 42U));
  CHECK(femu_fs_read_raw(true, true, true) && femu_fs_read_raw(false, false, true));
  CHECK(!femu_fs_read_raw(false, true, true) && !femu_fs_read_raw(true, false, false));
  CHECK(!femu_fs_stream_rows(64U, false, false, false, 0U));
  CHECK(femu_fs_stream_rows(65U, false, false, false, 0U));
  CHECK(!femu_fs_stream_rows(65U, true, false, false, 0U));
  CHECK(!femu_fs_stream_rows(65U, false, true, false, 0U));
  CHECK(!femu_fs_stream_rows(65U, false, false, true, 0U));
  CHECK(!femu_fs_stream_rows(65U, false, false, false, 1U));
  for (uint64_t left = 0U; left <= 129U; left++) {
    uint64_t index = UINT64_MAX - left;
    CHECK(femu_fs_pull_end(index, UINT64_MAX) - index == (left < 64U ? left : 64U));
  }
  static const char *const fields[] = {"a", "b", "c", "m", "z"};
  static const char *const masks[] = {"a", "m", "z", "missing", "m.b", "__name__", "`b`"};
  qf_pb_t *p = calloc(5U, sizeof(*p)), *value = p + 1, *q = p + 2, *select = p + 3, *ref = p + 4;
  {
    sf_ctx_t c;
    sf_open(&c, FEMU_PROFILE_EMULATOR);
    qf_int(value, 42);
    qf_entry(p, 1U, "a", value);
    qf_entry(p, 1U, "b", value);
    value->n = 0U;
    qf_double(value, -0.0);
    qf_entry(p, 1U, "c", value);
    value->n = 0U;
    qf_double(value, NAN);
    qf_entry(p, 1U, "d", value);
    value->n = 0U;
    qf_raw(value, "\x58\x00", 2U);
    qf_entry(p, 1U, "e", value);
    qf_store(&c, "c/x", p);
    qf_text(q, 1U, "projects/p1/databases/(default)");
    uint8_t *begin = NULL;
    size_t begin_len = 0U;
    uint32_t begin_status;
    const char *begin_message;
    bool begin_mutated;
    CHECK(femu_services_dispatch_grpc_framed(&c.svc, femu_slice_from_cstr("/google.firestore.v1.Firestore/BeginTransaction"),
        femu_slice_from_cstr("Bearer owner"), femu_slice_from_bytes(q->b, q->n), c.now, &c.arena,
        &begin_status, &begin_message, &begin, &begin_len, &begin_mutated));
    CHECK(begin_status == 0U && begin_len == 7U + FEMU_TX_TOKEN_BYTES);
    for (int route = 0; route < 4; route++) {
      bool batch = (route & 1) != 0;
      for (int mask = 0; mask <= 2; mask++) {
        for (int found = 0; found <= 1; found++) {
          q->n = select->n = 0U;
          if (batch) {
            qf_text(q, 1U, "projects/p1/databases/(default)");
            qf_text(q, 2U, FSC_NAME "/c/z");
            qf_text(q, 2U, FSC_NAME "/c/z");
          }
          qf_text(q, batch ? 2U : 1U, found ? FSC_NAME "/c/x" : FSC_NAME "/c/z");
          if (mask) {
            qf_text(select, 1U, mask == 1 ? "a" : "m.b");
            qf_len(q, batch ? 3U : 2U, select->b, select->n);
          }
          if (route >= 2) qf_len(q, batch ? 4U : 3U, begin + 7U, FEMU_TX_TOKEN_BYTES);
          uint8_t *wire[2] = {NULL, NULL};
          size_t lengths[2] = {0};
          for (int plain = 0; plain <= 1; plain++) {
            uint32_t status = 99U;
            const char *message = NULL;
            bool mutated = false;
            femu_fs_debug_query_reference(plain != 0);
            size_t before = femu_fs_debug_query_raw_rows();
            CHECK(femu_services_dispatch_grpc_framed(&c.svc,
                femu_slice_from_cstr(batch ? "/google.firestore.v1.Firestore/BatchGetDocuments" : "/google.firestore.v1.Firestore/GetDocument"),
                femu_slice_from_cstr("Bearer owner"), femu_slice_from_bytes(q->b, q->n), c.now, &c.arena,
                &status, &message, &wire[plain], &lengths[plain], &mutated));
            CHECK(status == (batch || found ? 0U : 5U));
            CHECK(femu_fs_debug_query_raw_rows() - before == (size_t)(found && !plain && mask != 2));
          }
          femu_fs_debug_query_reference(false);
          CHECK(lengths[0] == lengths[1] && (!lengths[0] || !memcmp(wire[0], wire[1], lengths[0])));
          free(wire[0]);
          free(wire[1]);
        }
      }
    }
    free(begin);
    sf_close(&c);
    q->n = select->n = p->n = value->n = 0U;
  }
  /* The transport may drop the producer before or after its first pull. */
  for (size_t rows = 64U; rows <= 129U; rows += rows < 66U ? 1U : 63U) {
    sf_ctx_t c;
    sf_open(&c, FEMU_PROFILE_EMULATOR);
    if (rows == 66U) {
      static const uint8_t payload[8192] = {0};
      qf_len(value, 18U, payload, sizeof(payload));
    } else {
      qf_int(value, 42);
    }
    qf_entry(p, 1U, "a", value);
    for (size_t i = 0U; i < rows; i++) {
      char id[40];
      snprintf(id, sizeof(id), "c/d%03zu", i);
      qf_store(&c, id, p);
    }
    qf_from(q, "c", false);
    uint8_t *expected = NULL;
    size_t total = 0U;
    CHECK(qf_same(&c, q, &expected, &total) == 0U);
    qf_text(ref, 1U, FSC_NAME);
    qf_len(ref, 2U, q->b, q->n);
    for (int stop = 0; stop < 3; stop++) {
      femu_grpc_producer_t *producer = NULL;
      uint8_t *wire = NULL;
      size_t len = 0U;
      uint32_t status;
      const char *message;
      bool mutated;
      CHECK(femu_services_dispatch_grpc_streaming(&c.svc, femu_slice_from_cstr("/google.firestore.v1.Firestore/RunQuery"),
          femu_slice_from_cstr("Bearer owner"), femu_slice_from_bytes(ref->b, ref->n), c.now, &c.arena,
          &status, &message, &wire, &len, &mutated, &producer));
      CHECK(!status && (producer != NULL) == (rows > 64U));
      femu_arena_reset_state(&c.arena);
      if (!producer) {
        CHECK(len == total && !memcmp(wire, expected, len));
        free(wire);
        break;
      }
      CHECK(!wire && !len);
      if (stop == 2) {
        p->n = 0U;
        qf_store(&c, "c/d064", p);
      }
      size_t offset = 0U, pulls = 0U;
      while (stop && !femu_grpc_producer_done(producer)) {
        size_t capacity;
        CHECK(femu_grpc_producer_next(producer, &wire, &len, &capacity));
        CHECK(len && len <= capacity && len <= total - offset && !memcmp(wire, expected + offset, len));
        offset += len;
        free(wire);
        pulls++;
        if (stop == 1) break;
      }
      if (stop == 2) CHECK(offset == total && pulls == (rows == 66U ? 3U : (rows + 63U) / 64U));
      femu_grpc_producer_free(producer);
    }
    free(expected);
    sf_close(&c);
    p->n = value->n = q->n = ref->n = 0U;
  }
  /* Compare every fold with materialization, including promotion after two large integers. */
  {
    sf_ctx_t c;
    sf_open(&c, FEMU_PROFILE_EMULATOR);
    femu_slice_t project = femu_slice_from_cstr("p1"), db = femu_slice_from_cstr("(default)");
    femu_slice_t field = femu_slice_from_cstr("a");
    femu_aggregation_t ops[] = {{.op = FEMU_AGG_COUNT}, {.op = FEMU_AGG_COUNT, .has_up_to = true, .up_to = 2},
                                {.op = FEMU_AGG_SUM, .field_path = field}, {.op = FEMU_AGG_AVG, .field_path = field}};
    for (int i = 0; i < 130; i++) {
      char id[40];
      snprintf(id, sizeof(id), "%sf/d%03d", i == 129 ? "parent/p/" : "", i);
      p->n = value->n = 0U;
      if (i == 2) qf_double(value, -0x1p64);
      else qf_int(value, i < 2 ? INT64_MAX : i);
      if (i != 128) qf_entry(p, 1U, "a", value);
      qf_entry(p, 1U, "b", value);
      qf_store(&c, id, p);
    }
    for (int scope = 0; scope < 3; scope++) {
      femu_structured_query_t sq = {.collection_id = femu_slice_from_cstr(scope == 2 ? "empty" : "f"),
                                    .all_descendants = scope == 1};
      for (size_t n = 1U; n <= 4U; n++) {
        femu_map_entry_t *results[2];
        size_t count;
        for (int plain = 0; plain < 2; plain++) {
          femu_fs_debug_query_reference(plain != 0);
          size_t before = c.arena.total_used;
          CHECK(femu_fs_run_aggregation_query(&c.svc, project, db, &sq, ops, n, NULL, NULL, true, c.now,
                                              &c.arena, &results[plain], &count) == FEMU_SVC_OK);
          CHECK(count == n);
          if (!plain && !scope) CHECK(c.arena.total_used - before < 8192U);
        }
        femu_fs_debug_query_reference(false);
        for (size_t i = 0; i < n; i++) {
          CHECK(femu_slice_eq(results[0][i].key, results[1][i].key));
          CHECK(memcmp(results[0][i].value, results[1][i].value, sizeof(femu_value_t)) == 0);
        }
        CHECK(results[0][0].value->u.int64_val == (scope == 2 ? 0 : 129 + scope - (n >= 3U)));
      }
    }
    /* Component order puts p before p!, whereas raw byte order visits p! before p/. */
    const char *parents[] = {"roots/p/group/a", "roots/p/group/b", "roots/p!/group/a"};
    const double terms[] = {0x1p60, -0x1p60, 1.0};
    for (size_t i = 0U; i < 3U; i++) {
      p->n = value->n = 0U;
      qf_double(value, terms[i]);
      qf_entry(p, 1U, "a", value);
      qf_store(&c, parents[i], p);
    }
    femu_structured_query_t group = {.collection_id = femu_slice_from_cstr("group"), .all_descendants = true};
    for (int plain = 0; plain < 2; plain++) {
      femu_map_entry_t *result;
      size_t count;
      femu_fs_debug_query_reference(plain != 0);
      CHECK(femu_fs_run_aggregation_query(&c.svc, project, db, &group, ops + 2, 2U, NULL, NULL, true, c.now,
                                          &c.arena, &result, &count) == FEMU_SVC_OK);
      CHECK(count == 2U && result[0].value->u.double_val == 1.0 && result[1].value->u.double_val == 1.0 / 3.0);
    }
    femu_fs_debug_query_reference(false);
    /* Projection uses the same selective decoder with one through eight wanted keys. */
    p->n = value->n = 0U;
    qf_int(value, 7);
    for (char ch = 'a'; ch <= 'h'; ch++) qf_entry(p, 1U, (char[]){ch, 0}, value);
    qf_store(&c, "wide/ok", p);
    /* Disjoint mask hits fit the inline table up to eight entries. */
    select->n = 0U;
    for (char ch = 'a'; ch <= 'u'; ch++) qf_entry(select, 1U, (char[]){ch, 0}, value);
    qf_store(&c, "sparse/one", select);
    for (size_t n = 8U; n <= 9U; n++) {
      select->n = q->n = 0U;
      for (size_t i = 0U; i < n; i++) qf_field(select, 2U, (char[]){(char)('b' + 2U * i), 0});
      qf_len(q, 1U, select->b, select->n);
      qf_from(q, "sparse", false);
      size_t before = femu_fs_debug_query_raw_rows();
      CHECK(qf_same(&c, q, NULL, NULL) == 0U);
      CHECK(femu_fs_debug_query_raw_rows() == before + 1U);
    }
    /* Canonical entry framing, but a value that must be decoded before projection. */
    value->n = 0U;
    qf_raw(value, "\x10\x87\x00", 3U);
    select->n = 0U;
    for (char ch = 'a'; ch <= 'h'; ch++) qf_entry(select, 1U, (char[]){ch, 0}, value);
    qf_store(&c, "wide/reencode", select);
    size_t canonical = p->n;
    qf_entry(p, 1U, "h", value);
    qf_store(&c, "wide/duplicate", p);
    p->n = canonical;
    qf_entry(p, 1U, "A", value);
    qf_store(&c, "wide/reverse", p);
    p->n = canonical;
    qf_raw(p, "\x18\x01", 2U);
    qf_store(&c, "wide/unknown", p);
    p->n = canonical;
    qf_raw(p, "\x0a\x80", 2U);
    qf_store(&c, "wide/truncated", p);
    for (size_t width = 1U; width <= 8U; width++) {
      for (int missing = 0; missing <= 1; missing++) {
        q->n = select->n = 0U;
        qf_from(q, "wide", false);
        qf_order(q, "a", false);
        for (size_t j = 0; j < width; j++) {
          qf_field(select, 2U, missing && j == 0U ? "missing" : (char[]){(char)('a' + j), 0});
        }
        qf_len(q, 1U, select->b, select->n);
        /* Selecting all eight fields also matches the ninth (duplicate) entry, exceeding the decoder cap. */
        CHECK(qf_same(&c, q, NULL, NULL) == (width == 8U && !missing ? 13U : 0U));
      }
    }

    /* Exercise list keys after repeated scratch restores, both directly and under AND/OR. */
    for (int i = 0; i < 40; i++) {
      char id[32];
      snprintf(id, sizeof(id), "lists/d%d", i);
      p->n = value->n = select->n = ref->n = 0U;
      qf_int(value, i);
      qf_entry(p, 1U, "a", value);
      qf_len(select, 1U, value->b, value->n);
      qf_len(ref, 9U, select->b, select->n);
      qf_entry(p, 1U, "b", ref);
      qf_store(&c, id, p);
    }
    for (uint8_t op = FEMU_QOP_IN; op <= FEMU_QOP_NOT_IN; op++) {
      for (int variant = 0; variant < 5; variant++) {
        size_t length = variant == 0 ? 0U : variant <= 2 ? 30U : 7U;
        for (int nested = 0; nested < 2; nested++) {
          q->n = p->n = select->n = ref->n = 0U;
          qf_from(q, "lists", false);
          for (size_t i = 0U; i < length; i++) {
            value->n = 0U;
            if (!i && (variant == 2 || variant == 4)) qf_raw(value, "\x58\x00", 2U);
            else if (i == 1U) qf_double(value, NAN);
            else if (i % 2U) qf_double(value, (double)i);
            else qf_int(value, (int64_t)i);
            qf_len(select, 1U, value->b, value->n);
          }
          value->n = 0U;
          qf_len(value, 9U, select->b, select->n);
          qf_field(p, 1U, op == FEMU_QOP_ARRAY_CONTAINS_ANY ? "b" : "a");
          qf_byte(p, 16U);
          qf_byte(p, op);
          qf_len(p, 3U, value->b, value->n);
          qf_len(ref, 2U, p->b, p->n);
          if (nested) {
            for (uint8_t kind = 1U; kind <= 2U; kind++) {
              p->n = 0U;
              qf_byte(p, 8U);
              qf_byte(p, kind);
              qf_len(p, 2U, ref->b, ref->n);
              if (op == FEMU_QOP_IN && length == 7U) {
                /* A second list with different keys forces independent cache entries. */
                value->n = select->n = ref->n = 0U;
                qf_int(value, kind == 1U ? 4 : 31);
                qf_len(select, 1U, value->b, value->n);
                value->n = 0U;
                qf_len(value, 9U, select->b, select->n);
                qf_field(ref, 1U, "a");
                qf_byte(ref, 16U);
                qf_byte(ref, FEMU_QOP_IN);
                qf_len(ref, 3U, value->b, value->n);
                select->n = 0U;
                qf_len(select, 2U, ref->b, ref->n);
                qf_len(p, 2U, select->b, select->n);
              }
              ref->n = 0U;
              qf_len(ref, 1U, p->b, p->n);
            }
          }
          qf_len(q, 3U, ref->b, ref->n);
          uint32_t status = qf_same(&c, q, NULL, NULL);
          CHECK(status == (!length || (op == FEMU_QOP_NOT_IN && length > 10U) ? 3U : 0U));
        }
      }
    }
    sf_close(&c);
  }
  size_t refused = 0U, kept_canonical = 0U, rows_canonical = 0U, kept_odd = 0U;
  for (uint32_t set = 0U; set < 160U; set++) {
    sf_ctx_t c;
    sf_open(&c, FEMU_PROFILE_EMULATOR);
    qf_seed = 7919U * (set + 1U);
    bool odd = set % 2U != 0U;
    uint32_t rows = 1U + qf_rand(6U);
    for (uint32_t i = 0U; i < rows; i++) {
      p->n = 0U;
      uint32_t from = odd && qf_rand(4U) == 0U ? 1U : 0U; /* out of order */
      for (uint32_t f = 0U; f < 5U; f++) {
        if (qf_rand(4U) == 0U) continue;
        value->n = 0U;
        qf_value(value, 0U, odd);
        qf_entry(p, 1U, fields[from ? 4U - f : f], value);
      }
      char id[32];
      snprintf(id, sizeof(id), "c/d%u", i);
      qf_store(&c, id, p);
    }
    for (uint32_t round = 0U; round < 6U; round++) {
      q->n = select->n = 0U;
      for (uint32_t m = round == 0U ? 0U : 1U + qf_rand(3U); m > 0U; m--) {
        ref->n = 0U;
        qf_text(ref, 2U, masks[qf_rand(round < 4U ? 4U : 7U)]);
        qf_len(select, 2U, ref->b, ref->n);
      }
      if (round) qf_len(q, 1U, select->b, select->n);
      qf_from(q, "c", false);
      size_t before = femu_fs_debug_query_raw_rows();
      uint32_t status = qf_same(&c, q, NULL, NULL);
      size_t kept = femu_fs_debug_query_raw_rows() - before;
      if (odd) {
        kept_odd += kept;
        if (status) refused++;
      } else {
        CHECK(status == 0U);
        if (round < 4U) {
          rows_canonical += rows;
          kept_canonical += kept;
        }
      }
    }
    sf_close(&c);
  }
  /* Every row an encoder writes takes the short way, and the odd ones both. */
  if (kept_canonical != rows_canonical || kept_odd == 0U || refused == 0U)
    fprintf(stderr, "raw rows: %zu of %zu kept, %zu odd ones, %zu refused\n", kept_canonical, rows_canonical, kept_odd, refused);
  CHECK(kept_canonical == rows_canonical && kept_odd > 0U && refused > 0U);
  free(p);
}

/* What a client writes is stored in the form that is returned as it is, whatever order its fields came in. */
static FEMU_TEST_NOINLINE void test_fs_query_raw_written(void) {
  sf_ctx_t c;
  sf_open(&c, FEMU_PROFILE_EMULATOR);
  sf7_put(&c, "c/one", "\"z\":{\"mapValue\":{\"fields\":{\"y\":{\"integerValue\":\"-1\"},\"b\":{\"arrayValue\":{\"values\":["
                       "{\"mapValue\":{}},{\"stringValue\":\"\"}]}}}}},\"a\":{\"timestampValue\":\"2026-12-24T00:00:00.5Z\"},"
                       "\"g\":{\"geoPointValue\":{\"latitude\":0,\"longitude\":1}},\"n\":{\"nullValue\":null},"
                       "\"e\":{\"mapValue\":{}},\"v\":{\"mapValue\":{\"fields\":{\"value\":{\"arrayValue\":{\"values\":["
                       "{\"doubleValue\":1},{\"doubleValue\":0.5}]}},\"__type__\":{\"stringValue\":\"__vector__\"}}}}");
  qf_pb_t *q = calloc(1U, sizeof(*q));
  qf_from(q, "c", false);
  size_t before = femu_fs_debug_query_raw_rows();
  CHECK(qf_same(&c, q, NULL, NULL) == 0U);
  CHECK(femu_fs_debug_query_raw_rows() - before == 1U);
  /* The deepest nesting a document may have, and one level more than the decoder reads. */
  for (int extra = 0; extra < 3; extra++) {
    qf_pb_t *p = calloc(3U, sizeof(*p)), *inner = p + 1, *outer = p + 2;
    if (extra == 2) qf_vector(inner, 2U, false);
    else qf_int(inner, 1);
    for (int level = 0; level < 20 + (extra == 1); level++) {
      qf_pb_t *map = calloc(1U, sizeof(*map));
      qf_entry(map, 1U, "k", inner);
      outer->n = 0U;
      qf_len(outer, 6U, map->b, map->n);
      *inner = *outer;
      free(map);
    }
    qf_entry(p, 1U, "deep", inner);
    qf_store(&c, "c/one", p);
    CHECK((qf_same(&c, q, NULL, NULL) == 0U) == (extra != 1));
    free(p);
  }
  free(q);
  sf_close(&c);
}
