/* The Enterprise text indexes (`femu_text_catalog.c`, the control route of `femu_control_sessions.c`) and compressed
   gRPC messages on the Firestore port. test/test_server_infra.inc includes this file and lists its tests. */

#include "femu_grpc_policy.h"
#include "femu_text_catalog.h"
#ifndef FEMU_NO_ZLIB
#include <zlib.h>
#endif

/* --- The catalog against a model --- */

#define TC_IDS 5U /* 0 to 2 are the names an index file generates; the control API may take them first */

typedef struct {
  bool live, file, changed;
  uint8_t state;
  uint64_t generation;
} tc_cell_t;

typedef struct {
  tc_cell_t cell[2][TC_IDS];
  uint64_t generation, loads;
} tc_model_t;

static const char *const k_tc_states[] = {"READY", "CREATING", "NEEDS_REPAIR"};

static bool tc_owns(void *ctx, femu_slice_t project) {
  return femu_slice_eq(project, femu_slice_from_cstr(ctx));
}

static femu_json_val_t tc_entry(femu_arena_t *arena, unsigned project, unsigned id, bool wrapped, uint8_t state) {
  char json[512];
  int n = snprintf(json, sizeof(json),
                   "%s{\"name\":\"projects/p%u/databases/(default)/collectionGroups/c/indexes/%s%u\",\"fields\":[]}",
                   wrapped ? "{\"index\":" : "", project, id < 3U ? "file-text-" : "api", id);
  if (wrapped) snprintf(json + n, sizeof(json) - (size_t)n, ",\"xFirebaseTestd\":{\"state\":\"%s\"}}", k_tc_states[state]);
  char *kept = femu_arena_alloc(arena, strlen(json) + 1U);
  femu_json_val_t entry;
  CHECK(kept != NULL);
  strcpy(kept, json);
  CHECK(femu_json_parse(femu_slice_from_cstr(kept), arena, &entry) == FEMU_JSON_OK);
  return entry;
}

/* Every entry of the live catalog is a cell of the model, and the other way round. `renew`: a reset gave the changed file
 * entries new builds, in catalog order, so the model takes those numbers over once they are known to be new. */
static void tc_check(const femu_services_t *svc, tc_model_t *m, bool renew, uint64_t before) {
  size_t live = 0U;
  bool seen[2][TC_IDS] = {{false}};
  CHECK(femu_text_catalog_generation(svc) == m->generation && femu_text_catalog_file_loads(svc) == m->loads);
  for (unsigned p = 0U; p < 2U; p++) for (unsigned i = 0U; i < TC_IDS; i++) live += m->cell[p][i].live;
  CHECK(femu_text_catalog_count(svc) == live);
  for (size_t at = 0U; at < live; at++) {
    femu_text_item_t item = femu_text_catalog_at(svc, at);
    femu_text_name_t name;
    CHECK(femu_text_index_name(item.entry, &name) && name.project.len == 2U && name.id.len > 0U);
    unsigned p = (unsigned)(name.project.ptr[1] - '0'), i = (unsigned)(name.id.ptr[name.id.len - 1U] - '0');
    CHECK(p < 2U && i < TC_IDS && !seen[p][i]);
    seen[p][i] = true;
    tc_cell_t *cell = &m->cell[p][i];
    if (renew && cell->live && cell->generation == 0U) {
      CHECK(item.build.generation > before && item.build.generation <= m->generation);
      cell->generation = item.build.generation;
    }
    CHECK(cell->live && cell->file == item.build.file && cell->changed == (item.build.declared != NULL));
    CHECK(cell->generation == item.build.generation && cell->generation <= m->generation);
    CHECK(femu_slice_eq(femu_text_index_state(item.entry), femu_slice_from_cstr(k_tc_states[cell->state])));
    CHECK(femu_slice_eq(item.build.failure, femu_slice_from_cstr(cell->state == 2U ? "why" : "")));
  }
}

/* What the control route does: the live items, with one added or changed. */
static void tc_publish(femu_services_t *svc, const femu_text_item_t *added, unsigned project, unsigned id, uint8_t state,
                       uint64_t generation) {
  femu_text_item_t items[2U * TC_IDS + 1U];
  size_t count = femu_text_catalog_count(svc);
  for (size_t i = 0U; i < count; i++) {
    items[i] = femu_text_catalog_at(svc, i);
    femu_text_name_t name;
    CHECK(femu_text_index_name(items[i].entry, &name));
    if (added != NULL || name.project.ptr[1] - '0' != (int)project || name.id.ptr[name.id.len - 1U] - '0' != (int)id) continue;
    if (items[i].build.file && items[i].build.declared == NULL) items[i].build.declared = "READY";
    items[i].state = femu_slice_from_cstr(k_tc_states[state]);
    items[i].build.generation = generation;
    items[i].build.failure = femu_slice_from_cstr(state == 2U ? "why" : "");
  }
  if (added != NULL) items[count++] = *added;
  femu_fs_text_catalog_t *next = femu_text_catalog_make(items, count, generation > femu_text_catalog_generation(svc)
                                                        ? generation : femu_text_catalog_generation(svc),
                                                        femu_text_catalog_file_loads(svc));
  CHECK(next != NULL);
  femu_text_catalog_publish(svc, next);
}

/* Random operations of two sessions, compared with a table after each one. An older catalog that something still holds
 * never changes. */
static FEMU_TEST_NOINLINE void test_text_catalog_model(void) {
  static char owner[2][3] = {"p0", "p1"};
  uint32_t seed = 0x7ec5a11U;
#define TC_RAND(n) (seed ^= seed << 13, seed ^= seed >> 17, seed ^= seed << 5, seed % (n))
  unsigned taken = 0U, kept_files = 0U, restored_files = 0U, renewed = 0U;
  for (unsigned round = 0U; round < 60U; round++) {
    femu_services_t *svc = calloc(1U, sizeof(*svc));
    femu_arena_t arena;
    CHECK(svc != NULL && femu_arena_init(&arena, 65536U));
    tc_model_t m = {0}, saved[2] = {{0}};
    femu_fs_text_catalog_t *snap[2] = {NULL, NULL};
    bool has_snap[2] = {false, false};
    /* The daemon starts with what the file of p0 defines, borrowed from the config. */
    femu_json_val_t first[2] = {tc_entry(&arena, 0U, 0U, false, 0U), tc_entry(&arena, 0U, 1U, false, 0U)};
    femu_json_val_t startup = {.kind = FEMU_JSON_ARRAY};
    startup.u.array_val.items = first;
    startup.u.array_val.count = round % 3U;
    svc->fs_text_indexes = &startup;
    for (unsigned i = 0U; i < round % 3U; i++) m.cell[0][i] = (tc_cell_t){true, true, false, 0U, ++m.generation};
    tc_check(svc, &m, false, 0U);
    for (unsigned step = 0U; step < 60U; step++) {
      unsigned p = TC_RAND(2U), i = TC_RAND(TC_IDS), op = TC_RAND(8U);
      tc_cell_t *cell = &m.cell[p][i];
      uint64_t before = m.generation;
      femu_slice_t project = femu_slice_from_cstr(owner[p]);
      bool renew = false;
      femu_fs_text_catalog_t *next = NULL;
      if (op <= 1U && !cell->live) {
        uint8_t state = (uint8_t)TC_RAND(2U);
        femu_json_val_t entry = tc_entry(&arena, p, i, true, state);
        *cell = (tc_cell_t){true, false, false, state, ++m.generation};
        femu_text_item_t item = {.entry = &entry, .build = {.generation = m.generation}};
        tc_publish(svc, &item, p, i, state, m.generation);
      } else if (op <= 3U && cell->live) { /* fail, or repair into a new build */
        cell->state = cell->state == 2U ? 1U : 2U;
        if (cell->state == 1U) cell->generation = ++m.generation;
        cell->changed = cell->file;
        tc_publish(svc, NULL, p, i, cell->state, cell->generation);
      } else if (op == 4U) {
        CHECK(femu_text_catalog_prepare_reset(svc, tc_owns, owner[p], &next));
        bool any = false;
        for (unsigned k = 0U; k < TC_IDS; k++) {
          tc_cell_t *c = &m.cell[p][k];
          any |= c->live && (!c->file || c->changed);
          if (c->live && !c->file) *c = (tc_cell_t){0};
          if (c->live && c->changed) {
            *c = (tc_cell_t){true, true, false, 0U, 0U};
            m.generation++;
            renewed++;
          }
        }
        CHECK((next != NULL) == any); /* A session without changes costs no new catalog. */
        femu_text_catalog_publish(svc, next);
        renew = true;
      } else if (op == 5U) {
        femu_fs_text_catalog_release(snap[p]);
        CHECK(femu_text_catalog_capture(svc, tc_owns, owner[p], &snap[p]) && snap[p] != NULL);
        CHECK(femu_text_catalog_bytes(snap[p]) > sizeof(*snap[p]));
        saved[p] = m;
        has_snap[p] = true;
      } else if (op == 6U && has_snap[p]) {
        CHECK(femu_text_catalog_prepare_restore(svc, snap[p], tc_owns, owner[p], &next));
        bool same = m.loads == saved[p].loads;
        for (unsigned k = 0U; k < TC_IDS; k++) {
          tc_cell_t *c = &m.cell[p][k];
          const tc_cell_t *s = &saved[p].cell[p][k];
          if (same || (s->live && !s->file)) *c = *s;
          else if (!c->file) *c = (tc_cell_t){0};
          restored_files += same && c->live && c->file;
          kept_files += !same && c->live && c->file;
        }
        femu_text_catalog_publish(svc, next);
      } else if (op == 7U && p == 0U) {
        unsigned count = TC_RAND(4U);
        femu_json_val_t entries[3], file = {.kind = FEMU_JSON_ARRAY};
        for (unsigned k = 0U; k < count; k++) entries[k] = tc_entry(&arena, 0U, k, false, 0U);
        file.u.array_val.items = entries;
        file.u.array_val.count = count;
        size_t skipped, expected = 0U;
        CHECK(femu_text_catalog_prepare_reload(svc, project, femu_slice_from_cstr("(default)"), &file, &next, &skipped));
        for (unsigned k = 0U; k < TC_IDS; k++) if (m.cell[0][k].file) m.cell[0][k] = (tc_cell_t){0};
        for (unsigned k = 0U; k < count; k++) {
          if (m.cell[0][k].live) expected++;
          else m.cell[0][k] = (tc_cell_t){true, true, false, 0U, ++m.generation};
        }
        m.loads++;
        CHECK(skipped == expected);
        taken += (unsigned)skipped;
        /* A query that already holds the catalog keeps reading it. */
        femu_fs_text_catalog_t *held = svc->fs_text_catalog;
        size_t old_count = held != NULL ? held->catalog.u.array_val.count : 0U;
        if (held != NULL) femu_ref_retain(&held->refs);
        femu_text_catalog_publish(svc, next);
        CHECK(held == NULL || (held != svc->fs_text_catalog && held->catalog.u.array_val.count == old_count));
        femu_fs_text_catalog_release(held);
      }
      tc_check(svc, &m, renew, before);
    }
    /* A reload of another database's file leaves these alone. */
    femu_json_val_t none = {.kind = FEMU_JSON_ARRAY};
    femu_fs_text_catalog_t *next;
    size_t skipped;
    CHECK(femu_text_catalog_prepare_reload(svc, femu_slice_from_cstr("p0"), femu_slice_from_cstr("other"), &none, &next, &skipped));
    femu_text_catalog_publish(svc, next);
    m.loads++;
    tc_check(svc, &m, false, 0U);
    femu_fs_text_catalog_release(snap[0]);
    femu_fs_text_catalog_release(snap[1]);
    femu_fs_text_catalog_release(svc->fs_text_catalog);
    femu_arena_destroy(&arena);
    free(svc);
  }
#undef TC_RAND
  CHECK(taken > 0U && kept_files > 0U && restored_files > 0U && renewed > 0U); /* The rare cases were reached. */
}

/* --- The control route --- */

#define TX_DEFAULT "/v1/sessions/default/firestore/text-indexes"
#define TX_OTHER "/v1/sessions/other/firestore/text-indexes"
#define TX_FIELD(path, config) "{\"fieldPath\":\"" path "\",\"searchConfig\":{" config "}}"
#define TX_TEXT "\"textSpec\":{\"indexSpecs\":[{}]}"
#define TX_INDEX(project, id, extra, fields) \
  "{\"index\":{\"name\":\"projects/" project "/databases/(default)/collectionGroups/books/indexes/" id "\"," extra "\"fields\":[" fields "]}}"
#define TX_DEF(project, id) TX_INDEX(project, id, "", TX_FIELD("title", TX_TEXT))
#define TX_BAD_REQUEST "400 Bad Request", "INVALID_ARGUMENT"
#define TX_MISSING "404 Not Found", "NOT_FOUND"

/* The answer of the route itself, for the requests a socket cannot carry. */
static uint16_t tx_direct(femu_server_t *srv, const char *method, const char *path, femu_slice_t body) {
  femu_http1_req_t req = {.method = femu_slice_from_cstr(method), .body = body, .path_raw = femu_slice_from_cstr(path)};
  femu_server_route_reply_t reply = {0};
  femu_arena_reset_state(&srv->scratch_arena);
  CHECK(femu_control_sessions_route(srv, &req, true, (femu_i128_t){0}, &reply));
  return reply.status;
}

static void tx_sessions(femu_server_t *srv) {
  /* Each session's reset, snapshot and deletion handle its own indexes and leave the other session's alone. */
  for (unsigned named = 0U; named < 2U; named++) {
    const char *own = named ? TX_OTHER : TX_DEFAULT, *peer = named ? TX_DEFAULT : TX_OTHER;
    const char *session = named ? "/v1/sessions/other" : "/v1/sessions/default";
    const char *own_def = named ? TX_DEF("demo-other", "title") : TX_DEF("demo-test", "title");
    const char *peer_def = named ? TX_DEF("demo-test", "peer") : TX_DEF("demo-other", "peer");
    char at[160], action[200], generation[48];
    snprintf(at, sizeof(at), "%s/title", own);
    si_control(srv, "POST", peer, peer_def, "200 OK", "\"id\":\"peer\"");
    si_control(srv, "POST", own, own_def, "200 OK", "\"id\":\"title\"");
    snprintf(action, sizeof(action), "%s:failBuild", at);
    si_control(srv, "POST", action, "{\"reason\":\"saved\"}", "200 OK", "\"failure\":\"saved\"");
    uint64_t failed = femu_text_catalog_generation(&srv->services);

    snprintf(action, sizeof(action), "%s/snapshots", session);
    si_control(srv, "POST", action, "{\"name\":\"s\"}", "200 OK", "\"name\":\"s\"");
    snprintf(action, sizeof(action), "%s:repair", at);
    si_control(srv, "POST", action, "{}", "200 OK", "CREATING");
    CHECK(femu_text_catalog_generation(&srv->services) == failed + 1U);
    snprintf(action, sizeof(action), "%s/snapshots/s:restore", session);
    si_control(srv, "POST", action, "{}", "200 OK", "\"restored\":true");
    si_control(srv, "GET", at, "", "200 OK", "\"failure\":\"saved\"");
    snprintf(generation, sizeof(generation), "\"generation\":%" PRIu64 ",", failed);
    si_control(srv, "GET", at, "", "200 OK", generation);
    CHECK(femu_text_catalog_generation(&srv->services) == failed + 1U); /* A number is not given out twice. */
    /* Restoring also brings back an index that was deleted and drops one that was added. */
    si_control(srv, "DELETE", at, "", "200 OK", "\"deleted\":true");
    si_control(srv, "POST", own, named ? TX_DEF("demo-other", "late") : TX_DEF("demo-test", "late"), "200 OK", "\"id\":\"late\"");
    si_control(srv, "POST", action, "{}", "200 OK", "\"restored\":true");
    si_control(srv, "GET", at, "", "200 OK", "NEEDS_REPAIR");
    snprintf(action, sizeof(action), "%s/late", own);
    si_control(srv, "GET", action, "", TX_MISSING);
    snprintf(action, sizeof(action), "%s/peer", peer);
    si_control(srv, "GET", action, "", "200 OK", "\"state\":\"READY\"");

    uint64_t used = femu_text_catalog_generation(&srv->services);
    snprintf(action, sizeof(action), "%s/reset", session);
    si_control(srv, "POST", action, "{}", "200 OK", "\"reset\":true");
    si_control(srv, "GET", own, "", "200 OK", "\"indexes\":[]");
    si_control(srv, "POST", own, own_def, "200 OK", "\"id\":\"title\"");
    snprintf(generation, sizeof(generation), "\"generation\":%" PRIu64 ",", used + 1U);
    si_control(srv, "GET", at, "", "200 OK", generation);
    if (named) {
      /* A session made again for the same project starts without the deleted one's indexes. */
      si_control(srv, "DELETE", session, "", "200 OK", "\"deleted\":true");
      CHECK(femu_text_catalog_count(&srv->services) == 1U); /* the peer's */
      si_control(srv, "POST", "/v1/sessions", "{\"name\":\"other\",\"project\":\"demo-other\"}", "200 OK", "\"created\":true");
      si_control(srv, "GET", own, "", "200 OK", "\"indexes\":[]");
      CHECK(femu_text_catalog_generation(&srv->services) == used + 1U);
    } else {
      si_control(srv, "DELETE", at, "", "200 OK", "\"deleted\":true");
    }
    snprintf(action, sizeof(action), "%s/peer", peer);
    si_control(srv, "GET", action, "", "200 OK", "\"state\":\"READY\"");
    si_control(srv, "DELETE", action, "", "200 OK", "\"deleted\":true");
  }
}

/* An index file's definitions survive a reset in their declared state, and a reload replaces them alone. */
static void tx_index_file(femu_server_t *srv) {
  static const char file[] =
      "{\"indexes\":[{\"collectionGroup\":\"books\",\"queryScope\":\"COLLECTION\",\"fields\":["
      TX_FIELD("body", "\"textSpec\":{\"indexSpecs\":[{\"indexType\":\"TOKENIZED\",\"matchType\":\"MATCH_GLOBALLY\"}]}") "]}]}";
  femu_services_t *svc = &srv->services;
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 4096U));
  femu_json_val_t entries;
  char diagnostic[128] = {0};
  CHECK(!femu_config_file_text_indexes(femu_slice_from_cstr(file), femu_slice_from_cstr("demo-test"), "(default)", false, &arena,
                                       &entries, diagnostic));
  si_control(srv, "POST", TX_DEFAULT, TX_DEF("demo-test", "api"), "200 OK", "\"id\":\"api\"");
  si_control(srv, "POST", TX_DEFAULT "/api:failBuild", "{\"reason\":\"mine\"}", "200 OK", "NEEDS_REPAIR");
  uint64_t used = femu_text_catalog_generation(svc);
  for (unsigned turn = 0U; turn < 2U; turn++) {
    femu_fs_text_catalog_t *next;
    size_t skipped;
    CHECK(femu_text_catalog_prepare_reload(svc, femu_slice_from_cstr("demo-test"), femu_slice_from_cstr("(default)"), &entries,
                                           &next, &skipped) && skipped == 0U);
    femu_text_catalog_publish(svc, next);
    CHECK(femu_text_catalog_generation(svc) == used + turn + 1U && femu_text_catalog_count(svc) == 2U);
    si_control(srv, "GET", TX_DEFAULT "/api", "", "200 OK", "\"failure\":\"mine\"");
    si_control(srv, "GET", TX_DEFAULT "/file-text-0", "", "200 OK", "\"state\":\"READY\"");
    si_control(srv, "POST", TX_DEFAULT "/file-text-0:failBuild", "{}", "200 OK", "NEEDS_REPAIR");
  }
  si_control(srv, "POST", "/v1/sessions/default/reset", "{}", "200 OK", "\"reset\":true");
  si_control(srv, "GET", TX_DEFAULT "/api", "", TX_MISSING);
  si_control(srv, "GET", TX_DEFAULT "/file-text-0", "", "200 OK", "\"state\":\"READY\"");
  CHECK(femu_text_catalog_generation(svc) == used + 3U && femu_text_catalog_count(svc) == 1U);
  si_control(srv, "DELETE", TX_DEFAULT "/file-text-0", "", "200 OK", "\"deleted\":true");
  femu_arena_destroy(&arena);
}

static void tx_requests(femu_server_t *srv) {
  si_control(srv, "POST", TX_DEFAULT, TX_DEF("demo-test", "title"), "200 OK", "\"warnings\":[]");
  /* A selector of another type, or a body that is no object, must not select every index. */
  static const char *const selectors[] = {"{\"project\":1}", "{\"project\":null}", "{\"database\":[]}", "{\"database\":false}",
                                          "[]", "\"title\"", "null", "7"};
  for (size_t i = 0U; i < sizeof(selectors) / sizeof(selectors[0]); i++) {
    si_control(srv, "GET", TX_DEFAULT "/title", selectors[i], TX_BAD_REQUEST);
    si_control(srv, "DELETE", TX_DEFAULT "/title", selectors[i], TX_BAD_REQUEST);
    si_control(srv, "POST", TX_DEFAULT "/title:failBuild", selectors[i], TX_BAD_REQUEST);
  }
  si_control(srv, "GET", TX_DEFAULT "/title", "{\"project\":\"demo-test\",\"database\":\"(default)\"}", "200 OK", "READY");
  si_control(srv, "GET", TX_DEFAULT "/title", "{\"project\":\"demo-other\"}", TX_MISSING);
  static const char *const reasons[] = {"a\\u0000b", "a\\u0001b", "a\\u007fb", "a\\u0085b", "a\\u202eb", "a\\u2066b", "a\\nb"};
  for (size_t i = 0U; i < sizeof(reasons) / sizeof(reasons[0]); i++) {
    char body[64];
    snprintf(body, sizeof(body), "{\"reason\":\"%s\"}", reasons[i]);
    si_control(srv, "POST", TX_DEFAULT "/title:failBuild", body, TX_BAD_REQUEST);
  }
  si_control(srv, "GET", TX_DEFAULT "/title", "", "200 OK", "\"state\":\"READY\"");

  /* The same definition under another ID: whatever the order of its fields, and only when it searches the same way. */
#define TX_BODY TX_FIELD("body", TX_TEXT)
#define TX_TITLE TX_FIELD("title", TX_TEXT)
#define TX_DUPLICATE "\"warnings\":[\"FS_TEXT_DUPLICATE_INDEX_DEFINITION\"]"
  si_control(srv, "POST", TX_DEFAULT, TX_DEF("demo-test", "again"), "200 OK", TX_DUPLICATE);
  si_control(srv, "POST", TX_DEFAULT, TX_INDEX("demo-test", "two", "", TX_TITLE "," TX_BODY), "200 OK", "\"warnings\":[]");
  si_control(srv, "POST", TX_DEFAULT, TX_INDEX("demo-test", "swapped", "", TX_BODY "," TX_TITLE), "200 OK", TX_DUPLICATE);
  si_control(srv, "POST", TX_DEFAULT, TX_INDEX("demo-test", "mode", "\"apiScope\":\"MONGODB_COMPATIBLE_API\",", TX_TITLE), "200 OK",
             "\"warnings\":[]");
  si_control(srv, "POST", TX_DEFAULT, TX_INDEX("demo-test", "japanese", "\"searchIndexOptions\":{\"textLanguage\":\"ja\"},", TX_TITLE),
             "200 OK", "\"warnings\":[]");
  si_control(srv, "POST", TX_OTHER, TX_DEF("demo-other", "title"), "200 OK", "\"warnings\":[]");
  si_control(srv, "POST", TX_DEFAULT ":load", "{\"indexes\":[" TX_INDEX("demo-test", "l1", "", TX_FIELD("a", TX_TEXT)) ","
             TX_INDEX("demo-test", "l2", "", TX_FIELD("a", TX_TEXT)) "]}", "200 OK",
             "\"id\":\"l1\",\"project\":\"demo-test\",\"database\":\"(default)\",\"warnings\":[]},{\"id\":\"l2\","
             "\"project\":\"demo-test\",\"database\":\"(default)\"," TX_DUPLICATE "}]");

  /* An error names the entry's place in the request, whatever the catalog already holds. */
  static const char *const second[] = {"{}", TX_DEF("demo-test", "title"), TX_DEF("demo-test", "new"), TX_DEF("demo-other", "x"),
                                       TX_INDEX("demo-test", "x", "", ""), "{\"index\":{\"name\":\"a\\u0000\"}}"};
  for (size_t i = 0U; i < sizeof(second) / sizeof(second[0]); i++) {
    char body[1200];
    snprintf(body, sizeof(body), "{\"indexes\":[%s,%s]}", TX_DEF("demo-test", "new"), second[i]);
    si_control(srv, "POST", TX_DEFAULT ":load", body, "400 Bad Request", "INVALID_ARGUMENT : indexes[1]: ");
  }
  si_control(srv, "GET", TX_DEFAULT "/new", "", TX_MISSING);
  /* Another session's index is refused as such: whether it exists stays unsaid. */
  si_control(srv, "POST", TX_DEFAULT, TX_DEF("demo-other", "title"), "400 Bad Request", "session does not own index project");

  /* Only a `textSpec` field is tokenized. */
  si_control(srv, "POST", TX_DEFAULT, TX_INDEX("demo-test", "geo", "", TX_FIELD("place", "\"geoSpec\":{}") "," TX_FIELD("both", TX_TEXT
             ",\"geoSpec\":{\"geoJsonIndexingDisabled\":true}")), "200 OK", "\"id\":\"geo\"");
  si_control(srv, "GET", TX_DEFAULT "/geo", "", "200 OK",
             "\"fields\":[{\"fieldPath\":\"place\",\"geoSpec\":{}},{\"fieldPath\":\"both\",\"indexType\":\"TOKENIZED\","
             "\"matchType\":\"MATCH_GLOBALLY\",\"geoSpec\":{\"geoJsonIndexingDisabled\":true}}]");
}

/* Out of memory is the server's failure, at whatever allocation it comes, and publishes nothing. */
static void tx_out_of_memory(femu_server_t *srv) {
  femu_services_t *svc = &srv->services;
  /* Padded, so that memory also runs out while the body is parsed. */
  static char load[4096];
  size_t used = (size_t)snprintf(load, sizeof(load), "{\"indexes\":[%s],\"padding\":[0", TX_INDEX("demo-test", "m1", "", TX_FIELD("a", TX_TEXT)));
  while (used < sizeof(load) - 4U) used += (size_t)snprintf(load + used, sizeof(load) - used, ",0");
  memcpy(load + used, "]}", 3U);
  size_t whole = srv->scratch_arena.max_total_bytes, count = femu_text_catalog_count(svc);
  femu_arena_t saved = srv->scratch_arena;
  unsigned refused = 0U;
  uint16_t status = 500U;
  for (size_t limit = 1U; status != 200U; limit += 251U) {
    CHECK(femu_arena_init_bounded(&srv->scratch_arena, limit, limit));
    status = tx_direct(srv, "POST", TX_DEFAULT ":load", femu_slice_from_cstr(load));
    femu_arena_destroy(&srv->scratch_arena);
    CHECK(status == 200U || status == 500U);
    if (status == 500U) CHECK(++refused < 2000U && femu_text_catalog_count(svc) == count);
  }
  srv->scratch_arena = saved;
  CHECK(srv->scratch_arena.max_total_bytes == whole);
  CHECK(refused > 5U && femu_text_catalog_count(svc) == count + 1U);
}

static FEMU_TEST_NOINLINE void test_text_index_control(void) {
  femu_product_ops_t ops;
  si_ops(&ops);
  femu_server_t srv;
  si_start(&srv, &ops);
  srv.services.profile.firestore_enterprise = true;
  si_control(&srv, "POST", "/v1/sessions", "{\"name\":\"other\",\"project\":\"demo-other\"}", "200 OK", "\"created\":true");
  tx_sessions(&srv);
  tx_index_file(&srv);
  tx_requests(&srv);
  tx_out_of_memory(&srv);
  femu_server_destroy(&srv);
}

/* --- Compressed gRPC messages --- */

#ifndef FEMU_NO_ZLIB
static size_t gz_frame(uint8_t *out, size_t cap, const uint8_t *src, size_t len) {
  z_stream zs = {0};
  CHECK(deflateInit2(&zs, 6, Z_DEFLATED, 16 + MAX_WBITS, 8, Z_DEFAULT_STRATEGY) == Z_OK);
  zs.next_in = (Bytef *)(uintptr_t)src;
  zs.avail_in = (uInt)len;
  zs.next_out = out + 5;
  zs.avail_out = (uInt)(cap - 5U);
  CHECK(deflate(&zs, Z_FINISH) == Z_STREAM_END);
  size_t size = zs.total_out;
  CHECK(deflateEnd(&zs) == Z_OK);
  femu_grpc_write_frame_header(out, 1U, (uint32_t)size);
  return size + 5U;
}

static size_t gz_data(uint8_t *out, uint32_t sid, const uint8_t *bytes, size_t len, bool end) {
  femu_h2_write_frame_header(out, (uint32_t)len, FEMU_H2_FRAME_DATA, end ? FEMU_H2_FLAG_END_STREAM : 0U, sid);
  memcpy(out + 9U, bytes, len);
  return 9U + len;
}

/* HEADERS with `times` `grpc-encoding: gzip` fields. */
static size_t gz_call(uint8_t *out, uint32_t sid, const char *path, unsigned times) {
  static const uint8_t field[] = "\x00\x0dgrpc-encoding\x04gzip";
  size_t n = si_h2_call(out, sid, path, true, "application/grpc", "Bearer owner", false);
  for (unsigned i = 0U; i < times; i++) {
    memcpy(out + n, field, sizeof(field) - 1U);
    n += sizeof(field) - 1U;
  }
  femu_h2_write_frame_header(out, (uint32_t)(n - 9U), FEMU_H2_FRAME_HEADERS, FEMU_H2_FLAG_END_HEADERS, sid);
  return n;
}

/* One unary call to the Firestore port. The answer stays in `rx`. */
static int gz_unary(femu_server_t *srv, fws_rx_t *rx, unsigned encodings, const uint8_t *frame, size_t len) {
  static uint8_t out[40960], concat[16384];
  size_t offs[8][2];
  bool ended = false;
  int status = -1;
  memset(rx, 0, sizeof(*rx));
  size_t op = si_h2_preface(out);
  op += gz_call(out + op, 1U, "/google.firestore.v1.Firestore/GetDocument", encodings);
  for (size_t at = 0U; at < len; at += 16384U) {
    size_t part = len - at < 16384U ? len - at : 16384U;
    op += gz_data(out + op, 1U, frame + at, part, at + part == len);
  }
  int fd = m7_connect_loopback(srv->bound_firestore_port);
  m7_send_all(srv, fd, (const char *)out, op);
  fws_pump(srv, fd, rx, 1U, 0U, 1000);
  fws_msgs(rx, 1U, concat, sizeof(concat), offs, 8U, &ended, &status);
  close(fd);
  CHECK(ended);
  return status;
}

static bool gz_says(const fws_rx_t *rx, const char *text) { return memmem(rx->raw, rx->len, text, strlen(text)) != NULL; }

/* Texts that do not compress, around the size of the first output buffer. Any cut of the frame waits for the rest. */
static void gz_round_trips(void) {
  static const size_t sizes[] = {1U, 8191U, 8192U, 8193U, 20000U};
  static uint8_t src[20000], frame[32768];
  uint32_t seed = 0x5eed1e55U;
  for (size_t i = 0U; i < sizeof(src); i++) {
    seed ^= seed << 13;
    seed ^= seed >> 17;
    seed ^= seed << 5;
    src[i] = (uint8_t)(seed >> 9U);
  }
  femu_arena_t pool;
  CHECK(femu_arena_init(&pool, 65536U));
  for (size_t s = 0U; s < sizeof(sizes) / sizeof(sizes[0]); s++) {
    size_t len = gz_frame(frame, sizeof(frame), src, sizes[s]), used;
    CHECK(len > sizes[s]);
    femu_slice_t out;
    uint32_t wire;
    for (size_t cut = 0U; cut < len; cut += cut < 32U || len - cut <= 32U ? 1U : 31U) {
      femu_slice_t part = femu_slice_from_bytes(frame, cut);
      CHECK(femu_grpc_frame(part, FEMU_ENCODING_GZIP, &wire) == FEMU_WIRE_NEED_MORE);
      CHECK(femu_grpc_decode(part, FEMU_ENCODING_GZIP, &pool, &out, &used) == FEMU_WIRE_NEED_MORE && used == 0U);
    }
    memcpy(frame + len, "next", 4U); /* The start of the message behind it is not read. */
    femu_slice_t input = femu_slice_from_bytes(frame, len + 4U);
    CHECK(femu_grpc_frame(input, FEMU_ENCODING_GZIP, &wire) == FEMU_WIRE_OK && wire == len - 5U);
    CHECK(femu_grpc_decode(input, FEMU_ENCODING_GZIP, &pool, &out, &used) == FEMU_WIRE_OK);
    CHECK(used == len && out.len == sizes[s] && memcmp(out.ptr, src, sizes[s]) == 0);
    femu_arena_reset_state(&pool);
    CHECK(femu_grpc_frame(input, FEMU_ENCODING_UNKNOWN, &wire) == FEMU_WIRE_ERR_ENCODING);
  }
  /* A declared length beyond the limit is refused before the message is complete. */
  femu_grpc_write_frame_header(frame, 1U, UINT32_MAX);
  uint32_t wire;
  CHECK(femu_grpc_frame(femu_slice_from_bytes(frame, 5U), FEMU_ENCODING_GZIP, &wire) == FEMU_WIRE_ERR_PAYLOAD_TOO_LARGE);
  femu_arena_destroy(&pool);
  /* Too little memory for the first buffer, and for the second one alone. */
  static const size_t limits[] = {4096U, 65536U};
  for (size_t i = 0U; i < 2U; i++) {
    femu_slice_t out;
    size_t used, len = gz_frame(frame, sizeof(frame), src, sizeof(src));
    CHECK(femu_arena_init_bounded(&pool, limits[i], limits[i]));
    CHECK(femu_grpc_decode(femu_slice_from_bytes(frame, len), FEMU_ENCODING_GZIP, &pool, &out, &used) == FEMU_WIRE_ERR_OOM);
    CHECK(out.len == 0U && used == 0U);
    femu_arena_destroy(&pool);
  }
}

static void gz_unary_calls(femu_server_t *srv) {
  static fws_rx_t rx;
  static uint8_t frame[32768];
  uint8_t pb[128];
  size_t n = m5_pb_cstr(pb, 1U, "projects/demo-test/databases/(default)/documents/zipped/one");
  femu_grpc_write_frame_header(frame, 0U, (uint32_t)n);
  memcpy(frame + 5, pb, n);
  CHECK(gz_unary(srv, &rx, 1U, frame, n + 5U) == 5 && gz_says(&rx, "zipped/one")); /* not compressed: NOT_FOUND */
  n = gz_frame(frame, sizeof(frame), pb, n);
  CHECK(gz_unary(srv, &rx, 1U, frame, n) == 5 && gz_says(&rx, "zipped/one"));
  CHECK(gz_unary(srv, &rx, 2U, frame, n) == 12 && gz_says(&rx, "Duplicate grpc-encoding headers"));
  bool changed;
  CHECK(femu_btree_upsert(&srv->store, femu_slice_from_cstr("projects/demo-test/databases/(default)/documents/zipped/one"),
                          femu_slice_from_cstr("{\"fields\":{}}"), &changed) == FEMU_STORE_OK);
  CHECK(gz_unary(srv, &rx, 1U, frame, n) == 0);
  /* What the limit refuses, and what memory refuses, say so. */
  size_t big = FEMU_FIRESTORE_MAX_REQUEST_BYTES + 1U;
  uint8_t *zeros = calloc(big, 1U);
  CHECK(zeros != NULL);
  n = gz_frame(frame, sizeof(frame), zeros, big);
  free(zeros);
  CHECK(gz_unary(srv, &rx, 1U, frame, n) == 8 && gz_says(&rx, "gRPC decompression limit exceeded"));
  size_t whole = srv->scratch_arena.max_total_bytes;
  femu_arena_reset_state(&srv->scratch_arena);
  femu_arena_destroy(&srv->scratch_arena);
  CHECK(femu_arena_init_bounded(&srv->scratch_arena, 1U << 20U, 1U << 20U));
  CHECK(gz_unary(srv, &rx, 1U, frame, n) == 8 && gz_says(&rx, "out of memory while decompressing") &&
        !gz_says(&rx, "decompression limit"));
  femu_arena_destroy(&srv->scratch_arena);
  CHECK(femu_arena_init_bounded(&srv->scratch_arena, 1U << 20U, whole));
}

static femu_h2_stream_t *gz_listen(femu_server_t *srv) {
  for (size_t i = 0U; i < srv->conn_high_water; i++) {
    for (size_t s = 0U; srv->conns[i].active && s < srv->conns[i].h2_stream_slots; s++) {
      if (srv->conns[i].h2_streams[s].listen_state != NULL) return &srv->conns[i].h2_streams[s];
    }
  }
  return NULL;
}

/* A Listen stream whose client stopped reading owes a refresh. Half of a compressed message must leave it owed: a refresh
 * goes out before a message, and there is none yet. */
static void gz_split_listen(femu_server_t *srv) {
  static uint8_t out[4096], frame[1024], answer[8192];
  uint8_t document[128], target[160], request[256];
  size_t n = m5_pb_cstr(document, 2U, "projects/demo-test/databases/(default)/documents/live/one");
  n = m5_pb_bytes(target, 3U, document, n);
  n += m5_pb_varint_field(target + n, 5U, 8ULL);
  size_t rn = m5_pb_cstr(request, 1U, "projects/demo-test/databases/(default)");
  rn += m5_pb_bytes(request + rn, 2U, target, n);
  size_t len = gz_frame(frame, sizeof(frame), request, rn);
  static fws_rx_t rx;
  memset(&rx, 0, sizeof(rx));
  size_t op = si_h2_preface(out);
  op += gz_call(out + op, 1U, "/google.firestore.v1.Firestore/Listen", 1U);
  op += gz_data(out + op, 1U, frame, len, false);
  int fd = m7_connect_loopback(srv->bound_firestore_port);
  m7_send_all(srv, fd, (const char *)out, op);
  fws_pump(srv, fd, &rx, 1U, 4U, 1000);
  femu_h2_stream_t *st = gz_listen(srv);
  CHECK(st != NULL && !st->listen_refresh_due);
  /* SETTINGS_INITIAL_WINDOW_SIZE = 0 closes the stream's window (RFC 9113 section 6.9.2). */
  femu_h2_write_frame_header(out, 6U, FEMU_H2_FRAME_SETTINGS, 0U, 0U);
  memcpy(out + 9U, "\x00\x04\x00\x00\x00\x00", 6U);
  m7_send_all(srv, fd, (const char *)out, 15U);
  for (unsigned i = 0U; i < 20U; i++) (void)femu_server_step(srv, 1);
  for (unsigned i = 0U; i < 2U; i++) {
    char patch[320], fields[64];
    int bn = snprintf(fields, sizeof(fields), "{\"fields\":{\"v\":{\"integerValue\":\"%u\"}}}", i);
    int pn = snprintf(patch, sizeof(patch), "PATCH /v1/projects/demo-test/databases/(default)/documents/live/one HTTP/1.1\r\n"
                      "Host: localhost\r\nAuthorization: Bearer owner\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s", bn, fields);
    CHECK(pn > 0 && (size_t)pn < sizeof(patch));
    size_t got = loopback_exchange(srv, srv->bound_firestore_port, (const uint8_t *)patch, (size_t)pn, answer, sizeof(answer) - 1U);
    answer[got] = '\0';
    CHECK(strstr((const char *)answer, "200 OK") != NULL);
  }
  CHECK(gz_listen(srv) == st && st->listen_refresh_due);
  for (size_t half = 3U; half < len; half += len - 6U) { /* within the prefix, then within the message */
    m7_send_all(srv, fd, (const char *)out, gz_data(out, 1U, frame + (half == 3U ? 0U : 3U), half == 3U ? 3U : half - 3U, false));
    for (unsigned i = 0U; i < 20U; i++) (void)femu_server_step(srv, 1);
    CHECK(gz_listen(srv) == st && st->data_len == half && st->listen_refresh_due);
  }
  m7_send_all(srv, fd, (const char *)out, gz_data(out, 1U, frame + len - 3U, 3U, false));
  for (unsigned i = 0U; i < 20U; i++) (void)femu_server_step(srv, 1);
  CHECK(gz_listen(srv) == st && st->data_len == 0U && !st->listen_refresh_due);
  close(fd);
}
#endif

static FEMU_TEST_NOINLINE void test_grpc_gzip_messages(void) {
#ifndef FEMU_NO_ZLIB
  gz_round_trips();
  femu_product_ops_t ops;
  si_ops(&ops);
  femu_server_t srv;
  si_start(&srv, &ops);
  gz_unary_calls(&srv);
  gz_split_listen(&srv);
  femu_server_destroy(&srv);
#endif
}
