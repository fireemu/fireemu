#include "femu_product_registry.h"
#include "femu_appcheck.h"

#include "femu_ps_port.h"

#include <stdio.h>
#include <string.h>

/* --- The placeholders --- */

static femu_product_verdict_t answer_unimplemented(femu_server_t *srv, femu_conn_ref_t conn, const femu_http1_req_t *req,
                                                   const char *body) {
  (void)femu_product_reply(srv, conn, 501U, "Not Implemented", "application/json", NULL, 0U, femu_slice_from_cstr(body),
                           req->keep_alive);
  return FEMU_PRODUCT_REPLIED;
}

static femu_product_verdict_t database_unimplemented(femu_server_t *srv, void *ctx, femu_conn_ref_t conn,
                                                     const femu_http1_req_t *req) {
  (void)ctx;
  return answer_unimplemented(srv, conn, req,
                              "{\"error\":{\"code\":501,\"message\":\"UNIMPLEMENTED : femu_cli does not serve the Realtime "
                              "Database yet\",\"status\":\"UNIMPLEMENTED\"}}");
}

static femu_product_verdict_t pubsub_unimplemented(femu_server_t *srv, void *ctx, femu_conn_ref_t conn,
                                                   const femu_http1_req_t *req) {
  (void)ctx;
  return answer_unimplemented(srv, conn, req,
                              "{\"error\":{\"code\":501,\"message\":\"UNIMPLEMENTED : femu_cli does not serve Pub/Sub "
                              "yet\",\"status\":\"UNIMPLEMENTED\"}}");
}

const femu_product_ops_t femu_product_unimplemented_database_ops = {
    .name = "database",
    .on_request = database_unimplemented,
};

const femu_product_ops_t femu_product_unimplemented_pubsub_ops = {
    .name = "pubsub",
    .on_request = pubsub_unimplemented,
};

/* --- The products ---
 * One row per product; a product's writer replaces `ops` in its own row with the product's ops. */

/* The Realtime Database's port (native/rtdb/femu_rtdb_server.c). */
extern const femu_product_ops_t femu_rtdb_product_ops;
extern const femu_product_ops_t femu_tasks_product_ops;

typedef struct {
  const char *name;
  uint16_t default_port;
  const char *env_name;
  const femu_product_ops_t *ops;
  const femu_product_ops_t *placeholder;
} product_row_t;

static const product_row_t k_products[FEMU_PRODUCT_COUNT] = {
    [FEMU_PRODUCT_DATABASE] = {"database", FEMU_PRODUCT_PORT_DATABASE_DEFAULT, "FIREBASE_DATABASE_EMULATOR_HOST",
                               &femu_rtdb_product_ops, &femu_product_unimplemented_database_ops},

    [FEMU_PRODUCT_PUBSUB] = {"pubsub", FEMU_PRODUCT_PORT_PUBSUB_DEFAULT, "PUBSUB_EMULATOR_HOST",
                             &femu_ps_product_ops, &femu_product_unimplemented_pubsub_ops},
    [FEMU_PRODUCT_TASKS] = {"tasks", 9499U, "CLOUD_TASKS_EMULATOR_HOST", &femu_tasks_product_ops, NULL},
};

static const product_row_t *row_of(femu_product_id_t id) {
  return (unsigned)id < (unsigned)FEMU_PRODUCT_COUNT ? &k_products[id] : NULL;
}

const char *femu_product_name(femu_product_id_t id) {
  const product_row_t *row = row_of(id);
  return row != NULL ? row->name : NULL;
}

uint16_t femu_product_default_port(femu_product_id_t id) {
  const product_row_t *row = row_of(id);
  return row != NULL ? row->default_port : 0U;
}

const char *femu_product_env_name(femu_product_id_t id) {
  const product_row_t *row = row_of(id);
  return row != NULL ? row->env_name : NULL;
}

const femu_product_ops_t *femu_product_ops(femu_product_id_t id) {
  const product_row_t *row = row_of(id);
  return row != NULL ? row->ops : NULL;
}

bool femu_product_is_placeholder(femu_product_id_t id) {
  const product_row_t *row = row_of(id);
  return row != NULL && row->ops == row->placeholder;
}

/* --- Which products start --- */

static bool is_only_space(char ch) {
  return ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '\v' || ch == '\f';
}

bool femu_product_selection_parse(const char *only, femu_product_selection_t *out, char *err, size_t err_cap) {
  static const struct {
    const char *name;
    unsigned target;
  } targets[] = {{"auth", FEMU_APPCHECK_TARGET_AUTH},
                  {"firestore", FEMU_APPCHECK_TARGET_FIRESTORE},
                  {"storage", FEMU_APPCHECK_TARGET_STORAGE},
                  {"functions", FEMU_APPCHECK_TARGET_FUNCTIONS},
                  {"appcheck", FEMU_APPCHECK_TARGET_APPCHECK}};
  memset(out, 0, sizeof(*out));
  if (only == NULL) {
    out->appcheck_targets = FEMU_APPCHECK_TARGET_ALL;
    return true;
  }
  out->given = true;
  const char *at = only;
  for (;;) {
    const char *end = strchr(at, ',');
    if (end == NULL) end = at + strlen(at);
    const char *first = at, *last = end;
    while (first < last && is_only_space(*first)) first++;
    while (last > first && is_only_space(last[-1])) last--;
    const char *colon = memchr(first, ':', (size_t)(last - first));
    size_t service_len = (size_t)((colon != NULL ? colon : last) - first);
    for (size_t i = 0U; i < sizeof(targets) / sizeof(targets[0]); i++) {
      if (strlen(targets[i].name) == service_len && memcmp(first, targets[i].name, service_len) == 0) {
        out->appcheck_targets |= targets[i].target;
      }
    }
    for (size_t id = 0U; id < (size_t)FEMU_PRODUCT_COUNT; id++) {
      const char *name = k_products[id].name;
      if (strlen(name) != service_len || memcmp(first, name, service_len) != 0) continue;
      if (colon != NULL) {
        /* Reference `Selection::parse`: only `functions:<codebase>` and `storage:<target>` take a qualifier. */
        if (err != NULL && err_cap > 0U) {
          (void)snprintf(err, err_cap,
                         "--only: \"%s\" takes no `:%.*s` qualifier; only `functions:<codebase>` and "
                         "`storage:<target>` do",
                         name, (int)(last - colon - 1), colon + 1);
        }
        memset(out, 0, sizeof(*out));
        return false;
      }
      out->named[id] = true;
    }
    if (*end == '\0') break;
    at = end + 1;
  }
  return true;
}

void femu_product_port_request_init(femu_product_port_request_t *r, femu_product_id_t id) {
  r->configured = false;
  r->port = femu_product_default_port(id);
}

void femu_product_port_request_set(femu_product_port_request_t *r, bool has_port, uint16_t port) {
  r->configured = true;
  if (has_port) r->port = port;
}

bool femu_product_starts(const femu_product_selection_t *sel, femu_product_id_t id, const femu_product_port_request_t *r) {
  if ((unsigned)id >= (unsigned)FEMU_PRODUCT_COUNT) return false;
  return sel->given ? sel->named[id] : r->configured;
}

void femu_product_ports_apply(femu_server_config_t *cfg, const femu_product_selection_t *sel,
                              const femu_product_port_request_t requests[FEMU_PRODUCT_COUNT]) {
  for (size_t id = 0U; id < (size_t)FEMU_PRODUCT_COUNT; id++) {
    femu_server_product_port_t *slot = &cfg->product_ports[id];
    memset(slot, 0, sizeof(*slot));
    /* The internal control endpoint avoids all configured ports, including unselected products. */
    slot->port = requests[id].port;
    if (!femu_product_starts(sel, (femu_product_id_t)id, &requests[id])) continue;
    slot->enabled = true;
    slot->ops = k_products[id].ops;
    slot->ready_env = k_products[id].env_name;
  }
}
