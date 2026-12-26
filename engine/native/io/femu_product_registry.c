#include "femu_product_registry.h"
#include "femu_appcheck.h"
#include "femu_cli_only.h"
#include "femu_services.h"

#include "femu_ps_port.h"
#include "femu_bytes_decide.h"
#include "femu_product_registry_decide.h"

#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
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
extern const femu_product_ops_t femu_eventarc_product_ops;

typedef struct {
  const char *name;
  uint16_t default_port;
  const char *env_name;
  const femu_product_ops_t *ops;
  const femu_product_ops_t *placeholder;
} product_row_t;

/* One empty row after the products answers an unknown id (`row_of`). */
static const product_row_t k_products[FEMU_PRODUCT_COUNT + 1] = {
    [FEMU_PRODUCT_DATABASE] = {"database", FEMU_PRODUCT_PORT_DATABASE_DEFAULT, "FIREBASE_DATABASE_EMULATOR_HOST",
                               &femu_rtdb_product_ops, &femu_product_unimplemented_database_ops},

    [FEMU_PRODUCT_PUBSUB] = {"pubsub", FEMU_PRODUCT_PORT_PUBSUB_DEFAULT, "PUBSUB_EMULATOR_HOST",
                             &femu_ps_product_ops, &femu_product_unimplemented_pubsub_ops},
    [FEMU_PRODUCT_TASKS] = {"tasks", 9499U, "CLOUD_TASKS_EMULATOR_HOST", &femu_tasks_product_ops, NULL},
    [FEMU_PRODUCT_EVENTARC] = {"eventarc", 9299U, "CLOUD_EVENTARC_EMULATOR_HOST", &femu_eventarc_product_ops, NULL},
    [FEMU_PRODUCT_COUNT] = {NULL, 0U, NULL, NULL, NULL},
};

/* The product's row, or the empty row (no name, port 0, no ops) for an unknown id. */
static const product_row_t *row_of(femu_product_id_t id) {
  return &k_products[femu_product_row((uint32_t)id, (uint32_t)FEMU_PRODUCT_COUNT)];
}

const char *femu_product_name(femu_product_id_t id) {
  return row_of(id)->name;
}

uint16_t femu_product_default_port(femu_product_id_t id) {
  return row_of(id)->default_port;
}

const char *femu_product_env_name(femu_product_id_t id) {
  return row_of(id)->env_name;
}

const femu_product_ops_t *femu_product_ops(femu_product_id_t id) {
  return row_of(id)->ops;
}

bool femu_product_is_placeholder(femu_product_id_t id) {
  const product_row_t *row = row_of(id);
  return row->name != NULL && row->ops == row->placeholder;
}

/* --- Which products start --- */

/* Bounded diagnostics for the registry API, or complete diagnostics for the two CLI callers. */
typedef struct {
  char *buffer;
  size_t capacity;
  const char *prefix;
} only_diagnostic_t;

static void only_report(only_diagnostic_t diagnostic, const char *format, ...) {
  va_list args;
  va_start(args, format);
  if (diagnostic.prefix != NULL) {
    fputs(diagnostic.prefix, stderr);
    vfprintf(stderr, format, args);
    fputc('\n', stderr);
  } else if (diagnostic.buffer != NULL && diagnostic.capacity > 0U) {
    (void)vsnprintf(diagnostic.buffer, diagnostic.capacity, format, args);
  }
  va_end(args);
}

femu_slice_t femu_cli_trim(const char *start, const char *end) {
  const uint8_t *text = (const uint8_t *)start;
  size_t len = (size_t)(end - start);
  size_t first = len, last = len;
  femu_cli_trim_span(text, len, &first, &last);
  return femu_slice_from_bytes(text + first, last - first);
}


static void only_invalid(only_diagnostic_t diagnostic, femu_slice_t name, const uint8_t *colon, const uint8_t *end) {
  static const char served[] = "auth, firestore, storage, functions, eventarc, tasks, pubsub, database, appcheck, hosting";
  char *quoted = femu_services_debug_string(name);
  if (quoted == NULL) {
    only_report(diagnostic, "--only: out of memory");
    return;
  }
  if (colon != NULL) {
    size_t len = (size_t)(end - colon);
    only_report(diagnostic, "--only: %s takes no `%.*s` qualifier; only `functions:<codebase>` and `storage:<target>` do",
                quoted, len > INT_MAX ? INT_MAX : (int)len, (const char *)colon);
  } else if (femu_bytes_eq(name.ptr, name.len, FEMU_BYTES_LIT("remoteconfig")) || femu_bytes_eq(name.ptr, name.len, FEMU_BYTES_LIT("remote-config")) || femu_bytes_eq(name.ptr, name.len, FEMU_BYTES_LIT("remote_config"))) {
    only_report(diagnostic, "--only: %s is not a standalone service listener; fireemu always serves Remote Config on the control listener (/v1/projects/<project>/remoteConfig) alongside any selected service (%s)", quoted, served);
  } else if (femu_bytes_eq(name.ptr, name.len, FEMU_BYTES_LIT("hub")) || femu_bytes_eq(name.ptr, name.len, FEMU_BYTES_LIT("ui")) || femu_bytes_eq(name.ptr, name.len, FEMU_BYTES_LIT("logging"))) {
    only_report(diagnostic, "--only: %s is not a service emulator and cannot be selected; fireemu serves %s", quoted, served);
  } else {
    const char *reason = NULL;
    if (femu_bytes_eq(name.ptr, name.len, FEMU_BYTES_LIT("apphosting"))) reason = "deferred: the App Hosting emulator is not in the active supported surface";
    if (femu_bytes_eq(name.ptr, name.len, FEMU_BYTES_LIT("dataconnect"))) reason = "deferred: the Data Connect emulator is not in the active supported surface";
    if (femu_bytes_eq(name.ptr, name.len, FEMU_BYTES_LIT("extensions"))) reason = "not planned: managed Firebase Extensions is deprecated and shuts down on 2027-03-31";
    if (reason != NULL) {
      only_report(diagnostic, "--only: %s is an official Local Emulator Suite service that fireemu does not serve (%s); fireemu serves %s", quoted, reason, served);
    } else {
      only_report(diagnostic, "--only: unknown service %s (%s)", quoted, served);
    }
  }
  free(quoted);
}

static bool only_select(femu_slice_t item, femu_product_selection_t *selection, only_diagnostic_t diagnostic) {
  if (item.len == 0U) return true;
  const uint8_t *colon = memchr(item.ptr, ':', item.len);
  const uint8_t *end = item.ptr + item.len;
  femu_slice_t service = femu_slice_from_bytes(item.ptr, colon == NULL ? item.len : (size_t)(colon - item.ptr));
  bool functions = femu_bytes_eq(service.ptr, service.len, FEMU_BYTES_LIT("functions"));
  bool storage = femu_bytes_eq(service.ptr, service.len, FEMU_BYTES_LIT("storage"));
  uint32_t qualifier = femu_only_qualifier(functions || storage, colon != NULL, colon != NULL && colon + 1U < end);
  if (qualifier == FEMU_ONLY_MISSING) {
    only_report(diagnostic, functions ? "--only functions:: needs a codebase name after the colon"
                                      : "--only storage:: needs a target name after the colon");
    return false;
  }
  if (qualifier == FEMU_ONLY_FORBIDDEN) {
    only_invalid(diagnostic, service, colon, end);
    return false;
  }
  if (functions && colon) selection->functions_codebase = femu_slice_from_bytes(colon + 1, (size_t)(end - colon - 1));
  if (functions) selection->appcheck_targets |= FEMU_APPCHECK_TARGET_FUNCTIONS;
  else if (storage) selection->appcheck_targets |= FEMU_APPCHECK_TARGET_STORAGE;
  else if (femu_bytes_eq(service.ptr, service.len, FEMU_BYTES_LIT("auth"))) selection->appcheck_targets |= FEMU_APPCHECK_TARGET_AUTH;
  else if (femu_bytes_eq(service.ptr, service.len, FEMU_BYTES_LIT("firestore"))) selection->appcheck_targets |= FEMU_APPCHECK_TARGET_FIRESTORE;
  else if (femu_bytes_eq(service.ptr, service.len, FEMU_BYTES_LIT("appcheck"))) selection->appcheck_targets |= FEMU_APPCHECK_TARGET_APPCHECK;
  else if (femu_bytes_eq(service.ptr, service.len, FEMU_BYTES_LIT("hosting"))) selection->hosting = true;
  else {
    for (size_t id = 0U; id < FEMU_PRODUCT_COUNT; id++) {
      if (femu_bytes_eq(service.ptr, service.len, (const uint8_t *)k_products[id].name, strlen(k_products[id].name))) {
        if (id == FEMU_PRODUCT_DATABASE) selection->appcheck_targets |= FEMU_APPCHECK_TARGET_DATABASE;
        selection->named[id] = true;
        return true;
      }
    }
    only_invalid(diagnostic, service, NULL, end);
    return false;
  }
  return true;
}

static bool parse_selection(const char *only, femu_product_selection_t *out, only_diagnostic_t diagnostic) {
  memset(out, 0, sizeof(*out));
  if (only == NULL) {
    out->appcheck_targets = FEMU_APPCHECK_TARGET_ALL;
    return true;
  }
  femu_product_selection_t pending = {.given = true};
  const uint8_t *text = (const uint8_t *)only;
  size_t len = strlen(only), at = 0U;
  for (;;) {
    size_t end = femu_bytes_find_byte(text, len, at, (uint8_t)',');
    if (!only_select(femu_cli_trim(only + at, only + end), &pending, diagnostic)) return false;
    if (end == len) break;
    at = end + 1U;
  }
  *out = pending;
  return true;
}

bool femu_product_selection_parse(const char *only, femu_product_selection_t *out, char *err, size_t err_cap) {
  return parse_selection(only, out, (only_diagnostic_t){.buffer = err, .capacity = err_cap});
}

bool femu_product_selection_cli(const char *only, femu_product_selection_t *out, const char *prefix) {
  return parse_selection(only, out, (only_diagnostic_t){.prefix = prefix});
}

void femu_product_port_request_init(femu_product_port_request_t *r, femu_product_id_t id) {
  r->configured = false;
  r->port = femu_product_default_port(id);
}

void femu_product_port_request_set(femu_product_port_request_t *r, bool has_port, uint16_t port) {
  r->configured = true;
  r->port = femu_product_pick_port(has_port, port, r->port);
}

bool femu_product_starts(const femu_product_selection_t *sel, femu_product_id_t id, const femu_product_port_request_t *r) {
  /* The selection is always fully written (parse_selection clears it first), so reading `named` is safe either way. */
  bool known = femu_product_row((uint32_t)id, (uint32_t)FEMU_PRODUCT_COUNT) < (uint32_t)FEMU_PRODUCT_COUNT;
  return femu_product_starts_choice(known, sel->given,
                                    sel->named[femu_product_slot_or_zero((uint32_t)id, (uint32_t)FEMU_PRODUCT_COUNT)],
                                    r->configured);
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
