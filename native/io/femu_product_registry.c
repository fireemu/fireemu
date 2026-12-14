#include "femu_product_registry.h"
#include "femu_appcheck.h"
#include "femu_cli_only.h"
#include "femu_services.h"

#include "femu_ps_port.h"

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

static const product_row_t k_products[FEMU_PRODUCT_COUNT] = {
    [FEMU_PRODUCT_DATABASE] = {"database", FEMU_PRODUCT_PORT_DATABASE_DEFAULT, "FIREBASE_DATABASE_EMULATOR_HOST",
                               &femu_rtdb_product_ops, &femu_product_unimplemented_database_ops},

    [FEMU_PRODUCT_PUBSUB] = {"pubsub", FEMU_PRODUCT_PORT_PUBSUB_DEFAULT, "PUBSUB_EMULATOR_HOST",
                             &femu_ps_product_ops, &femu_product_unimplemented_pubsub_ops},
    [FEMU_PRODUCT_TASKS] = {"tasks", 9499U, "CLOUD_TASKS_EMULATOR_HOST", &femu_tasks_product_ops, NULL},
    [FEMU_PRODUCT_EVENTARC] = {"eventarc", 9299U, "CLOUD_EVENTARC_EMULATOR_HOST", &femu_eventarc_product_ops, NULL},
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
  for (size_t i = 0U; i < len;) {
    size_t remaining = len - i;
    uint32_t space = femu_only_space_width(text[i], remaining > 1U ? text[i + 1U] : 0U, remaining > 2U ? text[i + 2U] : 0U);
    if (space > 0U) {
      i += space;
    } else {
      if (first == len) first = i;
      last = ++i;
    }
  }
  return femu_slice_from_bytes(text + first, last - first);
}

static bool only_is(femu_slice_t name, const char *expected) {
  return femu_slice_eq(name, femu_slice_from_cstr(expected));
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
  } else if (only_is(name, "remoteconfig") || only_is(name, "remote-config") || only_is(name, "remote_config")) {
    only_report(diagnostic, "--only: %s is not a standalone service listener; fireemu always serves Remote Config on the control listener (/v1/projects/<project>/remoteConfig) alongside any selected service (%s)", quoted, served);
  } else if (only_is(name, "hub") || only_is(name, "ui") || only_is(name, "logging")) {
    only_report(diagnostic, "--only: %s is not a service emulator and cannot be selected; fireemu serves %s", quoted, served);
  } else {
    const char *reason = NULL;
    if (only_is(name, "apphosting")) reason = "deferred: the App Hosting emulator is not in the active supported surface";
    if (only_is(name, "dataconnect")) reason = "deferred: the Data Connect emulator is not in the active supported surface";
    if (only_is(name, "extensions")) reason = "not planned: managed Firebase Extensions is deprecated and shuts down on 2027-03-31";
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
  bool functions = only_is(service, "functions");
  bool storage = only_is(service, "storage");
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
  else if (only_is(service, "auth")) selection->appcheck_targets |= FEMU_APPCHECK_TARGET_AUTH;
  else if (only_is(service, "firestore")) selection->appcheck_targets |= FEMU_APPCHECK_TARGET_FIRESTORE;
  else if (only_is(service, "appcheck")) selection->appcheck_targets |= FEMU_APPCHECK_TARGET_APPCHECK;
  else if (only_is(service, "hosting")) selection->hosting = true;
  else {
    for (size_t id = 0U; id < FEMU_PRODUCT_COUNT; id++) {
      if (only_is(service, k_products[id].name)) {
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
  const char *at = only;
  for (;;) {
    const char *end = strchr(at, ',');
    if (end == NULL) end = at + strlen(at);
    if (!only_select(femu_cli_trim(at, end), &pending, diagnostic)) return false;
    if (*end == '\0') break;
    at = end + 1;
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
